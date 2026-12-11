use super::*;
use crate::journal::{JournalIntegrityError, JournalRecord};

fn journal_blocked() -> KernelError {
    problem(
        "JOURNAL_BLOCKED",
        "The journal disagrees with the protected project head",
    )
}

fn head(replay: &ReplayState) -> (i64, Option<&str>) {
    replay.records.last().map_or((0, None), |record| {
        (record.sequence, Some(record.event_sha256.as_str()))
    })
}

fn service_chain(replay: ReplayState) -> Option<ReplayState> {
    replay
        .records
        .iter()
        .all(|record| {
            record.kind == "LOCAL"
                && decode_json(&record.canonical_receipt_bytes)
                    .is_ok_and(|receipt| receipt["mode"] == "COMMITTED")
        })
        .then_some(replay)
}

impl Service {
    pub(super) fn check_journal_capacity(&self, replay: &ReplayState, action: &str) -> Outcome<()> {
        let reserve = match action {
            "session_open" => 1,
            "session_close" => 2,
            _ => 0,
        };
        if replay.records.len() >= self.journal_event_limit + reserve {
            return Err(problem("JOURNAL_LIMIT", "The project journal has no room for this event"));
        }
        Ok(())
    }

    pub(super) fn replay(&self, project: &str, journal: &WorkJournal) -> Outcome<ReplayState> {
        self.private.verify().map_err(|_| storage())?;
        let protected = self.ledger.journal_head(project).map_err(|_| storage())?;
        let before = (protected.sequence, protected.digest.as_deref());
        let replay = journal.replay();
        let Some(pending) = protected.pending.as_deref() else {
            return replay
                .ok()
                .and_then(service_chain)
                .filter(|state| head(state) == before)
                .ok_or_else(journal_blocked);
        };
        let sequence = protected.sequence + 1;
        let (state, committed) = match replay {
            Ok(state) if head(&state) == before => (state, false),
            Ok(state)
                if head(&state) == (sequence, Some(pending))
                    && state
                        .records
                        .last()
                        .and_then(|r| r.previous_event_sha256.as_deref())
                        == before.1 =>
            {
                (state, true)
            }
            Err(error)
                if matches!(
                    error.reason.as_str(),
                    "TORN_OR_INFLIGHT_EVENT" | "TORN_OR_INFLIGHT_RECEIPT" | "RECEIPT_PENDING"
                ) =>
            {
                journal
                    .discard_tail(sequence, before.1, pending)
                    .map_err(|_| journal_blocked())?;
                let state = journal.replay().map_err(|_| journal_blocked())?;
                if head(&state) != before {
                    return Err(journal_blocked());
                }
                (state, false)
            }
            _ => return Err(journal_blocked()),
        };
        let state = service_chain(state).ok_or_else(journal_blocked)?;
        self.ledger
            .settle_journal(project, pending, committed)
            .map_err(|_| storage())?;
        Ok(state)
    }

    pub(super) fn append(
        &self,
        project: &str,
        journal: &WorkJournal,
        replay: &ReplayState,
        payload: &Value,
    ) -> Outcome<JournalRecord> {
        self.check_journal_capacity(replay, payload["action"].as_str().unwrap_or_default())?;
        let (sequence, previous) = head(replay);
        let entry = journal
            .commit_prepared(
                sequence + 1,
                previous,
                replay.max_epoch,
                payload,
                ("LOCAL", None),
                |pending| {
                    self.ledger
                        .begin_journal(project, pending)
                        .map_err(|_| JournalIntegrityError::block("PROTECTED_HEAD_WRITE_FAILED"))
                },
            )
            .map_err(|_| storage())?;
        self.ledger
            .settle_journal(project, &entry.event_sha256, true)
            .map_err(|_| storage())?;
        Ok(entry)
    }

    pub(super) fn record(&self, project: &str, payload: &Value) -> Outcome<JournalRecord> {
        let journal = self.journal(project)?;
        let replay = self.replay(project, &journal)?;
        self.append(project, &journal, &replay, payload)
    }

    pub(super) fn reconcile_audit(&mut self, project: &str) -> Outcome<()> {
        self.private.verify().map_err(|_| storage())?;
        if let Some(queued) = self.unwritten_audit.get_mut(project) {
            while let Some(item) = queued.first() {
                self.ledger
                    .queue_audit(project, item)
                    .map_err(|_| storage())?;
                queued.remove(0);
            }
            self.unwritten_audit.remove(project);
        }
        let pending = self.ledger.pending_audit(project).map_err(|_| storage())?;
        if pending.is_empty() {
            return Ok(());
        }
        let journal = self.journal(project)?;
        for raw in pending {
            let payload = decode_json(raw.as_bytes())?;
            let replay = self.replay(project, &journal)?;
            if !replay
                .records
                .iter()
                .any(|record| record.payload() == payload)
            {
                self.append(project, &journal, &replay, &payload)?;
            }
            self.ledger
                .clear_audit(project, &raw)
                .map_err(|_| storage())?;
        }
        Ok(())
    }

    pub(super) fn audit_revocation(&mut self, project: &str, payload: &Value) -> Outcome<()> {
        let raw = canonicalize(payload).map_err(|_| storage())?;
        self.unwritten_audit
            .entry(project.into())
            .or_default()
            .push(raw);
        self.reconcile_audit(project).map_err(|_| audit_write_failed())
    }
}
