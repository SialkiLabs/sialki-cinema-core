use super::*;
use crate::gates::context::{load_private_context, DecisionContext};
use crate::gates::evaluation::Evaluation;
use crate::gates::graph::graph_bounded;
use crate::gates::identity::{identity_bounded, revision_pointer};
use crate::gates::narrative::narrative_bounded;
use crate::gates::runner::run_script_bytes;
use crate::gates::schemas::KernelSchemas;
use crate::journal::JOURNAL_FORMAT;
use std::collections::BTreeSet;

pub(super) const MAX_DRAFT_BYTES: usize = 4 * 1024 * 1024;
const MAX_TTL: u32 = 300;

pub(super) fn normalize_gate(name: &str) -> String {
    match name.trim().to_ascii_lowercase().as_str() {
        "production plan" | "production_plan_gate" => "production_plan".into(),
        "closure_gate" => "closure".into(),
        other => other.into(),
    }
}

fn project_report(checks: Vec<Finding>) -> Vec<Finding> {
    checks
        .into_iter()
        .map(|row| Finding {
            rule: row.rule,
            status: row.status,
            evidence: Vec::new(),
            message: match row.status {
                Status::Pass => "Verified",
                Status::Fail => "Validation failed",
                _ => "Independent evidence is missing, ambiguous or exceeds the work limit",
            }
            .into(),
        })
        .collect()
}

fn session_close_committed(replay: &ReplayState, session: &str) -> bool {
    replay.records.iter().rev().any(|record| {
        let payload = record.payload();
        payload["action"] == "session_close" && payload["session_id"] == session
    })
}

impl Service {
    pub(super) fn init_project(&mut self, req: ProjectInitRequest) -> Outcome<Reply> {
        project_id(&req.project_id)?;
        let mode = if req.privacy_mode == 0 {
            PrivacyMode::Sovereign as i32
        } else {
            req.privacy_mode
        };
        let name = mode_name(mode)?;
        self.installation
            .child_create(
                &req.project_id,
                &Path::new("projects").join(&req.project_id),
            )
            .map_err(|_| storage())?;
        match self
            .ledger
            .project_mode(&req.project_id)
            .map_err(|_| storage())?
        {
            Some(old) if old != name => {
                return Err(problem(
                    "PROJECT_EXISTS",
                    "The project has another privacy mode",
                ))
            }
            Some(_) => {}
            None => self
                .ledger
                .create_project(&req.project_id, &req.project_id, name, now())
                .map_err(|_| storage())?,
        }
        self.reconcile_audit(&req.project_id)?;
        let journal = self.journal(&req.project_id)?;
        let replay = self.replay(&req.project_id, &journal)?;
        let session = if let Some(id) = self.sessions.get(&req.project_id) {
            id.clone()
        } else {
            if let Some(prior) = self
                .ledger
                .unsettled_session(&req.project_id)
                .map_err(|_| storage())?
            {
                if !session_close_committed(&replay, &prior) {
                    return Err(problem(
                        "SESSION_UNSETTLED",
                        &format!(
                            "The controller must close prior session {prior} before reopening"
                        ),
                    ));
                }
                self.ledger
                    .finish_session(&req.project_id, &prior)
                    .map_err(|_| storage())?;
            }
            if !journal.can_open_session(&replay) {
                return Err(problem(
                    "JOURNAL_LIMIT",
                    "The project journal has no room for this event",
                ));
            }
            let id = self.new_id("SES")?;
            self.ledger
                .begin_session(&req.project_id, &id)
                .map_err(|_| storage())?;
            self.append(
                &req.project_id,
                &journal,
                &replay,
                &json!({"action": "session_open", "session_id": id}),
            )?;
            self.sessions.insert(req.project_id.clone(), id.clone());
            id
        };
        Ok(Reply::ProjectInit(ProjectInitResult {
            project_id: req.project_id,
            privacy_mode: mode,
            session_id: session,
        }))
    }

    pub(super) fn issue(&mut self, req: SeatIssueRequest) -> Outcome<Reply> {
        self.check_session(&req.project_id, &req.session_id)?;
        self.reconcile_audit(&req.project_id)?;
        let mode = self.project_mode(&req.project_id)?;
        if !digest(&req.draft_sha256) || !(1..=MAX_TTL).contains(&req.ttl_seconds) {
            return Err(invalid(
                "A draft SHA-256 and TTL from 1 to 300 seconds are required",
            ));
        }
        let role = SeatRole::try_from(req.seat_role)
            .ok()
            .filter(|r| *r != SeatRole::Unspecified)
            .ok_or_else(|| invalid("Unknown seat role"))?;
        let packet_sha = if role == SeatRole::Critic {
            let (sha, bytes) = self.packet(&req.project_id, &req.packet_id)?;
            if decode_json(&bytes)?["packet"]["candidate"]["content_sha256"].as_str()
                != Some(req.draft_sha256.as_str())
                || !self
                    .ledger
                    .has_draft_hash(&req.project_id, &req.draft_sha256)
                    .map_err(|_| storage())?
            {
                return Err(envelope());
            }
            sha
        } else if req.packet_id.is_empty() {
            String::new()
        } else {
            return Err(invalid("Only a critic capability can bind a blind packet"));
        };
        let id = self.new_id("TOK")?;
        let issued = now();
        let mut claims = SeatTokenClaims {
            token_id: id.clone(),
            project_id: req.project_id,
            seat_role: role as i32,
            seat_id: format!("seat-{}", role as i32 - 1),
            issued_at_unix: issued,
            expires_at_unix: issued + i64::from(req.ttl_seconds),
            nonce: id.as_bytes().to_vec(),
            draft_sha256: req.draft_sha256,
            privacy_mode: mode,
            signature_ed25519: Vec::new(),
            session_id: req.session_id,
            packet_id: req.packet_id,
            packet_sha256: packet_sha,
        };
        sign_claims(&self.key, &mut claims);
        self.record(&claims.project_id, &json!({
            "action": "seat_issued", "token_id": id, "session_id": claims.session_id,
            "role": claims.seat_role, "draft_sha256": claims.draft_sha256, "packet_id": claims.packet_id,
            "packet_sha256": claims.packet_sha256, "expires_at_unix": claims.expires_at_unix,
        }))?;
        self.issued
            .retain(|_, token| token.expires_at_unix > issued);
        self.deliveries.retain(|id, _| self.issued.contains_key(id));
        self.consumed.retain(|id| self.issued.contains_key(id));
        self.issued.insert(id, claims.clone());
        Ok(Reply::SeatIssue(IssueSeatTokenResponse {
            claims: Some(claims),
        }))
    }

    pub(super) fn revoke(&mut self, req: SeatRevokeRequest) -> Outcome<Reply> {
        self.check_session(&req.project_id, &req.session_id)?;
        let token = self
            .issued
            .get(&req.token_id)
            .filter(|c| c.session_id == req.session_id)
            .ok_or_else(denied)?;
        let token_id = token.token_id.clone();
        self.issued.remove(&req.token_id);
        self.deliveries.remove(&req.token_id);
        self.consumed.remove(&req.token_id);
        self.audit_revocation(
            &req.project_id,
            &json!({
                "action": "seat_revoked", "token_id": token_id, "session_id": req.session_id
            }),
        )?;
        Ok(Reply::SeatRevoke(SeatRevokeResult {}))
    }

    pub(super) fn close_session(&mut self, req: SessionCloseRequest) -> Outcome<Reply> {
        if !self.sessions.contains_key(&req.project_id) {
            self.recover_session_close(&req.project_id, &req.session_id)?;
            return Ok(Reply::SessionClose(SessionCloseResult {}));
        }
        self.check_session(&req.project_id, &req.session_id)?;
        let mut revoked: Vec<_> = self
            .issued
            .values()
            .filter(|c| c.session_id == req.session_id)
            .map(|c| c.token_id.clone())
            .collect();
        revoked.sort_unstable();
        for token in &revoked {
            self.issued.remove(token);
            self.deliveries.remove(token);
            self.consumed.remove(token);
        }
        self.sessions.remove(&req.project_id);
        self.audit_revocation(
            &req.project_id,
            &json!({
                "action": "session_close", "session_id": req.session_id, "revoked_tokens": revoked,
            }),
        )?;
        self.ledger
            .finish_session(&req.project_id, &req.session_id)
            .map_err(|_| audit_write_failed())?;
        Ok(Reply::SessionClose(SessionCloseResult {}))
    }

    fn recover_session_close(&mut self, project: &str, session: &str) -> Outcome<()> {
        project_id(project)?;
        self.private.verify().map_err(|_| audit_write_failed())?;
        if self
            .ledger
            .unsettled_session(project)
            .map_err(|_| audit_write_failed())?
            .as_deref()
            != Some(session)
        {
            return Err(denied());
        }
        self.reconcile_audit(project)
            .map_err(|_| audit_write_failed())?;
        let journal = self.journal(project).map_err(|_| audit_write_failed())?;
        let replay = self
            .replay(project, &journal)
            .map_err(|_| audit_write_failed())?;
        if !session_close_committed(&replay, session) {
            let mut outstanding = BTreeSet::new();
            for record in &replay.records {
                let payload = record.payload();
                if payload["session_id"] != session {
                    continue;
                }
                let Some(id) = payload["token_id"].as_str() else {
                    continue;
                };
                match payload["action"].as_str() {
                    Some("seat_issued") => {
                        outstanding.insert(id.to_owned());
                    }
                    Some("seat_revoked") => {
                        outstanding.remove(id);
                    }
                    _ => {}
                }
            }
            self.audit_revocation(
                project,
                &json!({"action": "session_close", "session_id": session, "revoked_tokens": outstanding}),
            )?;
        }
        self.ledger
            .finish_session(project, session)
            .map_err(|_| audit_write_failed())
    }

    fn project_mode(&self, project: &str) -> Outcome<i32> {
        project_id(project)?;
        match self
            .ledger
            .project_mode(project)
            .map_err(|_| storage())?
            .as_deref()
        {
            Some("SOVEREIGN") => Ok(PrivacyMode::Sovereign as i32),
            Some("HYBRID") => Ok(PrivacyMode::Hybrid as i32),
            Some("LITE") => Ok(PrivacyMode::Lite as i32),
            Some(_) => Err(storage()),
            None => Err(problem("PROJECT_NOT_FOUND", "Project does not exist")),
        }
    }

    pub(super) fn check_context(&self, project: &str) -> Outcome<Option<Finding>> {
        Ok(self.admitted_context(project).err().map(|_| {
            blocked(
                "CONTEXT_INVALID",
                "Runtime context or evidence admission failed",
            )
        }))
    }

    pub(super) fn admitted_context(&self, project: &str) -> Outcome<Option<DecisionContext>> {
        let root = self.project_root(project)?;
        load_private_context(&root, &self.private).map_err(|_| {
            problem(
                "CONTEXT_INVALID",
                "Runtime context or evidence admission failed",
            )
        })
    }
}

impl Service {
    pub(super) fn submit_draft(&self, req: SubmitDraftRequest) -> Outcome<Reply> {
        let mode = self.project_mode(&req.project_id)?;
        if req.privacy_mode != 0 && req.privacy_mode != mode {
            return Err(invalid("Request privacy mode differs from the project"));
        }
        if req.source.is_empty() || req.source.len() > MAX_DRAFT_BYTES {
            return Err(invalid("Source must contain between 1 byte and 4 MiB"));
        }
        let kind = match DraftFormat::try_from(req.format) {
            Ok(DraftFormat::Fountain) => "fountain",
            Ok(DraftFormat::Fdx) => "fdx",
            _ => return Err(invalid("Unknown draft format")),
        };
        let sha = sha256_bytes(&req.source);
        let mut checked = run_script_bytes(&req.source, kind).map_err(|_| storage())?;
        if let Some(context) = self.check_context(&req.project_id)? {
            checked.checks.push(context);
        }
        let result = gate_report(checked.checks, &sha)?;
        let id = if result.process_exit_code == 0 {
            let id = format!(
                "ART-{}",
                sha256_bytes(format!("{}:{kind}:{sha}", req.project_id).as_bytes())
            );
            let text =
                std::str::from_utf8(&req.source).map_err(|_| invalid("Source is not UTF-8"))?;
            self.ledger
                .insert_artifact(&NewArtifact {
                    artifact_id: &id,
                    project_id: &req.project_id,
                    kind,
                    sha256: &sha,
                    content: &req.source,
                    text,
                    created_at_unix: now(),
                })
                .map_err(|_| storage())?;
            id
        } else {
            String::new()
        };
        Ok(Reply::DraftSubmit(SubmitDraftResponse {
            draft_id: id,
            draft_sha256: sha,
            gate_report: Some(result),
        }))
    }

    pub(super) fn draft(
        &self,
        project: &str,
        id: &str,
        token: Option<&SeatTokenClaims>,
    ) -> Outcome<(String, String, Vec<u8>)> {
        let row = self.draft_row(project, id, token)?;
        if sha256_bytes(&row.2) != row.1 {
            return Err(storage());
        }
        Ok(row)
    }

    pub(super) fn draft_row(
        &self,
        project: &str,
        id: &str,
        token: Option<&SeatTokenClaims>,
    ) -> Outcome<(String, String, Vec<u8>)> {
        let row = self
            .ledger
            .artifact(project, id)
            .map_err(|_| storage())?
            .filter(|row| row.0 == "fountain" || row.0 == "fdx")
            .ok_or_else(|| problem("DRAFT_NOT_FOUND", "Draft does not exist"))?;
        if token.is_some_and(|seat| seat.draft_sha256 != row.1) {
            return Err(denied());
        }
        Ok(row)
    }

    pub(super) fn validate(
        &self,
        req: GateValidateRequest,
        token: Option<&SeatTokenClaims>,
    ) -> Outcome<Reply> {
        let gate = normalize_gate(&req.gate);
        let live = matches!(
            gate.as_str(),
            "i-01" | "i-03" | "voice-01" | "production_plan" | "closure"
        );
        if live && !self.sessions.contains_key(&req.project_id) {
            return Err(denied());
        }
        let (kind, sha, bytes) = self.draft(&req.project_id, &req.draft_id, token)?;
        let mut checks = match gate.as_str() {
            "" | "script" | "preflight" => {
                run_script_bytes(&bytes, &kind)
                    .map_err(|_| storage())?
                    .checks
            }
            "i-01" | "i-03" | "voice-01" | "production_plan" | "closure" => {
                self.evaluate_live_gate(&req, &gate, &kind, &sha, &bytes)
            }
            "dispatch_gate" | "dispatch" => {
                vec![blocked(
                    &req.gate,
                    "The requested gate has no admitted evaluator",
                )]
            }
            _ => return Err(invalid("Unknown gate")),
        };
        if !live {
            if let Some(context) = self.check_context(&req.project_id)? {
                checks.push(context);
            }
        }
        Ok(Reply::GateValidate(RunGatesResponse {
            gate_report: Some(gate_report(checks, &sha)?),
        }))
    }

    fn evaluate_live_gate(
        &self,
        req: &GateValidateRequest,
        gate: &str,
        draft_format: &str,
        draft_sha256: &str,
        draft_bytes: &[u8],
    ) -> Vec<Finding> {
        let rule = match gate {
            "i-01" => "I-01",
            "i-03" => "I-03",
            "production_plan" => "PROD-01",
            "closure" => "I-16",
            _ => "VOICE-01",
        };
        let context = match self.admitted_context(&req.project_id) {
            Ok(Some(context)) => context,
            Ok(None) => {
                return vec![blocked(
                    rule,
                    "A complete admitted decision context is required for this live gate",
                )]
            }
            Err(_) => {
                return vec![
                    blocked(
                        "CONTEXT_INVALID",
                        "Runtime context or evidence admission failed",
                    ),
                    blocked(
                        rule,
                        "The live gate cannot run without an admitted decision context",
                    ),
                ]
            }
        };
        let mut work = Evaluation::new();
        let mut candidates: Vec<&Value> = context
            .indexed_records_slice()
            .iter()
            .take_while(|_| work.charge().is_ok())
            .map(|(_, record)| record)
            .filter(|record| {
                record["kind"] == json!("script")
                    && record["project_id"] == json!(req.project_id)
                    && record["artifact_id"] == json!(req.draft_id)
                    && record["content_sha256"] == json!(draft_sha256)
                    && Path::new(record["content_path"].as_str().unwrap_or(""))
                        .extension()
                        .and_then(|extension| extension.to_str())
                        .is_some_and(|extension| extension.eq_ignore_ascii_case(draft_format))
                    && revision_pointer(record).is_some_and(|reference| {
                        context.content_bytes(&reference) == Some(draft_bytes)
                    })
            })
            .take(2)
            .collect();
        if work.budget_exceeded {
            return vec![blocked(rule, "Script selection exceeded its work budget")];
        }
        if candidates.len() != 1 {
            return vec![blocked(
                rule,
                "A unique admitted script envelope bound to the stored draft, format, digest and bytes is required",
            )];
        }
        let script = candidates.remove(0);
        let Some(script_reference) = revision_pointer(script) else {
            return vec![blocked(
                rule,
                "The admitted script envelope lacks an exact revision",
            )];
        };
        match gate {
            "i-01" => identity_bounded(script, Some(&context), &mut work),
            "i-03" => graph_bounded(
                work,
                &script_reference,
                script["dependencies"]
                    .as_array()
                    .map(Vec::as_slice)
                    .unwrap_or(&[]),
                Some(&context),
            ),
            "production_plan" => project_report(crate::gates::production_plan::production_bounded(
                &script_reference,
                &context,
                &mut work,
            )),
            "closure" => project_report(crate::gates::closure::closure_bounded(
                &script_reference,
                &context,
                &mut work,
            )),
            _ => self.evaluate_voice(&context, &script_reference, &mut work),
        }
    }

    fn evaluate_voice(
        &self,
        context: &DecisionContext,
        script: &Value,
        work: &mut Evaluation,
    ) -> Vec<Finding> {
        let mut ledgers = Vec::new();
        for (_, envelope) in context.indexed_records_slice() {
            if work.charge().is_err() {
                break;
            }
            if envelope["media_type"] != json!("application/json") {
                continue;
            }
            let Some(reference) = revision_pointer(envelope) else {
                continue;
            };
            let Some(ledger) = context.content_record_shared(&reference) else {
                continue;
            };
            if !work.meter(&ledger) {
                break;
            }
            if KernelSchemas::shared().is_valid(ledger.as_ref(), "narrative-ledger", None)
                && ledger["script"] == *script
            {
                ledgers.push(ledger);
            }
        }
        if work.budget_exceeded {
            return vec![blocked(
                "VOICE-01",
                "Ledger selection exceeded its work budget",
            )];
        }
        if ledgers.len() != 1 {
            return vec![blocked(
                "VOICE-01",
                "A unique schema valid narrative ledger for the exact script revision is required",
            )];
        }
        let reviews: Vec<_> = narrative_bounded(ledgers[0].as_ref(), Some(context), work)
            .into_iter()
            .filter(|finding| finding.rule == "VOICE-01")
            .collect();
        if reviews.len() != 1 {
            return vec![blocked(
                "VOICE-01",
                "A verified PASS or FAIL independent reader review is required",
            )];
        }
        let review = &reviews[0];
        let verified = review
            .observed
            .get("overall")
            .and_then(Value::as_u64)
            .is_some()
            && review
                .observed
                .get("per_principal")
                .is_some_and(Value::is_object)
            && review
                .observed
                .get("sample_sha256")
                .and_then(Value::as_str)
                .is_some_and(|digest| digest.len() == 64);
        if !verified {
            return vec![blocked(
                "VOICE-01",
                "A verified PASS or FAIL independent reader review is required",
            )];
        }
        let (status, message) = match review.status {
            crate::gates::sidecar::Status::Pass => (
                Status::Pass,
                "Verified independent reader review satisfies VOICE-01 thresholds",
            ),
            crate::gates::sidecar::Status::Fail => (
                Status::Fail,
                "Verified independent reader review does not satisfy VOICE-01 thresholds",
            ),
            _ => (
                Status::Blocked,
                "A verified PASS or FAIL independent reader review is required",
            ),
        };
        vec![Finding {
            rule: "VOICE-01".to_string(),
            status,
            evidence: review.observed["sample_sha256"]
                .as_str()
                .map(|digest| vec![digest.to_string()])
                .unwrap_or_default(),
            message: message.to_string(),
        }]
    }

    pub(super) fn query(&self, req: QueryLedgerRequest) -> Outcome<Reply> {
        if req.query.is_empty() || req.query.len() > 1024 {
            return Err(invalid(
                "Expected a search expression of at most 1024 bytes",
            ));
        }
        self.project_mode(&req.project_id)?;
        let limit = if req.limit == 0 {
            20
        } else {
            req.limit.min(100)
        };
        let hits = self
            .ledger
            .search_artifacts(&req.project_id, &req.query, limit)
            .map_err(|_| invalid("Could not evaluate the search expression"))?
            .into_iter()
            .map(|(entity_id, kind, snippet)| LedgerHit {
                entity_id,
                kind,
                snippet,
            })
            .collect();
        Ok(Reply::CanonQuery(QueryLedgerResponse { hits }))
    }

    pub(super) fn provenance(&mut self, req: ProvenanceExportRequest) -> Outcome<Reply> {
        self.reconcile_audit(&req.project_id)?;
        let replay = self.replay(&req.project_id, &self.journal(&req.project_id)?)?;
        if replay.records.is_empty() || !replay.unresolved.is_empty() {
            return Err(problem(
                "JOURNAL_BLOCKED",
                "The journal has no settled chain to export",
            ));
        }
        let mut events = Vec::with_capacity(replay.records.len());
        for record in replay.records {
            events.push(json!({
                "event": decode_json(&record.canonical_bytes)?,
                "receipt": decode_json(&record.canonical_receipt_bytes)?,
            }));
        }
        let body = canonicalize(&json!({
            "journal_format": JOURNAL_FORMAT, "project_id": req.project_id, "events": events,
        }))
        .map_err(|_| storage())?
        .into_bytes();
        if body.len() > MAX_DRAFT_BYTES {
            return Err(problem(
                "CAPACITY_EXCEEDED",
                "The provenance export exceeds the IPC response limit",
            ));
        }
        Ok(Reply::ProvenanceExport(ProvenanceExportResult {
            sha256: sha256_bytes(&body),
            canonical_json: body,
        }))
    }

    pub(super) fn export(
        &self,
        req: ExportRequest,
        token: Option<&SeatTokenClaims>,
    ) -> Outcome<Reply> {
        let target = match ExportFormat::try_from(req.format) {
            Ok(ExportFormat::Fountain) => "fountain",
            Ok(ExportFormat::Fdx) => "fdx",
            Ok(ExportFormat::Pdf) => "pdf",
            Ok(ExportFormat::Otio) => "otio",
            _ => return Err(invalid("Unknown interchange format")),
        };
        if !self.sessions.contains_key(&req.project_id) {
            return Err(denied());
        }
        if req.privacy_mode != 0 && req.privacy_mode != self.project_mode(&req.project_id)? {
            return Err(invalid("Request privacy mode differs from the project"));
        }
        let (source, _, raw) = self.draft(&req.project_id, &req.draft_id, token)?;
        let artifact = interchange::convert(&raw, &source, target)?;
        let sha = sha256_bytes(&artifact);
        Ok(Reply::ExportInterchange(ExportResponse {
            export_id: format!("EXP-{sha}"),
            artifact,
            artifact_sha256: sha,
        }))
    }
}
