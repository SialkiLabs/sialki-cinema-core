use sialki_crdt::MAX_FIELD;
use sialki_proto::v1::{ProjectDraftClearRequest, ProjectDraftSaveRequest, ProjectDurableReceipt};
use std::collections::BTreeMap;

const MAX_TRACKED_IDS: usize = 128;

const MAX_DRAFTS: usize = 64;
const MAX_BLOCK_ID_BYTES: usize = 256;
const MAX_TOTAL_BYTES: usize = 1_048_576;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Limit {
    Count,
    BlockId,
    Text,
    Total,
    InvalidRequest,
    RevisionConflict,
    DraftConflict,
    History,
    SessionConflict,
    Entropy,
}

fn validate_all<'a, I>(count: usize, drafts: I) -> Result<(), Limit>
where
    I: IntoIterator<Item = &'a ProjectDraftSaveRequest>,
{
    if count > MAX_DRAFTS {
        return Err(Limit::Count);
    }

    let mut total = 0usize;

    for draft in drafts {
        let block_id_len = draft.block_id.len();
        if block_id_len > MAX_BLOCK_ID_BYTES {
            return Err(Limit::BlockId);
        }

        let text_len = draft.text.len();
        if text_len > MAX_FIELD {
            return Err(Limit::Text);
        }

        total += block_id_len + text_len;
        if total > MAX_TOTAL_BYTES {
            return Err(Limit::Total);
        }
    }

    Ok(())
}

pub fn validate(drafts: &[ProjectDraftSaveRequest]) -> Result<(), Limit> {
    validate_all(drafts.len(), drafts.iter())
}

#[derive(Debug, Default)]
pub struct VolatileDrafts {
    drafts: Vec<ProjectDraftSaveRequest>,
    cleared: BTreeMap<Box<str>, (u64, u64)>,
}

impl VolatileDrafts {
    pub fn drafts(&self) -> &[ProjectDraftSaveRequest] {
        &self.drafts
    }

    pub fn replace(
        &mut self,
        current_revision: u64,
        draft: ProjectDraftSaveRequest,
    ) -> Result<(), Limit> {
        let index = self
            .drafts
            .iter()
            .position(|existing| existing.block_id == draft.block_id);

        if let Some(index) = index {
            validate_all(
                self.drafts.len(),
                self.drafts[..index]
                    .iter()
                    .chain(std::iter::once(&draft))
                    .chain(self.drafts[index + 1..].iter()),
            )?;
        } else {
            validate_all(
                self.drafts.len() + 1,
                self.drafts.iter().chain(std::iter::once(&draft)),
            )?;
        }

        if draft.block_id.is_empty() || draft.draft_version == 0 {
            return Err(Limit::InvalidRequest);
        }

        let base_revision = draft.base_revision.ok_or(Limit::InvalidRequest)?;
        if index.is_some_and(|i| self.drafts[i] == draft) {
            return Ok(());
        }
        if base_revision != current_revision {
            return Err(Limit::RevisionConflict);
        }

        if let Some(index) = index {
            let existing = &self.drafts[index];
            if draft.draft_version <= existing.draft_version
                || draft.base_revision < existing.base_revision
            {
                return Err(Limit::DraftConflict);
            }

            self.drafts[index] = draft;
        } else {
            if let Some(&(version, base)) = self.cleared.get(draft.block_id.as_str()) {
                if draft.draft_version <= version || base_revision < base {
                    return Err(Limit::DraftConflict);
                }
                self.cleared.remove(draft.block_id.as_str());
            } else if self.drafts.len() + self.cleared.len() >= MAX_TRACKED_IDS {
                return Err(Limit::History);
            }
            self.drafts.push(draft);
        }

        Ok(())
    }

    /// The trusted owner must verify durable inclusion of this exact draft in this project.
    fn clear(
        &mut self,
        req: &ProjectDraftClearRequest,
        covers: impl FnOnce(&ProjectDraftSaveRequest, &ProjectDurableReceipt) -> bool,
    ) -> Result<(), Limit> {
        if req.block_id.len() > MAX_BLOCK_ID_BYTES {
            return Err(Limit::BlockId);
        }
        if req.block_id.is_empty() || req.draft_version == 0 {
            return Err(Limit::InvalidRequest);
        }
        let receipt = req.covered_by.as_ref().ok_or(Limit::InvalidRequest)?;
        let revision = receipt.revision.ok_or(Limit::InvalidRequest)?;
        let index = self
            .drafts
            .iter()
            .position(|d| d.block_id == req.block_id && d.draft_version == req.draft_version)
            .ok_or(Limit::DraftConflict)?;
        let draft = &self.drafts[index];
        let base = draft.base_revision.ok_or(Limit::InvalidRequest)?;
        if revision <= base || !covers(draft, receipt) {
            return Err(Limit::DraftConflict);
        }
        let removed = self.drafts.remove(index);
        self.cleared.insert(
            removed.block_id.into_boxed_str(),
            (removed.draft_version, base),
        );
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryBase {
    Current,
    Stale,
    Future,
}

pub fn classify_recovered(
    revision: u64,
    drafts: &[ProjectDraftSaveRequest],
) -> Result<Vec<RecoveryBase>, Limit> {
    validate(drafts)?;

    let mut classifications = Vec::with_capacity(drafts.len());

    for (index, draft) in drafts.iter().enumerate() {
        if draft.block_id.is_empty() || draft.draft_version == 0 {
            return Err(Limit::InvalidRequest);
        }
        let base_revision = draft.base_revision.ok_or(Limit::InvalidRequest)?;

        if drafts[..index]
            .iter()
            .any(|previous| previous.block_id == draft.block_id)
        {
            return Err(Limit::DraftConflict);
        }

        classifications.push(match base_revision.cmp(&revision) {
            std::cmp::Ordering::Equal => RecoveryBase::Current,
            std::cmp::Ordering::Less => RecoveryBase::Stale,
            std::cmp::Ordering::Greater => RecoveryBase::Future,
        });
    }

    Ok(classifications)
}

/// One trusted owner per project. Never expose the underlying store.
pub struct DraftSessions {
    project: String,
    active: Option<String>,
    store: VolatileDrafts,
}

impl DraftSessions {
    pub fn new(project: String) -> Result<Self, Limit> {
        if project.is_empty() {
            return Err(Limit::InvalidRequest);
        }
        Ok(Self {
            project,
            active: None,
            store: VolatileDrafts::default(),
        })
    }

    pub fn open(&mut self) -> Result<String, Limit> {
        if self.active.is_some() {
            return Err(Limit::SessionConflict);
        }
        let mut bytes = [0; 16];
        getrandom::fill(&mut bytes).map_err(|_| Limit::Entropy)?;
        let id = format!("{:032x}", u128::from_be_bytes(bytes));
        self.active = Some(id.clone());
        Ok(id)
    }

    fn check(&self, project: &str, session: &str) -> Result<(), Limit> {
        if self.project != project || self.active.as_deref() != Some(session) {
            return Err(Limit::SessionConflict);
        }
        Ok(())
    }

    pub fn close(&mut self, project: &str, session: &str) -> Result<(), Limit> {
        self.check(project, session)?;
        self.active = None;
        Ok(())
    }

    pub fn drafts(
        &self,
        project: &str,
        session: &str,
    ) -> Result<&[ProjectDraftSaveRequest], Limit> {
        self.check(project, session)?;
        Ok(self.store.drafts())
    }

    pub fn replace(
        &mut self,
        project: &str,
        session: &str,
        current_revision: u64,
        draft: ProjectDraftSaveRequest,
    ) -> Result<(), Limit> {
        self.check(project, session)?;
        self.store.replace(current_revision, draft)
    }
}

/// Only the storage owner may assemble this view under exclusive ownership.
/// There is deliberately no wire conversion or public constructor.
pub struct CommittedDraft<'a> {
    owner: &'a mut DraftSessions,

    receipt: &'a ProjectDurableReceipt,
    applied: &'a ProjectDraftSaveRequest,
}

impl CommittedDraft<'_> {
    pub fn clear(
        self,
        project: &str,
        session: &str,
        request: &ProjectDraftClearRequest,
    ) -> Result<(), Limit> {
        self.owner.check(project, session)?;
        self.owner.store.clear(request, |draft, receipt| {
            !project.is_empty()
                && receipt.project_id == project
                && !receipt.generation_id.is_empty()
                && !receipt.commit_record_id.is_empty()
                && !receipt.operation_id.is_empty()
                && receipt.operation_digest.len() == 32
                && receipt == self.receipt
                && draft == self.applied
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coverage_requires_exact_commit_and_live_contents() {
        let mut owner = DraftSessions::new(String::from("p")).unwrap();
        let old = owner.open().unwrap();
        owner.close("p", &old).unwrap();
        let id = owner.open().unwrap();
        let live = recovered_draft("a", Some(7), 10);
        owner.replace("p", &id, 7, live.clone()).unwrap();
        let receipt = ProjectDurableReceipt {
            revision: Some(8),
            project_id: "p".into(),
            generation_id: "g".into(),
            commit_record_id: "c".into(),
            operation_id: "o".into(),
            operation_digest: vec![1; 32],
        };
        let request = ProjectDraftClearRequest {
            covered_by: Some(receipt.clone()),
            ..clear_request("a", 10)
        };
        for i in 0..16 {
            let mut applied = live.clone();
            let mut claim = request.clone();
            let mut evidence = receipt.clone();
            let r = claim.covered_by.as_mut().unwrap();
            match i {
                0 => r.project_id.push('x'),
                1 => r.generation_id.push('x'),
                2 => r.commit_record_id.push('x'),
                3 => r.operation_id.push('x'),
                4 => r.operation_digest[31] ^= 1,
                5 => r.revision = Some(9),
                6 => applied.block_id.push('x'),
                7 => applied.base_revision = Some(6),
                8 => applied.draft_version += 1,
                9 => applied.text.push(' '),
                10 => r.project_id.clear(),
                11 => r.generation_id.clear(),
                12 => r.commit_record_id.clear(),
                13 => r.operation_id.clear(),
                14 => r.operation_digest.truncate(31),
                _ => (),
            }
            if i >= 10 {
                evidence = r.clone();
            }
            let proof = CommittedDraft {
                owner: &mut owner,

                receipt: &evidence,
                applied: &applied,
            };
            assert_eq!(
                proof.clear(if i == 15 { "other" } else { "p" }, &id, &claim),
                Err(if i == 15 {
                    Limit::SessionConflict
                } else {
                    Limit::DraftConflict
                }),
                "case {i}"
            );
            assert_eq!(owner.store.drafts(), std::slice::from_ref(&live));
            assert!(owner.store.cleared.is_empty());
        }
        assert_eq!(
            CommittedDraft {
                owner: &mut owner,
                receipt: &receipt,
                applied: &live
            }
            .clear("p", &old, &request),
            Err(Limit::SessionConflict)
        );
        CommittedDraft {
            owner: &mut owner,

            receipt: &receipt,
            applied: &live,
        }
        .clear("p", &id, &request)
        .unwrap();
        assert!(owner.store.drafts().is_empty());
        owner.close("p", &id).unwrap();
        let next = owner.open().unwrap();
        assert_eq!(
            owner.replace("p", &next, 7, live),
            Err(Limit::DraftConflict)
        );
    }
    fn recovered_draft(
        id: &str,
        base_revision: Option<u64>,
        draft_version: u64,
    ) -> ProjectDraftSaveRequest {
        ProjectDraftSaveRequest {
            block_id: id.to_owned(),
            base_revision,
            draft_version,
            text: format!("text:{id}"),
        }
    }
    fn clear_request(id: &str, version: u64) -> ProjectDraftClearRequest {
        ProjectDraftClearRequest {
            block_id: id.into(),
            draft_version: version,
            covered_by: Some(ProjectDurableReceipt {
                revision: Some(8),
                ..Default::default()
            }),
        }
    }

    #[test]
    fn clear_requires_exact_authorized_coverage_and_preserves_order() {
        let mut store = VolatileDrafts::default();
        let before = ["a", "b", "c"].map(|id| recovered_draft(id, Some(7), 10));
        for d in &before {
            store.replace(7, d.clone()).unwrap();
        }
        let req = clear_request("b", 10);
        for bad in [
            clear_request("", 10),
            clear_request("b", 0),
            ProjectDraftClearRequest {
                covered_by: None,
                ..req.clone()
            },
            ProjectDraftClearRequest {
                covered_by: Some(Default::default()),
                ..req.clone()
            },
        ] {
            assert_eq!(
                store.clear(&bad, |_, _| unreachable!()),
                Err(Limit::InvalidRequest)
            );
        }
        let mut old = req.clone();
        old.covered_by.as_mut().unwrap().revision = Some(7);
        for bad in [
            clear_request("B", 10),
            clear_request("b", 9),
            clear_request("b", 11),
            old,
        ] {
            assert_eq!(
                store.clear(&bad, |_, _| unreachable!()),
                Err(Limit::DraftConflict)
            );
        }
        assert_eq!(store.clear(&req, |_, _| false), Err(Limit::DraftConflict));
        assert_eq!(store.drafts(), before);
        store
            .clear(&req, |d, r| {
                d == &before[1] && Some(r) == req.covered_by.as_ref()
            })
            .unwrap();
        assert_eq!(store.drafts(), [before[0].clone(), before[2].clone()]);
        assert_eq!(store.clear(&req, |_, _| true), Err(Limit::DraftConflict));
    }

    #[test]
    fn cleared_floors_survive_churn_and_exhaustion() {
        let mut store = VolatileDrafts::default();
        for i in 0..128 {
            let id = i.to_string();
            store.replace(7, recovered_draft(&id, Some(7), 10)).unwrap();
            if i == 127 {
                assert_eq!(
                    store.replace(7, recovered_draft("extra", Some(7), 1)),
                    Err(Limit::History)
                );
            }
            store.clear(&clear_request(&id, 10), |_, _| true).unwrap();
        }
        assert_eq!(
            store.replace(7, recovered_draft("extra", Some(7), 1)),
            Err(Limit::History)
        );
        for (base, v) in [(7, 9), (7, 10), (6, 11)] {
            assert_eq!(
                store.replace(base, recovered_draft("0", Some(base), v)),
                Err(Limit::DraftConflict)
            );
        }
        assert!(store.drafts().is_empty());
        store
            .replace(7, recovered_draft("0", Some(7), u64::MAX))
            .unwrap();
        assert_eq!(
            store.clear(&clear_request("0", 10), |_, _| true),
            Err(Limit::DraftConflict)
        );
        store
            .clear(&clear_request("0", u64::MAX), |_, _| true)
            .unwrap();
        assert_eq!(
            store.replace(7, recovered_draft("0", Some(7), u64::MAX)),
            Err(Limit::DraftConflict)
        );
    }
}
