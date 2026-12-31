//! One work counter and one lazy authority snapshot per evaluation.
use super::approvals::check_human_approval_in_graph;
use super::context::DecisionContext;
use super::graph::{invalidation_state, InvalidationError, InvalidationState};
use super::identity::{revision_key, revision_pointer};
use super::ranges::finding;
use super::report::{Finding, Status};
use super::revocation::{build_closure, check_revision_revocation_with_closure, RevocationClosure};
use super::rights::{check_rights_clearance_in_graph, RightsRequest};
use crate::canonical::sha256_bytes;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

pub(super) const MAX_STEPS: usize = 50_000;

#[derive(Default)]
pub(crate) struct Evaluation {
    scoped: bool,
    pub(super) scene_ids: BTreeMap<Vec<String>, Arc<BTreeSet<String>>>,
    source_paths: Option<BTreeMap<String, Option<usize>>>,
    pub(super) source_bounds: BTreeMap<Vec<String>, Option<SourceBounds>>,
    invalidations: Option<Arc<InvalidationState>>,
    pub(super) captured_digests: Option<BTreeSet<String>>,
    pub(super) revocation_closure: Option<RevocationClosure>,
    pub(super) revocation_closure_builds: usize,
    pub(super) steps: usize,
    pub(super) step_budget: usize,
    pub(crate) budget_exceeded: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct SourceBounds {
    pub lines: usize,
    pub page_breaks: usize,
}

fn budget_finding(steps: usize) -> Finding {
    finding(
        "I-03",
        Status::Blocked,
        "Graph verification exceeded its aggregate step budget",
        vec![format!("steps={steps}")],
    )
}

pub(super) fn charge_budget(
    steps: &mut usize,
    budget_exceeded: &mut bool,
    step_budget: usize,
) -> Result<(), Finding> {
    *steps = steps.saturating_add(1);
    if *steps > step_budget {
        *budget_exceeded = true;
        Err(budget_finding(*steps))
    } else {
        Ok(())
    }
}

impl Evaluation {
    pub(crate) fn new() -> Self {
        Self::with_budget(MAX_STEPS)
    }
    pub(super) fn with_budget(step_budget: usize) -> Self {
        Self {
            step_budget,
            ..Self::default()
        }
    }
    pub(crate) fn charge(&mut self) -> Result<(), Finding> {
        charge_budget(&mut self.steps, &mut self.budget_exceeded, self.step_budget)
    }

    pub(super) fn source_at<'a>(
        &mut self,
        c: &'a DecisionContext,
        path: &str,
    ) -> Result<Option<&'a Value>, Finding> {
        self.charge()?;
        let records = c.indexed_records_slice();
        if self.source_paths.is_none() {
            let mut paths = BTreeMap::new();
            for (index, (_, record)) in records.iter().enumerate() {
                self.charge()?;
                if let Some(name) = record["content_path"].as_str() {
                    paths
                        .entry(name.to_owned())
                        .and_modify(|id| *id = None)
                        .or_insert(Some(index));
                }
            }
            self.source_paths = Some(paths);
        }
        Ok(self
            .source_paths
            .as_ref()
            .and_then(|paths| paths.get(path))
            .copied()
            .flatten()
            .map(|index| &records[index].1))
    }

    pub(super) fn source_bounds(
        &mut self,
        key: Vec<String>,
        raw: &[u8],
    ) -> Result<Option<SourceBounds>, Finding> {
        self.charge()?;
        if let Some(bounds) = self.source_bounds.get(&key) {
            return Ok(*bounds);
        }
        // Charge the UTF validation pass even for a single very long line.
        if !self.reserve(raw.len().div_ceil(4096)) {
            return Err(budget_finding(self.steps));
        }
        let bounds = if let Ok(text) = std::str::from_utf8(raw) {
            let mut bounds = SourceBounds {
                lines: 0,
                page_breaks: 0,
            };
            for line in text
                .strip_prefix('\u{feff}')
                .unwrap_or(text)
                .split_terminator('\n')
            {
                self.charge()?;
                bounds.lines += 1;
                bounds.page_breaks += line.matches('\u{c}').count();
            }
            Some(bounds)
        } else {
            None
        };
        self.source_bounds.insert(key, bounds);
        Ok(bounds)
    }

    pub(super) fn invalidations(
        &mut self,
        c: &DecisionContext,
    ) -> Result<Arc<InvalidationState>, InvalidationError> {
        if self.budget_exceeded {
            return Err(InvalidationError::Budget(budget_finding(self.steps)));
        }
        if let Some(snapshot) = &self.invalidations {
            return Ok(Arc::clone(snapshot));
        }
        let snapshot = Arc::new(invalidation_state(c, self)?);
        self.invalidations = Some(Arc::clone(&snapshot));
        Ok(snapshot)
    }

    pub(super) fn fresh(&mut self, c: &DecisionContext, pin: &Value) -> bool {
        let Some(key) = revision_key(pin) else {
            return false;
        };
        let Ok(snapshot) = self.invalidations(c) else {
            return false;
        };
        if snapshot.stale.contains(&key) || snapshot.revalidation_required.contains(&key) {
            return false;
        }
        let Some(env) = c.revision(pin) else {
            return false;
        };
        for id in env["approval_refs"].as_array().into_iter().flatten() {
            if self.charge().is_err()
                || id
                    .as_str()
                    .is_none_or(|id| snapshot.suspended_approvals.contains(id))
            {
                return false;
            }
        }
        true
    }

    pub(super) fn ensure_revocation_closure(
        &mut self,
        context: &DecisionContext,
    ) -> Result<(), Finding> {
        if self.budget_exceeded {
            return Err(budget_finding(self.steps));
        }
        if self.revocation_closure.is_none() {
            let closure = build_closure(context, self.scoped, || {
                charge_budget(&mut self.steps, &mut self.budget_exceeded, self.step_budget)
                    .map_err(|_| ())
            })
            .map_err(|()| budget_finding(self.steps))?;
            self.revocation_closure_builds = self.revocation_closure_builds.saturating_add(1);
            self.revocation_closure = Some(closure);
        }
        Ok(())
    }

    pub(super) fn with_revocation_closure(
        &mut self,
        context: &DecisionContext,
        evaluate: impl FnOnce(
            &RevocationClosure,
            &mut dyn FnMut() -> Result<(), ()>,
        ) -> Result<Vec<Finding>, ()>,
    ) -> Result<Vec<Finding>, Finding> {
        self.ensure_revocation_closure(context)?;
        let closure = self
            .revocation_closure
            .as_ref()
            .expect("initialized closure");
        evaluate(closure, &mut || {
            charge_budget(&mut self.steps, &mut self.budget_exceeded, self.step_budget)
                .map_err(|_| ())
        })
        .map_err(|()| budget_finding(self.steps))
    }

    pub(super) fn ensure_captured_digests(
        &mut self,
        context: &DecisionContext,
    ) -> Result<&BTreeSet<String>, Finding> {
        match self.captured_digests {
            Some(ref digests) => Ok(digests),
            None => {
                let mut digests = BTreeSet::new();
                for entry in context.data_ref()["records"]
                    .as_array()
                    .into_iter()
                    .flatten()
                {
                    charge_budget(&mut self.steps, &mut self.budget_exceeded, self.step_budget)?;
                    if let Some(digest) = entry["content_sha256"].as_str() {
                        digests.insert(digest.to_string());
                    }
                }
                let mut seen_paths: BTreeSet<&str> = BTreeSet::new();
                for (_, record) in context.indexed_records_slice() {
                    charge_budget(&mut self.steps, &mut self.budget_exceeded, self.step_budget)?;
                    let is_envelope =
                        record.get("artifact_id").is_some() && record.get("kind").is_some();
                    let envelope_digest = record["content_sha256"].as_str();
                    if let Some(digest) = envelope_digest {
                        digests.insert(digest.to_string());
                    }
                    if let Some(content_path) = record["content_path"].as_str() {
                        if seen_paths.insert(content_path)
                            && (!is_envelope || envelope_digest.is_none())
                        {
                            if let Some(reference) = revision_pointer(record) {
                                if let Some(raw) = context.content_bytes(&reference) {
                                    charge_budget(
                                        &mut self.steps,
                                        &mut self.budget_exceeded,
                                        self.step_budget,
                                    )?;
                                    digests.insert(sha256_bytes(raw));
                                }
                            }
                        }
                    }
                }
                Ok(self.captured_digests.insert(digests))
            }
        }
    }
}

// Charge children before reserving stack space, including nulls and unknown fields.
pub(super) fn meter_json<E>(
    root: &Value,
    mut charge: impl FnMut() -> Result<(), E>,
) -> Result<(), E> {
    charge()?;
    let mut stack = vec![root];
    while let Some(value) = stack.pop() {
        let mut push = |child| {
            charge()?;
            stack.push(child);
            Ok(())
        };
        match value {
            Value::Array(items) => items.iter().try_for_each(&mut push)?,
            Value::Object(fields) => fields.values().try_for_each(&mut push)?,
            _ => {}
        }
    }
    Ok(())
}

fn passed(rows: &[Finding]) -> bool {
    !rows.is_empty() && rows.iter().all(|r| r.status == Status::Pass)
}
pub(super) fn rights_request(context: &DecisionContext) -> RightsRequest {
    let data = context.data_ref();
    let mut request = RightsRequest::new(data["project_id"].as_str().unwrap_or_default());
    request.requested_purpose = data["requested_purpose"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    request.requested_medium = data["requested_medium"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    request.requested_provider = data["requested_provider"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    request.requested_territory = data["requested_territory"].as_str().map(str::to_string);
    request.retention_until = data["retention_until"].as_str().map(str::to_string);
    request
}

impl Evaluation {
    pub(super) fn reserve(&mut self, count: usize) -> bool {
        self.steps = self.steps.saturating_add(count);
        self.budget_exceeded |= self.steps > self.step_budget;
        !self.budget_exceeded
    }
    pub(crate) fn meter(&mut self, value: &Value) -> bool {
        meter_json(value, || self.charge()).is_ok()
    }
    pub(super) fn current(&mut self, c: &DecisionContext, pin: &Value) -> bool {
        if !self.fresh(c, pin) {
            return false;
        }
        let Some(env) = c.revision(pin) else {
            return false;
        };
        for id in env["rights_refs"].as_array().into_iter().flatten() {
            if self.charge().is_err() {
                return false;
            }
            let Some(right) = id.as_str().and_then(|key| c.record_ref(key)) else {
                return false;
            };
            if right["subject"] != *pin
                || !self
                    .with_revocation_closure(c, |closure, charge| {
                        check_rights_clearance_in_graph(
                            right,
                            &rights_request(c),
                            c,
                            closure,
                            charge,
                        )
                    })
                    .is_ok_and(|checks| passed(&checks))
            {
                return false;
            }
        }
        self.with_revocation_closure(c, |closure, charge| {
            check_revision_revocation_with_closure(pin, c, closure, charge)
        })
        .is_ok_and(|rows| passed(&rows))
    }
    pub(super) fn approval<'a>(
        &mut self,
        c: &'a DecisionContext,
        pin: &Value,
        kind: &str,
    ) -> Option<&'a Value> {
        if !self.fresh(c, pin) {
            return None;
        }
        let env = c.revision(pin)?;
        for id in env["approval_refs"].as_array()? {
            self.charge().ok()?;
            let Some(row) = c.record_ref(id.as_str()?) else {
                continue;
            };
            if row["approval_type"] == kind
                && passed(
                    &self
                        .with_revocation_closure(c, |closure, charge| {
                            check_human_approval_in_graph(
                                Some(row),
                                Some(pin),
                                None,
                                c,
                                closure,
                                charge,
                            )
                        })
                        .ok()?,
                )
            {
                return Some(row);
            }
        }
        None
    }
    pub(super) fn approval_checks(
        &mut self,
        c: &DecisionContext,
        record: &Value,
        pin: Option<&Value>,
    ) -> Vec<Finding> {
        self.approval_for(c, record, pin, None)
    }

    pub(super) fn approval_for(
        &mut self,
        c: &DecisionContext,
        record: &Value,
        pin: Option<&Value>,
        operation: Option<&str>,
    ) -> Vec<Finding> {
        if !self.fresh(c, &record["subject"]) {
            return vec![finding(
                "I-04",
                Status::Blocked,
                "Approval authority is unavailable or suspended",
                vec![],
            )];
        }
        self.with_revocation_closure(c, |closure, charge| {
            check_human_approval_in_graph(Some(record), pin, operation, c, closure, charge)
        })
        .unwrap_or_else(|limit| vec![limit])
    }

    pub(super) fn rights(
        &mut self,
        record: Option<&Value>,
        request: &RightsRequest,
        c: &DecisionContext,
    ) -> Vec<Finding> {
        let Some(record) = record else {
            return vec![finding(
                "I-05",
                Status::Blocked,
                "Rights record is missing",
                vec![],
            )];
        };
        // Clearance approvals must be attached to this exact subject. Check all
        // attached IDs against the snapshot before the nested approval scan.
        if record.get("subject").is_some_and(|pin| !self.fresh(c, pin)) {
            return vec![finding(
                "I-05",
                Status::Blocked,
                "Rights authority is stale or suspended",
                vec![],
            )];
        }
        self.with_revocation_closure(c, |closure, charge| {
            check_rights_clearance_in_graph(record, request, c, closure, charge)
        })
        .unwrap_or_else(|limit| vec![limit])
    }

    pub(super) fn authenticate(
        &mut self,
        human: &Value,
        ids: &[String],
        subject: &Value,
        c: &DecisionContext,
        rule: &str,
    ) -> Vec<Finding> {
        super::approvals::check_human_authentication_borrowed(
            human,
            subject,
            ids.iter().map(String::as_str),
            Some(c),
            rule,
            || self.charge().map_err(|_| ()),
        )
        .unwrap_or_else(|()| vec![budget_finding(self.steps)])
    }

    pub(super) fn strings<'a>(&mut self, value: &'a Value) -> impl Iterator<Item = &'a str> {
        let items = value.as_array().map_or(&[][..], Vec::as_slice);
        let admitted = if self.reserve(items.len()) {
            items
        } else {
            &[]
        };
        admitted.iter().map(|v| v.as_str().unwrap_or_default())
    }
    pub(super) fn ids(&mut self, value: &Value) -> BTreeSet<String> {
        self.strings(value)
            .filter(|id| !id.is_empty())
            .map(str::to_string)
            .collect()
    }

    pub(super) fn limit(&self, rule: &str) -> Vec<Finding> {
        vec![finding(
            rule,
            Status::Blocked,
            "Evaluation exceeded its work budget",
            vec![],
        )]
    }

    pub(super) fn locked_script(&mut self, c: &DecisionContext, pin: &Value) -> bool {
        self.scoped = true;
        c.graph_complete()
            && c.revision(pin)
                .is_some_and(|env| env["kind"] == "script" && env["lifecycle_state"] == "LOCKED")
            && self.current(c, pin)
            && self.approval(c, pin, "script_lock").is_some()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_step_limit_and_raw_nulls() {
        let mut state = Evaluation::new();
        for _ in 0..50_000 {
            state.charge().unwrap();
        }
        assert!(!state.budget_exceeded);
        assert!(state.charge().is_err());
        let mut state = Evaluation::with_budget(3);
        assert!(!state.meter(&serde_json::json!([null, null, null])));
        assert!(state.budget_exceeded);
    }

    #[test]
    fn lazy_closure_and_digests_never_publish_truncated_results() {
        let c = DecisionContext::from_test_parts(
            serde_json::json!({"graph_complete":true,"records":[null,null]}),
            String::new(),
            vec![("item".into(), Value::Null)],
            vec![],
            true,
            Default::default(),
        );
        let mut work = Evaluation::with_budget(1);
        assert!(work.ensure_revocation_closure(&c).is_err());
        assert!(work.revocation_closure.is_none());
        assert_eq!(work.revocation_closure_builds, 0);
        let mut work = Evaluation::with_budget(1);
        assert!(work.ensure_captured_digests(&c).is_err());
        assert!(work.captured_digests.is_none());
        let mut work = Evaluation::new();
        work.ensure_revocation_closure(&c).unwrap();
        work.ensure_revocation_closure(&c).unwrap();
        assert_eq!(work.revocation_closure_builds, 1);
    }

    #[test]
    fn invalidations_are_shared_only_after_a_complete_scan() {
        let c = DecisionContext::from_test_parts(
            serde_json::json!({"decision_at":"2026-11-22T00:00:00Z","graph_complete":true}),
            String::new(),
            vec![("item".into(), Value::Null)],
            vec![],
            true,
            Default::default(),
        );
        let mut work = Evaluation::with_budget(2);
        assert!(work.invalidations(&c).is_err());
        assert!(work.invalidations.is_none() && work.budget_exceeded);
        assert!(work.ensure_revocation_closure(&c).is_err());
        assert!(work.revocation_closure.is_none());
        let mut work = Evaluation::new();
        let first = work.invalidations(&c).ok().unwrap();
        let count = work.steps;
        assert!(Arc::ptr_eq(&first, &work.invalidations(&c).ok().unwrap()));
        assert_eq!(count, work.steps);
    }

    #[test]
    fn repeated_rights_and_raw_ids_share_remaining_steps() {
        let c = DecisionContext::from_test_parts(
            serde_json::json!({"graph_complete":true}),
            String::new(),
            vec![],
            vec![],
            true,
            Default::default(),
        );
        let mut work = Evaluation::with_budget(6);
        assert_eq!(
            work.ids(&serde_json::json!([null, "RGT-1", false])).len(),
            1
        );
        let right = serde_json::json!({"scope":{"media":[null,null]}});
        let rows = work.rights(Some(&right), &rights_request(&c), &c);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].status, Status::Blocked);
        assert!(work.budget_exceeded);
        assert_eq!(work.revocation_closure_builds, 1);
    }

    #[test]
    fn sidecar_lock_and_anchor_exhaust_the_callers_counter() {
        use serde_json::json;
        let env = json!({"project_id":"PRJ-TEST","artifact_id":"ART-01","revision_id":"REV-01","content_sha256":"a".repeat(64),"dependency_manifest_sha256":"b".repeat(64),"content_path":"script.txt","kind":"script","lifecycle_state":"LOCKED","approval_refs":["APR-1","APR-2","APR-3"]});
        let pin = revision_pointer(&env).unwrap();
        let c = DecisionContext::from_test_parts(
            json!({"project_id":"PRJ-TEST","decision_at":"2026-11-22T00:00:00Z","graph_complete":true}),
            String::new(),
            vec![("env".into(), env)],
            vec![],
            true,
            [("script.txt".to_string(), vec![1])].into(),
        );
        let mut work = Evaluation::with_budget(6);
        work.charge().unwrap();
        let err = crate::gates::sidecar::revision_bounded(
            &mut work,
            Some(&c),
            "PRJ-TEST",
            &pin,
            "script",
            Some("script_lock"),
        )
        .unwrap_err();
        assert_eq!(err.status(), crate::gates::sidecar::Status::Blocked);
        assert!(work.budget_exceeded && work.revocation_closure.is_none());
        let rows = crate::gates::continuity::check_anchor_bounded(
            &json!({}),
            &json!({}),
            Some(&c),
            "I-13",
            &mut work,
        );
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].rule, "I-13");
        assert_eq!(rows[0].status, Status::Blocked);
        assert!(rows[0].message.contains("budget"));
    }

    #[test]
    fn source_indexes_charge_once_and_preserve_ambiguous_paths() {
        let c = DecisionContext::from_test_parts(
            serde_json::json!({"graph_complete":true}),
            String::new(),
            vec![
                (
                    "first".into(),
                    serde_json::json!({"content_path":"script.txt"}),
                ),
                (
                    "duplicate".into(),
                    serde_json::json!({"content_path":"script.txt"}),
                ),
                (
                    "other".into(),
                    serde_json::json!({"content_path":"other.txt"}),
                ),
            ],
            vec![],
            true,
            Default::default(),
        );
        let mut work = Evaluation::new();
        assert!(work.source_at(&c, "script.txt").unwrap().is_none());
        assert_eq!(work.steps, 4);
        assert!(work.source_at(&c, "script.txt").unwrap().is_none());
        assert_eq!(work.steps, 5);
        let other = work.source_at(&c, "other.txt").unwrap().unwrap();
        assert_eq!(other["content_path"], "other.txt");
        assert_eq!(work.steps, 6);

        let mut limited = Evaluation::with_budget(2);
        assert!(limited.source_at(&c, "script.txt").is_err());
        assert!(limited.source_paths.is_none());
    }

    #[test]
    fn source_bounds_charge_once_and_never_publish_partial_scans() {
        let key = vec!["script".to_string()];
        let raw = b"one\ntwo\n";
        let mut work = Evaluation::new();
        let bounds = work.source_bounds(key.clone(), raw).unwrap().unwrap();
        assert_eq!((bounds.lines, bounds.page_breaks), (2, 0));
        assert_eq!(work.steps, 4);
        assert_eq!(work.source_bounds(key.clone(), raw).unwrap(), Some(bounds));
        assert_eq!(work.steps, 5);

        let invalid = vec!["invalid".to_string()];
        assert_eq!(work.source_bounds(invalid.clone(), b"\xff").unwrap(), None);
        assert_eq!(work.steps, 7);
        assert_eq!(work.source_bounds(invalid, b"\xff").unwrap(), None);
        assert_eq!(work.steps, 8);

        let mut limited = Evaluation::with_budget(2);
        assert!(limited.source_bounds(key.clone(), raw).is_err());
        assert!(!limited.source_bounds.contains_key(&key));
        let mut reserved = Evaluation::with_budget(0);
        assert!(reserved.source_bounds(key.clone(), raw).is_err());
        assert!(!reserved.source_bounds.contains_key(&key));
    }
}
