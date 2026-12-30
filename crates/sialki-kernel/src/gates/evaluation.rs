//! One work counter and one lazy authority snapshot per evaluation.
use super::approvals::check_human_approval_in_graph;
use super::context::DecisionContext;
use super::identity::revision_pointer;
use super::ranges::finding;
use super::report::{Finding, Status};
use super::revocation::{
    build_revocation_closure, check_revision_revocation_with_closure, RevocationClosure,
};
use super::rights::{check_rights_clearance_in_graph, RightsRequest};
use crate::canonical::sha256_bytes;
use serde_json::Value;
use std::collections::BTreeSet;

pub(super) const MAX_STEPS: usize = 50_000;

#[derive(Default)]
pub(super) struct Evaluation {
    pub(super) captured_digests: Option<BTreeSet<String>>,
    pub(super) revocation_closure: Option<RevocationClosure>,
    pub(super) revocation_closure_builds: usize,
    pub(super) steps: usize,
    pub(super) step_budget: usize,
    pub(super) budget_exceeded: bool,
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
    pub(super) fn new() -> Self {
        Self::with_budget(MAX_STEPS)
    }
    pub(super) fn with_budget(step_budget: usize) -> Self {
        Self {
            step_budget,
            ..Self::default()
        }
    }
    pub(super) fn charge(&mut self) -> Result<(), Finding> {
        charge_budget(&mut self.steps, &mut self.budget_exceeded, self.step_budget)
    }

    pub(super) fn ensure_revocation_closure(
        &mut self,
        context: &DecisionContext,
    ) -> Result<(), Finding> {
        if self.revocation_closure.is_none() {
            let closure = build_revocation_closure(context, || {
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

pub(super) fn meter_json(
    root: &Value,
    mut charge: impl FnMut() -> Result<(), Finding>,
) -> Result<(), Finding> {
    let mut stack = vec![root];
    while let Some(value) = stack.pop() {
        charge()?;
        match value {
            Value::Array(items) => {
                for item in items {
                    charge()?;
                    stack.push(item);
                }
            }
            Value::Object(fields) => {
                for item in fields.values() {
                    charge()?;
                    stack.push(item);
                }
            }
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
    pub(super) fn meter(&mut self, value: &Value) -> bool {
        meter_json(value, || self.charge()).is_ok()
    }
    pub(super) fn current(&mut self, c: &DecisionContext, pin: &Value) -> bool {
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
    pub(super) fn locked_script(&mut self, c: &DecisionContext, pin: &Value) -> bool {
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
}
