//! I-03 whole project exact revision and current work graph validation.

use crate::canonical::{sha256_bytes, sha256_canonical};
use crate::gates::approvals::check_human_approval_in_graph;
use crate::gates::context::{decision_time, DecisionContext};
use crate::gates::identity::{check_revision_reference, revision_key, revision_pointer};
use crate::gates::report::{verify_report_integrity, Finding, Status};
use crate::gates::revocation::{build_revocation_closure, RevocationClosure};
use crate::gates::rights::{check_rights_clearance_in_graph, RightsRequest};
use crate::gates::routing::check_dag;
use crate::gates::schemas::KernelSchemas;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

type Key = Vec<String>;
type RevisionMap<'a> = BTreeMap<Key, &'a Value>;

const RULE: &str = "I-03";
const BAD_STATES: [&str; 4] = ["STALE", "SUPERSEDED", "REVOKED", "TOMBSTONED"];
const MAX_GRAPH_STEPS: usize = 50_000;

fn is_active_work_state(state: &str) -> bool {
    matches!(state, "READY" | "RUNNING" | "SUCCEEDED")
}

fn is_approved_or_locked(state: &str) -> bool {
    matches!(state, "APPROVED" | "LOCKED")
}

enum InvalidationError {
    Malformed(String),
    Budget(Finding),
}

struct InvalidationState {
    stale: BTreeSet<Key>,
    revalidation_required: BTreeSet<Key>,
    suspended_approvals: BTreeSet<String>,
    blocked_work_items: BTreeSet<String>,
    blocked_exports: BTreeSet<String>,
    findings: Vec<Finding>,
}

const UNRESOLVED_REVOCATION_MESSAGE: &str = "Complete graph contains an unresolved dependency";

#[derive(Clone)]
struct MandatoryEvidenceResult {
    findings: Vec<Finding>,
    unresolved_revocation_blocked: Vec<Finding>,
}

struct GraphCache {
    captured_digests: Option<BTreeSet<String>>,
    revocation_closure: Option<RevocationClosure>,
    revocation_closure_builds: usize,
    report_results: BTreeMap<(Key, Key), Vec<Finding>>,
    mandatory_evidence_results: BTreeMap<Key, MandatoryEvidenceResult>,
    fresh_results: BTreeMap<(Key, bool), Vec<Finding>>,
    fresh_active: BTreeSet<(Key, bool)>,
    manifest_causal_targets: BTreeMap<Key, BTreeSet<Key>>,
    predecessor_results: BTreeMap<(String, Option<Key>), Vec<Finding>>,
    steps: usize,
    step_budget: usize,
    budget_exceeded: bool,
}

fn budget_finding(steps: usize) -> Finding {
    finding(
        Status::Blocked,
        vec![format!("steps={steps}")],
        "Graph verification exceeded its aggregate step budget",
    )
}

fn charge_budget(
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

impl GraphCache {
    fn with_budget(step_budget: usize) -> GraphCache {
        GraphCache {
            captured_digests: None,
            revocation_closure: None,
            revocation_closure_builds: 0,
            report_results: BTreeMap::new(),
            mandatory_evidence_results: BTreeMap::new(),
            fresh_results: BTreeMap::new(),
            fresh_active: BTreeSet::new(),
            manifest_causal_targets: BTreeMap::new(),
            predecessor_results: BTreeMap::new(),
            steps: 0,
            step_budget,
            budget_exceeded: false,
        }
    }

    fn charge(&mut self) -> Result<(), Finding> {
        charge_budget(&mut self.steps, &mut self.budget_exceeded, self.step_budget)
    }

    fn ensure_revocation_closure(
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

    fn with_revocation_closure(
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

    fn ensure_captured_digests(
        &mut self,
        context: &DecisionContext,
    ) -> Result<&BTreeSet<String>, Finding> {
        match self.captured_digests {
            Some(ref digests) => Ok(digests),
            None => {
                let mut digests = BTreeSet::new();
                for entry in context
                    .data_ref()["records"]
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

fn finding(status: Status, evidence: Vec<String>, message: &str) -> Finding {
    Finding {
        rule: RULE.to_string(),
        status,
        evidence,
        message: message.to_string(),
    }
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or("")
}

fn graph_name(key: &Key) -> String {
    key.join("\u{1f}")
}

fn remap(result: Finding) -> Option<Finding> {
    (result.status != Status::Pass)
        .then(|| finding(result.status, result.evidence, &result.message))
}

fn indexed_revisions<'a>(
    context: &'a DecisionContext,
    max_depth: usize,
    cache: &mut GraphCache,
) -> (RevisionMap<'a>, Vec<Finding>) {
    let mut findings = Vec::new();
    if !context.graph_complete() {
        findings.push(finding(
            Status::Blocked,
            Vec::new(),
            "Whole graph is not independently pinned complete",
        ));
    }
    let mut records = RevisionMap::new();
    for (_, record) in context.indexed_records_slice() {
        if let Err(limit) = cache.charge() {
            findings.push(limit);
            return (records, findings);
        }
        if record.get("artifact_id").is_none() || record.get("kind").is_none() {
            continue;
        }
        let errors = KernelSchemas::shared().validate(record, "artifact-envelope", None);
        if !errors.is_empty() {
            findings.push(finding(
                Status::Fail,
                errors.into_iter().take(5).collect(),
                "Indexed envelope violates the closed graph contract",
            ));
            continue;
        }
        let Some(key) = revision_key(record) else {
            findings.push(finding(
                Status::Fail,
                Vec::new(),
                "Indexed envelope lacks an exact revision identity",
            ));
            continue;
        };
        if records.contains_key(&key) {
            findings.push(finding(
                Status::Fail,
                vec![graph_name(&key)],
                "Duplicate exact revision declaration",
            ));
        }
        records.insert(key, record);
    }

    let mut adjacency: BTreeMap<String, BTreeSet<String>> = records
        .keys()
        .map(|key| (graph_name(key), BTreeSet::new()))
        .collect();
    for (source, record) in &records {
        let mut seen = BTreeSet::new();
        for dependency in record["dependencies"].as_array().into_iter().flatten() {
            if let Err(limit) = cache.charge() {
                findings.push(limit);
                return (records, findings);
            }
            let reference = &dependency["target"];
            findings.extend(check_revision_reference(
                reference,
                Some(context),
                RULE,
                None,
                None,
            ));
            let Some(target) = revision_key(reference) else {
                findings.push(finding(
                    Status::Fail,
                    vec![graph_name(source)],
                    "Dependency target lacks an exact revision identity",
                ));
                continue;
            };
            if !seen.insert((text(&dependency["edge"]).to_string(), target.clone())) {
                findings.push(finding(
                    Status::Fail,
                    vec![graph_name(source)],
                    "Duplicate or conflicting graph dependency",
                ));
            }
            let edge = text(&dependency["edge"]);
            let resolved = records.get(&target);
            if matches!(edge, "DERIVES_FROM" | "CONTAINS") && resolved.is_some() {
                adjacency
                    .entry(graph_name(source))
                    .or_default()
                    .insert(graph_name(&target));
            }
            if edge == "SUPERSEDES"
                && resolved.is_some_and(|prior| {
                    source == &target
                        || record["artifact_id"] != prior["artifact_id"]
                        || record["kind"] != prior["kind"]
                        || record["format"] != prior["format"]
                })
            {
                findings.push(finding(
                    Status::Fail,
                    vec![text(&record["artifact_id"]).to_string()],
                    "Successor history has self, kind, format or artifact mismatch",
                ));
            }
            if record["kind"] == json!("script")
                && edge == "DERIVES_FROM"
                && resolved.is_some_and(|parent| parent["kind"] != json!("story_contract"))
            {
                findings.push(finding(
                    Status::Fail,
                    vec![text(&record["artifact_id"]).to_string()],
                    "Script parent must resolve to an exact story contract",
                ));
            }
            if matches!(edge, "DERIVES_FROM" | "CONTAINS")
                && resolved.is_some_and(|parent| record["format"] != parent["format"])
            {
                findings.push(finding(
                    Status::Fail,
                    vec![text(&record["artifact_id"]).to_string()],
                    "Derivation dependency format differs from its declared source",
                ));
            }
        }
    }
    findings.extend(check_dag(&adjacency, max_depth, RULE));
    (records, findings)
}

fn invalidation_state(
    context: &DecisionContext,
    cache: &mut GraphCache,
) -> Result<InvalidationState, InvalidationError> {
    let records = context.indexed_records_slice();
    let mut envelopes: Vec<&Value> = Vec::new();
    for (_, record) in records {
        cache.charge().map_err(InvalidationError::Budget)?;
        if record.get("kind").is_some() && record.get("artifact_id").is_some() {
            envelopes.push(record);
        }
    }
    let mut stale = BTreeSet::new();
    let mut revalidation_required = BTreeSet::new();
    let mut suspended_approvals = BTreeSet::new();
    let mut blocked_work_items = BTreeSet::new();
    let mut blocked_exports = BTreeSet::new();
    let mut findings = Vec::new();
    let mut reverse: BTreeMap<Key, BTreeSet<Key>> = BTreeMap::new();
    for record in &envelopes {
        cache.charge().map_err(InvalidationError::Budget)?;
        let key = revision_key(record)
            .ok_or_else(|| InvalidationError::Malformed("Invalid envelope revision key".into()))?;
        if BAD_STATES.contains(&text(&record["lifecycle_state"])) {
            stale.insert(key.clone());
        }
        for dependency in record["dependencies"].as_array().into_iter().flatten() {
            cache.charge().map_err(InvalidationError::Budget)?;
            let target = revision_key(&dependency["target"]).ok_or_else(|| {
                InvalidationError::Malformed("Invalid dependency revision key".into())
            })?;
            if dependency["edge"] == json!("SUPERSEDES") {
                stale.insert(target.clone());
            }
            if matches!(text(&dependency["edge"]), "DERIVES_FROM" | "CONTAINS")
                || dependency["invalidation_policy"] == json!("TRANSITIVE_STALE")
            {
                reverse.entry(target).or_default().insert(key.clone());
            }
        }
    }
    let at = decision_time(text(&context.data_ref()["decision_at"]))
        .map_err(InvalidationError::Malformed)?;
    let mut all_tombstones: BTreeMap<String, Key> = BTreeMap::new();
    for (_, record) in records {
        cache.charge().map_err(InvalidationError::Budget)?;
        if record["record_type"] == json!("tombstone") {
            let subject_key = revision_key(&record["subject"]).ok_or_else(|| {
                InvalidationError::Malformed("Invalid tombstone subject".into())
            })?;
            if let Some(tombstone_id) = record["tombstone_id"].as_str() {
                all_tombstones.insert(tombstone_id.to_string(), subject_key.clone());
            }
            if decision_time(text(&record["issued_at"])).map_err(InvalidationError::Malformed)?
                <= at
            {
                stale.insert(subject_key);
            }
        }
    }
    for (_, record) in records {
        cache.charge().map_err(InvalidationError::Budget)?;
        for report in record["invalidation_reports"]
            .as_array()
            .into_iter()
            .flatten()
        {
            cache.charge().map_err(InvalidationError::Budget)?;
            if decision_time(text(&report["at"])).map_err(InvalidationError::Malformed)? > at {
                continue;
            }
            let needs_revalidation = report["revalidation_required"] == json!(true);
            let changed_key = revision_key(&report["changed_revision"]).ok_or_else(|| {
                InvalidationError::Malformed("Invalid changed revision".into())
            })?;
            stale.insert(changed_key.clone());
            if needs_revalidation {
                revalidation_required.insert(changed_key);
            }
            for listed in report["stale_revisions"].as_array().into_iter().flatten() {
                cache.charge().map_err(InvalidationError::Budget)?;
                let listed_key = revision_key(listed).ok_or_else(|| {
                    InvalidationError::Malformed("Invalid invalidation stale revision".into())
                })?;
                stale.insert(listed_key.clone());
                if needs_revalidation {
                    revalidation_required.insert(listed_key);
                }
            }
            for (field, ids) in [
                ("suspended_approval_ids", &mut suspended_approvals),
                ("blocked_work_item_ids", &mut blocked_work_items),
                ("blocked_export_ids", &mut blocked_exports),
            ] {
                for entry in report[field].as_array().into_iter().flatten() {
                    cache.charge().map_err(InvalidationError::Budget)?;
                    if let Some(id) = entry.as_str() {
                        ids.insert(id.to_string());
                    }
                }
            }
            if let Some(tombstone_id) = report["rights_tombstone_id"].as_str() {
                if let Some(subject_key) = all_tombstones.get(tombstone_id) {
                    stale.insert(subject_key.clone());
                    if needs_revalidation {
                        revalidation_required.insert(subject_key.clone());
                    }
                } else {
                    findings.push(finding(
                        Status::Fail,
                        vec![tombstone_id.to_string()],
                        "Invalidation report references a missing rights tombstone",
                    ));
                }
            }
        }
    }
    let mut queue: VecDeque<Key> = stale.iter().cloned().collect();
    while let Some(key) = queue.pop_front() {
        cache.charge().map_err(InvalidationError::Budget)?;
        let propagate_revalidation = revalidation_required.contains(&key);
        for child in reverse.get(&key).into_iter().flatten() {
            cache.charge().map_err(InvalidationError::Budget)?;
            let added_stale = stale.insert(child.clone());
            let added_reval =
                propagate_revalidation && revalidation_required.insert(child.clone());
            if added_stale || added_reval {
                queue.push_back(child.clone());
            }
        }
    }
    Ok(InvalidationState {
        stale,
        revalidation_required,
        suspended_approvals,
        blocked_work_items,
        blocked_exports,
        findings,
    })
}

fn sidecar_rules(kind: &str) -> BTreeSet<&'static str> {
    match kind {
        "continuity" => ["NAR-01", "NAR-02", "NAR-03", "BEAT-01"]
            .into_iter()
            .collect(),
        "breakdown" | "schedule" | "budget" => {
            ["PROD-01", "PROD-02", "PROD-03", "PROD-04", "COST-01"]
                .into_iter()
                .collect()
        }
        _ => BTreeSet::new(),
    }
}

fn exact_output_report(
    body: &Value,
    subject: &Value,
    context: &DecisionContext,
    captured: &BTreeSet<String>,
    mut charge: impl FnMut() -> Result<(), Finding>,
) -> Result<bool, Finding> {
    charge()?;
    let Some(checks) = body["checks"].as_array() else {
        return Ok(false);
    };
    // Reserve the full evidence walk before integrity checks can reject a malformed report.
    for check in checks {
        charge()?;
        for _ in check["evidence"].as_array().into_iter().flatten() {
            charge()?;
        }
    }
    if !context.graph_complete() || verify_report_integrity(body).is_err() {
        return Ok(false);
    }
    let Some(actual) = context.revision(subject) else {
        return Ok(false);
    };
    let expected = json!({
        "artifact_id": actual["artifact_id"],
        "revision_id": actual["revision_id"],
        "content_sha256": actual["content_sha256"],
        "dependency_manifest_sha256": actual["dependency_manifest_sha256"],
    });
    let data = context.data_ref();
    if body["result"] != json!("PASS")
        || body["project_id"] != data["project_id"]
        || body["candidate"] != expected
    {
        return Ok(false);
    }

    let mut required: BTreeSet<String> = ["SCHEMA", "I-01", "I-02", "I-03", "I-06"]
        .into_iter()
        .map(str::to_string)
        .collect();
    if actual["approval_refs"]
        .as_array()
        .is_some_and(|refs| !refs.is_empty())
    {
        required.insert("I-04".to_string());
    }
    if actual["rights_refs"]
        .as_array()
        .is_some_and(|refs| !refs.is_empty())
    {
        required.insert("I-05".to_string());
    }
    if actual["kind"] == json!("production_bible") {
        required.extend((11..=16).map(|number| format!("I-{number:02}")));
    }
    let sidecar = sidecar_rules(text(&actual["kind"]));
    required.extend(sidecar.iter().map(|rule| (*rule).to_string()));
    if let Some(rule) = match text(&actual["kind"]) {
        "approval" => Some("I-04"),
        "rights_record" => Some("I-05"),
        "review_packet" => Some("I-10"),
        "generation_manifest" => Some("I-16"),
        _ => None,
    } {
        required.insert(rule.to_string());
    }
    if actual["media_type"] == json!("application/json") {
        let payload_rule = context.content_record_shared(subject).and_then(|payload| {
            match text(&payload["record_type"]) {
                "approval" => Some("I-04"),
                "right" => Some("I-05"),
                "blind_packet" => Some("I-10"),
                "drift_audit" | "audio_certification" | "generation_request" => Some("I-16"),
                _ => None,
            }
            .map(str::to_string)
        });
        required.extend(payload_rule);
    }
    let mut reported: BTreeSet<&str> = BTreeSet::new();
    for check in checks {
        charge()?;
        if let Some(rule) = check["rule"].as_str() {
            reported.insert(rule);
        }
    }
    for rule in &required {
        charge()?;
        if !reported.contains(rule.as_str()) {
            return Ok(false);
        }
    }

    for check in checks {
        charge()?;
        if check["status"] != json!("PASS") {
            return Ok(false);
        }
        let Some(evidence) = check["evidence"].as_array() else {
            return Ok(false);
        };
        let is_sidecar = check["rule"]
            .as_str()
            .is_some_and(|rule| sidecar.contains(rule));
        let mut has_captured = false;
        let mut has_content_sha = false;
        for item in evidence {
            if !has_captured && item.as_str().is_some_and(|entry| captured.contains(entry)) {
                has_captured = true;
            }
            if is_sidecar && !has_content_sha && *item == actual["content_sha256"] {
                has_content_sha = true;
            }
        }
        if !has_captured || (is_sidecar && !has_content_sha) {
            return Ok(false);
        }
    }
    Ok(match (
        decision_time(text(&body["started_at"])),
        decision_time(text(&body["finished_at"])),
        decision_time(text(&data["decision_at"])),
    ) {
        (Ok(started), Ok(finished), Ok(at)) => started <= finished && finished <= at,
        _ => false,
    })
}

fn check_exact_pass_report(
    reference: &Value,
    subject: &Value,
    context: &DecisionContext,
    state: &InvalidationState,
    cache: &mut GraphCache,
) -> Vec<Finding> {
    if let Err(limit) = cache.charge() {
        return vec![limit];
    }
    let cache_key = revision_key(reference).zip(revision_key(subject));
    if let Some(ref pair) = cache_key {
        if let Some(cached) = cache.report_results.get(pair) {
            return cached.clone();
        }
    }
    let checks = check_revision_reference(
        reference,
        Some(context),
        RULE,
        Some(&["validation_report"]),
        None,
    );
    let result = if !checks.is_empty() {
        checks
    } else if revision_key(reference)
        .is_some_and(|key| state.stale.contains(&key) || state.revalidation_required.contains(&key))
    {
        vec![finding(
            Status::Fail,
            vec![text(&reference["artifact_id"]).to_string()],
            "Validation report revision is currently stale, superseded or revoked",
        )]
    } else if let Some(body) = context.content_record_shared(reference) {
        if let Err(limit) = cache.ensure_captured_digests(context) {
            return vec![limit];
        }
        let captured = cache
            .captured_digests
            .as_ref()
            .expect("captured digests initialized");
        let is_exact = match exact_output_report(&body, subject, context, captured, || {
            charge_budget(&mut cache.steps, &mut cache.budget_exceeded, cache.step_budget)
        }) {
            Ok(is_exact) => is_exact,
            Err(limit) => return vec![limit],
        };
        if !is_exact {
            vec![finding(
                Status::Fail,
                Vec::new(),
                "Actual validation report lacks intact exact subject PASS, applicable coverage, captured evidence or valid clock",
            )]
        } else {
            Vec::new()
        }
    } else {
        vec![finding(
            Status::Blocked,
            Vec::new(),
            "Actual validation report bytes are unavailable",
        )]
    };
    if !cache.budget_exceeded {
        if let Some(pair) = cache_key {
            cache.report_results.insert(pair, result.clone());
        }
    }
    result
}

fn rights_request(context: &DecisionContext) -> RightsRequest {
    let data = context.data_ref();
    let mut request = RightsRequest::new(text(&data["project_id"]));
    request.requested_purpose = text(&data["requested_purpose"]).to_string();
    request.requested_medium = text(&data["requested_medium"]).to_string();
    request.requested_provider = text(&data["requested_provider"]).to_string();
    request.requested_territory = data["requested_territory"].as_str().map(str::to_string);
    request.retention_until = data["retention_until"].as_str().map(str::to_string);
    request
}

fn fresh_revision(
    record: &Value,
    context: &DecisionContext,
    state: &InvalidationState,
    cache: &mut GraphCache,
    required: bool,
) -> Vec<Finding> {
    if let Err(limit) = cache.charge() {
        return vec![limit];
    }
    let Some(reference) = revision_pointer(record) else {
        return vec![finding(
            Status::Fail,
            Vec::new(),
            "Fresh revision lacks an exact pointer",
        )];
    };
    let Some(rev_key) = revision_key(&reference) else {
        return vec![finding(
            Status::Fail,
            Vec::new(),
            "Fresh revision lacks an exact key",
        )];
    };
    let cache_key = (rev_key.clone(), required);
    if let Some(cached) = cache.fresh_results.get(&cache_key) {
        return cached.clone();
    }
    if !cache.fresh_active.insert(cache_key.clone()) {
        return vec![finding(
            Status::Fail,
            vec![text(&record["artifact_id"]).to_string()],
            "Revision freshness check encountered a dependency cycle",
        )];
    }
    let result = evaluate_fresh_revision(record, &reference, &rev_key, context, state, cache, required);
    cache.fresh_active.remove(&cache_key);
    if !cache.budget_exceeded {
        cache.fresh_results.insert(cache_key, result.clone());
    }
    result
}

fn check_suspended_approval_refs(
    record: &Value,
    state: &InvalidationState,
    cache: &mut GraphCache,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for approval_id in record["approval_refs"]
        .as_array()
        .into_iter()
        .flatten()
    {
        if let Err(limit) = cache.charge() {
            findings.push(limit);
            return findings;
        }
        let Some(approval_id) = approval_id.as_str() else {
            continue;
        };
        if state.suspended_approvals.contains(approval_id) {
            findings.push(finding(
                Status::Fail,
                vec![approval_id.to_string()],
                "Parent approval is suspended by an effective invalidation report",
            ));
        }
    }
    findings
}

fn check_approval_refs(
    record: &Value,
    reference: &Value,
    context: &DecisionContext,
    state: &InvalidationState,
    cache: &mut GraphCache,
    required: bool,
) -> (Vec<Finding>, Vec<Finding>) {
    let mut findings = Vec::new();
    let mut unresolved_revocation_blocked = Vec::new();
    let approvals = record["approval_refs"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    if approvals.is_empty() {
        if required {
            findings.push(finding(
                Status::Blocked,
                Vec::new(),
                "Required parent lacks independently authenticated approval",
            ));
        }
        return (findings, unresolved_revocation_blocked);
    }
    for identity in approvals {
        if let Err(limit) = cache.charge() {
            findings.push(limit);
            return (findings, unresolved_revocation_blocked);
        }
        let Some(identity) = identity.as_str() else {
            continue;
        };
        if state.suspended_approvals.contains(identity) {
            findings.push(finding(
                Status::Fail,
                vec![identity.to_string()],
                "Parent approval is suspended by an effective invalidation report",
            ));
            continue;
        }
        if let Err(limit) = cache.charge() {
            findings.push(limit);
            return (findings, unresolved_revocation_blocked);
        }
        let approval = context.record_ref(identity);
        let Some(approval) = approval else {
            findings.push(finding(
                if context.graph_complete() {
                    Status::Fail
                } else {
                    Status::Blocked
                },
                vec![identity.to_string()],
                "Parent approval does not resolve uniquely",
            ));
            continue;
        };
        let operation = approval["scope"]["operations"]
            .as_array()
            .and_then(|operations| operations.first())
            .and_then(Value::as_str);
        let rows = match cache.with_revocation_closure(context, |closure, charge| {
            check_human_approval_in_graph(
                Some(approval),
                Some(reference),
                operation,
                context,
                closure,
                charge,
            )
        }) {
            Ok(rows) => rows,
            Err(limit) => {
                findings.push(limit);
                return (findings, unresolved_revocation_blocked);
            }
        };
        for row in rows.into_iter().filter_map(remap) {
            if row.status == Status::Blocked && row.message == UNRESOLVED_REVOCATION_MESSAGE {
                unresolved_revocation_blocked.push(row);
            } else {
                findings.push(row);
            }
        }
    }
    (findings, unresolved_revocation_blocked)
}

fn check_mandatory_revision_evidence(
    record: &Value,
    reference: &Value,
    rev_key: &Key,
    context: &DecisionContext,
    state: &InvalidationState,
    cache: &mut GraphCache,
    include_unresolved_revocation: bool,
) -> Vec<Finding> {
    if let Err(limit) = cache.charge() {
        return vec![limit];
    }
    if let Some(cached) = cache.mandatory_evidence_results.get(rev_key) {
        let mut out = cached.findings.clone();
        if include_unresolved_revocation {
            out.extend(cached.unresolved_revocation_blocked.iter().cloned());
        }
        return out;
    }
    let mut findings = Vec::new();
    let mut unresolved_revocation_blocked = Vec::new();
    if record["validation_report_ref"].is_null() {
        findings.push(finding(
            Status::Blocked,
            Vec::new(),
            "Required parent has no actual exact validation report",
        ));
    } else {
        findings.extend(check_exact_pass_report(
            &record["validation_report_ref"],
            reference,
            context,
            state,
            cache,
        ));
        if cache.budget_exceeded {
            return findings;
        }
    }
    let (approval_findings, approval_unresolved) =
        check_approval_refs(record, reference, context, state, cache, true);
    findings.extend(approval_findings);
    unresolved_revocation_blocked.extend(approval_unresolved);
    if cache.budget_exceeded {
        return findings;
    }
    let entry = MandatoryEvidenceResult {
        findings: findings.clone(),
        unresolved_revocation_blocked,
    };
    let mut out = findings;
    if include_unresolved_revocation {
        out.extend(entry.unresolved_revocation_blocked.iter().cloned());
    }
    cache
        .mandatory_evidence_results
        .insert(rev_key.clone(), entry);
    out
}

fn evaluate_fresh_revision(
    record: &Value,
    reference: &Value,
    rev_key: &Key,
    context: &DecisionContext,
    state: &InvalidationState,
    cache: &mut GraphCache,
    required: bool,
) -> Vec<Finding> {
    if state.revalidation_required.contains(rev_key) {
        return vec![finding(
            Status::Fail,
            vec![text(&record["artifact_id"]).to_string()],
            "Required or referenced revision requires revalidation after an effective invalidation report",
        )];
    }
    if state.stale.contains(rev_key) {
        return vec![finding(
            Status::Fail,
            vec![text(&record["artifact_id"]).to_string()],
            "Required or referenced revision is currently stale, superseded or revoked",
        )];
    }
    if required {
        if !is_approved_or_locked(text(&record["lifecycle_state"])) {
            return vec![finding(
                Status::Fail,
                vec![text(&record["artifact_id"]).to_string()],
                "Required artifact parent is not currently approved or locked",
            )];
        }
        return check_mandatory_revision_evidence(
            record, reference, rev_key, context, state, cache, true,
        );
    }
    let mut findings = Vec::new();
    if record["media_type"] == json!("application/json") {
        if let Some(content) = context.content_record_shared(reference) {
            let tag = text(&content["record_type"]);
            if tag == "approval" {
                if let Some(approval_id) = content["approval_id"].as_str() {
                    if state.suspended_approvals.contains(approval_id) {
                        findings.push(finding(
                            Status::Fail,
                            vec![approval_id.to_string()],
                            "Parent approval is suspended by an effective invalidation report",
                        ));
                    }
                }
            }
            let rows = match tag {
                "approval" => cache.with_revocation_closure(context, |closure, charge| {
                    check_human_approval_in_graph(
                        Some(&content),
                        None,
                        None,
                        context,
                        closure,
                        charge,
                    )
                }),
                "right" => cache.with_revocation_closure(context, |closure, charge| {
                    check_rights_clearance_in_graph(
                        &content,
                        &rights_request(context),
                        context,
                        closure,
                        charge,
                    )
                }),
                _ => Ok(Vec::new()),
            };
            match rows {
                Ok(rows) => findings.extend(rows.into_iter().filter_map(remap)),
                Err(limit) => {
                    findings.push(limit);
                    return findings;
                }
            }
        }
    }
    let (approval_findings, approval_unresolved) =
        check_approval_refs(record, reference, context, state, cache, false);
    findings.extend(approval_findings);
    findings.extend(approval_unresolved);
    findings
}

fn check_predecessor_completion(
    predecessor_id: &str,
    predecessor: &Value,
    transitions_by_item: &BTreeMap<&str, Vec<&Value>>,
    context: &DecisionContext,
    state: &InvalidationState,
    cache: &mut GraphCache,
) -> Vec<Finding> {
    let completion = &predecessor["completion"];
    let final_reference = &completion["final_manifest"];
    let final_key = revision_key(final_reference);
    let pred_cache_key = (predecessor_id.to_string(), final_key.clone());
    if let Some(cached) = cache.predecessor_results.get(&pred_cache_key) {
        return cached.clone();
    }
    let mut pred_findings = check_revision_reference(
        final_reference,
        Some(context),
        RULE,
        Some(&["handoff_manifest"]),
        None,
    );
    if final_key
        .as_ref()
        .is_some_and(|key| state.stale.contains(key))
    {
        pred_findings.push(finding(
            Status::Fail,
            vec![
                predecessor_id.to_string(),
                text(&final_reference["artifact_id"]).to_string(),
            ],
            "Predecessor final manifest is currently stale, superseded or revoked",
        ));
    }
    if state
        .blocked_exports
        .contains(text(&final_reference["artifact_id"]))
        || state
            .blocked_exports
            .contains(text(&final_reference["revision_id"]))
    {
        pred_findings.push(finding(
            Status::Fail,
            vec![
                predecessor_id.to_string(),
                text(&final_reference["artifact_id"]).to_string(),
            ],
            "Export artifact is blocked by an effective invalidation report",
        ));
    }
    pred_findings.extend(check_exact_pass_report(
        &completion["validator_report"],
        final_reference,
        context,
        state,
        cache,
    ));
    if cache.budget_exceeded {
        return pred_findings;
    }
    if let Some(manifest_key) = final_key.as_ref() {
        if let Some(manifest) = context.revision(final_reference) {
            if !cache.manifest_causal_targets.contains_key(manifest_key) {
                let mut targets = BTreeSet::new();
                for dependency in manifest["dependencies"].as_array().into_iter().flatten() {
                    if let Err(limit) = cache.charge() {
                        pred_findings.push(limit);
                        return pred_findings;
                    }
                    if matches!(text(&dependency["edge"]), "DERIVES_FROM" | "CONTAINS") {
                        if let Some(target_key) = revision_key(&dependency["target"]) {
                            targets.insert(target_key);
                        }
                    }
                }
                cache
                    .manifest_causal_targets
                    .insert(manifest_key.clone(), targets);
            }
            let targets = &cache.manifest_causal_targets[manifest_key];
            let mut unbound_or_stale = false;
            for reference in predecessor["input_revisions"]
                .as_array()
                .into_iter()
                .flatten()
            {
                if let Err(limit) = charge_budget(
                    &mut cache.steps,
                    &mut cache.budget_exceeded,
                    cache.step_budget,
                ) {
                    pred_findings.push(limit);
                    return pred_findings;
                }
                let invalid = match revision_key(reference) {
                    None => true,
                    Some(key) => !targets.contains(&key) || state.stale.contains(&key),
                };
                if invalid {
                    unbound_or_stale = true;
                    break;
                }
            }
            if unbound_or_stale {
                pred_findings.push(finding(
                    Status::Fail,
                    vec![predecessor_id.to_string()],
                    "Predecessor completion has stale or unbound causal inputs",
                ));
            }
        }
    }
    if let Err(limit) = cache.charge() {
        pred_findings.push(limit);
        return pred_findings;
    }
    let last_event = transitions_by_item
        .get(predecessor_id)
        .and_then(|events| events.last());
    match last_event {
        None => pred_findings.push(finding(
            Status::Blocked,
            vec![predecessor_id.to_string()],
            "Predecessor has no committed final success event",
        )),
        Some(event)
            if event["to"] != json!("SUCCEEDED")
                || event["evidence_ref"] != completion["validator_report"] =>
        {
            pred_findings.push(finding(
                Status::Fail,
                vec![predecessor_id.to_string()],
                "Predecessor completion contradicts its committed final event",
            ));
        }
        Some(_) => {}
    }
    if !cache.budget_exceeded {
        cache
            .predecessor_results
            .insert(pred_cache_key, pred_findings.clone());
    }
    pred_findings
}

fn work_graph(
    context: &DecisionContext,
    state: &InvalidationState,
    cache: &mut GraphCache,
    max_depth: usize,
) -> Vec<Finding> {
    let mut head = None;
    let mut maximum = None;
    let mut has_journal = false;
    for (_, record) in context.indexed_records_slice() {
        if let Err(limit) = cache.charge() {
            return vec![limit];
        }
        if record.get("journal_id").is_none() {
            continue;
        }
        has_journal = true;
        let Some(sequence) = record["sequence"].as_u64() else {
            continue;
        };
        if maximum.is_none_or(|prior| sequence > prior) {
            maximum = Some(sequence);
            head = Some(record);
        } else if maximum == Some(sequence) {
            head = None;
        }
    }
    if !has_journal {
        return Vec::new();
    }
    let Some(head) = head else {
        return vec![finding(
            Status::Blocked,
            Vec::new(),
            "Current work journal head is ambiguous",
        )];
    };
    let mut findings = Vec::new();
    let mut items = BTreeMap::new();
    for item in head["work_items"].as_array().into_iter().flatten() {
        if let Err(limit) = cache.charge() {
            findings.push(limit);
            return findings;
        }
        let identity = text(&item["work_item_id"]).to_string();
        if items.insert(identity.clone(), item).is_some() {
            findings.push(finding(
                Status::Fail,
                vec![identity],
                "Duplicate work item declaration at the current journal head",
            ));
        }
    }
    let mut transitions_by_item: BTreeMap<&str, Vec<&Value>> = BTreeMap::new();
    for event in head["transitions"].as_array().into_iter().flatten() {
        if let Err(limit) = cache.charge() {
            findings.push(limit);
            return findings;
        }
        if let Some(work_item_id) = event["work_item_id"].as_str() {
            transitions_by_item
                .entry(work_item_id)
                .or_default()
                .push(event);
        }
    }
    let mut adjacency: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (identity, item) in &items {
        let mut dependencies = BTreeSet::new();
        for dep in item["depends_on_work_items"]
            .as_array()
            .into_iter()
            .flatten()
        {
            if let Err(limit) = cache.charge() {
                findings.push(limit);
                return findings;
            }
            let Some(dep) = dep.as_str() else { continue };
            dependencies.insert(dep.to_string());
        }
        adjacency.insert(identity.clone(), dependencies);
    }
    findings.extend(check_dag(&adjacency, max_depth, RULE));

    for (identity, item) in &items {
        if let Err(limit) = cache.charge() {
            findings.push(limit);
            return findings;
        }
        let active = is_active_work_state(text(&item["state"]));
        if state.blocked_work_items.contains(identity.as_str()) && active {
            findings.push(finding(
                Status::Fail,
                vec![identity.clone()],
                "Work item is blocked by an effective invalidation report",
            ));
        }
        if active {
            if let Some(cost_approval_id) = item["cost_reservation"]["cost_approval_id"].as_str() {
                if let Err(limit) = cache.charge() {
                    findings.push(limit);
                    return findings;
                }
                if state.suspended_approvals.contains(cost_approval_id) {
                    findings.push(finding(
                        Status::Fail,
                        vec![identity.clone(), cost_approval_id.to_string()],
                        "Work item cost approval is suspended by an effective invalidation report",
                    ));
                }
            }
        }
        if sha256_canonical(&item["input_revisions"]).ok().as_deref()
            != item["input_manifest_sha256"].as_str()
        {
            findings.push(finding(
                Status::Fail,
                vec![identity.clone()],
                "Work input commitment differs from its exact revision list",
            ));
        }
        for reference in item["input_revisions"].as_array().into_iter().flatten() {
            if let Err(limit) = cache.charge() {
                findings.push(limit);
                return findings;
            }
            findings.extend(check_revision_reference(
                reference,
                Some(context),
                RULE,
                None,
                None,
            ));
            if revision_key(reference).is_some_and(|key| state.stale.contains(&key)) && active {
                findings.push(finding(
                    Status::Fail,
                    vec![identity.clone()],
                    "Current work uses a stale input revision",
                ));
            }
        }
        for predecessor_id in item["depends_on_work_items"]
            .as_array()
            .into_iter()
            .flatten()
        {
            if let Err(limit) = cache.charge() {
                findings.push(limit);
                return findings;
            }
            let Some(predecessor_id) = predecessor_id.as_str() else {
                continue;
            };
            if state.blocked_work_items.contains(predecessor_id) {
                findings.push(finding(
                    Status::Fail,
                    vec![identity.clone(), predecessor_id.to_string()],
                    "Predecessor work item is blocked by an effective invalidation report",
                ));
            }
            let Some(predecessor) = items.get(predecessor_id) else {
                continue;
            };
            if predecessor["state"] != json!("SUCCEEDED") || predecessor["completion"].is_null() {
                findings.push(finding(
                    Status::Fail,
                    vec![identity.clone(), predecessor_id.to_string()],
                    "Required work predecessor is not fresh completed SUCCEEDED work",
                ));
                continue;
            }
            findings.extend(check_predecessor_completion(
                predecessor_id,
                predecessor,
                &transitions_by_item,
                context,
                state,
                cache,
            ));
            if cache.budget_exceeded {
                return findings;
            }
        }
    }
    findings
}

/// Evaluate every admitted revision and the current work graph for one candidate.
pub fn check_graph_dependencies(
    node: &Value,
    edges: &[Value],
    context: Option<&DecisionContext>,
) -> Vec<Finding> {
    check_graph_dependencies_at_depth(node, edges, context, 64)
}

fn check_graph_dependencies_at_depth(
    node: &Value,
    edges: &[Value],
    context: Option<&DecisionContext>,
    max_depth: usize,
) -> Vec<Finding> {
    check_graph_dependencies_with_budget(node, edges, context, max_depth, MAX_GRAPH_STEPS).0
}

fn check_graph_dependencies_with_budget(
    node: &Value,
    edges: &[Value],
    context: Option<&DecisionContext>,
    max_depth: usize,
    step_budget: usize,
) -> (Vec<Finding>, GraphCache) {
    let mut cache = GraphCache::with_budget(step_budget);
    for dependency in edges {
        if let Err(limit) = cache.charge() {
            return (vec![limit], cache);
        }
        let errors =
            KernelSchemas::shared().validate(dependency, "artifact-envelope", Some("dependency"));
        if !errors.is_empty() {
            return (
                vec![finding(
                    Status::Fail,
                    errors.into_iter().take(5).collect(),
                    "Dependency violates its closed edge, policy and reference shape",
                )],
                cache,
            );
        }
    }
    let mut unique = BTreeSet::new();
    for dependency in edges {
        if let Err(limit) = cache.charge() {
            return (vec![limit], cache);
        }
        let Ok(digest) = sha256_canonical(dependency) else {
            return (
                vec![finding(
                    Status::Fail,
                    Vec::new(),
                    "Candidate graph edge is not canonicalizable",
                )],
                cache,
            );
        };
        if !unique.insert(digest) {
            return (
                vec![finding(
                    Status::Fail,
                    Vec::new(),
                    "Duplicate or conflicting candidate graph edges",
                )],
                cache,
            );
        }
    }
    let Some(context) = context else {
        return (
            vec![finding(
                Status::Blocked,
                Vec::new(),
                "Independent complete graph context is required; a supplied store is not authority",
            )],
            cache,
        );
    };

    let (records, mut findings) = indexed_revisions(context, max_depth, &mut cache);
    if cache.budget_exceeded {
        return (findings, cache);
    }
    let candidate: Option<&Value> = if node.is_object() {
        findings.extend(check_revision_reference(
            node,
            Some(context),
            RULE,
            None,
            None,
        ));
        context.revision(node)
    } else if let Some(identity) = node.as_str() {
        let matches: Vec<&Value> = records
            .values()
            .copied()
            .filter(|record| {
                record["artifact_id"] == json!(identity) || record["revision_id"] == json!(identity)
            })
            .collect();
        (matches.len() == 1).then(|| matches[0])
    } else {
        None
    };
    match candidate {
        None => findings.push(finding(
            if context.graph_complete() {
                Status::Fail
            } else {
                Status::Blocked
            },
            vec![node
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| node.to_string())],
            "Candidate exact graph node is missing or ambiguous",
        )),
        Some(record) if record["dependencies"].as_array().map(Vec::as_slice) != Some(edges) => {
            findings.push(finding(
                Status::Fail,
                vec![text(&record["artifact_id"]).to_string()],
                "Supplied edges differ from the exact indexed revision",
            ));
        }
        Some(_) => {}
    }

    let mut state = match invalidation_state(context, &mut cache) {
        Ok(state) => state,
        Err(InvalidationError::Budget(limit)) => {
            findings.push(limit);
            return (findings, cache);
        }
        Err(InvalidationError::Malformed(error)) => {
            findings.push(finding(
                Status::Fail,
                vec![error],
                "Malformed or excessive exact graph input",
            ));
            return (findings, cache);
        }
    };
    findings.extend(std::mem::take(&mut state.findings));
    let candidate_key = candidate.and_then(revision_key);
    if let Some(candidate) = candidate {
        let candidate_revalidation = candidate_key
            .as_ref()
            .is_some_and(|key| state.revalidation_required.contains(key));
        let candidate_stale = candidate_revalidation
            || candidate_key
                .as_ref()
                .is_some_and(|key| state.stale.contains(key))
            || BAD_STATES.contains(&text(&candidate["lifecycle_state"]));
        if candidate_revalidation {
            findings.push(finding(
                Status::Fail,
                vec![text(&candidate["artifact_id"]).to_string()],
                "Candidate requires revalidation after an effective invalidation report",
            ));
        } else if candidate_stale {
            findings.push(finding(
                Status::Fail,
                vec![text(&candidate["artifact_id"]).to_string()],
                "Candidate is not a current fresh revision",
            ));
        }
        if state
            .blocked_exports
            .contains(text(&candidate["artifact_id"]))
            || state
                .blocked_exports
                .contains(text(&candidate["revision_id"]))
        {
            findings.push(finding(
                Status::Fail,
                vec![text(&candidate["artifact_id"]).to_string()],
                "Export artifact is blocked by an effective invalidation report",
            ));
        }
        if !candidate_stale {
            if is_approved_or_locked(text(&candidate["lifecycle_state"])) {
                if let (Some(reference), Some(rev_key)) =
                    (revision_pointer(candidate), candidate_key.as_ref())
                {
                    findings.extend(check_mandatory_revision_evidence(
                        candidate, &reference, rev_key, context, &state, &mut cache, false,
                    ));
                    if cache.budget_exceeded {
                        return (findings, cache);
                    }
                }
            } else {
                findings.extend(check_suspended_approval_refs(candidate, &state, &mut cache));
                if cache.budget_exceeded {
                    return (findings, cache);
                }
            }
        }
    }
    'outer: for (key, record) in &records {
        if let Err(limit) = cache.charge() {
            findings.push(limit);
            break 'outer;
        }
        if state.stale.contains(key) || BAD_STATES.contains(&text(&record["lifecycle_state"])) {
            continue;
        }
        if matches!(text(&record["kind"]), "export_manifest" | "handoff_manifest")
            && (state.blocked_exports.contains(text(&record["artifact_id"]))
                || state.blocked_exports.contains(text(&record["revision_id"])))
        {
            findings.push(finding(
                Status::Fail,
                vec![text(&record["artifact_id"]).to_string()],
                "Export artifact is blocked by an effective invalidation report",
            ));
        }
        if candidate_key.as_ref() != Some(key) {
            if is_approved_or_locked(text(&record["lifecycle_state"])) {
                if let Some(reference) = revision_pointer(record) {
                    findings.extend(check_mandatory_revision_evidence(
                        record, &reference, key, context, &state, &mut cache, false,
                    ));
                    if cache.budget_exceeded {
                        break 'outer;
                    }
                }
            } else {
                findings.extend(check_suspended_approval_refs(record, &state, &mut cache));
                if cache.budget_exceeded {
                    break 'outer;
                }
            }
        }
        for dependency in record["dependencies"].as_array().into_iter().flatten() {
            if let Err(limit) = cache.charge() {
                findings.push(limit);
                break 'outer;
            }
            if dependency["invalidation_policy"] == json!("AUDIT_ONLY") {
                continue;
            }
            if let Some(target) =
                revision_key(&dependency["target"]).and_then(|key| records.get(&key))
            {
                findings.extend(fresh_revision(
                    target,
                    context,
                    &state,
                    &mut cache,
                    matches!(text(&dependency["edge"]), "DERIVES_FROM" | "CONTAINS"),
                ));
                if cache.budget_exceeded {
                    break 'outer;
                }
            }
        }
    }
    if !cache.budget_exceeded {
        findings.extend(work_graph(context, &state, &mut cache, max_depth));
    }
    if findings.is_empty() {
        findings.push(finding(
            Status::Pass,
            vec![
                context.raw_sha256().to_string(),
                format!("revision_nodes={}", records.len()),
                format!("max_depth={max_depth}"),
            ],
            "Whole exact graph is acyclic, measured bounded, and all current prerequisites are evidenced fresh",
        ));
    }
    (findings, cache)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canonical::canonicalize;
    use crate::gates::containment::ProjectRoot;
    use crate::gates::context::load_decision_context;
    use crate::gates::report::{build_report, CandidatePin, ReportRequest};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    const WHEN: &str = "2026-11-22T00:00:00Z";
    const LATER: &str = "2026-11-23T00:00:00Z";
    static SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempWorkspace(PathBuf);

    impl TempWorkspace {
        fn new() -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let seq = SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "sialki-graph-unit-{}-{nanos}-{seq}",
                std::process::id()
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempWorkspace {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct MiniFixture {
        _dir: TempWorkspace,
        root: ProjectRoot,
        installation: ProjectRoot,
        entries: Vec<(String, Value)>,
        trusted_ids: Vec<String>,
    }

    impl MiniFixture {
        fn new() -> Self {
            let dir = TempWorkspace::new();
            let project = dir.0.join("project");
            let installation = dir.0.join("installation");
            std::fs::create_dir_all(project.join(".cinema-council")).unwrap();
            std::fs::create_dir_all(installation.join(".cinema-council")).unwrap();
            Self {
                _dir: dir,
                root: ProjectRoot::new("PRJ-TEST", &project).unwrap(),
                installation: ProjectRoot::new("PRJ-INSTALL", &installation).unwrap(),
                entries: Vec::new(),
                trusted_ids: Vec::new(),
            }
        }

        fn write(&self, rel: &str, raw: &[u8]) {
            let dest = self.root.root_path().join(rel);
            std::fs::create_dir_all(dest.parent().unwrap()).unwrap();
            std::fs::write(dest, raw).unwrap();
        }

        fn add(&mut self, rel: &str, record: Value, trusted: bool) {
            let raw = canonicalize(&record).unwrap();
            self.write(rel, raw.as_bytes());
            if trusted {
                self.trusted_ids
                    .push(record["evidence_id"].as_str().unwrap().to_string());
            }
            self.entries.push((rel.to_string(), record));
        }

        fn replace(&mut self, rel: &str, record: Value) {
            self.entries.retain(|(entry, _)| entry != rel);
            self.add(rel, record, false);
        }

        fn add_env(&mut self, name: &str, payload: Value, kind: &str, deps: Vec<Value>) -> Value {
            let raw = canonicalize(&payload).unwrap();
            let content_path = format!("{name}-content.json");
            self.write(&content_path, raw.as_bytes());
            let record = json!({
                "schema_version": "1.1.0",
                "project_id": "PRJ-TEST",
                "format": "feature",
                "artifact_id": name,
                "revision_id": format!("REV-{}", &name[4..]),
                "kind": kind,
                "content_path": content_path,
                "media_type": "application/json",
                "content_sha256": sha256_bytes(raw.as_bytes()),
                "dependency_manifest_sha256": sha256_canonical(&json!(deps)).unwrap(),
                "lifecycle_state": "DRAFT",
                "dependencies": deps,
                "created_at": WHEN,
                "creator": {
                    "seat": 0, "model": "Kimi-K3.1-Pro", "provider": "qoder_hosted",
                    "correlation_group": "moonshot-kimi", "run_id": "RUN-01",
                    "host": "qoder_desktop", "skills": []
                },
                "provenance": [],
                "rights_refs": [],
                "approval_refs": [],
                "data_classification": "INTERNAL",
                "permitted_providers": ["qoder_hosted"],
                "retention": {"policy_id": "POL-01", "delete_after": null},
                "validation_report_ref": null,
            });
            self.add(&format!("{name}.json"), record.clone(), false);
            record
        }

        fn load(&self) -> DecisionContext {
            let records: Vec<Value> = self
                .entries
                .iter()
                .map(|(path, _)| {
                    let raw = std::fs::read(self.root.root_path().join(path)).unwrap();
                    json!({"path": path, "content_sha256": sha256_bytes(&raw)})
                })
                .collect();
            let data = json!({
                "schema_version": "1.1.0",
                "project_id": "PRJ-TEST",
                "decision_at": WHEN,
                "check_stage": "ADMISSION",
                "operation": "validate",
                "holder_run_id": null,
                "current_fencing_token": null,
                "records": records,
                "graph_complete": true,
                "requested_purpose": "local_authoring",
                "requested_medium": "text",
                "requested_provider": "local_only",
                "requested_territory": "WORLDWIDE",
                "retention_until": null,
                "model_id": null,
                "region": null,
                "meter": null,
            });
            let raw = canonicalize(&data).unwrap().into_bytes();
            self.write(".cinema-council/context.json", &raw);
            let mut pins = json!({"schema_version": "1.1.0", "evidence": [], "contexts": []});
            for (path, record) in &self.entries {
                if let Some(evidence_id) = record.get("evidence_id").and_then(Value::as_str) {
                    if self.trusted_ids.iter().any(|id| id == evidence_id) {
                        let file_raw = std::fs::read(self.root.root_path().join(path)).unwrap();
                        pins["evidence"].as_array_mut().unwrap().push(json!({
                            "project_id": "PRJ-TEST",
                            "evidence_id": evidence_id,
                            "issuer_id": record["issuer_id"],
                            "content_sha256": sha256_bytes(&file_raw),
                        }));
                    }
                }
            }
            pins["contexts"].as_array_mut().unwrap().push(json!({
                "project_id": "PRJ-TEST",
                "content_sha256": sha256_bytes(&raw),
            }));
            std::fs::write(
                self.installation
                    .root_path()
                    .join(".cinema-council/trusted-evidence.json"),
                canonicalize(&pins).unwrap().as_bytes(),
            )
            .unwrap();
            load_decision_context(&self.root, &self.installation, None)
                .unwrap()
                .unwrap()
        }
    }

    fn ptr(record: &Value) -> Value {
        revision_pointer(record).unwrap()
    }

    fn derives(target: &Value) -> Value {
        json!({"edge": "DERIVES_FROM", "target": ptr(target), "invalidation_policy": "TRANSITIVE_STALE"})
    }

    fn pass_report_env_with_extra_evidence(
        fixture: &mut MiniFixture,
        target: &Value,
        name: &str,
        extra_evidence: Vec<String>,
    ) -> Value {
        let mut first_evidence = vec![target["content_sha256"].as_str().unwrap().to_string()];
        first_evidence.extend(extra_evidence);
        let checks = ["SCHEMA", "I-01", "I-02", "I-03", "I-06", "I-04"]
            .into_iter()
            .enumerate()
            .map(|(index, rule)| Finding {
                rule: rule.to_string(),
                status: Status::Pass,
                evidence: if index == 0 {
                    first_evidence.clone()
                } else {
                    vec![target["content_sha256"].as_str().unwrap().to_string()]
                },
                message: "Fixture pass".to_string(),
            })
            .collect();
        let report = build_report(&ReportRequest {
            project_id: "PRJ-TEST".to_string(),
            subcommand: "envelope".to_string(),
            started_at: WHEN.to_string(),
            finished_at: WHEN.to_string(),
            candidate: Some(CandidatePin {
                artifact_id: target["artifact_id"].as_str().unwrap().to_string(),
                revision_id: target["revision_id"].as_str().unwrap().to_string(),
                content_sha256: target["content_sha256"].as_str().unwrap().to_string(),
                dependency_manifest_sha256: target["dependency_manifest_sha256"]
                    .as_str()
                    .unwrap()
                    .to_string(),
            }),
            checks,
            strict: false,
        })
        .unwrap();
        fixture.add_env(name, report, "validation_report", Vec::new())
    }

    fn pass_report_env(fixture: &mut MiniFixture, target: &Value, name: &str) -> Value {
        pass_report_env_with_extra_evidence(fixture, target, name, Vec::new())
    }

    fn locked_artifact_with_extras(
        fixture: &mut MiniFixture,
        name: &str,
        approval_id: &str,
        extra_approval_evidence: Vec<String>,
        extra_report_evidence: Vec<String>,
    ) -> Value {
        let mut art = fixture.add_env(name, json!({}), "story_contract", Vec::new());
        let report = pass_report_env_with_extra_evidence(
            fixture,
            &art,
            &format!("{name}-RPT"),
            extra_report_evidence,
        );
        art["approval_refs"] = json!([approval_id]);
        art["validation_report_ref"] = ptr(&report);
        art["lifecycle_state"] = json!("LOCKED");
        fixture.replace(&format!("{name}.json"), art.clone());
        let subject = ptr(&art);
        let mut evd = json!({
            "record_type": "runtime_evidence", "schema_version": "1.1.0",
            "project_id": "PRJ-TEST", "evidence_id": format!("EVD-{approval_id}"),
            "kind": "human_authentication", "subject": subject,
            "checked_at": WHEN, "expires_at": LATER, "issuer_id": "ISS-01",
            "verified": true,
            "details": {"human_id": "HUM-01", "authority": "founder", "authentication_method": "Pin"},
        });
        evd["content_sha256"] = json!(sha256_canonical(&evd).unwrap());
        fixture.add(&format!("EVD-{approval_id}.json"), evd, true);
        let mut evidence_refs = extra_approval_evidence;
        evidence_refs.push(format!("EVD-{approval_id}"));
        fixture.add(
            &format!("{approval_id}.json"),
            json!({
                "record_type": "approval", "schema_version": "1.1.0", "project_id": "PRJ-TEST",
                "approval_id": approval_id, "approval_type": "story_contract_lock",
                "subject": subject,
                "approver": {"approver_type": "human", "human_id": "HUM-01", "authority": "founder"},
                "status": "ACTIVE", "issued_at": WHEN, "expires_at": LATER,
                "scope": {"format": "feature", "operations": ["lock"], "artifact_ids": [name]},
                "policy_version": "1.1.0", "evidence_refs": evidence_refs,
                "decision_reason": "Unit lock", "revocation": null, "cost_terms": null,
            }),
            false,
        );
        art
    }

    fn locked_artifact(fixture: &mut MiniFixture, name: &str, approval_id: &str) -> Value {
        locked_artifact_with_extras(fixture, name, approval_id, Vec::new(), Vec::new())
    }

    fn work_item(inputs: &[Value], id: &str, depends: Vec<String>) -> Value {
        let refs: Vec<Value> = inputs.iter().map(ptr).collect();
        let arr = Value::Array(refs);
        json!({
            "work_item_id": id, "dag_node_id": format!("DAG-{}", &id[4..]),
            "depends_on_work_items": depends, "input_revisions": arr,
            "input_manifest_sha256": sha256_canonical(&arr).unwrap(),
            "assigned_creator": inputs[0]["creator"], "state": "READY", "attempt": 0,
            "max_attempts": 3, "revision_cycle": 0, "max_revision_cycles": 3,
            "deadline": LATER, "lease": null, "completion": null, "block_reason": null,
            "external_outcome": null, "cost_reservation": null, "cancel_requested": false,
            "deduplication_key": "b".repeat(64),
        })
    }

    fn add_journal(fixture: &mut MiniFixture, items: Vec<Value>, transitions: Vec<Value>) {
        let mut record = json!({
            "schema_version": "1.1.0", "project_id": "PRJ-TEST", "journal_id": "JRN-01",
            "sequence": 1, "previous_event_sha256": null, "event_sha256": "a".repeat(64),
            "workflow_state": "INTAKE", "workflow_transitions": [], "work_items": items,
            "transitions": transitions, "invalidation_reports": [],
        });
        let mut body = record.as_object().unwrap().clone();
        body.remove("event_sha256");
        record["event_sha256"] = json!(sha256_canonical(&Value::Object(body)).unwrap());
        fixture.replace("journal.json", record);
    }

    #[test]
    fn captured_digests_stays_none_without_reports_and_initializes_once() {
        let mut plain = MiniFixture::new();
        let leaf = plain.add_env("ART-LEAF", json!({}), "research", Vec::new());
        let plain_ctx = plain.load();
        let (findings, cache) =
            check_graph_dependencies_with_budget(&ptr(&leaf), &[], Some(&plain_ctx), 64, MAX_GRAPH_STEPS);
        assert_eq!(findings[0].status, Status::Pass, "{findings:?}");
        assert!(cache.captured_digests.is_none());

        let mut locked = MiniFixture::new();
        let art = locked_artifact(&mut locked, "ART-LOCKED", "APR-01");
        let locked_ctx = locked.load();
        let (findings, mut cache) =
            check_graph_dependencies_with_budget(&ptr(&art), &[], Some(&locked_ctx), 64, MAX_GRAPH_STEPS);
        assert_eq!(findings[0].status, Status::Pass, "{findings:?}");
        assert!(cache.captured_digests.is_some());
        let steps_before = cache.steps;
        let first_len = cache.captured_digests.as_ref().unwrap().len();
        let second_len = cache.ensure_captured_digests(&locked_ctx).unwrap().len();
        assert_eq!(first_len, second_len);
        assert_eq!(cache.steps, steps_before);
    }

    #[test]
    fn shared_predecessor_caches_targets_and_completion_results() {
        let build_steps = |consumers: usize| -> (Vec<Finding>, GraphCache) {
            let mut fixture = MiniFixture::new();
            let inputs: Vec<Value> = (0..4)
                .map(|i| locked_artifact(&mut fixture, &format!("ART-IN-{i}"), &format!("APR-IN-{i}")))
                .collect();
            let deps: Vec<Value> = inputs.iter().map(derives).collect();
            let manifest = fixture.add_env("ART-MAN", json!({}), "handoff_manifest", deps);
            let report = pass_report_env(&mut fixture, &manifest, "ART-RPT");
            let mut pred = work_item(&inputs, "WRK-PREV", Vec::new());
            pred["state"] = json!("SUCCEEDED");
            pred["attempt"] = json!(1);
            pred["completion"] = json!({
                "final_manifest": ptr(&manifest),
                "validator_report": ptr(&report),
                "handoff": "manifest:WRK-PREV",
                "handoff_token_count": 4,
                "tokenizer_id": "host.v1",
            });
            let event = json!({
                "transition_id": "TRN-PREV",
                "work_item_id": "WRK-PREV",
                "from": "RUNNING",
                "to": "SUCCEEDED",
                "fencing_token": 1,
                "at": WHEN,
                "reason": "Completed fixture work",
                "evidence_ref": ptr(&report),
            });
            let mut items = vec![pred];
            for idx in 0..consumers {
                items.push(work_item(
                    &inputs[..1],
                    &format!("WRK-C-{idx}"),
                    vec!["WRK-PREV".to_string()],
                ));
            }
            add_journal(&mut fixture, items, vec![event]);
            let ctx = fixture.load();
            check_graph_dependencies_with_budget(&ptr(&inputs[0]), &[], Some(&ctx), 64, MAX_GRAPH_STEPS)
        };

        let (findings_one, cache_one) = build_steps(1);
        assert_eq!(findings_one[0].status, Status::Pass, "{findings_one:?}");
        assert_eq!(cache_one.manifest_causal_targets.len(), 1);
        assert_eq!(cache_one.predecessor_results.len(), 1);

        let (findings_four, cache_four) = build_steps(4);
        assert_eq!(findings_four[0].status, Status::Pass, "{findings_four:?}");
        assert_eq!(cache_four.manifest_causal_targets.len(), 1);
        assert_eq!(cache_four.predecessor_results.len(), 1);
        // Three extra consumers add 4 steps each (item build, adjacency edge,
        // item loop, depends_on edge) plus 1 input revision lookup each.
        assert_eq!(cache_four.steps - cache_one.steps, 3 * 5);
    }

    #[test]
    fn exact_step_budget_boundary_blocks_cleanly() {
        let mut fixture = MiniFixture::new();
        let input = locked_artifact(&mut fixture, "ART-LOCK", "APR-01");
        let manifest =
            fixture.add_env("ART-MAN", json!({}), "handoff_manifest", vec![derives(&input)]);
        let report = pass_report_env(&mut fixture, &manifest, "ART-RPT");
        let mut pred = work_item(std::slice::from_ref(&input), "WRK-PREV", Vec::new());
        pred["state"] = json!("SUCCEEDED");
        pred["attempt"] = json!(1);
        pred["completion"] = json!({
            "final_manifest": ptr(&manifest),
            "validator_report": ptr(&report),
            "handoff": "manifest:WRK-PREV",
            "handoff_token_count": 4,
            "tokenizer_id": "host.v1",
        });
        let consumer = work_item(
            std::slice::from_ref(&input),
            "WRK-NEXT",
            vec!["WRK-PREV".to_string()],
        );
        let event = json!({
            "transition_id": "TRN-PREV",
            "work_item_id": "WRK-PREV",
            "from": "RUNNING",
            "to": "SUCCEEDED",
            "fencing_token": 1,
            "at": WHEN,
            "reason": "Completed fixture work",
            "evidence_ref": ptr(&report),
        });
        add_journal(&mut fixture, vec![pred, consumer], vec![event]);
        let ctx = fixture.load();

        let (pass_findings, full_cache) =
            check_graph_dependencies_with_budget(&ptr(&input), &[], Some(&ctx), 64, MAX_GRAPH_STEPS);
        assert_eq!(pass_findings[0].status, Status::Pass, "{pass_findings:?}");
        let exact = full_cache.steps;

        let (at_budget, at_cache) =
            check_graph_dependencies_with_budget(&ptr(&input), &[], Some(&ctx), 64, exact);
        assert_eq!(at_budget[0].status, Status::Pass, "{at_budget:?}");
        assert!(!at_cache.budget_exceeded);

        let (under_budget, under_cache) =
            check_graph_dependencies_with_budget(&ptr(&input), &[], Some(&ctx), 64, exact - 1);
        assert!(under_cache.budget_exceeded);
        assert!(
            under_budget.iter().any(|row| row.status == Status::Blocked
                && row
                    .message
                    .contains("Graph verification exceeded its aggregate step budget")),
            "{under_budget:?}"
        );
    }

    #[test]
    fn revocation_closure_stays_none_without_approvals() {
        let mut plain = MiniFixture::new();
        let leaf = plain.add_env("ART-LEAF", json!({}), "research", Vec::new());
        let plain_ctx = plain.load();
        let (findings, cache) = check_graph_dependencies_with_budget(
            &ptr(&leaf),
            &[],
            Some(&plain_ctx),
            64,
            MAX_GRAPH_STEPS,
        );
        assert_eq!(findings[0].status, Status::Pass, "{findings:?}");
        assert!(cache.revocation_closure.is_none());
        assert_eq!(cache.revocation_closure_builds, 0);
    }

    #[test]
    fn closure_builds_once_and_meters_approval_and_report_evidence() {
        let run_ten = |extra_approval: Vec<String>, extra_report: Vec<String>| {
            let mut fixture = MiniFixture::new();
            let mut first = None;
            for i in 0..10 {
                let (apr_ev, rpt_ev) = if i == 0 {
                    (extra_approval.clone(), extra_report.clone())
                } else {
                    (Vec::new(), Vec::new())
                };
                let art = locked_artifact_with_extras(
                    &mut fixture,
                    &format!("ART-IN-{i}"),
                    &format!("APR-IN-{i}"),
                    apr_ev,
                    rpt_ev,
                );
                if i == 0 {
                    first = Some(art);
                }
            }
            let ctx = fixture.load();
            check_graph_dependencies_with_budget(
                &ptr(first.as_ref().unwrap()),
                &[],
                Some(&ctx),
                64,
                MAX_GRAPH_STEPS,
            )
        };

        let (base_findings, base_cache) = run_ten(Vec::new(), Vec::new());
        assert_eq!(base_findings[0].status, Status::Pass, "{base_findings:?}");
        assert!(base_cache.revocation_closure.is_some());
        assert_eq!(base_cache.revocation_closure_builds, 1);

        let extra_k: usize = 25;
        let extra_approval_refs: Vec<String> =
            (0..extra_k).map(|i| format!("EVD-EXTRA-{i}")).collect();
        let (apr_findings, apr_cache) = run_ten(extra_approval_refs, Vec::new());
        assert_eq!(apr_findings[0].status, Status::Pass, "{apr_findings:?}");
        assert_eq!(apr_cache.revocation_closure_builds, 1);
        assert!(
            apr_cache.steps >= base_cache.steps + 2 * extra_k,
            "expected at least {} steps, got {}",
            base_cache.steps + 2 * extra_k,
            apr_cache.steps
        );

        let extra_m: usize = 40;
        let extra_report_evidence: Vec<String> =
            (0..extra_m).map(|i| format!("ev-{i}")).collect();
        let (rpt_findings, rpt_cache) = run_ten(Vec::new(), extra_report_evidence);
        assert_eq!(rpt_findings[0].status, Status::Pass, "{rpt_findings:?}");
        assert_eq!(rpt_cache.revocation_closure_builds, 1);
        assert_eq!(rpt_cache.steps, base_cache.steps + extra_m);
    }

    fn mixed_rights_graph(
        extra_right: usize,
        extra_approval: usize,
        cap: usize,
        revoked: bool,
    ) -> (Vec<Finding>, GraphCache) {
        let mut fixture = MiniFixture::new();
        let locked = locked_artifact(&mut fixture, "ART-LOCK", "APR-LOCK");
        let mut asset = fixture.add_env("ART-ASSET", json!({}), "research", vec![]);
        if revoked {
            asset["lifecycle_state"] = json!("REVOKED");
        }
        asset["rights_refs"] = json!(["RGT-01"]);
        asset["approval_refs"] = json!(["APR-CLEAR"]);
        fixture.replace("ART-ASSET.json", asset.clone());
        let subject = ptr(&asset);
        let human = json!({"approver_type": "human", "human_id": "HUM-01", "authority": "founder"});
        let mut proof = json!({
            "record_type": "runtime_evidence", "schema_version": "1.1.0",
            "project_id": "PRJ-TEST", "evidence_id": "EVD-AUTH",
            "kind": "human_authentication", "subject": subject,
            "checked_at": WHEN, "expires_at": LATER, "issuer_id": "ISS-01", "verified": true,
            "details": {"human_id": "HUM-01", "authority": "founder", "authentication_method": "Pin"},
        });
        proof["content_sha256"] = json!(sha256_canonical(&proof).unwrap());
        fixture.add("proof.json", proof, true);
        let refs = |n| {
            (0..n)
                .map(|i| format!("EVD-MISS-{i}"))
                .chain(std::iter::once("EVD-AUTH".to_string()))
                .collect::<Vec<_>>()
        };
        fixture.add("clear.json", json!({
            "record_type": "approval", "schema_version": "1.1.0", "project_id": "PRJ-TEST",
            "approval_id": "APR-CLEAR", "approval_type": "rights_consent_clearance",
            "subject": subject, "approver": human, "status": "ACTIVE",
            "issued_at": WHEN, "expires_at": LATER,
            "scope": {"format": "feature", "operations": ["rights_use"], "artifact_ids": ["ART-ASSET"]},
            "policy_version": "1.1.0", "evidence_refs": refs(extra_approval),
            "decision_reason": "Unit clearance", "revocation": null, "cost_terms": null,
        }), false);
        let right = json!({
            "record_type": "right", "schema_version": "1.1.0", "project_id": "PRJ-TEST",
            "rights_record_id": "RGT-01", "subject": subject, "right_kind": "original_authorship",
            "consent_status": "NOT_REQUIRED", "rights_status": "CLEARED",
            "scope": {"territories": ["WORLDWIDE"], "media": ["text"], "purposes": ["local_authoring"],
                      "start_at": WHEN, "end_at": LATER, "provider_routes": ["local_only"],
                      "attribution": "Unit clearance"},
            "holder_id": "HUM-01", "evidence_refs": refs(extra_right), "verified_by": human,
            "verified_at": WHEN, "cultural_gate": null, "revocation": null,
        });
        fixture.add("right.json", right.clone(), false);
        let rights = fixture.add_env("ART-RIGHT", right, "rights_record", vec![]);
        fixture.add_env("ART-USE", json!({}), "research", vec![json!({
            "edge": "REFERENCES", "target": ptr(&rights), "invalidation_policy": "REVALIDATE_REFERENCE",
        })]);
        let context = fixture.load();
        check_graph_dependencies_with_budget(&ptr(&locked), &[], Some(&context), 64, cap)
    }

    #[test]
    fn rights_and_locked_approvals_share_one_revocation_closure() {
        let run = |rights, approval| {
            let (rows, cache) = mixed_rights_graph(rights, approval, MAX_GRAPH_STEPS, false);
            assert_eq!(rows.len(), 1, "{rows:?}");
            assert_eq!(rows[0].status, Status::Pass, "{rows:?}");
            assert_eq!(cache.revocation_closure_builds, 1);
            assert_eq!(cache.mandatory_evidence_results.len(), 1);
            assert_eq!(cache.fresh_results.len(), 1);
            cache.steps
        };
        let baseline = run(0, 0);
        // Each miss costs one schema entry, one raw reference and one lookup.
        assert_eq!(run(25, 0), baseline + 75);
        assert_eq!(run(0, 25), baseline + 75);

        let (rows, cache) = mixed_rights_graph(0, 0, MAX_GRAPH_STEPS, true);
        assert_eq!(cache.revocation_closure_builds, 1);
        // The nested approval and the right both check the same revoked subject.
        assert_eq!(rows.len(), 2, "{rows:?}");
        for row in rows {
            assert_eq!(row.status, Status::Fail);
            assert_eq!(row.rule, "I-03");
            assert_eq!(row.evidence, ["ART-ASSET", "REV-ASSET"]);
            assert_eq!(
                row.message,
                "Use is denied by revocation, tombstone or staleness in its reverse closure"
            );
        }
    }

    #[test]
    fn fixed_cap_blocks_rights_and_nested_approval_evidence_without_caching() {
        const CAP: usize = 300;
        let (control, _) = mixed_rights_graph(0, 0, CAP, false);
        assert_eq!(control[0].status, Status::Pass, "{control:?}");
        for (rights, approval) in [(130, 0), (0, 130)] {
            let (rows, cache) = mixed_rights_graph(rights, approval, CAP, false);
            assert_eq!(rows.len(), 1, "{rows:?}");
            assert_eq!(rows[0].rule, "I-03");
            assert_eq!(rows[0].status, Status::Blocked);
            assert_eq!(
                rows[0].message,
                "Graph verification exceeded its aggregate step budget"
            );
            assert_eq!(rows[0].evidence, ["steps=301"]);
            assert_eq!(cache.revocation_closure_builds, 1);
            assert!(cache.budget_exceeded);
            assert!(cache.fresh_results.is_empty());
            assert!(cache.fresh_active.is_empty());
        }
    }

    #[test]
    fn independent_fixed_step_cap_blocks_excess_approval_evidence() {
        let mut fixture = MiniFixture::new();
        let extra_approval_refs: Vec<String> =
            (0..200).map(|i| format!("EVD-EXTRA-{i}")).collect();
        let art = locked_artifact_with_extras(
            &mut fixture,
            "ART-LOCK",
            "APR-01",
            extra_approval_refs,
            Vec::new(),
        );
        let ctx = fixture.load();
        let fixed_budget = 150;
        let (findings, cache) =
            check_graph_dependencies_with_budget(&ptr(&art), &[], Some(&ctx), 64, fixed_budget);
        assert!(cache.budget_exceeded);
        assert!(
            findings.iter().any(|row| row.status == Status::Blocked
                && row.message == "Graph verification exceeded its aggregate step budget"),
            "{findings:?}"
        );
    }
}
