//! Clean room I-15 discriminated format truth.

use super::evaluation::Evaluation;
use super::ranges::SpanScope;
use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::context::exact_i64;
use crate::gates::causality::source_bounded;
use crate::gates::context::{decision_time, DecisionContext};
use crate::gates::identity::revision_pointer;
use crate::gates::ranges::{
    as_rule, closed_bible, finding, finish, resolve_bible_bounded, scene_positions,
};
use crate::gates::report::{Finding, Status};
use crate::gates::rights::RightsRequest;

fn str_of(value: &Value, key: &str) -> String {
    value[key].as_str().unwrap_or("").to_string()
}

fn scope_request(project_id: &str, context: Option<&DecisionContext>) -> RightsRequest {
    let mut request = RightsRequest::new(project_id);
    if let Some(context) = context {
        let data = context.data_ref();
        request.requested_purpose = str_of(data, "requested_purpose");
        request.requested_medium = str_of(data, "requested_medium");
        request.requested_provider = str_of(data, "requested_provider");
        request.requested_territory = data["requested_territory"].as_str().map(String::from);
    }
    request
}

fn gate(
    work: &mut Evaluation,
    identity: Option<&str>,
    allowed: &[&str],
    subject: Option<&Value>,
    context: Option<&DecisionContext>,
    rule: &str,
) -> Vec<Finding> {
    if work.charge().is_err() {
        return work.limit(rule);
    }
    let identity = match identity {
        Some(identity) => identity,
        None => {
            return vec![finding(
                rule,
                Status::Blocked,
                "Exact applicable human approval is missing",
                vec![],
            )];
        }
    };
    let context = match context {
        Some(context) => context,
        None => {
            return vec![finding(
                rule,
                Status::Blocked,
                "Exact applicable human approval is missing",
                vec![identity.to_string()],
            )];
        }
    };
    let record = match context.record_ref(identity) {
        Some(record) => record,
        None => {
            return vec![finding(
                rule,
                Status::Blocked,
                "Approval ID is unresolved",
                vec![identity.to_string()],
            )]
        }
    };
    if record["record_type"].as_str() != Some("approval")
        || !allowed.contains(&record["approval_type"].as_str().unwrap_or(""))
    {
        return vec![finding(
            rule,
            Status::Fail,
            "Approval has wrong kind; no new ninth gate is inferred",
            vec![identity.to_string()],
        )];
    }
    let subject = match subject {
        Some(subject) => subject,
        None => {
            return vec![finding(
                rule,
                Status::Blocked,
                "Actual exact approval subject is unresolved",
                vec![identity.to_string()],
            )]
        }
    };
    as_rule(rule, work.approval_checks(context, record, Some(subject)))
}

#[allow(clippy::too_many_arguments)]
fn signed(
    work: &mut Evaluation,
    human: &Value,
    ids: &[String],
    at: &str,
    subject: Option<&Value>,
    allowed: &[&str],
    context: Option<&DecisionContext>,
    rule: &str,
) -> Vec<Finding> {
    if !allowed.contains(&human["authority"].as_str().unwrap_or("")) {
        return vec![finding(
            rule,
            Status::Fail,
            "Wrong signing authority",
            vec![str_of(human, "human_id")],
        )];
    }
    let (subject, context) = match (subject, context) {
        (Some(subject), Some(context)) => (subject, context),
        _ => {
            return vec![finding(
                rule,
                Status::Blocked,
                "Signed disposition requires actual captured Bible and independent authority",
                vec![],
            )];
        }
    };
    let signed_at = decision_time(at);
    let decision_at = decision_time(context.data_ref()["decision_at"].as_str().unwrap_or(""));
    match (signed_at, decision_at) {
        (Ok(signed_at), Ok(decision_at)) => {
            if signed_at > decision_at {
                return vec![finding(
                    rule,
                    Status::Fail,
                    "Disposition is signed after this decision",
                    vec![],
                )];
            }
        }
        _ => {
            return vec![finding(
                rule,
                Status::Fail,
                "Invalid exact signing time",
                vec![],
            )]
        }
    }
    work.authenticate(human, ids, subject, context, rule)
}

fn caller(
    work: &mut Evaluation,
    identity: &str,
    subject: Option<&Value>,
    context: Option<&DecisionContext>,
) -> Vec<Finding> {
    let rule = "I-15";
    if !identity.starts_with("HUM-") {
        return vec![finding(
            rule,
            Status::Fail,
            "Calling authority must be an actual HUM human",
            vec![identity.to_string()],
        )];
    }
    let (subject, context) = match (subject, context) {
        (Some(subject), Some(context)) => (subject, context),
        _ => {
            return vec![finding(
                rule,
                Status::Blocked,
                "Calling authority needs independently authenticated exact production subject",
                vec![identity.to_string()],
            )];
        }
    };
    if !work.reserve(context.trusted_evidence_slice().len()) {
        return work.limit(rule);
    }
    let proofs: Vec<&Value> = context
        .trusted_evidence_slice()
        .iter()
        .map(|(_, proof)| proof.record_ref())
        .filter(|record| {
            record["kind"].as_str() == Some("human_authentication")
                && &record["subject"] == subject
                && record["details"]["human_id"].as_str() == Some(identity)
        })
        .collect();
    let matches: Vec<&Value> = proofs
        .iter()
        .copied()
        .filter(|record| {
            matches!(
                record["details"]["authority"].as_str(),
                Some("founder") | Some("production_authority")
            )
        })
        .collect();
    if !proofs.is_empty() && matches.is_empty() {
        return vec![finding(
            rule,
            Status::Fail,
            "Authenticated human lacks production calling authority",
            vec![identity.to_string()],
        )];
    }
    if matches.is_empty() {
        return vec![finding(
            rule,
            Status::Blocked,
            "HUM prefix does not authenticate stage calling authority",
            vec![identity.to_string()],
        )];
    }
    let human = serde_json::json!({
        "approver_type": "human", "human_id": identity,
        "authority": matches[0]["details"]["authority"],
    });
    let evidence: Vec<String> = matches
        .iter()
        .map(|row| str_of(row, "evidence_id"))
        .collect();
    work.authenticate(&human, &evidence, subject, context, rule)
}

fn array<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    value[key].as_array().map(|a| a.as_slice()).unwrap_or(&[])
}

pub fn check_format_truth(
    bible: Option<&Value>,
    context: Option<&DecisionContext>,
) -> Vec<Finding> {
    let mut work = Evaluation::new();
    let rows = format_truth_bounded(bible, context, &mut work);
    if work.budget_exceeded {
        work.limit("I-15")
    } else {
        rows
    }
}

pub(super) fn format_truth_bounded(
    bible: Option<&Value>,
    context: Option<&DecisionContext>,
    work: &mut Evaluation,
) -> Vec<Finding> {
    format_truth_scoped(bible, context, work, None)
}

pub(super) fn format_truth_scoped(
    bible: Option<&Value>,
    context: Option<&DecisionContext>,
    work: &mut Evaluation,
    bible_key: Option<&[String]>,
) -> Vec<Finding> {
    if bible.is_some_and(|value| !work.meter(value)) {
        return work.limit("I-15");
    }

    let rule = "I-15";
    let errors = closed_bible(bible, rule);
    if !errors.is_empty() {
        return errors;
    }
    let bible = bible.unwrap();
    let mut spans = SpanScope::with_revision(bible, bible_key);
    let mut findings: Vec<Finding> = Vec::new();
    let actual = resolve_bible_bounded(bible, context, work);
    let subject = actual.as_ref().and_then(revision_pointer);
    let subject_ref = subject.as_ref();
    let scenes: BTreeMap<String, &Value> = array(bible, "scenes")
        .iter()
        .map(|row| (str_of(row, "scene_id"), row))
        .collect();
    let characters: BTreeMap<String, &Value> = array(bible, "characters")
        .iter()
        .map(|row| (str_of(row, "character_id"), row))
        .collect();
    let fmt = str_of(bible, "format");
    let project_id = str_of(bible, "project_id");

    if fmt.starts_with("documentary_") {
        let documentary = &bible["documentary"];
        let evidence_rows: BTreeMap<String, &Value> = array(documentary, "evidence")
            .iter()
            .map(|row| (str_of(row, "evidence_id"), row))
            .collect();
        let claims: BTreeMap<String, &Value> = array(documentary, "claims")
            .iter()
            .map(|row| (str_of(row, "claim_id"), row))
            .collect();
        if evidence_rows.len() != array(documentary, "evidence").len()
            || claims.len() != array(documentary, "claims").len()
        {
            findings.push(finding(
                rule,
                Status::Fail,
                "Documentary claim and source identities must be unique",
                vec![],
            ));
        }
        let dispositions = array(documentary, "fact_check_dispositions");
        for claim in array(documentary, "claims") {
            let cid = str_of(claim, "claim_id");
            if !work
                .ids(&claim["scene_ids"])
                .iter()
                .all(|s| scenes.contains_key(s))
            {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Claim crosses undeclared scene",
                    vec![cid.clone()],
                ));
            }
            let support = work.ids(&claim["supporting_evidence_ids"]);
            let contradict = work.ids(&claim["contradicting_evidence_ids"]);
            if support.intersection(&contradict).next().is_some() {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Same source cannot be both supporting and contradicting the same claim",
                    vec![cid.clone()],
                ));
            }
            for identity in support.union(&contradict) {
                findings.extend(source_bounded(work, identity, &mut spans, context, rule));
            }
            if support.iter().any(|identity| {
                evidence_rows
                    .get(identity)
                    .map(|row| row["source_kind"].as_str() == Some("reconstruction"))
                    .unwrap_or(false)
            }) {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Synthetic reconstruction/mythology cannot establish documentary fact",
                    vec![cid.clone()],
                ));
            }
            if !work.reserve(dispositions.len()) {
                return work.limit(rule);
            }
            let records: Vec<&Value> = dispositions
                .iter()
                .filter(|row| str_of(row, "claim_id") == cid)
                .collect();
            if records.is_empty() {
                findings.push(finding(
                    rule,
                    Status::Blocked,
                    "Tier A1 needs an actual typed fact-check disposition, not an approval pointer",
                    vec![cid.clone()],
                ));
                continue;
            }
            if records.len() != 1 {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Claim has duplicate unordered fact-check dispositions",
                    vec![cid.clone()],
                ));
                continue;
            }
            let row = records[0];
            let mismatch = [
                "status",
                "supporting_evidence_ids",
                "contradicting_evidence_ids",
                "factcheck_approval_id",
            ]
            .iter()
            .any(|key| row[*key] != claim[*key])
                || str_of(row, "project_id") != project_id;
            if mismatch {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Actual fact-check decision does not match exact claim evidence/status",
                    vec![cid.clone()],
                ));
            }
            if claim["status"].as_str() == Some("VERIFIED")
                && (row["disposition"].as_str() != Some("CONFIRMED") || support.is_empty())
            {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Verified claim requires confirmed supporting evidence",
                    vec![cid.clone()],
                ));
            }
            let mut disposition_subject = subject.clone();
            let approval = match (context, row["factcheck_approval_id"].as_str()) {
                (Some(context), Some(id)) => context.record_ref(id),
                _ => None,
            };
            if let Some(approval) = &approval {
                if approval["approval_type"].as_str() == Some("story_contract_lock") {
                    let exact = &approval["subject"];
                    if !work.reserve(
                        actual
                            .as_ref()
                            .map_or(0, |a| array(a, "dependencies").len()),
                    ) {
                        return work.limit(rule);
                    }
                    let linked = actual
                        .as_ref()
                        .map(|a| {
                            array(a, "dependencies").iter().any(|edge| {
                                &edge["target"] == exact
                                    && matches!(
                                        edge["edge"].as_str(),
                                        Some("REFERENCES")
                                            | Some("CONTAINS")
                                            | Some("DERIVES_FROM")
                                    )
                            })
                        })
                        .unwrap_or(false);
                    let captured = context.and_then(|c| c.content_record_shared(exact));
                    if captured.as_ref().is_some_and(|body| !work.meter(body)) {
                        return work.limit(rule);
                    }
                    if !linked || captured.as_deref() != Some(row) {
                        findings.push(finding(rule, Status::Fail, "Story-contract fact decision must contain this exact typed disposition and be a referenced Bible dependency", vec![cid.clone()]));
                    } else {
                        disposition_subject = Some(exact.clone());
                    }
                }
            }
            findings.extend(signed(
                work,
                &row["reviewed_by"],
                &[str_of(row, "signer_authentication_evidence_id")],
                row["reviewed_at"].as_str().unwrap_or(""),
                disposition_subject.as_ref(),
                &["founder", "rights_authority", "production_authority"],
                context,
                rule,
            ));
            if claim["status"].as_str() == Some("VERIFIED") {
                findings.extend(gate(
                    work,
                    row["factcheck_approval_id"].as_str(),
                    &["rights_consent_clearance", "story_contract_lock"],
                    disposition_subject.as_ref(),
                    context,
                    rule,
                ));
            }
        }
        let safety = array(documentary, "participant_safety_reviews");
        for participant in array(documentary, "participants") {
            let identity = str_of(participant, "participant_id");
            let character = characters
                .get(participant["character_id"].as_str().unwrap_or(""))
                .copied();
            if character
                .map(|c| c["subject_type"].as_str() != Some("REAL_PARTICIPANT"))
                .unwrap_or(true)
            {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Participant must resolve to real participant canon",
                    vec![identity.clone()],
                ));
            }
            if !work.reserve(safety.len()) {
                return work.limit(rule);
            }
            let records: Vec<&Value> = safety
                .iter()
                .filter(|row| {
                    str_of(row, "safety_review_id") == str_of(participant, "safety_review_id")
                })
                .collect();
            if records.len() != 1 {
                let status = if records.is_empty() {
                    Status::Blocked
                } else {
                    Status::Fail
                };
                findings.push(finding(
                    rule,
                    status,
                    "Participant needs unique actual typed safety review",
                    vec![identity.clone()],
                ));
                continue;
            }
            let row = records[0];
            if str_of(row, "participant_id") != identity
                || str_of(row, "project_id") != project_id
                || row["disposition"].as_str() != Some("APPROVED")
            {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Participant safety disposition is not approved for this exact participant",
                    vec![identity.clone()],
                ));
            }
            findings.extend(signed(
                work,
                &row["signed_by"],
                &[str_of(row, "signer_authentication_evidence_id")],
                row["signed_at"].as_str().unwrap_or(""),
                subject_ref,
                &["founder", "safety_authority"],
                context,
                rule,
            ));
            findings.extend(gate(
                work,
                row["approval_ref"].as_str(),
                &["physical_safety_legal_clearance"],
                subject_ref,
                context,
                rule,
            ));
            let mut refs: Vec<String> = work.ids(&row["evidence_refs"]).into_iter().collect();
            refs.extend(work.ids(&participant["transcript_evidence_ids"]));
            for reference in refs {
                findings.extend(source_bounded(work, &reference, &mut spans, context, rule));
            }
            match context {
                None => findings.push(finding(
                    rule,
                    Status::Blocked,
                    "Participant release needs actual rights context",
                    vec![identity.clone()],
                )),
                Some(context) => {
                    let right = context
                        .record_ref(str_of(participant, "release_rights_record_id").as_str());
                    if let Some(right) = &right {
                        if right["right_kind"].as_str() != Some("participant") {
                            findings.push(finding(
                                rule,
                                Status::Fail,
                                "Participant release has wrong right kind",
                                vec![identity.clone()],
                            ));
                        }
                        if let Some(character) = character {
                            if !work
                                .ids(&character["rights_record_ids"])
                                .contains(&str_of(participant, "release_rights_record_id"))
                            {
                                findings.push(finding(
                                    rule,
                                    Status::Fail,
                                    "Release is not owned by the actual participant canon",
                                    vec![identity.clone()],
                                ));
                            }
                            let captured = if context.revision(&right["subject"]).is_some() {
                                context.content_record_shared(&right["subject"])
                            } else {
                                None
                            };
                            if captured.as_ref().is_some_and(|body| !work.meter(body)) {
                                return work.limit(rule);
                            }
                            match captured {
                                None => findings.push(finding(
                                    rule,
                                    Status::Blocked,
                                    "Actual participant canon rights subject is missing",
                                    vec![identity.clone()],
                                )),
                                Some(captured) if captured.as_ref() != character => {
                                    findings.push(finding(
                                        rule,
                                        Status::Fail,
                                        "Participant release covers different actual canon content",
                                        vec![identity.clone()],
                                    ))
                                }
                                _ => {}
                            }
                        }
                    }
                    findings.extend(as_rule(
                        rule,
                        work.rights(right, &scope_request(&project_id, Some(context)), context),
                    ));
                }
            }
        }
        for row in array(documentary, "av_rows") {
            if !work
                .ids(&row["claim_ids"])
                .iter()
                .all(|c| claims.contains_key(c))
            {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "AV row references undeclared claim",
                    vec![str_of(row, "cue_id")],
                ));
            }
            for reference in work.ids(&row["source_evidence_ids"]) {
                findings.extend(source_bounded(work, &reference, &mut spans, context, rule));
            }
            findings.push(finding(rule, Status::Blocked, "Transcript edit meaning needs typed source-segment/edit crosswalk; AV text/timecode alone cannot prove preservation", vec![str_of(row, "cue_id")]));
        }
        for disclosure in array(documentary, "synthetic_disclosures") {
            let scene = scenes
                .get(disclosure["scene_id"].as_str().unwrap_or(""))
                .copied();
            let resolved = scene
                .map(|s| {
                    work.ids(&s["shot_ids"])
                        .contains(&str_of(disclosure, "shot_id"))
                })
                .unwrap_or(false);
            if !resolved {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Synthetic disclosure scene/shot is unresolved",
                    vec![],
                ));
            }
            findings.extend(gate(
                work,
                disclosure["approval_id"].as_str(),
                &["rights_consent_clearance", "story_contract_lock"],
                subject_ref,
                context,
                rule,
            ));
        }
    } else if fmt == "stage_play" {
        let stage = &bible["stage"];
        let (positions, bad_positions) = scene_positions(bible);
        findings.extend(as_rule(rule, bad_positions));
        let cues: BTreeMap<String, &Value> = array(stage, "cues")
            .iter()
            .map(|row| (str_of(row, "cue_id"), row))
            .collect();
        let garments: BTreeMap<String, &Value> = array(bible, "wardrobe")
            .iter()
            .map(|row| (str_of(row, "wardrobe_id"), row))
            .collect();
        if cues.len() != array(stage, "cues").len() {
            findings.push(finding(
                rule,
                Status::Fail,
                "Stage cue identities must be unique",
                vec![],
            ));
        }
        let mut remaining: BTreeMap<String, BTreeSet<String>> = cues
            .iter()
            .map(|(identity, row)| (identity.clone(), work.ids(&row["depends_on"])))
            .collect();
        for cue in array(stage, "cues") {
            let sid = str_of(cue, "scene_id");
            if !scenes.contains_key(&sid) || str_of(&cue["script_span"], "scene_id") != sid {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Stage cue source scene/span is unresolved",
                    vec![str_of(cue, "cue_id")],
                ));
            }
            findings.extend(caller(
                work,
                cue["calling_authority_id"].as_str().unwrap_or(""),
                subject_ref,
                context,
            ));
            for predecessor in work.ids(&cue["depends_on"]) {
                match cues.get(&predecessor) {
                    None => findings.push(finding(
                        rule,
                        Status::Fail,
                        "Stage cue dependency is undeclared",
                        vec![predecessor.clone()],
                    )),
                    Some(prev) => {
                        let ppos = positions.get(prev["scene_id"].as_str().unwrap_or(""));
                        let cpos = positions.get(&sid);
                        if let (Some(ppos), Some(cpos)) = (ppos, cpos) {
                            if ppos > cpos {
                                findings.push(finding(
                                    rule,
                                    Status::Fail,
                                    "Stage cue predecessor occurs after dependent cue",
                                    vec![str_of(cue, "cue_id")],
                                ));
                            }
                        }
                    }
                }
            }
        }
        while !remaining.is_empty() {
            let ready: BTreeSet<String> = remaining
                .iter()
                .filter(|(_, deps)| deps.is_empty())
                .map(|(id, _)| id.clone())
                .collect();
            if ready.is_empty() {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Stage cue graph is cyclic or unresolved",
                    vec![],
                ));
                break;
            }
            remaining = remaining
                .into_iter()
                .filter(|(id, _)| !ready.contains(id))
                .map(|(id, deps)| (id, deps.difference(&ready).cloned().collect()))
                .collect();
        }
        for change in array(stage, "quick_changes") {
            let identity = str_of(change, "change_id");
            let left = cues
                .get(change["exit_cue_id"].as_str().unwrap_or(""))
                .copied();
            let right = cues
                .get(change["entry_cue_id"].as_str().unwrap_or(""))
                .copied();
            let source = garments
                .get(change["from_wardrobe_id"].as_str().unwrap_or(""))
                .copied();
            let target = garments
                .get(change["to_wardrobe_id"].as_str().unwrap_or(""))
                .copied();
            let character = str_of(change, "character_id");
            let owner_ok = characters.contains_key(&character)
                && source
                    .map(|g| str_of(g, "character_id") == character)
                    .unwrap_or(false)
                && target
                    .map(|g| str_of(g, "character_id") == character)
                    .unwrap_or(false);
            if !owner_ok {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Quick change crosses garment owner or undeclared participant",
                    vec![identity.clone()],
                ));
            }
            match (left, right) {
                (Some(left), Some(right)) => {
                    let lpos = positions.get(left["scene_id"].as_str().unwrap_or(""));
                    let rpos = positions.get(right["scene_id"].as_str().unwrap_or(""));
                    match (lpos, rpos) {
                        (Some(lpos), Some(rpos)) => {
                            let same_line_overlap = lpos == rpos
                                && exact_i64(&left["script_span"]["end_line"])
                                    .zip(exact_i64(&right["script_span"]["start_line"]))
                                    .is_none_or(|(a, b)| a >= b);
                            if lpos.0 != rpos.0 || lpos > rpos || same_line_overlap {
                                findings.push(finding(
                                    rule,
                                    Status::Fail,
                                    "Quick change exit must precede entry in actual chronology",
                                    vec![identity.clone()],
                                ));
                            }
                        }
                        _ => findings.push(finding(
                            rule,
                            Status::Blocked,
                            "Quick change actual scene chronology is unavailable",
                            vec![identity.clone()],
                        )),
                    }
                    let lscene = scenes.get(left["scene_id"].as_str().unwrap_or("")).copied();
                    let rscene = scenes
                        .get(right["scene_id"].as_str().unwrap_or(""))
                        .copied();
                    if let (Some(lscene), Some(rscene)) = (lscene, rscene) {
                        if lscene["story_day_id"] != rscene["story_day_id"] {
                            findings.push(finding(
                                rule,
                                Status::Fail,
                                "Quick change cannot span different script days",
                                vec![identity.clone()],
                            ));
                        }
                    }
                    for (garment, cue) in [(source, left), (target, right)] {
                        if let Some(garment) = garment {
                            let covered: BTreeSet<String> = array(garment, "phases")
                                .iter()
                                .flat_map(|phase| work.ids(&phase["range"]["scene_ids"]))
                                .collect();
                            if !covered.contains(cue["scene_id"].as_str().unwrap_or("")) {
                                findings.push(finding(rule, Status::Fail, "Quick change exit/entry garment phase does not cover its actual scene", vec![identity.clone()]));
                            }
                        }
                    }
                }
                _ => findings.push(finding(
                    rule,
                    Status::Fail,
                    "Quick change exit/entry cues are unresolved",
                    vec![identity.clone()],
                )),
            }
            match exact_i64(&change["rehearsed_seconds"]) {
                None => findings.push(finding(
                    rule,
                    Status::Blocked,
                    "Quick change needs actual rehearsal duration",
                    vec![identity.clone()],
                )),
                Some(rehearsed) => {
                    if exact_i64(&change["available_seconds"]).is_none_or(|n| rehearsed > n) {
                        findings.push(finding(
                            rule,
                            Status::Fail,
                            "Quick-change rehearsal exceeds available timing margin",
                            vec![identity.clone()],
                        ));
                    }
                }
            }
            for dresser in work.ids(&change["dresser_ids"]) {
                findings.extend(caller(work, &dresser, subject_ref, context));
            }
        }
        let prop_ids: BTreeSet<String> = array(bible, "props")
            .iter()
            .map(|row| str_of(row, "prop_id"))
            .collect();
        for shift in array(stage, "shift_plot") {
            if !cues.contains_key(shift["cue_id"].as_str().unwrap_or(""))
                || !work.ids(&shift["prop_ids"]).is_subset(&prop_ids)
            {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Stage shift cue/props are unresolved",
                    vec![str_of(shift, "shift_id")],
                ));
            }
            for crew in work.ids(&shift["crew_ids"]) {
                findings.extend(caller(work, &crew, subject_ref, context));
            }
            if !array(shift, "hazards").is_empty() {
                let gates: Vec<&Value> = match context {
                    Some(context) => work
                        .ids(&bible["approval_ids"])
                        .iter()
                        .filter_map(|r| context.record_ref(r))
                        .collect(),
                    None => vec![],
                };
                let safety: Vec<&Value> = gates
                    .into_iter()
                    .filter(|row| {
                        row["approval_type"].as_str() == Some("physical_safety_legal_clearance")
                    })
                    .collect();
                if safety.is_empty() {
                    findings.push(finding(
                        rule,
                        Status::Blocked,
                        "Hazardous stage shift requires exact safety clearance",
                        vec![str_of(shift, "shift_id")],
                    ));
                }
                for row in safety {
                    findings.extend(gate(
                        work,
                        row["approval_id"].as_str(),
                        &["physical_safety_legal_clearance"],
                        subject_ref,
                        context,
                        rule,
                    ));
                }
            }
        }
        for blocking in array(stage, "blocking") {
            let scene = scenes
                .get(blocking["scene_id"].as_str().unwrap_or(""))
                .copied();
            let in_scene = scene
                .map(|s| {
                    work.ids(&s["character_ids"])
                        .contains(&str_of(blocking, "character_id"))
                })
                .unwrap_or(false);
            if !scenes.contains_key(blocking["scene_id"].as_str().unwrap_or("")) || !in_scene {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Blocking participant does not resolve in scene",
                    vec![str_of(blocking, "blocking_id")],
                ));
            }
        }
        if !array(stage, "venue_rights_ids").is_empty()
            || !stage["capture_separate_manifest_id"].is_null()
        {
            findings.push(finding(rule, Status::Blocked, "Stage venue/capture scope needs a separate exact performance/capture rights crosswalk; ID existence cannot prove it", vec![]));
        }
    } else if fmt == "commercial_hybrid" {
        let commercial = &bible["commercial"];
        let brief_ok = context
            .map(|c| {
                c.revision(&commercial["brief_revision"]).is_some()
                    && c.content_bytes(&commercial["brief_revision"]).is_some()
            })
            .unwrap_or(false);
        if !brief_ok {
            findings.push(finding(
                rule,
                Status::Blocked,
                "Commercial brief exact content is unresolved",
                vec![],
            ));
        }
        for claim in array(commercial, "claims") {
            for identity in work.ids(&claim["evidence_ids"]) {
                findings.extend(source_bounded(work, &identity, &mut spans, context, rule));
            }
            findings.extend(gate(
                work,
                claim["legal_approval_id"].as_str(),
                &["rights_consent_clearance"],
                subject_ref,
                context,
                rule,
            ));
        }
        if array(commercial, "brand_approval_ids").is_empty() {
            findings.push(finding(
                rule,
                Status::Blocked,
                "Commercial variants require exact brand approval",
                vec![],
            ));
        }
        for reference in work.ids(&commercial["brand_approval_ids"]) {
            findings.extend(gate(
                work,
                Some(&reference),
                &["story_contract_lock", "rights_consent_clearance"],
                subject_ref,
                context,
                rule,
            ));
        }
        for variant in array(commercial, "variants") {
            if array(variant, "approval_ids").is_empty() {
                findings.push(finding(
                    rule,
                    Status::Blocked,
                    "Commercial variant lacks exact legal/brand approval",
                    vec![str_of(variant, "variant_id")],
                ));
            }
            for reference in work.ids(&variant["approval_ids"]) {
                findings.extend(gate(
                    work,
                    Some(&reference),
                    &[
                        "story_contract_lock",
                        "rights_consent_clearance",
                        "final_export_release",
                    ],
                    subject_ref,
                    context,
                    rule,
                ));
            }
        }
    }
    finish(rule, findings, "Applicable format discrimination, exact evidence and authenticated human dispositions verified")
}
