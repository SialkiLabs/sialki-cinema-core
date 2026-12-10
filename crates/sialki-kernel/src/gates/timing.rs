//! Clean room I-16 exact frames and Tier A5/A6/A7 fail closed records.
//!
//! Validates recorded evidence, not pixels, live meters or provider APIs.
//! Unrepresented media observation boundaries remain BLOCKED, never inferred.

use std::collections::BTreeSet;

use serde_json::Value;

use crate::canonical::canonicalize;
use crate::gates::approvals::{check_authenticated_human, check_human_approval, validate_governance_record};
use crate::gates::context::{decision_time, DecisionContext};
use crate::gates::continuity::check_anchor;
use crate::gates::identity::revision_pointer;
use crate::gates::ranges::{
    as_rule, closed_bible, finding, finish, rational_duration, resolve_bible_subject, walk_objects,
};
use crate::gates::rational::Rational;
use crate::gates::report::{Finding, Status};
use crate::gates::rights::{check_rights_clearance, RightsRequest};

pub const STORYBOARD_REQUIRED_FIELDS: &[&str] = &[
    "shot_id", "beat", "emotion", "frame", "composition", "camera", "movement_reason", "action",
    "eye_trace", "duration", "cut_type", "sound", "light_color", "production_note",
];
pub const ANIMATIC_REQUIRED_FIELDS: &[&str] = &[
    "panel_id", "timecode", "function_tag", "beat", "framing_lens", "subject_anchor", "depth_layers",
    "implied_camera", "light_palette", "emotion_via_object", "motion_as_still", "caption_label",
    "sound", "production_note",
];

fn str_of(value: &Value, key: &str) -> String {
    value[key].as_str().unwrap_or("").to_string()
}

fn array<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    value[key].as_array().map(|a| a.as_slice()).unwrap_or(&[])
}

fn int_of(value: &Value) -> i64 {
    value.as_i64().unwrap_or(0)
}

fn closed_typed(record: Option<&Value>, definition: &str) -> Vec<Finding> {
    let record = match record {
        Some(record) => record,
        None => return vec![finding("I-16", Status::Blocked, "Typed record is unavailable", vec![definition.to_string()])],
    };
    if canonicalize(record).is_err() {
        return vec![finding("I-16", Status::Fail, "Typed record cannot be evaluated against the closed I-JSON kernel", vec![definition.to_string()])];
    }
    let errors = validate_governance_record(record, "production-bible", Some(definition));
    if errors.is_empty() {
        vec![]
    } else {
        let truncated: Vec<String> = errors.iter().take(12).cloned().collect();
        vec![finding("I-16", Status::Fail, "Typed record violates its closed kernel shape", truncated)]
    }
}

fn typed_admitted(record: &Value, bible: Option<&Value>, context: Option<&DecisionContext>) -> bool {
    let context = match context {
        Some(context) if context.graph_complete() => context,
        _ => return false,
    };
    if record["project_id"] != context.data()["project_id"] {
        return false;
    }
    if context.records().iter().any(|(_, value)| value == record) {
        return true;
    }
    if let Some(bible) = bible {
        if resolve_bible_subject(bible, Some(context)).is_some() {
            for field in ["drift_audits", "audio_certifications", "generation_requests"] {
                if array(bible, field).iter().any(|row| row == record) {
                    return true;
                }
            }
        }
    }
    context.records().iter().any(|(_, item)| {
        item["media_type"].as_str() == Some("application/json")
            && item.get("artifact_id").is_some()
            && revision_pointer(item).and_then(|p| context.content_record(&p)).as_ref() == Some(record)
    })
}

fn human_for_media(human: &Value, subject: &Value, context: Option<&DecisionContext>) -> Vec<Finding> {
    let ids: Vec<String> = match context {
        Some(context) => context
            .trusted_evidence()
            .into_iter()
            .filter(|(_, proof)| proof["kind"].as_str() == Some("human_authentication"))
            .map(|(key, _)| key)
            .collect(),
        None => vec![],
    };
    check_authenticated_human(Some(human), &ids, subject, context, "I-16", None)
}

fn profile(subject: &Value, context: Option<&DecisionContext>, identity: Option<&str>) -> (Option<Value>, Vec<Finding>) {
    let context = match context {
        Some(context) if context.graph_complete() => context,
        _ => return (None, vec![finding("I-16", Status::Blocked, "Exact delivery profile needs independent current context", vec![])]),
    };
    let proofs: Vec<Value> = context
        .trusted_evidence()
        .into_iter()
        .filter(|(key, proof)| {
            (identity.is_none() || identity == Some(key.as_str()))
                && proof["kind"].as_str() == Some("delivery_profile")
                && &proof["subject"] == subject
        })
        .map(|(_, proof)| proof)
        .collect();
    if proofs.len() != 1 {
        return (None, vec![finding("I-16", Status::Blocked, "No unique independently admitted delivery profile for exact subject", vec![identity.unwrap_or("").to_string()])]);
    }
    (Some(proofs[0]["details"].clone()), vec![])
}

fn scope_request(project_id: &str, medium: &str, context: Option<&DecisionContext>) -> RightsRequest {
    let mut request = RightsRequest::new(project_id);
    request.requested_medium = medium.to_string();
    if let Some(context) = context {
        let data = context.data();
        request.requested_purpose = str_of(&data, "requested_purpose");
        request.requested_provider = str_of(&data, "requested_provider");
        request.requested_territory = data["requested_territory"].as_str().map(String::from);
    }
    request
}

pub fn check_drift_audit(manifest: Option<&Value>, bible: Option<&Value>, context: Option<&DecisionContext>) -> Vec<Finding> {
    let rule = "I-16";
    let errors = closed_typed(manifest, "drift_audit_manifest");
    if !errors.is_empty() {
        return errors;
    }
    let manifest = manifest.unwrap();
    let mut findings: Vec<Finding> = Vec::new();
    if !typed_admitted(manifest, bible, context) {
        findings.push(finding(rule, Status::Blocked, "Actual typed drift audit is not captured in independent context", vec![]));
    }
    if manifest["defect_disposition"].as_str() != Some("ACCEPT") {
        findings.push(finding(rule, Status::Fail, "Undispositioned/repaired-later defect cannot enter the cut", vec![str_of(manifest, "drift_category")]));
    }
    let sampled: Vec<i64> = array(manifest, "sampled_frames").iter().map(int_of).collect();
    let mut sorted = sampled.clone();
    sorted.sort_unstable();
    if sampled != sorted || sampled.first() != Some(&0) {
        findings.push(finding(rule, Status::Fail, "Drift sample manifest must start at zero and increase", vec![]));
    }
    let duration = bible
        .and_then(|b| array(b, "storyboards").iter().find(|row| str_of(row, "shot_id") == str_of(manifest, "shot_id")))
        .map(|row| row["duration"].clone());
    match duration {
        None => findings.push(finding(rule, Status::Blocked, "Actual requested shot duration is unresolved", vec![str_of(manifest, "shot_id")])),
        Some(duration) => {
            let count = int_of(&duration["frames"]);
            let cadence = int_of(&manifest["cadence"]);
            let mut expected: BTreeSet<i64> = BTreeSet::new();
            if cadence > 0 {
                let mut frame = 0;
                while frame < count {
                    expected.insert(frame);
                    frame += cadence;
                }
            }
            if count > 0 {
                expected.insert(count - 1);
            }
            let expected: Vec<i64> = expected.into_iter().collect();
            if sampled != expected {
                findings.push(finding(rule, Status::Fail, "Sample indices do not close requested cadence and final boundary", vec![str_of(manifest, "manifest_id")]));
            }
        }
    }
    let output = context.and_then(|c| c.resolve_revision(&manifest["generation_output_ref"]));
    let output_bytes = context.and_then(|c| c.content_bytes(&manifest["generation_output_ref"]));
    match (context, output, output_bytes) {
        (Some(context), Some(output), Some(_)) => {
            if output["kind"].as_str() != Some("generation_output") || output["project_id"] != manifest["project_id"] {
                findings.push(finding(rule, Status::Fail, "Drift audit refers to wrong output kind/project", vec![]));
            }
            findings.extend(human_for_media(&manifest["evaluator"], &manifest["generation_output_ref"], Some(context)));
            let evaluated = decision_time(manifest["evaluated_at"].as_str().unwrap_or(""));
            let decided = decision_time(context.data()["decision_at"].as_str().unwrap_or(""));
            if let (Ok(evaluated), Ok(decided)) = (evaluated, decided) {
                if evaluated > decided {
                    findings.push(finding(rule, Status::Fail, "Drift evaluation was recorded after the decision", vec![]));
                }
            }
        }
        _ => findings.push(finding(rule, Status::Blocked, "Actual returned clip revision/bytes are unresolved", vec![])),
    }
    findings.push(finding(rule, Status::Blocked, "A5_UNREPRESENTED: closed drift_audit/runtime_evidence have no measured per-frame identity/lighting/palette/motion defects or returned-clip frame probe; NONE/ACCEPT and tolerance floats are not measurement proof", vec![]));
    finish(rule, findings, "")
}

fn parse_wav(raw: &[u8]) -> Option<(u32, u32, u64, u32, usize, u32)> {
    if raw.len() < 12 || &raw[0..4] != b"RIFF" || &raw[8..12] != b"WAVE" {
        return None;
    }
    let mut pos = 12usize;
    let mut fmt: Option<(u32, u32, u32, u32)> = None;
    let mut data: Option<(usize, usize)> = None;
    while pos + 8 <= raw.len() {
        let id = [raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]];
        let size = u32::from_le_bytes([raw[pos + 4], raw[pos + 5], raw[pos + 6], raw[pos + 7]]) as usize;
        let start = pos + 8;
        let avail = raw.len().saturating_sub(start);
        if &id == b"fmt " && avail >= 16 {
            let channels = u16::from_le_bytes([raw[start + 2], raw[start + 3]]) as u32;
            let framerate = u32::from_le_bytes([raw[start + 4], raw[start + 5], raw[start + 6], raw[start + 7]]);
            let block_align = u16::from_le_bytes([raw[start + 12], raw[start + 13]]) as u32;
            let bits = u16::from_le_bytes([raw[start + 14], raw[start + 15]]) as u32;
            fmt = Some((channels, framerate, block_align, bits / 8));
        } else if &id == b"data" {
            data = Some((size, avail.min(size)));
        }
        pos = start + size + (size & 1);
    }
    let (channels, framerate, block_align, width) = fmt?;
    let (declared, available) = data?;
    if block_align == 0 {
        return None;
    }
    let frames = declared as u64 / block_align as u64;
    Some((channels, width, frames, framerate, available, block_align))
}

fn audio_shape(envelope: &Value, raw: &[u8], layout: Option<&str>) -> Vec<Finding> {
    let media_type = envelope["media_type"].as_str().unwrap_or("");
    if !media_type.starts_with("audio/") {
        return vec![finding("I-16", Status::Fail, "Certified media/voice build is not an actual audio media revision", vec![])];
    }
    if !matches!(media_type, "audio/wav" | "audio/x-wav" | "audio/wave") {
        return vec![finding("I-16", Status::Blocked, "Actual non-WAV audio channel/frame probe is unavailable; media type alone cannot certify stems", vec![])];
    }
    match parse_wav(raw) {
        None => vec![finding("I-16", Status::Fail, "Actual audio bytes are not a complete supported WAV payload", vec![])],
        Some((channels, width, frames, framerate, available, block_align)) => {
            let read_len = ((frames * block_align as u64) as usize).min(available);
            if frames == 0 || framerate == 0 || read_len as u64 != frames * channels as u64 * width as u64 {
                return vec![finding("I-16", Status::Fail, "Actual WAV is empty or its frame payload is truncated", vec![])];
            }
            if let Some(layout) = layout {
                let expected = match layout {
                    "MONO" => 1, "STEREO_2_0" => 2, "SURROUND_5_1" => 6,
                    "SURROUND_7_1" => 8, "ATMOS_BED_7_1_2" => 10, _ => 0,
                };
                if channels != expected {
                    return vec![finding("I-16", Status::Fail, "Actual WAV channel count disagrees with certified stem layout", vec![])];
                }
                if expected > 2 {
                    return vec![finding("I-16", Status::Blocked, "Surround/Atmos channel-label ordering needs an independently measured layout map absent from the closed kernel", vec![])];
                }
            }
            vec![]
        }
    }
}

fn lufs(value: &Value) -> Option<Rational> {
    match value {
        Value::String(text) => Rational::from_decimal(text).ok(),
        Value::Number(number) => Rational::from_decimal(&number.to_string()).ok(),
        _ => None,
    }
}

pub fn check_audio_certification(certification: Option<&Value>, bible: Option<&Value>, context: Option<&DecisionContext>) -> Vec<Finding> {
    let rule = "I-16";
    let errors = closed_typed(certification, "audio_certification_record");
    if !errors.is_empty() {
        return errors;
    }
    let certification = certification.unwrap();
    let mut findings: Vec<Finding> = Vec::new();
    if certification["status"].as_str() != Some("PASSED") {
        findings.push(finding(rule, Status::Fail, "Only a passed recorded certification can certify a delivery", vec![]));
    }
    if !typed_admitted(certification, bible, context) {
        findings.push(finding(rule, Status::Blocked, "Actual typed audio meter attestation is not independently indexed", vec![]));
    }
    let context = match context {
        Some(context) if context.graph_complete() => context,
        _ => {
            findings.push(finding(rule, Status::Blocked, "Audio certification needs complete independently pinned media/voice evidence", vec![]));
            return finish(rule, findings, "");
        }
    };
    let media = context.resolve_revision(&certification["media_revision"]);
    let media_bytes = context.content_bytes(&certification["media_revision"]);
    match (media, media_bytes) {
        (Some(media), Some(media_bytes)) => findings.extend(audio_shape(&media, media_bytes, certification["stem_layout"].as_str())),
        _ => findings.push(finding(rule, Status::Blocked, "Actual certified media revision/bytes are unresolved", vec![])),
    }
    let (profile_value, profile_findings) = profile(&certification["media_revision"], Some(context), certification["delivery_profile_evidence_id"].as_str());
    findings.extend(profile_findings);
    if let Some(profile_value) = &profile_value {
        let layout_match = certification["stem_layout"] == profile_value["stem_layout"];
        let lufs_match = match (lufs(&certification["integrated_lufs"]), lufs(&profile_value["integrated_lufs"])) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        };
        let peak_ok = certification["true_peak_dbtp"].as_f64().unwrap_or(f64::NAN) <= profile_value["true_peak_dbtp"].as_f64().unwrap_or(f64::NAN);
        if !layout_match || !lufs_match || !peak_ok {
            findings.push(finding(rule, Status::Fail, "Recorded stem layout/LUFS/true peak do not meet exact independently admitted delivery profile", vec![]));
        }
    }
    let certified = decision_time(certification["certified_at"].as_str().unwrap_or(""));
    let decided = decision_time(context.data()["decision_at"].as_str().unwrap_or(""));
    if let (Ok(certified), Ok(decided)) = (certified, decided) {
        if certified > decided {
            findings.push(finding(rule, Status::Fail, "Audio certification is dated after this decision", vec![]));
        }
    }
    if !matches!(certification["certified_by"]["authority"].as_str(), Some("founder") | Some("production_authority")) {
        findings.push(finding(rule, Status::Fail, "Audio certifier lacks production authority", vec![]));
    }
    findings.extend(human_for_media(&certification["certified_by"], &certification["media_revision"], Some(context)));
    let voice_ref = &certification["voice_rights_ref"];
    let rights_envelope = context.resolve_revision(&voice_ref["record_revision"]);
    let rights_content = rights_envelope.as_ref().and_then(|_| context.content_record(&voice_ref["record_revision"]));
    let right = context.record(str_of(voice_ref, "rights_record_id").as_str());
    match (&rights_envelope, &rights_content, &right) {
        (Some(rights_envelope), Some(rights_content), Some(right)) => {
            if rights_envelope["kind"].as_str() != Some("rights_record")
                || rights_content != right
                || right["right_kind"].as_str() != Some("voice")
                || right["rights_record_id"] != voice_ref["rights_record_id"]
            {
                findings.push(finding(rule, Status::Fail, "Voice rights pointer resolves to wrong record kind/content/ID", vec![]));
            }
        }
        _ => findings.push(finding(rule, Status::Blocked, "Actual voice rights record revision/content is unresolved", vec![])),
    }
    let build = context.record(str_of(certification, "voice_build_id").as_str());
    match &build {
        Some(build) if build.get("artifact_id").is_some() => {
            let build_pointer = revision_pointer(build);
            let build_bytes = build_pointer.as_ref().and_then(|p| context.content_bytes(p));
            match build_bytes {
                Some(build_bytes) => {
                    findings.extend(audio_shape(build, build_bytes, None));
                    let covers = right.as_ref().map(|r| build_pointer.as_ref() == Some(&r["subject"])).unwrap_or(false);
                    if build["kind"].as_str() != Some("canon_asset") || !covers {
                        findings.push(finding(rule, Status::Fail, "Voice consent does not cover exact actual canon voice build", vec![]));
                    }
                }
                None => findings.push(finding(rule, Status::Blocked, "Actual voice build revision/bytes are unresolved", vec![])),
            }
        }
        _ => findings.push(finding(rule, Status::Blocked, "Actual voice build revision/bytes are unresolved", vec![])),
    }
    if context.data()["requested_medium"].as_str() != Some("audio") {
        findings.push(finding(rule, Status::Fail, "Audio voice certification must use independently pinned audio medium", vec![]));
    }
    findings.extend(as_rule(rule, check_rights_clearance(right.as_ref(), &scope_request(&str_of(certification, "project_id"), "audio", Some(context)), Some(context))));
    finish(rule, findings, "Actual recorded audio meter attestation meets exact delivery profile and independently authenticated active voice build rights")
}

pub fn check_generation_request(request: Option<&Value>, bible: Option<&Value>, context: Option<&DecisionContext>) -> Vec<Finding> {
    let rule = "I-16";
    let errors = closed_typed(request, "three_layer_generation_request");
    if !errors.is_empty() {
        return errors;
    }
    let request = request.unwrap();
    let mut findings: Vec<Finding> = Vec::new();
    if !typed_admitted(request, bible, context) {
        findings.push(finding(rule, Status::Blocked, "Actual generation request is not captured by independent context", vec![]));
    }
    let bible = match bible {
        Some(bible) => bible,
        None => {
            findings.push(finding(rule, Status::Blocked, "Generation request needs actual closed shot/canon context", vec![]));
            return finish(rule, findings, "");
        }
    };
    let errors = closed_bible(Some(bible), rule);
    if !errors.is_empty() {
        return errors;
    }
    let shots: Vec<&Value> = array(bible, "storyboards").iter().filter(|row| str_of(row, "shot_id") == str_of(request, "shot_id")).collect();
    if shots.len() != 1 {
        findings.push(finding(rule, Status::Fail, "Generation shot ID must resolve uniquely in actual storyboard", vec![str_of(request, "shot_id")]));
    } else {
        let frames = int_of(&shots[0]["duration"]["frames"]);
        let hold = int_of(&request["end_state"]["hold_frames"]);
        let blend = int_of(&request["seam_plan"]["blend_frames"]);
        if hold > frames || blend + hold > frames {
            findings.push(finding(rule, Status::Fail, "End hold/seam exceeds exact requested frame boundaries", vec![]));
        }
        if request["action_physics"]["camera_motion"] != shots[0]["camera"]["movement"] {
            findings.push(finding(rule, Status::Fail, "Request camera motion disagrees with single actual storyboard camera move", vec![]));
        }
    }
    let seam = &request["seam_plan"];
    let hard_cut = seam["seam_strategy"].as_str() == Some("HARD_CUT");
    let blend_zero = int_of(&seam["blend_frames"]) == 0;
    if (hard_cut && !blend_zero) || (!hard_cut && blend_zero) {
        findings.push(finding(rule, Status::Fail, "Seam strategy and blend-frame boundaries disagree", vec![]));
    }
    let anchors: std::collections::BTreeMap<String, &Value> = walk_objects(bible)
        .into_iter()
        .filter(|(_, node)| node.get("anchor_id").is_some() && node.get("revision").is_some())
        .map(|(_, node)| (str_of(node, "anchor_id"), node))
        .collect();
    let mut anchor_ids: Vec<String> = array(&request["start_state"], "anchor_ids").iter().map(|v| v.as_str().unwrap_or("").to_string()).collect();
    anchor_ids.extend(array(&request["end_state"], "anchor_ids").iter().map(|v| v.as_str().unwrap_or("").to_string()));
    for identity in anchor_ids {
        match anchors.get(&identity) {
            None => findings.push(finding(rule, Status::Fail, "Start/end anchor is undeclared", vec![identity.clone()])),
            Some(anchor) => findings.extend(check_anchor(anchor, bible, context, rule)),
        }
    }
    let owners: Vec<&Value> = array(bible, "scenes").iter().filter(|scene| array(scene, "shot_ids").iter().any(|s| s.as_str() == Some(str_of(request, "shot_id").as_str()))).collect();
    let lights: Vec<&Value> = array(bible, "locations")
        .iter()
        .flat_map(|location| array(&location["ai"], "lighting_states"))
        .filter(|row| str_of(row, "state_id") == str_of(&request["start_state"], "lighting_state_id"))
        .collect();
    let lighting_ok = owners.len() == 1
        && lights.len() == 1
        && lights[0]["scene_ids"].as_array().map(|a| {
            a.iter().any(|s| s.as_str() == Some(str_of(owners[0], "scene_id").as_str()))
        }).unwrap_or(false);
    if !lighting_ok {
        findings.push(finding(rule, Status::Fail, "Request lighting state does not resolve for its exact shot/scene", vec![]));
    }
    let context = match context {
        Some(context) if context.graph_complete() => context,
        _ => {
            findings.push(finding(rule, Status::Blocked, "Actual generation release/output context is missing", vec![]));
            return finish(rule, findings, "");
        }
    };
    let gate = context.record(str_of(request, "generation_release_approval_id").as_str());
    let actual_request: Vec<Value> = context
        .records()
        .into_iter()
        .map(|(_, row)| row)
        .filter(|row| {
            row["kind"].as_str() == Some("generation_manifest")
                && revision_pointer(row).and_then(|p| context.content_record(&p)).as_ref() == Some(request)
        })
        .collect();
    match (&gate, actual_request.first()) {
        (Some(gate), Some(actual)) => {
            if gate["approval_type"].as_str() != Some("generation_release") {
                findings.push(finding(rule, Status::Fail, "Generation request has wrong approval kind", vec![]));
            } else {
                let subject = revision_pointer(actual);
                findings.extend(as_rule(rule, check_human_approval(Some(gate), subject.as_ref(), None, Some(context), Some("generate"))));
            }
        }
        _ => findings.push(finding(rule, Status::Blocked, "Exact generation_release and actual generation_manifest content are unresolved", vec![])),
    }
    let provenance = &request["clip_provenance"];
    if provenance.is_null() {
        findings.push(finding(rule, Status::Blocked, "Returned clip provenance is missing; planning is not output certification", vec![]));
    } else {
        let generated = decision_time(provenance["generated_at"].as_str().unwrap_or(""));
        let decided = decision_time(context.data()["decision_at"].as_str().unwrap_or(""));
        if let (Ok(generated), Ok(decided)) = (generated, decided) {
            if generated > decided {
                findings.push(finding(rule, Status::Fail, "Clip generation timestamp is after current decision", vec![]));
            }
        }
        let outputs: Vec<Value> = context
            .records()
            .into_iter()
            .map(|(_, row)| row)
            .filter(|row| row["kind"].as_str() == Some("generation_output") && row["content_sha256"] == provenance["output_sha256"])
            .collect();
        let output_bytes = outputs.first().and_then(revision_pointer).and_then(|p| context.content_bytes(&p));
        match (outputs.first(), output_bytes) {
            (Some(output), Some(_)) => {
                if output["project_id"] != request["project_id"] || output["format"] != bible["format"] {
                    findings.push(finding(rule, Status::Fail, "Returned clip crosses request project/format", vec![]));
                }
            }
            _ => findings.push(finding(rule, Status::Blocked, "Actual returned clip bytes/hash have no unique exact revision", vec![])),
        }
        findings.push(finding(rule, Status::Blocked, "A7_UNREPRESENTED: kernel has no independently measured returned-clip duration/frame/seam boundaries or typed provider/model/run/seed observation linked to request; hashes and candidate provenance alone cannot certify lineage", vec![]));
    }
    finish(rule, findings, "")
}

pub fn check_timing_and_closure(bible: Option<&Value>, context: Option<&DecisionContext>) -> Vec<Finding> {
    let rule = "I-16";
    let errors = closed_bible(bible, rule);
    if !errors.is_empty() {
        return errors;
    }
    let bible = bible.unwrap();
    let mut findings: Vec<Finding> = Vec::new();
    let boards = array(bible, "storyboards");
    let panels = array(bible, "animatic_keyframes");
    let mut shot_list: Vec<String> = Vec::new();
    for scene in array(bible, "scenes") {
        for shot in array(scene, "shot_ids") {
            shot_list.push(shot.as_str().unwrap_or("").to_string());
        }
    }
    let shots: BTreeSet<String> = shot_list.iter().cloned().collect();
    if shots.len() != shot_list.len() {
        findings.push(finding(rule, Status::Fail, "Shot ID has multiple scene owners", vec![]));
    }
    let board_ids: BTreeSet<String> = boards.iter().map(|row| str_of(row, "shot_id")).collect();
    let panel_ids: BTreeSet<String> = panels.iter().map(|row| str_of(row, "panel_id")).collect();
    if board_ids.len() != boards.len() || panel_ids.len() != panels.len() {
        findings.push(finding(rule, Status::Fail, "Storyboard/animatic identities must be unique", vec![]));
    }
    let v11 = bible["schema_version"].as_str() == Some("1.1.0");
    if v11 {
        let sequence: Vec<i64> = boards.iter().map(|row| int_of(&row["sequence_index"])).collect();
        let expected: Vec<i64> = (0..boards.len() as i64).collect();
        if sequence != expected {
            findings.push(finding(rule, Status::Fail, "v1.1 storyboard sequence must be a contiguous ordered zero-based register", vec![]));
        }
    }
    let mut expected_board: BTreeSet<String> = STORYBOARD_REQUIRED_FIELDS.iter().map(|s| s.to_string()).collect();
    if v11 {
        expected_board.insert("sequence_index".to_string());
    }
    let mut expected_panel: BTreeSet<String> = ANIMATIC_REQUIRED_FIELDS.iter().map(|s| s.to_string()).collect();
    if v11 {
        expected_panel.insert("secondary_subject_anchors".to_string());
    }
    let mut board_seconds = Rational::zero();
    let mut panel_seconds = Rational::zero();
    let mut previous_end: Option<i64> = None;
    let mut previous_rate: Option<Rational> = None;
    for board in boards {
        let keys: BTreeSet<String> = board.as_object().map(|o| o.keys().cloned().collect()).unwrap_or_default();
        if keys != expected_board || !shots.contains(&str_of(board, "shot_id")) {
            findings.push(finding(rule, Status::Fail, "Storyboard exact field closure or actual scene-shot binding is invalid", vec![str_of(board, "shot_id")]));
        }
        if let Ok(duration) = rational_duration(&board["duration"]) {
            board_seconds = board_seconds.checked_add(duration).unwrap_or(board_seconds);
        }
    }
    for panel in panels {
        let keys: BTreeSet<String> = panel.as_object().map(|o| o.keys().cloned().collect()).unwrap_or_default();
        if keys != expected_panel {
            findings.push(finding(rule, Status::Fail, "Animatic exact field closure is invalid", vec![str_of(panel, "panel_id")]));
        }
        let tc = &panel["timecode"];
        let rate = Rational::new(
            int_of(&tc["duration"]["frame_rate"]["numerator"]) as i128,
            int_of(&tc["duration"]["frame_rate"]["denominator"]) as i128,
        ).ok();
        let start = int_of(&tc["start_frame"]);
        let frames = int_of(&tc["duration"]["frames"]);
        if let (Some(previous_end), Some(previous_rate), Some(rate)) = (previous_end, previous_rate.as_ref(), rate.as_ref()) {
            if start != previous_end || rate != previous_rate {
                findings.push(finding(rule, Status::Fail, "Animatic adjacent frame intervals have a gap/overlap or incompatible rate", vec![str_of(panel, "panel_id")]));
            }
        }
        if tc["drop_frame"].as_bool() == Some(true) {
            let supported = rate.as_ref().map(|r| {
                *r == Rational::new(30000, 1001).unwrap() || *r == Rational::new(60000, 1001).unwrap()
            }).unwrap_or(false);
            if !supported {
                findings.push(finding(rule, Status::Fail, "Unsupported drop-frame rate", vec![str_of(panel, "panel_id")]));
            }
        }
        previous_end = Some(start + frames);
        previous_rate = rate;
        if let Ok(duration) = rational_duration(&tc["duration"]) {
            panel_seconds = panel_seconds.checked_add(duration).unwrap_or(panel_seconds);
        }
        let primary = &panel["subject_anchor"];
        let secondary = array(panel, "secondary_subject_anchors");
        let secondary_ids: Vec<String> = secondary.iter().map(|row| str_of(row, "anchor_id")).collect();
        let secondary_set: BTreeSet<String> = secondary_ids.iter().cloned().collect();
        if secondary_ids.contains(&str_of(primary, "anchor_id")) || secondary_set.len() != secondary.len() {
            findings.push(finding(rule, Status::Fail, "Secondary subjects repeat a primary or another anchor ID", vec![str_of(panel, "panel_id")]));
        }
        findings.extend(check_anchor(primary, bible, context, rule));
        for anchor in secondary {
            findings.extend(check_anchor(anchor, bible, context, rule));
        }
    }
    if !boards.is_empty() && !panels.is_empty() && board_seconds != panel_seconds {
        findings.push(finding(rule, Status::Fail, "Storyboard and animatic exact rational totals do not close", vec![]));
    }
    if !boards.is_empty() || !panels.is_empty() {
        let actual = resolve_bible_subject(bible, context);
        match actual {
            None => findings.push(finding(rule, Status::Blocked, "Timing delivery profile requires unique actual captured Bible", vec![])),
            Some(actual) => {
                let subject = revision_pointer(&actual);
                if let Some(subject) = subject {
                    let (profile_value, bad_profile) = profile(&subject, context, None);
                    findings.extend(bad_profile);
                    if let Some(profile_value) = profile_value {
                        if let Ok(delivery_rate) = Rational::new(
                            int_of(&profile_value["frame_rate"]["numerator"]) as i128,
                            int_of(&profile_value["frame_rate"]["denominator"]) as i128,
                        ) {
                            for row in boards {
                                if let Ok(duration) = rational_duration(&row["duration"]) {
                                    if let Ok(product) = duration.checked_mul(delivery_rate) {
                                        if product != Rational::from_int(int_of(&row["duration"]["frames"]) as i128) {
                                            findings.push(finding(rule, Status::Fail, "Storyboard frame rate disagrees with exact delivery profile", vec![str_of(row, "shot_id")]));
                                        }
                                    }
                                }
                            }
                            for row in panels {
                                if let Ok(duration) = rational_duration(&row["timecode"]["duration"]) {
                                    if let Ok(product) = duration.checked_mul(delivery_rate) {
                                        if product != Rational::from_int(int_of(&row["timecode"]["duration"]["frames"]) as i128) {
                                            findings.push(finding(rule, Status::Fail, "Animatic frame rate disagrees with exact delivery profile", vec![str_of(row, "panel_id")]));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    for record in array(bible, "drift_audits") {
        findings.extend(check_drift_audit(Some(record), Some(bible), context));
    }
    for record in array(bible, "audio_certifications") {
        findings.extend(check_audio_certification(Some(record), Some(bible), context));
    }
    for record in array(bible, "generation_requests") {
        findings.extend(check_generation_request(Some(record), Some(bible), context));
    }
    finish(rule, findings, "Applicable exact frame/field/anchor closure and independently admitted delivery profile verified")
}