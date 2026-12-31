//! Clean room I-16 exact frames and Tier A5/A6/A7 fail closed records.
//!
//! Validates recorded evidence, not pixels, live meters or provider APIs.
//! Unrepresented media observation boundaries remain BLOCKED, never inferred.

use super::evaluation::Evaluation;
use super::schemas::KernelSchemas;
use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::canonical::canonicalize;
use crate::gates::approvals::check_human_authentication_borrowed;
use crate::gates::context::{decision_time, exact_i64, DecisionContext};
use crate::gates::continuity::check_anchor_bounded;
use crate::gates::identity::revision_pointer;
use crate::gates::ranges::{
    as_rule, closed_bible, finding, finish, rational_duration, resolve_bible_bounded, walk_objects,
};
use crate::gates::rational::Rational;
use crate::gates::report::{Finding, Status};
use crate::gates::rights::RightsRequest;

pub const STORYBOARD_REQUIRED_FIELDS: &[&str] = &[
    "shot_id",
    "beat",
    "emotion",
    "frame",
    "composition",
    "camera",
    "movement_reason",
    "action",
    "eye_trace",
    "duration",
    "cut_type",
    "sound",
    "light_color",
    "production_note",
];
pub const ANIMATIC_REQUIRED_FIELDS: &[&str] = &[
    "panel_id",
    "timecode",
    "function_tag",
    "beat",
    "framing_lens",
    "subject_anchor",
    "depth_layers",
    "implied_camera",
    "light_palette",
    "emotion_via_object",
    "motion_as_still",
    "caption_label",
    "sound",
    "production_note",
];

fn str_of(value: &Value, key: &str) -> String {
    value[key].as_str().unwrap_or("").to_string()
}

fn array<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    value[key].as_array().map(|a| a.as_slice()).unwrap_or(&[])
}

fn invalid_integer() -> Vec<Finding> {
    vec![finding(
        "I-16",
        Status::Fail,
        "Expected an exact safe timing integer",
        vec![],
    )]
}

fn closed_typed(record: Option<&Value>, definition: &str) -> Vec<Finding> {
    let record = match record {
        Some(record) => record,
        None => {
            return vec![finding(
                "I-16",
                Status::Blocked,
                "Typed record is unavailable",
                vec![definition.to_string()],
            )]
        }
    };
    if canonicalize(record).is_err() {
        return vec![finding(
            "I-16",
            Status::Fail,
            "Typed record cannot be evaluated against the closed I-JSON kernel",
            vec![definition.to_string()],
        )];
    }
    let errors =
        KernelSchemas::shared().validate_bounded(record, "production-bible", Some(definition), 12);
    if errors.is_empty() {
        vec![]
    } else {
        vec![finding(
            "I-16",
            Status::Fail,
            "Typed record violates its closed kernel shape",
            errors,
        )]
    }
}

fn typed_admitted(
    state: &mut Evaluation,
    record: &Value,
    bible: Option<&Value>,
    context: Option<&DecisionContext>,
) -> bool {
    let context = match context {
        Some(context) if context.graph_complete() => context,
        _ => return false,
    };
    if record["project_id"] != context.data_ref()["project_id"] {
        return false;
    }
    if !state.reserve(context.indexed_records_slice().len()) {
        return false;
    }
    if context
        .indexed_records_slice()
        .iter()
        .any(|(_, value)| value == record)
    {
        return true;
    }
    if let Some(bible) = bible {
        if resolve_bible_bounded(bible, Some(context), state).is_some() {
            for field in [
                "drift_audits",
                "audio_certifications",
                "generation_requests",
            ] {
                if array(bible, field).iter().any(|row| row == record) {
                    return true;
                }
            }
        }
    }
    for (_, item) in context.indexed_records_slice() {
        if state.charge().is_err() {
            return false;
        }
        if item["media_type"] == "application/json" && item.get("artifact_id").is_some() {
            if let Some(body) =
                revision_pointer(item).and_then(|p| context.content_record_shared(&p))
            {
                if !state.meter(&body) {
                    return false;
                }
                if body.as_ref() == record {
                    return true;
                }
            }
        }
    }
    false
}

type Unique<'a> = BTreeMap<String, Option<&'a Value>>;
fn index<'a>(map: &mut Unique<'a>, key: String, row: &'a Value) {
    map.entry(key)
        .and_modify(|hit| *hit = None)
        .or_insert(Some(row));
}

#[derive(Default)]
struct TimingIndex<'a> {
    boards: Unique<'a>,
    anchors: Unique<'a>,
    owners: Unique<'a>,
    lights: Unique<'a>,
    lit: BTreeSet<(String, String)>,
    requests: Unique<'a>,
    outputs: Unique<'a>,
    profiles: Unique<'a>,
    humans: BTreeMap<String, Vec<&'a str>>,
    embedded: bool,
    checked: bool,
}
impl<'a> TimingIndex<'a> {
    fn admitted(
        &self,
        state: &mut Evaluation,
        record: &Value,
        bible: Option<&Value>,
        context: Option<&DecisionContext>,
    ) -> bool {
        if self.checked {
            return self.embedded
                && context.is_some_and(|c| c.data_ref()["project_id"] == record["project_id"]);
        }
        typed_admitted(state, record, bible, context)
    }
    fn build(
        bible: Option<&'a Value>,
        context: Option<&'a DecisionContext>,
        state: &mut Evaluation,
        generation: bool,
        media: bool,
    ) -> Option<Self> {
        let mut ix = Self::default();
        if let Some(bible) = bible {
            for row in array(bible, "storyboards") {
                index(&mut ix.boards, str_of(row, "shot_id"), row);
            }
            if generation {
                for (_, node) in walk_objects(bible) {
                    if node.get("anchor_id").is_some() && node.get("revision").is_some() {
                        let key = str_of(node, "anchor_id");
                        if !ix.anchors.get(&key).is_some_and(|x| *x == Some(node)) {
                            index(&mut ix.anchors, key, node);
                        }
                    }
                }
                for scene in array(bible, "scenes") {
                    for shot in array(scene, "shot_ids") {
                        state.charge().ok()?;
                        index(&mut ix.owners, shot.as_str()?.into(), scene);
                    }
                }
                for loc in array(bible, "locations") {
                    for row in array(&loc["ai"], "lighting_states") {
                        let id = str_of(row, "state_id");
                        index(&mut ix.lights, id.clone(), row);
                        for scene in array(row, "scene_ids") {
                            state.charge().ok()?;
                            ix.lit.insert((id.clone(), scene.as_str()?.into()));
                        }
                    }
                }
            }
        }
        if let Some(c) = context.filter(|c| c.graph_complete()) {
            if generation {
                for (_, env) in c.indexed_records_slice() {
                    state.charge().ok()?;
                    match env["kind"].as_str() {
                        Some("generation_manifest") => {
                            if let Some(body) =
                                revision_pointer(env).and_then(|p| c.content_record_shared(&p))
                            {
                                if !state.meter(&body) {
                                    return None;
                                }
                                if let Ok(key) = canonicalize(&body) {
                                    index(&mut ix.requests, key, env);
                                }
                            }
                        }
                        Some("generation_output") => {
                            index(&mut ix.outputs, str_of(env, "content_sha256"), env)
                        }
                        _ => {}
                    }
                }
            }
            for (key, entry) in c.trusted_evidence_slice() {
                state.charge().ok()?;
                let proof = entry.record_ref();
                match proof["kind"].as_str() {
                    Some("delivery_profile") => index(
                        &mut ix.profiles,
                        canonicalize(&proof["subject"]).ok()?,
                        proof,
                    ),
                    Some("human_authentication") if media => ix
                        .humans
                        .entry(canonicalize(&proof["subject"]).ok()?)
                        .or_default()
                        .push(key),
                    _ => {}
                }
            }
        }
        Some(ix)
    }
    fn human(
        &self,
        human: &Value,
        subject: &Value,
        c: &DecisionContext,
        state: &mut Evaluation,
    ) -> Vec<Finding> {
        let ids = self
            .humans
            .get(&canonicalize(subject).unwrap_or_default())
            .into_iter()
            .flatten()
            .copied();
        check_human_authentication_borrowed(human, subject, ids, Some(c), "I-16", || {
            state.charge().map_err(|_| ())
        })
        .unwrap_or_else(|_| limit())
    }
    fn profile<'b>(
        &'b self,
        subject: &Value,
        context: Option<&'b DecisionContext>,
        identity: Option<&str>,
    ) -> (Option<&'b Value>, Vec<Finding>) {
        let proof = match identity {
            Some(id) => context
                .filter(|c| c.graph_complete())
                .and_then(|c| c.trusted_evidence_ref(id))
                .map(|e| e.record_ref()),
            None => self
                .profiles
                .get(&canonicalize(subject).unwrap_or_default())
                .copied()
                .flatten(),
        };
        if let Some(p) =
            proof.filter(|p| p["kind"] == "delivery_profile" && p["subject"] == *subject)
        {
            return (Some(&p["details"]), vec![]);
        }
        (
            None,
            vec![finding(
                "I-16",
                Status::Blocked,
                "No unique independently admitted delivery profile for exact subject",
                vec![],
            )],
        )
    }
}
fn limit() -> Vec<Finding> {
    vec![finding(
        "I-16",
        Status::Blocked,
        "Timing work limit reached",
        vec![],
    )]
}

fn cadence_matches(samples: &[Value], count: i64, cadence: i64) -> bool {
    if count <= 0 || cadence <= 0 {
        return false;
    }
    let last = count - 1;
    let regular = last / cadence + 1;
    let size = regular + i64::from(last % cadence != 0);
    samples.len() as i64 == size
        && samples.iter().enumerate().all(|(i, s)| {
            let i = i as i64;
            exact_i64(s) == Some(if i == regular { last } else { i * cadence })
        })
}
fn scope_request(
    project_id: &str,
    medium: &str,
    context: Option<&DecisionContext>,
) -> RightsRequest {
    let mut request = RightsRequest::new(project_id);
    request.requested_medium = medium.to_string();
    if let Some(context) = context {
        let data = context.data_ref();
        request.requested_purpose = str_of(data, "requested_purpose");
        request.requested_provider = str_of(data, "requested_provider");
        request.requested_territory = data["requested_territory"].as_str().map(String::from);
    }
    request
}

pub fn check_drift_audit(
    manifest: Option<&Value>,
    bible: Option<&Value>,
    context: Option<&DecisionContext>,
) -> Vec<Finding> {
    let mut state = Evaluation::new();
    if manifest.is_some_and(|v| !state.meter(v)) || bible.is_some_and(|v| !state.meter(v)) {
        return limit();
    }
    let Some(ix) = TimingIndex::build(bible, context, &mut state, false, true) else {
        return limit();
    };
    let checks = drift_audit(manifest, bible, context, &ix, &mut state);
    if state.budget_exceeded {
        limit()
    } else {
        checks
    }
}
fn drift_audit(
    manifest: Option<&Value>,
    bible: Option<&Value>,
    context: Option<&DecisionContext>,
    ix: &TimingIndex<'_>,
    state: &mut Evaluation,
) -> Vec<Finding> {
    let rule = "I-16";
    let errors = closed_typed(manifest, "drift_audit_manifest");
    if !errors.is_empty() {
        return errors;
    }
    let manifest = manifest.unwrap();
    let mut findings: Vec<Finding> = Vec::new();
    if !ix.admitted(state, manifest, bible, context) {
        findings.push(finding(
            rule,
            Status::Blocked,
            "Actual typed drift audit is not captured in independent context",
            vec![],
        ));
    }
    if manifest["defect_disposition"].as_str() != Some("ACCEPT") {
        findings.push(finding(
            rule,
            Status::Fail,
            "An unresolved defect cannot enter the cut",
            vec![str_of(manifest, "drift_category")],
        ));
    }
    match ix
        .boards
        .get(&str_of(manifest, "shot_id"))
        .copied()
        .flatten()
    {
        None => findings.push(finding(
            rule,
            Status::Blocked,
            "Actual requested shot duration is unresolved",
            vec![],
        )),
        Some(row) => {
            let (Some(frames), Some(cadence)) = (
                exact_i64(&row["duration"]["frames"]),
                exact_i64(&manifest["cadence"]),
            ) else {
                return invalid_integer();
            };
            if !cadence_matches(array(manifest, "sampled_frames"), frames, cadence) {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Sample indices do not close requested cadence and final boundary",
                    vec![str_of(manifest, "manifest_id")],
                ));
            }
        }
    }
    let output = context.and_then(|c| c.revision(&manifest["generation_output_ref"]));
    let output_bytes = context.and_then(|c| c.content_bytes(&manifest["generation_output_ref"]));
    match (context, output, output_bytes) {
        (Some(context), Some(output), Some(_)) => {
            if !state.current(context, &manifest["generation_output_ref"]) {
                findings.push(finding(rule, Status::Blocked, "Drift output is not current", vec![]));
            }
            if output["kind"].as_str() != Some("generation_output")
                || output["project_id"] != manifest["project_id"]
            {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Drift audit refers to wrong output kind/project",
                    vec![],
                ));
            }
            findings.extend(ix.human(
                &manifest["evaluator"],
                &manifest["generation_output_ref"],
                context,
                state,
            ));
            let evaluated = decision_time(manifest["evaluated_at"].as_str().unwrap_or(""));
            let decided = decision_time(context.data_ref()["decision_at"].as_str().unwrap_or(""));
            if let (Ok(evaluated), Ok(decided)) = (evaluated, decided) {
                if evaluated > decided {
                    findings.push(finding(
                        rule,
                        Status::Fail,
                        "Drift evaluation was recorded after the decision",
                        vec![],
                    ));
                }
            } else {
                findings.push(finding(rule, Status::Fail, "Invalid UTC instant", vec![]));
            }
        }
        _ => findings.push(finding(
            rule,
            Status::Blocked,
            "Actual returned clip revision/bytes are unresolved",
            vec![],
        )),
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
        let size =
            u32::from_le_bytes([raw[pos + 4], raw[pos + 5], raw[pos + 6], raw[pos + 7]]) as usize;
        let start = pos + 8;
        let avail = raw.len().saturating_sub(start);
        if &id == b"fmt " && avail >= 16 {
            let channels = u16::from_le_bytes([raw[start + 2], raw[start + 3]]) as u32;
            let framerate = u32::from_le_bytes([
                raw[start + 4],
                raw[start + 5],
                raw[start + 6],
                raw[start + 7],
            ]);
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
        return vec![finding(
            "I-16",
            Status::Fail,
            "Certified media/voice build is not an actual audio media revision",
            vec![],
        )];
    }
    if !matches!(media_type, "audio/wav" | "audio/x-wav" | "audio/wave") {
        return vec![finding("I-16", Status::Blocked, "Actual non-WAV audio channel/frame probe is unavailable; media type alone cannot certify stems", vec![])];
    }
    match parse_wav(raw) {
        None => vec![finding(
            "I-16",
            Status::Fail,
            "Actual audio bytes are not a complete supported WAV payload",
            vec![],
        )],
        Some((channels, width, frames, framerate, available, block_align)) => {
            let read_len = ((frames * block_align as u64) as usize).min(available);
            if frames == 0
                || framerate == 0
                || read_len as u64 != frames * channels as u64 * width as u64
            {
                return vec![finding(
                    "I-16",
                    Status::Fail,
                    "Actual WAV is empty or its frame payload is truncated",
                    vec![],
                )];
            }
            if let Some(layout) = layout {
                let expected = match layout {
                    "MONO" => 1,
                    "STEREO_2_0" => 2,
                    "SURROUND_5_1" => 6,
                    "SURROUND_7_1" => 8,
                    "ATMOS_BED_7_1_2" => 10,
                    _ => 0,
                };
                if channels != expected {
                    return vec![finding(
                        "I-16",
                        Status::Fail,
                        "Actual WAV channel count disagrees with certified stem layout",
                        vec![],
                    )];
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

pub fn check_audio_certification(
    certification: Option<&Value>,
    bible: Option<&Value>,
    context: Option<&DecisionContext>,
) -> Vec<Finding> {
    let mut state = Evaluation::new();
    if certification.is_some_and(|v| !state.meter(v)) || bible.is_some_and(|v| !state.meter(v)) {
        return limit();
    }
    let Some(ix) = TimingIndex::build(bible, context, &mut state, false, true) else {
        return limit();
    };
    let checks = audio_certification(certification, bible, context, &ix, &mut state);
    if state.budget_exceeded {
        limit()
    } else {
        checks
    }
}
fn audio_certification(
    certification: Option<&Value>,
    bible: Option<&Value>,
    context: Option<&DecisionContext>,
    ix: &TimingIndex<'_>,
    state: &mut Evaluation,
) -> Vec<Finding> {
    let rule = "I-16";
    let errors = closed_typed(certification, "audio_certification_record");
    if !errors.is_empty() {
        return errors;
    }
    let certification = certification.unwrap();
    let mut findings: Vec<Finding> = Vec::new();
    if certification["status"].as_str() != Some("PASSED") {
        findings.push(finding(
            rule,
            Status::Fail,
            "Only a passed recorded certification can certify a delivery",
            vec![],
        ));
    }
    if !ix.admitted(state, certification, bible, context) {
        findings.push(finding(
            rule,
            Status::Blocked,
            "Actual typed audio meter attestation is not independently indexed",
            vec![],
        ));
    }
    let context = match context {
        Some(context) if context.graph_complete() => context,
        _ => {
            findings.push(finding(
                rule,
                Status::Blocked,
                "Audio certification needs complete independently pinned media/voice evidence",
                vec![],
            ));
            return finish(rule, findings, "");
        }
    };
    let media = context.revision(&certification["media_revision"]);
    let media_bytes = context.content_bytes(&certification["media_revision"]);
    match (media, media_bytes) {
        (Some(media), Some(media_bytes)) => findings.extend(audio_shape(
            media,
            media_bytes,
            certification["stem_layout"].as_str(),
        )),
        _ => findings.push(finding(
            rule,
            Status::Blocked,
            "Actual certified media revision/bytes are unresolved",
            vec![],
        )),
    }
    let (profile_value, profile_findings) = ix.profile(
        &certification["media_revision"],
        Some(context),
        certification["delivery_profile_evidence_id"].as_str(),
    );
    findings.extend(profile_findings);
    if let Some(profile_value) = &profile_value {
        let layout_match = certification["stem_layout"] == profile_value["stem_layout"];
        let lufs_match = match (
            lufs(&certification["integrated_lufs"]),
            lufs(&profile_value["integrated_lufs"]),
        ) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        };
        let peak_ok = certification["true_peak_dbtp"].as_f64().unwrap_or(f64::NAN)
            <= profile_value["true_peak_dbtp"].as_f64().unwrap_or(f64::NAN);
        if !layout_match || !lufs_match || !peak_ok {
            findings.push(finding(rule, Status::Fail, "Recorded stem layout/LUFS/true peak do not meet exact independently admitted delivery profile", vec![]));
        }
    }
    let certified = decision_time(certification["certified_at"].as_str().unwrap_or(""));
    let decided = decision_time(context.data_ref()["decision_at"].as_str().unwrap_or(""));
    if let (Ok(certified), Ok(decided)) = (certified, decided) {
        if certified > decided {
            findings.push(finding(
                rule,
                Status::Fail,
                "Audio certification is dated after this decision",
                vec![],
            ));
        }
    } else {
        findings.push(finding(rule, Status::Fail, "Invalid UTC instant", vec![]));
    }
    if !matches!(
        certification["certified_by"]["authority"].as_str(),
        Some("founder") | Some("production_authority")
    ) {
        findings.push(finding(
            rule,
            Status::Fail,
            "Audio certifier lacks production authority",
            vec![],
        ));
    }
    findings.extend(ix.human(
        &certification["certified_by"],
        &certification["media_revision"],
        context,
        state,
    ));
    let voice_ref = &certification["voice_rights_ref"];
    let rights_envelope = context.revision(&voice_ref["record_revision"]);
    let rights_content = rights_envelope
        .as_ref()
        .and_then(|_| context.content_record_shared(&voice_ref["record_revision"]));
    let right = context.record_ref(str_of(voice_ref, "rights_record_id").as_str());
    match (&rights_envelope, &rights_content, &right) {
        (Some(rights_envelope), Some(rights_content), Some(right)) => {
            if !state.current(context, &voice_ref["record_revision"]) {
                findings.push(finding(rule, Status::Blocked, "Voice rights revision is not current", vec![]));
            }
            if rights_envelope["kind"].as_str() != Some("rights_record")
                || rights_content.as_ref() != *right
                || right["right_kind"].as_str() != Some("voice")
                || right["rights_record_id"] != voice_ref["rights_record_id"]
            {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Voice rights pointer resolves to wrong record kind/content/ID",
                    vec![],
                ));
            }
        }
        _ => findings.push(finding(
            rule,
            Status::Blocked,
            "Actual voice rights record revision/content is unresolved",
            vec![],
        )),
    }
    if right.is_none_or(|r| r["subject"] != certification["media_revision"])
        && !state.current(context, &certification["media_revision"]) {
        findings.push(finding(rule, Status::Blocked, "Certified media revision is not current", vec![]));
    }
    let build = context.record_ref(str_of(certification, "voice_build_id").as_str());
    match &build {
        Some(build) if build.get("artifact_id").is_some() => {
            let build_pointer = revision_pointer(build);
            let build_bytes = build_pointer
                .as_ref()
                .and_then(|p| context.content_bytes(p));
            match build_bytes {
                Some(build_bytes) => {
                    findings.extend(audio_shape(build, build_bytes, None));
                    let covers = right
                        .as_ref()
                        .map(|r| build_pointer.as_ref() == Some(&r["subject"]))
                        .unwrap_or(false);
                    if build["kind"].as_str() != Some("canon_asset") || !covers {
                        findings.push(finding(
                            rule,
                            Status::Fail,
                            "Voice consent does not cover exact actual canon voice build",
                            vec![],
                        ));
                    }
                }
                None => findings.push(finding(
                    rule,
                    Status::Blocked,
                    "Actual voice build revision/bytes are unresolved",
                    vec![],
                )),
            }
        }
        _ => findings.push(finding(
            rule,
            Status::Blocked,
            "Actual voice build revision/bytes are unresolved",
            vec![],
        )),
    }
    if context.data_ref()["requested_medium"].as_str() != Some("audio") {
        findings.push(finding(
            rule,
            Status::Fail,
            "Audio voice certification must use independently pinned audio medium",
            vec![],
        ));
    }
    if let Some(right) = right {
        let request = scope_request(&str_of(certification, "project_id"), "audio", Some(context));
        findings.extend(as_rule(
            rule,
            state.rights(Some(right), &request, context),
        ));
    }
    finish(rule, findings, "Actual recorded audio meter attestation meets exact delivery profile and independently authenticated active voice build rights")
}

pub fn check_generation_request(
    request: Option<&Value>,
    bible: Option<&Value>,
    context: Option<&DecisionContext>,
) -> Vec<Finding> {
    let mut state = Evaluation::new();
    if request.is_some_and(|v| !state.meter(v)) || bible.is_some_and(|v| !state.meter(v)) {
        return limit();
    }
    let Some(ix) = TimingIndex::build(bible, context, &mut state, true, true) else {
        return limit();
    };
    let checks = generation_request(request, bible, context, &ix, &mut state);
    if state.budget_exceeded {
        limit()
    } else {
        checks
    }
}
fn generation_request(
    request: Option<&Value>,
    bible: Option<&Value>,
    context: Option<&DecisionContext>,
    ix: &TimingIndex<'_>,
    state: &mut Evaluation,
) -> Vec<Finding> {
    let rule = "I-16";
    let errors = closed_typed(request, "three_layer_generation_request");
    if !errors.is_empty() {
        return errors;
    }
    let request = request.unwrap();
    let mut findings: Vec<Finding> = Vec::new();
    if !ix.admitted(state, request, bible, context) {
        findings.push(finding(
            rule,
            Status::Blocked,
            "Actual generation request is not captured by independent context",
            vec![],
        ));
    }
    let bible = match bible {
        Some(bible) => bible,
        None => {
            findings.push(finding(
                rule,
                Status::Blocked,
                "Generation request needs actual closed shot/canon context",
                vec![],
            ));
            return finish(rule, findings, "");
        }
    };
    if !ix.checked {
        let errors = closed_bible(Some(bible), rule);
        if !errors.is_empty() {
            return errors;
        }
    }
    if let Some(shot) = ix
        .boards
        .get(&str_of(request, "shot_id"))
        .copied()
        .flatten()
    {
        let (Some(frames), Some(hold), Some(blend)) = (
            exact_i64(&shot["duration"]["frames"]),
            exact_i64(&request["end_state"]["hold_frames"]),
            exact_i64(&request["seam_plan"]["blend_frames"]),
        ) else {
            return invalid_integer();
        };
        if hold > frames || blend.checked_add(hold).is_none_or(|n| n > frames) {
            findings.push(finding(
                rule,
                Status::Fail,
                "End hold/seam exceeds exact requested frame boundaries",
                vec![],
            ));
        }
        if request["action_physics"]["camera_motion"] != shot["camera"]["movement"] {
            findings.push(finding(
                rule,
                Status::Fail,
                "Request camera motion disagrees with single actual storyboard camera move",
                vec![],
            ));
        }
    } else {
        findings.push(finding(
            rule,
            Status::Blocked,
            "Generation shot ID must resolve uniquely in actual storyboard",
            vec![],
        ));
    }
    let seam = &request["seam_plan"];
    let hard_cut = seam["seam_strategy"].as_str() == Some("HARD_CUT");
    let Some(blend) = exact_i64(&seam["blend_frames"]) else {
        return invalid_integer();
    };
    let blend_zero = blend == 0;
    if (hard_cut && !blend_zero) || (!hard_cut && blend_zero) {
        findings.push(finding(
            rule,
            Status::Fail,
            "Seam strategy and blend frame boundaries disagree",
            vec![],
        ));
    }
    for side in ["start_state", "end_state"] {
        for identity in array(&request[side], "anchor_ids") {
            match identity
                .as_str()
                .and_then(|id| ix.anchors.get(id))
                .copied()
                .flatten()
            {
                None => findings.push(finding(
                    rule,
                    Status::Fail,
                    "Start or end anchor is undeclared or ambiguous",
                    vec![],
                )),
                Some(anchor) => {
                    findings.extend(check_anchor_bounded(anchor, bible, context, rule, state))
                }
            }
            if state.budget_exceeded {
                return limit();
            }
        }
    }
    let light = str_of(&request["start_state"], "lighting_state_id");
    let lighting_ok = ix.lights.get(&light).is_some_and(Option::is_some)
        && ix
            .owners
            .get(&str_of(request, "shot_id"))
            .copied()
            .flatten()
            .is_some_and(|o| ix.lit.contains(&(light, str_of(o, "scene_id"))));
    if !lighting_ok {
        findings.push(finding(
            rule,
            Status::Fail,
            "Request lighting state does not resolve for its exact shot/scene",
            vec![],
        ));
    }
    let context = match context {
        Some(context) if context.graph_complete() => context,
        _ => {
            findings.push(finding(
                rule,
                Status::Blocked,
                "Actual generation release/output context is missing",
                vec![],
            ));
            return finish(rule, findings, "");
        }
    };
    let gate = context.record_ref(str_of(request, "generation_release_approval_id").as_str());
    let actual_request = ix
        .requests
        .get(&canonicalize(request).unwrap_or_default())
        .copied()
        .flatten();
    match (gate, actual_request) {
        (Some(gate), Some(actual)) => {
            if gate["approval_type"].as_str() != Some("generation_release") {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Generation request has wrong approval kind",
                    vec![],
                ));
            } else {
                let subject = revision_pointer(actual);
                findings.extend(as_rule(
                    rule,
                    state.approval_for(context, gate, subject.as_ref(), Some("generate")),
                ));
            }
        }
        _ => findings.push(finding(
            rule,
            Status::Blocked,
            "Exact generation_release and actual generation_manifest content are unresolved",
            vec![],
        )),
    }
    let provenance = &request["clip_provenance"];
    if provenance.is_null() {
        findings.push(finding(
            rule,
            Status::Blocked,
            "Returned clip provenance is missing; planning is not output certification",
            vec![],
        ));
    } else {
        let generated = decision_time(provenance["generated_at"].as_str().unwrap_or(""));
        let decided = decision_time(context.data_ref()["decision_at"].as_str().unwrap_or(""));
        if let (Ok(generated), Ok(decided)) = (generated, decided) {
            if generated > decided {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Clip generation timestamp is after current decision",
                    vec![],
                ));
            }
        } else {
            findings.push(finding(rule, Status::Fail, "Invalid UTC instant", vec![]));
        }
        let output = ix
            .outputs
            .get(&str_of(provenance, "output_sha256"))
            .copied()
            .flatten();
        let output_bytes = output
            .and_then(revision_pointer)
            .and_then(|p| context.content_bytes(&p));
        match (output, output_bytes) {
            (Some(output), Some(_)) => {
                if revision_pointer(output).is_none_or(|pin| !state.current(context, &pin)) {
                    findings.push(finding(rule, Status::Blocked, "Returned clip is not current", vec![]));
                }
                if output["project_id"] != request["project_id"]
                    || output["format"] != bible["format"]
                {
                    findings.push(finding(
                        rule,
                        Status::Fail,
                        "Returned clip crosses request project/format",
                        vec![],
                    ));
                }
            }
            _ => findings.push(finding(
                rule,
                Status::Blocked,
                "Actual returned clip bytes/hash have no unique exact revision",
                vec![],
            )),
        }
        findings.push(finding(rule, Status::Blocked, "A7_UNREPRESENTED: kernel has no independently measured returned-clip duration/frame/seam boundaries or typed provider/model/run/seed observation linked to request; hashes and candidate provenance alone cannot certify lineage", vec![]));
    }
    finish(rule, findings, "")
}

pub fn check_timing_and_closure(
    bible: Option<&Value>,
    context: Option<&DecisionContext>,
) -> Vec<Finding> {
    let mut state = Evaluation::new();
    if bible.is_some_and(|b| !state.meter(b)) {
        return limit();
    }
    let checks = timing_bounded(bible, context, &mut state, None);
    if state.budget_exceeded {
        limit()
    } else {
        checks
    }
}
pub(super) fn timing_bounded(
    bible: Option<&Value>,
    context: Option<&DecisionContext>,
    state: &mut Evaluation,
    pin: Option<Value>,
) -> Vec<Finding> {
    let rule = "I-16";
    let errors = closed_bible(bible, rule);
    if !errors.is_empty() {
        return errors;
    }
    let bible = bible.unwrap();
    let mut findings: Vec<Finding> = Vec::new();
    let mut subject = pin;
    if subject.is_none() {
        subject = resolve_bible_bounded(bible, context, state)
            .as_ref()
            .and_then(revision_pointer);
    }
    let Some(mut ix) = TimingIndex::build(
        Some(bible),
        context,
        state,
        !array(bible, "generation_requests").is_empty(),
        !array(bible, "audio_certifications").is_empty()
            || !array(bible, "drift_audits").is_empty(),
    ) else {
        return limit();
    };
    ix.embedded = subject.is_some();
    ix.checked = true;
    let boards = array(bible, "storyboards");
    let panels = array(bible, "animatic_keyframes");
    let mut shot_list: Vec<String> = Vec::new();
    for scene in array(bible, "scenes") {
        for shot in array(scene, "shot_ids") {
            if state.charge().is_err() {
                return limit();
            }
            shot_list.push(shot.as_str().unwrap_or("").to_string());
        }
    }
    let shots: BTreeSet<String> = shot_list.iter().cloned().collect();
    if shots.len() != shot_list.len() {
        findings.push(finding(
            rule,
            Status::Fail,
            "Shot ID has multiple scene owners",
            vec![],
        ));
    }
    let board_ids: BTreeSet<String> = boards.iter().map(|row| str_of(row, "shot_id")).collect();
    let panel_ids: BTreeSet<String> = panels.iter().map(|row| str_of(row, "panel_id")).collect();
    if board_ids.len() != boards.len() || panel_ids.len() != panels.len() {
        findings.push(finding(
            rule,
            Status::Fail,
            "Storyboard/animatic identities must be unique",
            vec![],
        ));
    }
    let v11 = bible["schema_version"].as_str() == Some("1.1.0");
    if v11
        && boards
            .iter()
            .enumerate()
            .any(|(i, b)| exact_i64(&b["sequence_index"]) != Some(i as i64))
    {
        findings.push(finding(
            rule,
            Status::Fail,
            "v1.1 storyboard sequence must be a contiguous ordered zero-based register",
            vec![],
        ));
    }
    let mut expected_board: BTreeSet<String> = STORYBOARD_REQUIRED_FIELDS
        .iter()
        .map(|s| s.to_string())
        .collect();
    if v11 {
        expected_board.insert("sequence_index".to_string());
    }
    let mut expected_panel: BTreeSet<String> = ANIMATIC_REQUIRED_FIELDS
        .iter()
        .map(|s| s.to_string())
        .collect();
    if v11 {
        expected_panel.insert("secondary_subject_anchors".to_string());
    }
    let mut board_seconds = Rational::zero();
    let mut panel_seconds = Rational::zero();
    let mut previous_end: Option<i64> = None;
    let mut previous_rate: Option<Rational> = None;
    for board in boards {
        let keys: BTreeSet<String> = board
            .as_object()
            .map(|o| o.keys().cloned().collect())
            .unwrap_or_default();
        if keys != expected_board || !shots.contains(&str_of(board, "shot_id")) {
            findings.push(finding(
                rule,
                Status::Fail,
                "Storyboard exact field closure or actual scene-shot binding is invalid",
                vec![str_of(board, "shot_id")],
            ));
        }
        match rational_duration(&board["duration"]).and_then(|d| board_seconds.checked_add(d)) {
            Ok(total) => board_seconds = total,
            Err(_) => findings.push(finding(
                rule,
                Status::Fail,
                "Invalid board duration or total overflow",
                vec![],
            )),
        }
    }
    for panel in panels {
        if state.budget_exceeded {
            return limit();
        }
        let keys: BTreeSet<String> = panel
            .as_object()
            .map(|o| o.keys().cloned().collect())
            .unwrap_or_default();
        if keys != expected_panel {
            findings.push(finding(
                rule,
                Status::Fail,
                "Animatic exact field closure is invalid",
                vec![str_of(panel, "panel_id")],
            ));
        }
        let tc = &panel["timecode"];
        let (Some(num), Some(den), Some(start), Some(frames)) = (
            exact_i64(&tc["duration"]["frame_rate"]["numerator"]),
            exact_i64(&tc["duration"]["frame_rate"]["denominator"]),
            exact_i64(&tc["start_frame"]),
            exact_i64(&tc["duration"]["frames"]),
        ) else {
            return invalid_integer();
        };
        let rate = Rational::new(num.into(), den.into()).ok();
        if let (Some(previous_end), Some(previous_rate), Some(rate)) =
            (previous_end, previous_rate.as_ref(), rate.as_ref())
        {
            if start != previous_end || rate != previous_rate {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Animatic adjacent frame intervals have a gap/overlap or incompatible rate",
                    vec![str_of(panel, "panel_id")],
                ));
            }
        }
        if tc["drop_frame"].as_bool() == Some(true) {
            let supported = rate
                .as_ref()
                .map(|r| {
                    *r == Rational::new(30000, 1001).unwrap()
                        || *r == Rational::new(60000, 1001).unwrap()
                })
                .unwrap_or(false);
            if !supported {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Unsupported drop-frame rate",
                    vec![str_of(panel, "panel_id")],
                ));
            }
        }
        previous_end = start.checked_add(frames);
        if previous_end.is_none() {
            findings.push(finding(rule, Status::Fail, "Frame offset overflow", vec![]))
        }
        previous_rate = rate;
        match rational_duration(&tc["duration"]).and_then(|d| panel_seconds.checked_add(d)) {
            Ok(total) => panel_seconds = total,
            Err(_) => findings.push(finding(
                rule,
                Status::Fail,
                "Invalid panel duration or total overflow",
                vec![],
            )),
        }
        let primary = &panel["subject_anchor"];
        let secondary = array(panel, "secondary_subject_anchors");
        let secondary_ids: Vec<String> = secondary
            .iter()
            .map(|row| str_of(row, "anchor_id"))
            .collect();
        let secondary_set: BTreeSet<String> = secondary_ids.iter().cloned().collect();
        if secondary_ids.contains(&str_of(primary, "anchor_id"))
            || secondary_set.len() != secondary.len()
        {
            findings.push(finding(
                rule,
                Status::Fail,
                "Secondary subjects repeat a primary or another anchor ID",
                vec![str_of(panel, "panel_id")],
            ));
        }
        findings.extend(check_anchor_bounded(primary, bible, context, rule, state));
        for anchor in secondary {
            if state.budget_exceeded {
                return limit();
            }
            findings.extend(check_anchor_bounded(anchor, bible, context, rule, state));
        }
    }
    if !boards.is_empty() && !panels.is_empty() && board_seconds != panel_seconds {
        findings.push(finding(
            rule,
            Status::Fail,
            "Storyboard and animatic exact rational totals do not close",
            vec![],
        ));
    }
    if !boards.is_empty() || !panels.is_empty() {
        if let Some(subject) = subject {
            let (profile, errors) = ix.profile(&subject, context, None);
            findings.extend(errors);
            if let Some(profile) = profile {
                let (Some(num), Some(den)) = (
                    exact_i64(&profile["frame_rate"]["numerator"]),
                    exact_i64(&profile["frame_rate"]["denominator"]),
                ) else {
                    return invalid_integer();
                };
                let rate = Rational::new(num.into(), den.into());
                for duration in boards
                    .iter()
                    .map(|r| &r["duration"])
                    .chain(panels.iter().map(|r| &r["timecode"]["duration"]))
                {
                    let product = rate
                        .clone()
                        .and_then(|r| rational_duration(duration)?.checked_mul(r));
                    let Some(frames) = exact_i64(&duration["frames"]) else {
                        return invalid_integer();
                    };
                    if product != Ok(Rational::from_int(frames.into())) {
                        findings.push(finding(
                            rule,
                            Status::Fail,
                            "Frame rate mismatch or arithmetic overflow",
                            vec![],
                        ));
                    }
                }
            }
        } else {
            findings.push(finding(
                rule,
                Status::Blocked,
                "Timing delivery profile requires unique actual captured Bible",
                vec![],
            ));
        }
    }
    for record in array(bible, "drift_audits") {
        if state.budget_exceeded {
            return limit();
        }
        findings.extend(drift_audit(Some(record), Some(bible), context, &ix, state));
    }
    for record in array(bible, "audio_certifications") {
        if state.budget_exceeded {
            return limit();
        }
        findings.extend(audio_certification(
            Some(record),
            Some(bible),
            context,
            &ix,
            state,
        ));
    }
    for record in array(bible, "generation_requests") {
        if state.budget_exceeded {
            return limit();
        }
        findings.extend(generation_request(
            Some(record),
            Some(bible),
            context,
            &ix,
            state,
        ));
    }
    finish(rule, findings, "Applicable exact frame/field/anchor closure and independently admitted delivery profile verified")
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hundred_million_frames_need_only_supplied_samples() {
        let samples = serde_json::json!([0, 99_999_999]);
        assert!(!cadence_matches(
            samples.as_array().unwrap(),
            100_000_000,
            1
        ));
        assert!(cadence_matches(
            samples.as_array().unwrap(),
            100_000_000,
            100_000_000
        ));
    }

    #[test]
    fn ambiguous_generation_subjects_do_not_select_a_first_match() {
        let first = serde_json::json!({"revision_id":"REV-1"});
        let second = serde_json::json!({"revision_id":"REV-2"});
        let mut ix = TimingIndex::default();
        for map in [&mut ix.requests, &mut ix.outputs] {
            index(map, "pin".into(), &first);
            assert_eq!(map["pin"], Some(&first));
            index(map, "pin".into(), &second);
            assert_eq!(map["pin"], None);
        }
    }
}
