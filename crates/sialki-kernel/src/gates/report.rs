//! Validation report assembly, exit precedence and decision body hashing.
//!
//! Behavior ported clean room from the frozen oracle report contract:
//! exit 0 PASS, 2 VALIDATION_FAIL, 3 BLOCKED, with BLOCKED dominating FAIL.
//! The decision hash covers the RFC 8785 canonical report body minus
//! report_sha256, started_at and finished_at.

use crate::canonical::canonicalize;
use crate::journal::hex;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

pub const REPORT_TYPE: &str = "validation_report";
pub const SCHEMA_VERSION: &str = "1.1.0";
pub const ENGINE_VERSION: &str = "3.0.0";

const DECISION_EXCLUDED: [&str; 3] = ["report_sha256", "started_at", "finished_at"];
const REPORT_KEYS: [&str; 14] = [
    "report_type",
    "schema_version",
    "engine_version",
    "project_id",
    "subcommand",
    "started_at",
    "finished_at",
    "candidate",
    "result",
    "exit_code",
    "checks",
    "failures",
    "blocked",
    "report_sha256",
];
const CANDIDATE_KEYS: [&str; 4] = [
    "artifact_id",
    "revision_id",
    "content_sha256",
    "dependency_manifest_sha256",
];
const CHECK_KEYS: [&str; 4] = ["rule", "status", "evidence", "message"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Pass,
    Fail,
    Blocked,
    Warn,
    Untested,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Pass => "PASS",
            Status::Fail => "FAIL",
            Status::Blocked => "BLOCKED",
            Status::Warn => "WARN",
            Status::Untested => "UNTESTED",
        }
    }

    fn parse(s: &str) -> Option<Status> {
        match s {
            "PASS" => Some(Status::Pass),
            "FAIL" => Some(Status::Fail),
            "BLOCKED" => Some(Status::Blocked),
            "WARN" => Some(Status::Warn),
            "UNTESTED" => Some(Status::Untested),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub rule: String,
    pub status: Status,
    pub evidence: Vec<String>,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct CandidatePin {
    pub artifact_id: String,
    pub revision_id: String,
    pub content_sha256: String,
    pub dependency_manifest_sha256: String,
}

impl Default for CandidatePin {
    fn default() -> Self {
        CandidatePin {
            artifact_id: "ART-NONE".to_string(),
            revision_id: "REV-NONE".to_string(),
            content_sha256: "0".repeat(64),
            dependency_manifest_sha256: "0".repeat(64),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ReportRequest {
    pub project_id: String,
    pub subcommand: String,
    pub started_at: String,
    pub finished_at: String,
    pub candidate: Option<CandidatePin>,
    pub checks: Vec<Finding>,
    pub strict: bool,
}

/// Oracle clock shape: YYYY-MM-DDTHH:MM:SS with optional 1 to 6 fractional
/// digits, always UTC Z. Returned tuple orders chronologically.
fn parse_clock(s: &str) -> Option<(u32, u32, u32, u32, u32, u32, u32)> {
    let b = s.as_bytes();
    if b.len() < 20 {
        return None;
    }
    let digits = |r: std::ops::Range<usize>| -> Option<u32> {
        if r.end > b.len() || !b[r.clone()].iter().all(u8::is_ascii_digit) {
            return None;
        }
        s[r].parse().ok()
    };
    if b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let year = digits(0..4)?;
    let month = digits(5..7)?;
    let day = digits(8..10)?;
    let hour = digits(11..13)?;
    let minute = digits(14..16)?;
    let second = digits(17..19)?;
    let mut end = 19;
    let mut micros = 0u32;
    if b[19] == b'.' {
        end = 20;
        while end < b.len() && b[end].is_ascii_digit() {
            end += 1;
        }
        let count = end - 20;
        if count == 0 || count > 6 {
            return None;
        }
        let mut frac: u32 = s[20..end].parse().ok()?;
        for _ in count..6 {
            frac *= 10;
        }
        micros = frac;
    }
    if end != b.len() - 1 || b[end] != b'Z' {
        return None;
    }
    Some((year, month, day, hour, minute, second, micros))
}

fn clocks_ordered(started: &str, finished: &str) -> Result<(), String> {
    let start = parse_clock(started).ok_or("Invalid started_at clock format")?;
    let finish = parse_clock(finished).ok_or("Invalid finished_at clock format")?;
    if finish < start {
        return Err("Report finish precedes start".to_string());
    }
    Ok(())
}

fn decision_hash(body: &Map<String, Value>) -> Result<String, String> {
    let mut decision = body.clone();
    for key in DECISION_EXCLUDED {
        decision.remove(key);
    }
    let canonical =
        canonicalize(&Value::Object(decision)).map_err(|e| format!("canonicalize: {e:?}"))?;
    Ok(hex(&Sha256::digest(canonical.as_bytes())))
}

fn classify(checks: &[Finding]) -> (&'static str, i64) {
    if checks.iter().any(|c| c.status == Status::Blocked) {
        ("BLOCKED", 3)
    } else if checks.iter().any(|c| c.status == Status::Fail) {
        ("VALIDATION_FAIL", 2)
    } else {
        ("PASS", 0)
    }
}

pub fn build_report(req: &ReportRequest) -> Result<Value, String> {
    clocks_ordered(&req.started_at, &req.finished_at)?;

    let mut checks: Vec<Finding> = if req.checks.is_empty() {
        vec![Finding {
            rule: "ENGINE".to_string(),
            status: Status::Blocked,
            evidence: Vec::new(),
            message: "No applicable checks were evaluated".to_string(),
        }]
    } else {
        req.checks.clone()
    };
    if req.strict {
        for check in &mut checks {
            if check.status == Status::Warn {
                check.status = Status::Fail;
            }
        }
    }

    let failures = checks.iter().filter(|c| c.status == Status::Fail).count();
    let blocked = checks.iter().filter(|c| c.status == Status::Blocked).count();
    let (result, exit_code) = classify(&checks);
    let candidate = req.candidate.clone().unwrap_or_default();

    let checks_json: Vec<Value> = checks
        .iter()
        .map(|c| {
            json!({
                "rule": c.rule,
                "status": c.status.as_str(),
                "evidence": c.evidence,
                "message": c.message,
            })
        })
        .collect();

    let mut body = Map::new();
    body.insert("report_type".into(), json!(REPORT_TYPE));
    body.insert("schema_version".into(), json!(SCHEMA_VERSION));
    body.insert("engine_version".into(), json!(ENGINE_VERSION));
    body.insert("project_id".into(), json!(req.project_id));
    body.insert("subcommand".into(), json!(req.subcommand));
    body.insert("started_at".into(), json!(req.started_at));
    body.insert("finished_at".into(), json!(req.finished_at));
    body.insert(
        "candidate".into(),
        json!({
            "artifact_id": candidate.artifact_id,
            "revision_id": candidate.revision_id,
            "content_sha256": candidate.content_sha256,
            "dependency_manifest_sha256": candidate.dependency_manifest_sha256,
        }),
    );
    body.insert("result".into(), json!(result));
    body.insert("exit_code".into(), json!(exit_code));
    body.insert("checks".into(), Value::Array(checks_json));
    body.insert("failures".into(), json!(failures));
    body.insert("blocked".into(), json!(blocked));
    let digest = decision_hash(&body)?;
    body.insert("report_sha256".into(), json!(digest));
    Ok(Value::Object(body))
}

fn is_hex64(v: &Value) -> bool {
    match v.as_str() {
        Some(s) => s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        None => false,
    }
}

fn exact_keys(obj: &Map<String, Value>, keys: &[&str]) -> bool {
    obj.len() == keys.len() && keys.iter().all(|k| obj.contains_key(*k))
}

pub fn verify_report_integrity(report: &Value) -> Result<(), String> {
    let obj = report.as_object().ok_or("report must be an object")?;
    if !exact_keys(obj, &REPORT_KEYS) {
        return Err("report key set mismatch".to_string());
    }
    if obj["report_type"] != json!(REPORT_TYPE)
        || obj["schema_version"] != json!(SCHEMA_VERSION)
        || obj["engine_version"] != json!(ENGINE_VERSION)
    {
        return Err("report identity constants mismatch".to_string());
    }
    for key in ["project_id", "subcommand", "started_at", "finished_at"] {
        if !obj[key].is_string() {
            return Err(format!("{key} must be a string"));
        }
    }
    clocks_ordered(obj["started_at"].as_str().unwrap(), obj["finished_at"].as_str().unwrap())?;

    let candidate = obj["candidate"].as_object().ok_or("candidate must be an object")?;
    if !exact_keys(candidate, &CANDIDATE_KEYS) {
        return Err("candidate key set mismatch".to_string());
    }
    if !CANDIDATE_KEYS.iter().all(|k| candidate[*k].is_string()) {
        return Err("candidate fields must be strings".to_string());
    }

    let checks = obj["checks"].as_array().ok_or("checks must be an array")?;
    let subcommand = obj["subcommand"].as_str().unwrap();
    let mut failures = 0i64;
    let mut blocked = 0i64;
    let mut statuses = Vec::new();
    for check in checks {
        let c = check.as_object().ok_or("check must be an object")?;
        if !exact_keys(c, &CHECK_KEYS) {
            return Err("check key set mismatch".to_string());
        }
        let rule = c["rule"].as_str().ok_or("check rule must be a string")?;
        let status_str = c["status"].as_str().ok_or("check status must be a string")?;
        let status = Status::parse(status_str).ok_or("unknown check status")?;
        if !c["message"].is_string() {
            return Err("check message must be a string".to_string());
        }
        let evidence = c["evidence"].as_array().ok_or("evidence must be an array")?;
        if !evidence.iter().all(Value::is_string) {
            return Err("evidence entries must be strings".to_string());
        }
        if status == Status::Untested
            && !(subcommand == "narrative" && (rule == "VOICE-01" || rule == "NAR-03"))
        {
            return Err("UNTESTED only allowed for narrative VOICE-01 and NAR-03".to_string());
        }
        match status {
            Status::Fail => failures += 1,
            Status::Blocked => blocked += 1,
            _ => {}
        }
        statuses.push(status);
    }

    let exit_number = obj["exit_code"].as_number().ok_or("exit_code must be an integer")?;
    if !(exit_number.is_i64() || exit_number.is_u64()) {
        return Err("exit_code must be an integer".to_string());
    }
    if obj["failures"] != json!(failures) || obj["blocked"] != json!(blocked) {
        return Err("failures/blocked projections mismatch".to_string());
    }
    let findings: Vec<Finding> = statuses
        .into_iter()
        .map(|status| Finding {
            rule: String::new(),
            status,
            evidence: Vec::new(),
            message: String::new(),
        })
        .collect();
    let (result, exit_code) = classify(&findings);
    if obj["result"] != json!(result) || obj["exit_code"] != json!(exit_code) {
        return Err("result/exit_code precedence mismatch".to_string());
    }

    if !is_hex64(&obj["report_sha256"]) {
        return Err("report_sha256 must be lowercase hex64".to_string());
    }
    let recomputed = decision_hash(obj)?;
    if obj["report_sha256"] != json!(recomputed) {
        return Err("decision hash mismatch".to_string());
    }
    Ok(())
}