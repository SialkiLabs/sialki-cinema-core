//! I-10 blind projection: closed allowlist build, content commitments,
//! exact preflight binding and defense in depth leakage scanning.
//!
//! Text scanning is defense in depth, not a proof of semantic anonymity.
//! A fresh context flag never establishes host level filesystem
//! confinement. The admitted parent authority and tested read scope
//! evaluator (parent story lock effectiveness, packet bound host
//! confinement, identity marker resolution) requires the Layer 4
//! approvals evaluator; until it lands a structurally valid packet with
//! complete context fails closed, never PASS.

use crate::canonical::sha256_canonical;
use crate::gates::context::DecisionContext;
use crate::gates::report::{Finding, Status};
use crate::gates::schemas::KernelSchemas;
use serde_json::{json, Value};

const FORBIDDEN_CHANNELS: [&str; 7] = [
    "creator",
    "chair_preferences",
    "parent_history",
    "sibling_scratch",
    "author_identity",
    "prior_negotiation",
    "journal_provenance",
];

fn leakage_patterns() -> &'static [regex::Regex] {
    static PATTERNS: std::sync::OnceLock<Vec<regex::Regex>> = std::sync::OnceLock::new();
    PATTERNS.get_or_init(|| {
        [
            r"\bHUM-[A-Za-z0-9_-]+\b",
            r"(?i)\bseat\s*[0-4]\b",
            r"(?i)\bchair\s+(?:prefer|author|direct|request|instruct|approv)",
            r"(?i)\bauthor\s+intent",
        ]
        .iter()
        .map(|source| regex::Regex::new(source).expect("static leakage pattern"))
        .collect()
    })
}

fn finding(status: Status, evidence: Vec<String>, message: &str) -> Finding {
    Finding {
        rule: "I-10".to_string(),
        status,
        evidence,
        message: message.to_string(),
    }
}

fn without_hash(record: &Value, field: &str) -> Value {
    let mut body = record.as_object().cloned().unwrap_or_default();
    body.remove(field);
    Value::Object(body)
}

fn commitment_ok(record: Option<&Value>, field: &str) -> bool {
    let Some(record) = record.filter(|value| value.is_object()) else {
        return false;
    };
    match sha256_canonical(&without_hash(record, field)) {
        Ok(digest) => record.get(field).and_then(Value::as_str) == Some(digest.as_str()),
        Err(_) => false,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn build_blind_packet(
    project_id: &str,
    format_name: &str,
    packet_id: &str,
    candidate_ref: &Value,
    locked_parent_contract: &Value,
    rubric: &Value,
    validator_report: &Value,
    evidence: Option<&Value>,
) -> Result<Value, String> {
    let mut packet = json!({
        "record_type": "blind_packet",
        "schema_version": "1.1.0",
        "project_id": project_id,
        "format": format_name,
        "packet_id": packet_id,
        "candidate": candidate_ref,
        "locked_parent_contract": locked_parent_contract,
        "rubric": rubric,
        "deterministic_validator_report": validator_report,
        "evidence": evidence.cloned().unwrap_or_else(|| json!([])),
        "context_policy": {
            "fresh_context": true,
            "allowed_inputs": ["candidate", "locked_parent_contract", "rubric", "deterministic_validator_report", "evidence"],
            "parent_history": false,
            "sibling_scratch": false,
            "author_identity": false,
            "chair_preferences": false,
            "prior_negotiation": false,
        },
    });
    packet["packet_sha256"] = json!(sha256_canonical(&packet).map_err(|e| format!("{e:?}"))?);
    let errors = KernelSchemas::shared().validate(&packet, "blind-critic-packet", Some("packet"));
    if !errors.is_empty() {
        return Err(format!(
            "Blind projection is not recursively closed: {}",
            errors[0]
        ));
    }
    Ok(packet)
}

fn scan(node: &Value, path: &str, findings: &mut Vec<Finding>) {
    match node {
        Value::String(text) => {
            if leakage_patterns()
                .iter()
                .any(|pattern| pattern.is_match(text))
            {
                findings.push(finding(
                    Status::Fail,
                    vec![path.to_string()],
                    "Identity leakage marker in blind prose",
                ));
            }
        }
        Value::Object(map) => {
            for (key, value) in map {
                if FORBIDDEN_CHANNELS.contains(&key.to_lowercase().as_str())
                    && path != "packet.context_policy"
                {
                    findings.push(finding(
                        Status::Fail,
                        vec![format!("{path}.{key}")],
                        "Forbidden metadata leakage channel",
                    ));
                }
                scan(value, &format!("{path}.{key}"), findings);
            }
        }
        Value::Array(items) => {
            for (index, value) in items.iter().enumerate() {
                scan(value, &format!("{path}[{index}]"), findings);
            }
        }
        _ => {}
    }
}

pub(crate) fn projection_findings(packet: &Value) -> (Vec<Finding>, bool) {
    let mut findings = Vec::new();
    let errors = KernelSchemas::shared().validate(packet, "blind-critic-packet", Some("packet"));
    let shape_valid = errors.is_empty();
    if !shape_valid {
        findings.push(finding(
            Status::Fail,
            errors.into_iter().take(5).collect(),
            "Blind projection violates closed kernel shape",
        ));
    }
    for (record, field, label) in [
        (Some(packet), "packet_sha256", "packet"),
        (packet.get("rubric"), "content_sha256", "rubric"),
        (
            packet.get("deterministic_validator_report"),
            "report_sha256",
            "preflight",
        ),
    ] {
        if !commitment_ok(record, field) {
            findings.push(finding(
                Status::Fail,
                vec![label.to_string()],
                "Blind content commitment mismatch",
            ));
        }
    }
    let candidate = packet.get("candidate");
    let preflight = packet.get("deterministic_validator_report");
    let preflight_ok = preflight.and_then(Value::as_object).is_some_and(|report| {
        report.get("candidate") == candidate && report.get("status") == Some(&json!("PASS"))
    });
    if !preflight_ok {
        findings.push(finding(
            Status::Fail,
            Vec::new(),
            "Preflight must PASS for the exact candidate revision",
        ));
    }
    if candidate
        .and_then(Value::as_object)
        .is_some_and(|candidate| candidate.get("project_id") != packet.get("project_id"))
    {
        findings.push(finding(
            Status::Fail,
            Vec::new(),
            "Blind candidate belongs to another project",
        ));
    }
    if !packet
        .get("rubric")
        .and_then(Value::as_object)
        .is_some_and(|rubric| rubric.get("format") == packet.get("format"))
    {
        findings.push(finding(
            Status::Fail,
            Vec::new(),
            "Rubric format does not match candidate packet",
        ));
    }
    if let Some(revision) = packet
        .get("locked_parent_contract")
        .and_then(Value::as_object)
        .and_then(|parent| parent.get("revision"))
        .and_then(Value::as_object)
    {
        if revision.get("project_id") != packet.get("project_id") {
            findings.push(finding(
                Status::Fail,
                Vec::new(),
                "Parent contract is cross-project",
            ));
        }
    }
    if let Some(evidence) = packet.get("evidence").and_then(Value::as_array) {
        for item in evidence {
            if let Some(revision) = item.get("revision").and_then(Value::as_object) {
                if revision.get("project_id") != packet.get("project_id") {
                    findings.push(finding(
                        Status::Fail,
                        Vec::new(),
                        "Evidence is cross-project",
                    ));
                }
            }
        }
    }
    scan(packet, "packet", &mut findings);
    (findings, shape_valid)
}

pub(crate) fn redacted_text_safe(text: &str) -> bool {
    let mut findings = Vec::new();
    scan(&json!(text), "candidate", &mut findings);
    findings.is_empty()
}

pub fn check_blind_packet(
    packet: Option<&Value>,
    context: Option<&DecisionContext>,
) -> Vec<Finding> {
    let Some(packet) = packet else {
        return vec![finding(
            Status::Blocked,
            Vec::new(),
            "Blind packet unavailable",
        )];
    };
    let (mut findings, shape_valid) = projection_findings(packet);
    let complete = context.is_some_and(DecisionContext::graph_complete);
    if !complete {
        findings.push(finding(
            Status::Blocked,
            Vec::new(),
            "Independent complete context and host confinement are required",
        ));
    } else if shape_valid {
        // Admitted parent authority, identity marker resolution and tested
        // packet bound host read scope wire in with the Layer 4 approvals
        // evaluator. Until then the admitted blind inputs cannot be
        // evaluated and the gate fails closed.
        findings.push(finding(
            Status::Blocked,
            Vec::new(),
            "Blind authority inputs cannot be evaluated",
        ));
    }
    if findings.is_empty() {
        findings.push(finding(
            Status::Pass,
            vec![
                packet["packet_sha256"].as_str().unwrap_or("").to_string(),
                context.map(DecisionContext::raw_sha256).unwrap_or("").to_string(),
            ],
            "Closed blind projection, exact admitted preflight, parent authority and tested read scope verified",
        ));
    }
    findings
}
