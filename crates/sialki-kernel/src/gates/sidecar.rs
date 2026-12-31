//! Shared revision, source span and finding contracts for cinema sidecars.
//!
//! Clean room port of the frozen oracle sidecar contract. The sidecar Finding
//! shape is distinct from the gates/report Finding: it carries subject ids,
//! source spans and expected/observed JSON values instead of a message and
//! evidence list. Decision logic, branch order and finding wording mirror the
//! oracle; the code text is original Rust.

use super::context::exact_i64;
use super::evaluation::Evaluation;
use crate::canonical::{canonicalize, parse_ijson};
use crate::gates::bible::bible_readiness_bounded;
use crate::gates::context::DecisionContext;
use crate::gates::fdx::ingest_fdx;
use crate::gates::fountain::{parse_fountain, Kind, SpannedElement};
use crate::gates::report::Status as GateStatus;
use crate::gates::revocation::check_revision_revocation_with_closure;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Sidecar decision status. UNTESTED is reserved for narrative voice/motivation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Pass,
    Fail,
    Blocked,
    Untested,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Pass => "PASS",
            Status::Fail => "FAIL",
            Status::Blocked => "BLOCKED",
            Status::Untested => "UNTESTED",
        }
    }

    fn from_gate(status: GateStatus) -> Status {
        match status {
            GateStatus::Pass => Status::Pass,
            GateStatus::Fail => Status::Fail,
            GateStatus::Blocked => Status::Blocked,
            GateStatus::Untested => Status::Untested,
            GateStatus::Warn => Status::Fail,
        }
    }
}

/// A sidecar finding row: rule, status, sorted unique subjects, deduped sorted
/// source spans and the expected/observed JSON projection.
#[derive(Debug, Clone)]
pub struct Finding {
    pub rule: String,
    pub status: Status,
    pub subject_ids: Vec<String>,
    pub source_spans: Vec<Value>,
    pub expected: Value,
    pub observed: Value,
}

impl Finding {
    pub fn to_value(&self) -> Value {
        json!({
            "rule": self.rule,
            "status": self.status.as_str(),
            "subject_ids": self.subject_ids,
            "source_spans": self.source_spans,
            "expected": self.expected,
            "observed": self.observed,
        })
    }
}

/// Canonical string key for a source span. Fields are joined with a NUL
/// separator (never present in the constrained id/hash/element alphabets) and
/// the two line numbers are zero padded so the byte ordering of the key matches
/// the oracle tuple ordering exactly.
pub fn span_key(span: &Value) -> String {
    let reference = &span["script"];
    let text = |key: &str| reference[key].as_str().unwrap_or("").to_string();
    let (Some(first), Some(last)) = (
        exact_i64(&span["first_line"]),
        exact_i64(&span["last_line"]),
    ) else {
        return format!("invalid:{span}");
    };
    format!(
        "{}\u{0}{}\u{0}{}\u{0}{}\u{0}{}\u{0}{:020}\u{0}{:020}\u{0}{}",
        text("project_id"),
        text("artifact_id"),
        text("revision_id"),
        text("content_sha256"),
        text("dependency_manifest_sha256"),
        first,
        last,
        span["element_id"].as_str().unwrap_or(""),
    )
}

/// Build a finding with uniquely sorted subjects and spans deduped by span key
/// (last occurrence wins) then ordered by key.
pub fn finding(
    rule: &str,
    status: Status,
    subjects: &[String],
    spans: &[Value],
    expected: Value,
    observed: Value,
) -> Finding {
    let mut unique: BTreeMap<String, Value> = BTreeMap::new();
    for span in spans {
        unique.insert(span_key(span), span.clone());
    }
    let mut subject_ids: Vec<String> = subjects.to_vec();
    subject_ids.sort();
    subject_ids.dedup();
    Finding {
        rule: rule.to_string(),
        status,
        subject_ids,
        source_spans: unique.into_values().collect(),
        expected,
        observed,
    }
}

/// Stable ordering by rule, subjects, span keys then canonical finding JSON.
pub fn ordered(mut findings: Vec<Finding>) -> Vec<Finding> {
    findings.sort_by(|a, b| {
        let a_keys: Vec<String> = a.source_spans.iter().map(span_key).collect();
        let b_keys: Vec<String> = b.source_spans.iter().map(span_key).collect();
        a.rule
            .cmp(&b.rule)
            .then_with(|| a.subject_ids.cmp(&b.subject_ids))
            .then_with(|| a_keys.cmp(&b_keys))
            .then_with(|| {
                let a_canon = canonicalize(&a.to_value()).unwrap_or_default();
                let b_canon = canonicalize(&b.to_value()).unwrap_or_default();
                a_canon.cmp(&b_canon)
            })
    });
    findings
}

/// Evidence admission failure. Fail/Blocked mirror the oracle EvidenceError;
/// InvalidValue mirrors a Python ValueError raised by strict I-JSON parsing and
/// is projected by the narrative gate as a blocked invalid bytes finding.
#[derive(Debug, Clone)]
pub enum EvidenceError {
    Fail(String),
    Blocked(String),
    InvalidValue(String),
}

impl EvidenceError {
    pub fn fail(message: impl Into<String>) -> Self {
        EvidenceError::Fail(message.into())
    }

    pub fn blocked(message: impl Into<String>) -> Self {
        EvidenceError::Blocked(message.into())
    }

    pub fn status(&self) -> Status {
        match self {
            EvidenceError::Fail(_) => Status::Fail,
            EvidenceError::Blocked(_) | EvidenceError::InvalidValue(_) => Status::Blocked,
        }
    }

    pub fn message(&self) -> &str {
        match self {
            EvidenceError::Fail(m) | EvidenceError::Blocked(m) | EvidenceError::InvalidValue(m) => {
                m
            }
        }
    }
}

impl std::fmt::Display for EvidenceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for EvidenceError {}

/// Resolve an exact contained revision, enforcing ownership, completeness,
/// kind, an optional lifecycle lock with effective human approval, or else the
/// revocation gate.
pub fn revision<'a>(
    context: Option<&'a DecisionContext>,
    project: &str,
    reference: &Value,
    kind: &str,
    lock: Option<&str>,
) -> Result<(&'a Value, &'a [u8]), EvidenceError> {
    revision_bounded(
        &mut Evaluation::new(),
        context,
        project,
        reference,
        kind,
        lock,
    )
}
pub(super) fn revision_bounded<'a>(
    work: &mut Evaluation,
    context: Option<&'a DecisionContext>,
    project: &str,
    reference: &Value,
    kind: &str,
    lock: Option<&str>,
) -> Result<(&'a Value, &'a [u8]), EvidenceError> {
    if reference["project_id"].as_str() != Some(project) {
        return Err(EvidenceError::fail(
            "Evidence reference crosses project ownership",
        ));
    }
    let context = match context {
        Some(context)
            if context.graph_complete()
                && context.data_ref()["project_id"].as_str() == Some(project) =>
        {
            context
        }
        _ => {
            return Err(EvidenceError::blocked(
                "Complete authenticated project evidence is unavailable",
            ))
        }
    };
    let envelope = context.revision(reference);
    let raw = context.content_bytes(reference);
    let (envelope, raw) = match (envelope, raw) {
        (Some(envelope), Some(raw)) => (envelope, raw),
        _ => {
            return Err(EvidenceError::blocked(
                "Exact contained revision is unavailable",
            ))
        }
    };
    if envelope["kind"].as_str() != Some(kind) {
        return Err(EvidenceError::fail(format!(
            "Expected evidence of kind {kind}"
        )));
    }
    if let Some(lock) = lock.filter(|lock| !lock.is_empty()) {
        let required: &[&str] = if lock == "cost_admission" {
            &["APPROVED", "LOCKED"]
        } else {
            &["LOCKED"]
        };
        if !required.contains(&envelope["lifecycle_state"].as_str().unwrap_or("")) {
            return Err(EvidenceError::blocked(
                "Revision lacks the required lifecycle lock",
            ));
        }
        if work.approval(context, reference, lock).is_some() {
            return Ok((envelope, raw));
        }
        return Err(EvidenceError::blocked(format!(
            "No effective authenticated {lock} approval"
        )));
    }
    let checks = work
        .with_revocation_closure(context, |closure, charge| {
            check_revision_revocation_with_closure(reference, context, closure, charge)
        })
        .map_err(|_| EvidenceError::blocked("Revision work budget exceeded"))?;
    for check in checks {
        let status = Status::from_gate(check.status);
        if matches!(status, Status::Fail | Status::Blocked) {
            return Err(match status {
                Status::Fail => EvidenceError::Fail(check.message),
                _ => EvidenceError::Blocked(check.message),
            });
        }
    }
    Ok((envelope, raw))
}

/// Load and validate the exact locked Bible pinned to the script revision.
pub fn locked_bible(
    context: &DecisionContext,
    project: &str,
    reference: &Value,
    script: &Value,
) -> Result<Value, EvidenceError> {
    locked_bible_bounded(&mut Evaluation::new(), context, project, reference, script)
}
pub(super) fn locked_bible_bounded(
    work: &mut Evaluation,
    context: &DecisionContext,
    project: &str,
    reference: &Value,
    script: &Value,
) -> Result<Value, EvidenceError> {
    let (_, raw) = revision_bounded(
        work,
        Some(context),
        project,
        reference,
        "production_bible",
        None,
    )?;
    let text = std::str::from_utf8(raw)
        .map_err(|_| EvidenceError::InvalidValue("Bible bytes are not UTF-8".to_string()))?;
    let bible = parse_ijson(text).map_err(EvidenceError::InvalidValue)?;
    if !bible.is_object() || !bible["characters"].is_array() {
        return Err(EvidenceError::blocked(
            "Bible has no evaluable character register",
        ));
    }
    if bible["status"].as_str() != Some("LOCKED")
        || bible["project_id"].as_str() != Some(project)
        || &bible["script_revision"] != script
    {
        return Err(EvidenceError::blocked(
            "An exact locked Bible for the pinned script is required",
        ));
    }
    for check in bible_readiness_bounded(Some(&bible), Some(context), work) {
        let status = Status::from_gate(check.status);
        if matches!(status, Status::Fail | Status::Blocked) {
            return Err(match status {
                Status::Fail => EvidenceError::Fail(check.message),
                _ => EvidenceError::Blocked(check.message),
            });
        }
    }
    Ok(bible)
}

/// Parsed screenplay source line map with running scene heading and character
/// cue context, plus the set of ambiguous duplicate element ids.
#[derive(Debug, Clone)]
pub struct ScriptSpans {
    pub reference: Value,
    pub elements: BTreeMap<String, (SpannedElement, Option<String>, Option<String>)>,
    pub ambiguous: BTreeSet<String>,
}

impl ScriptSpans {
    pub fn read(
        context: Option<&DecisionContext>,
        project: &str,
        reference: &Value,
    ) -> Result<ScriptSpans, EvidenceError> {
        Self::read_bounded(&mut Evaluation::new(), context, project, reference)
    }
    pub(super) fn read_bounded(
        work: &mut Evaluation,
        context: Option<&DecisionContext>,
        project: &str,
        reference: &Value,
    ) -> Result<ScriptSpans, EvidenceError> {
        let (envelope, raw) = revision_bounded(
            work,
            context,
            project,
            reference,
            "script",
            Some("script_lock"),
        )?;
        Self::parse(envelope, raw, reference)
    }

    pub(super) fn parse(
        envelope: &Value,
        raw: &[u8],
        reference: &Value,
    ) -> Result<Self, EvidenceError> {
        let suffix = Path::new(envelope["content_path"].as_str().unwrap_or(""))
            .extension()
            .map(|ext| ext.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        let parsed = match suffix.as_str() {
            "fountain" => parse_fountain(raw),
            "fdx" => ingest_fdx(raw),
            _ => {
                return Err(EvidenceError::blocked(
                    "Script has no supported parser source-line map",
                ))
            }
        };
        let parsed = parsed.map_err(|exc| {
            EvidenceError::fail(format!("Invalid pinned screenplay source ({})", exc.reason))
        })?;
        let mut elements: BTreeMap<String, (SpannedElement, Option<String>, Option<String>)> =
            BTreeMap::new();
        let mut ambiguous: BTreeSet<String> = BTreeSet::new();
        let mut heading: Option<String> = None;
        let mut cue: Option<String> = None;
        for element in parsed.elements {
            let identity = element.span_id();
            if element.kind == Kind::SceneHeading {
                heading = Some(identity.clone());
                cue = None;
            }
            if element.kind == Kind::Character {
                cue = Some(element.text.clone());
            }
            if elements.contains_key(&identity) {
                ambiguous.insert(identity.clone());
            }
            elements.insert(identity, (element, heading.clone(), cue.clone()));
        }
        Ok(ScriptSpans {
            reference: reference.clone(),
            elements,
            ambiguous,
        })
    }

    pub fn resolve(
        &self,
        span: &Value,
    ) -> Result<(SpannedElement, Option<String>, Option<String>), EvidenceError> {
        self.resolve_ref(span).cloned()
    }

    pub(super) fn resolve_ref(
        &self,
        span: &Value,
    ) -> Result<&(SpannedElement, Option<String>, Option<String>), EvidenceError> {
        if span["script"] != self.reference {
            return Err(EvidenceError::fail(
                "Source span points to a different script revision",
            ));
        }
        let element_id = span["element_id"].as_str().unwrap_or("");
        if self.ambiguous.contains(element_id) {
            return Err(EvidenceError::blocked(
                "Parser source span is ambiguous and needs an admitted crosswalk",
            ));
        }
        let Some(item) = self.elements.get(element_id) else {
            return Err(EvidenceError::fail(
                "Source span does not identify a unique parsed element",
            ));
        };
        let element = &item.0;
        let line = |key: &str| {
            exact_i64(&span[key])
                .and_then(|n| usize::try_from(n).ok())
                .ok_or_else(|| EvidenceError::fail("Invalid source line"))
        };
        let first = line("first_line")?;
        let last = line("last_line")?;
        if !(element.line_start <= first && first <= last && last <= element.line_end) {
            return Err(EvidenceError::fail(
                "Source span lines are outside the pinned element",
            ));
        }
        Ok(item)
    }
}
