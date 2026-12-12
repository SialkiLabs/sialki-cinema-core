//! Contained immutable-slot CAS journal (cinema-cas-v1).
//!
//! Exclusive create on the next sequence is the cross-process
//! linearization point. The event is flushed and fsynced before its
//! exclusive immutable receipt. A racing reader can see an incomplete
//! tail: it blocks, never skips that tail. There is no automatic
//! overwrite, retry, clock substitution or effect execution. The only
//! deletion is `discard_tail`, which the service calls for one interrupted
//! commit that its protected head recorded as pending and never completed.
//! Hashes detect byte changes; they are not authentication.
//!
//! Governance events (any kind other than LOCAL) require loader-admitted
//! decision contexts and the Layer 4 evaluators. Until that wiring lands
//! they fail closed at the admission boundary, never PASS.

use crate::canonical::{canonicalize, parse_ijson, sha256_bytes, sha256_canonical};
use crate::gates::containment::{
    open_contained_directory, verify_path_containment, ContainedDirectory, ContainmentError,
    ProjectRoot,
};
use crate::gates::report::{Finding, Status};
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

pub const JOURNAL_FORMAT: &str = "cinema-cas-v1";
pub const MAX_RECORD_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_EVENTS: usize = 100_000;
pub(crate) const MAX_ENTRIES: usize = 3 * MAX_EVENTS;
const SAFE_INT_MAX: i64 = 9_007_199_254_740_991;

const KINDS: [&str; 7] = [
    "LOCAL",
    "LEASE_GRANT",
    "LEASE_RELEASE",
    "TRANSITION",
    "EFFECT_INTENT",
    "EFFECT_RESULT",
    "RECONCILIATION",
];

const LOCAL_FORBIDDEN_PAYLOAD_KEYS: [&str; 9] = [
    "state",
    "work_item",
    "work_item_id",
    "lease",
    "external_outcome",
    "provider_request_id",
    "to_state",
    "effect",
    "dispatch",
];

const EVENT_KEYS: [&str; 13] = [
    "record_type",
    "journal_format",
    "project_id",
    "journal_id",
    "sequence",
    "previous_event_sha256",
    "fencing_epoch",
    "kind",
    "decision_at",
    "context",
    "payload",
    "evidence_binding",
    "event_sha256",
];

pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

#[derive(Debug, Clone)]
pub struct JournalIntegrityError {
    pub message: String,
    pub exit_code: i64,
    pub reason: String,
}

impl JournalIntegrityError {
    fn reject(reason: &str) -> Self {
        JournalIntegrityError {
            message: reason.to_string(),
            exit_code: 2,
            reason: reason.to_string(),
        }
    }

    pub(crate) fn block(reason: &str) -> Self {
        JournalIntegrityError {
            message: reason.to_string(),
            exit_code: 3,
            reason: reason.to_string(),
        }
    }
}

impl std::fmt::Display for JournalIntegrityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for JournalIntegrityError {}

impl From<ContainmentError> for JournalIntegrityError {
    fn from(error: ContainmentError) -> Self {
        JournalIntegrityError {
            message: error.message,
            exit_code: error.exit_code,
            reason: error.reason,
        }
    }
}

fn pattern(source: &str) -> regex::Regex {
    regex::Regex::new(source).expect("static journal pattern")
}

fn id_pattern() -> &'static regex::Regex {
    static PATTERN: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    PATTERN.get_or_init(|| pattern(r"^[A-Z][A-Z0-9]*-[A-Za-z0-9][A-Za-z0-9_-]{0,95}$"))
}

fn sha_pattern() -> &'static regex::Regex {
    static PATTERN: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    PATTERN.get_or_init(|| pattern(r"^[a-f0-9]{64}$"))
}

fn entry_pattern() -> &'static regex::Regex {
    static PATTERN: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    PATTERN.get_or_init(|| pattern(r"^(\d{12})\.(event|receipt|recovery)\.json$"))
}

fn instant_pattern() -> &'static regex::Regex {
    static PATTERN: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    PATTERN.get_or_init(|| {
        pattern(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z$")
    })
}

fn object<'a>(
    value: &'a Value,
    reason: &str,
) -> Result<&'a Map<String, Value>, JournalIntegrityError> {
    value
        .as_object()
        .ok_or_else(|| JournalIntegrityError::reject(reason))
}

fn closed<'a>(
    value: &'a Value,
    keys: &[&str],
    reason: &str,
) -> Result<&'a Map<String, Value>, JournalIntegrityError> {
    let data = object(value, reason)?;
    if data.len() != keys.len() || !keys.iter().all(|key| data.contains_key(*key)) {
        return Err(JournalIntegrityError::reject(reason));
    }
    Ok(data)
}

fn id(value: &Value, reason: &str) -> Result<String, JournalIntegrityError> {
    match value.as_str() {
        Some(text) if id_pattern().is_match(text) => Ok(text.to_string()),
        _ => Err(JournalIntegrityError::reject(reason)),
    }
}

fn sha(value: &Value, reason: &str) -> Result<String, JournalIntegrityError> {
    match value.as_str() {
        Some(text) if sha_pattern().is_match(text) => Ok(text.to_string()),
        _ => Err(JournalIntegrityError::reject(reason)),
    }
}

fn int(value: &Value, reason: &str, minimum: i64) -> Result<i64, JournalIntegrityError> {
    match value.as_i64() {
        Some(number) if (minimum..=SAFE_INT_MAX).contains(&number) => Ok(number),
        _ => Err(JournalIntegrityError::reject(reason)),
    }
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month_index = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * month_index + 2) / 5 + day - 1;
    let day_of_era =
        year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146097 + day_of_era - 719468
}

/// UTC-Z nanoseconds, preserving fractional ordering without truncation.
fn instant(value: &Value) -> Result<i128, JournalIntegrityError> {
    let invalid = || JournalIntegrityError::reject("INVALID_TIMESTAMP");
    let text = value.as_str().ok_or_else(invalid)?;
    if text.len() > 40 {
        return Err(invalid());
    }
    let captures = instant_pattern().captures(text).ok_or_else(invalid)?;
    let stamp = captures.get(1).unwrap().as_str();
    let parts: Vec<i64> = stamp
        .split(['-', 'T', ':'])
        .map(|part| part.parse::<i64>().map_err(|_| invalid()))
        .collect::<Result<_, _>>()?;
    let [year, month, day, hour, minute, second] = parts[..] else {
        return Err(invalid());
    };
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let month_days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => 0,
    };
    if !(1..=9999).contains(&year)
        || day < 1
        || day > month_days
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(invalid());
    }
    let fraction = captures.get(2).map(|m| m.as_str()).unwrap_or("");
    let nanos = format!("{fraction:0<9}")
        .parse::<i128>()
        .map_err(|_| invalid())?;
    let seconds = days_from_civil(year, month, day) * 86400
        + hour * 3600
        + minute * 60
        + second;
    Ok(seconds as i128 * 1_000_000_000 + nanos)
}

#[derive(Debug, Clone)]
pub struct JournalRecord {
    pub sequence: i64,
    pub fencing_epoch: i64,
    pub previous_event_sha256: Option<String>,
    pub event_sha256: String,
    pub canonical_bytes: Vec<u8>,
    pub canonical_receipt_bytes: Vec<u8>,
    pub kind: String,
    pub receipt_sha256: Option<String>,
}

impl JournalRecord {
    pub fn payload(&self) -> Value {
        let event = parse_ijson(std::str::from_utf8(&self.canonical_bytes).unwrap())
            .expect("journal record bytes are canonical I-JSON");
        event["payload"].clone()
    }
}

#[derive(Debug)]
pub struct ReplayState {
    pub records: Vec<JournalRecord>,
    pub max_epoch: i64,
    pub unresolved: Vec<(String, i64)>,
    reserved_session_events: usize,
}

fn integrity_finding(status: Status, evidence: Vec<String>, message: &str) -> Finding {
    Finding {
        rule: "I-07".to_string(),
        status,
        evidence,
        message: message.to_string(),
    }
}

impl ReplayState {
    pub(crate) fn integrity_findings(&self) -> Vec<Finding> {
        let Some(last) = self.records.last() else {
            return vec![integrity_finding(
                Status::Blocked,
                vec!["journal_empty_or_absent".to_string()],
                "Journal empty or absent",
            )];
        };
        if !self.unresolved.is_empty() {
            return vec![Finding {
                rule: "I-09".to_string(),
                status: Status::Blocked,
                evidence: self
                    .unresolved
                    .iter()
                    .map(|(request, sequence)| {
                        format!("sequence={sequence};provider_request_id={request}")
                    })
                    .collect(),
                message: "Recorded provider requests require authenticated reconciliation"
                    .to_string(),
            }];
        }
        vec![integrity_finding(
            Status::Pass,
            vec![
                format!("total_events={}", self.records.len()),
                format!("last_sha={}", last.event_sha256),
            ],
            "Entire immutable event/receipt chain verified; hashes are not authentication",
        )]
    }
}

#[derive(Default)]
struct State {
    records: Vec<JournalRecord>,
    max_epoch: i64,
    last_at: Option<i128>,
    reserved_session_events: usize,
}

#[derive(Debug)]
struct SessionCapacity {
    ordinary: usize,
}

impl SessionCapacity {
    const LIFECYCLE_RESERVE: usize = 3;

    fn ordinary_and_audit_ceiling(&self) -> usize {
        // Every seat revocation corresponds to an ordinary seat issuance.
        2 * self.ordinary
    }

    fn admits(&self, count: usize, reserved_session_events: usize, action: &str) -> bool {
        if count < self.ordinary {
            return true;
        }
        match action {
            "seat_revoked" => count - reserved_session_events < self.ordinary_and_audit_ceiling(),
            "session_close" => reserved_session_events < Self::LIFECYCLE_RESERVE,
            "session_open" => reserved_session_events < Self::LIFECYCLE_RESERVE - 1,
            _ => false,
        }
    }
}

#[derive(Debug)]
pub struct WorkJournal {
    root: ProjectRoot,
    path: PathBuf,
    journal_id: String,
    entry_limit: usize,
    session_capacity: Option<SessionCapacity>,
    close_record_limit: usize,
}

impl WorkJournal {
    pub fn new(
        journal_path: &Path,
        root: &ProjectRoot,
        journal_id: &str,
    ) -> Result<WorkJournal, JournalIntegrityError> {
        let journal_id = id(&json!(journal_id), "INVALID_ID")?;
        id(&json!(root.project_id()), "INVALID_ID")?;
        let path = verify_path_containment(journal_path, root)?;
        if path == root.real_path() {
            return Err(ContainmentError::new(
                "Root cannot be the journal store",
                "INVALID_FILE_KIND",
            )
            .into());
        }
        Ok(WorkJournal {
            root: root.clone(),
            path,
            journal_id,
            entry_limit: MAX_ENTRIES,
            session_capacity: None,
            close_record_limit: MAX_RECORD_BYTES,
        })
    }

    pub(crate) fn with_session_capacity(mut self, ordinary_events: usize) -> Self {
        let capacity = SessionCapacity {
            ordinary: ordinary_events,
        };
        // Each service event uses two entries, one event file and one receipt.
        self.entry_limit =
            2 * (capacity.ordinary_and_audit_ceiling() + SessionCapacity::LIFECYCLE_RESERVE);
        self.session_capacity = Some(capacity);
        // A token ID takes 39 bytes with JSON quotes and a comma.
        // Allow room for every issued token and the event header.
        self.close_record_limit = MAX_RECORD_BYTES.max(39 * ordinary_events + 1024);
        self
    }

    pub(crate) fn can_open_session(&self, replay: &ReplayState) -> bool {
        self.session_capacity.as_ref().is_none_or(|capacity| {
            capacity.admits(
                replay.records.len(),
                replay.reserved_session_events,
                "session_open",
            )
        })
    }

    fn record_limit(&self, value: &Value) -> usize {
        if value["kind"] == "LOCAL" && value["payload"]["action"] == "session_close" {
            self.close_record_limit
        } else {
            MAX_RECORD_BYTES
        }
    }

    pub fn event_path(&self, sequence: i64) -> Result<PathBuf, JournalIntegrityError> {
        int(&json!(sequence), "INVALID_SEQUENCE", 1)?;
        Ok(self.path.join(format!("{sequence:012}.event.json")))
    }

    pub fn receipt_path(&self, sequence: i64) -> Result<PathBuf, JournalIntegrityError> {
        int(&json!(sequence), "INVALID_SEQUENCE", 1)?;
        Ok(self.path.join(format!("{sequence:012}.receipt.json")))
    }

    pub fn recovery_path(&self, sequence: i64) -> Result<PathBuf, JournalIntegrityError> {
        int(&json!(sequence), "INVALID_SEQUENCE", 1)?;
        Ok(self.path.join(format!("{sequence:012}.recovery.json")))
    }

    fn open_store(&self, create: bool) -> Result<Option<ContainedDirectory>, JournalIntegrityError> {
        open_contained_directory(&self.path, &self.root, create).map_err(|error| {
            if matches!(error.reason.as_str(), "INVALID_FILE_KIND" | "REPARSE_REJECTED") {
                JournalIntegrityError::block("JOURNAL_NOT_DIRECTORY")
            } else {
                error.into()
            }
        })
    }

    fn entries(
        &self,
        directory: &ContainedDirectory,
        interrupted: Option<i64>,
    ) -> Result<(BTreeSet<i64>, BTreeSet<i64>), JournalIntegrityError> {
        let listing = directory.names()
            .map_err(|_| JournalIntegrityError::block("JOURNAL_UNREADABLE"))?;
        let mut events = BTreeSet::new();
        let mut receipts = BTreeSet::new();
        let mut recoveries = BTreeSet::new();
        for (count, entry) in listing.enumerate() {
            if count >= self.entry_limit {
                return Err(JournalIntegrityError::block("JOURNAL_LIMIT"));
            }
            let name =
                entry.map_err(|_| JournalIntegrityError::block("JOURNAL_UNREADABLE"))?;
            let name = name.to_string_lossy();
            let captures = entry_pattern()
                .captures(&name)
                .ok_or_else(|| JournalIntegrityError::reject("UNEXPECTED_ENTRY"))?;
            let sequence: i64 = captures[1]
                .parse()
                .map_err(|_| JournalIntegrityError::reject("UNEXPECTED_ENTRY"))?;
            if sequence < 1 {
                return Err(JournalIntegrityError::reject("UNEXPECTED_ENTRY"));
            }
            if let Some(interrupted) = interrupted {
                if sequence > interrupted || (sequence == interrupted && &captures[2] == "recovery") {
                    return Err(JournalIntegrityError::reject("UNEXPECTED_ENTRY"));
                }
                if sequence == interrupted {
                    continue;
                }
            }
            match &captures[2] {
                "event" => events.insert(sequence),
                "receipt" => receipts.insert(sequence),
                _ => recoveries.insert(sequence),
            };
        }
        for (index, sequence) in events.iter().enumerate() {
            if *sequence != index as i64 + 1 {
                return Err(JournalIntegrityError::reject("SEQUENCE_GAP"));
            }
        }
        if receipts.union(&recoveries).any(|seq| !events.contains(seq)) {
            return Err(JournalIntegrityError::block("ORPHAN_OR_INFLIGHT_RECEIPT"));
        }
        Ok((events, receipts))
    }

    fn read_record(
        &self,
        directory: &ContainedDirectory,
        path: &Path,
        tail: bool,
        receipt: bool,
    ) -> Result<(Vec<u8>, Value), JournalIntegrityError> {
        let label = if receipt { "RECEIPT" } else { "EVENT" };
        let name = path.file_name().expect("journal entry path includes a filename");
        let limit = if receipt { MAX_RECORD_BYTES } else { self.close_record_limit };
        let raw = directory.read_file(name, limit)
            .map_err(|_| JournalIntegrityError::block(&format!("{label}_UNREADABLE")))?;
        let parsed = std::str::from_utf8(&raw)
            .map_err(|_| ())
            .and_then(|text| parse_ijson(text).map_err(|_| ()));
        let value = match parsed {
            Ok(value) if value.is_object() => value,
            _ => {
                return Err(if tail {
                    JournalIntegrityError::block(&format!("TORN_OR_INFLIGHT_{label}"))
                } else {
                    JournalIntegrityError::reject(&format!("MALFORMED_{label}"))
                });
            }
        };
        if raw.len() > self.record_limit(&value) {
            return Err(JournalIntegrityError::block("RECORD_LIMIT"));
        }
        if canonicalize(&value)
            .map_err(|_| JournalIntegrityError::reject("NONCANONICAL_RECORD"))?
            .as_bytes()
            != raw
        {
            return Err(JournalIntegrityError::reject("NONCANONICAL_RECORD"));
        }
        Ok((raw, value))
    }

    fn time(&self, state: &State, decision_at: &Value) -> Result<i128, JournalIntegrityError> {
        if decision_at.is_null() {
            return Err(JournalIntegrityError::block("DECISION_TIME_MISSING"));
        }
        let at = instant(decision_at)?;
        if state.last_at.is_some_and(|last| at < last) {
            return Err(JournalIntegrityError::reject("CLOCK_REGRESSION"));
        }
        Ok(at)
    }

    fn apply(&self, state: &mut State, event: &Value) -> Result<(), JournalIntegrityError> {
        let kind = event["kind"].as_str().unwrap_or("");
        let payload = object(&event["payload"], "INVALID_PAYLOAD")?;
        let epoch = int(&event["fencing_epoch"], "INVALID_FENCING_EPOCH", 0)?;
        int(&event["sequence"], "INVALID_SEQUENCE", 1)?;
        if kind == "LOCAL" {
            if epoch != state.max_epoch {
                return Err(JournalIntegrityError::reject(if epoch < state.max_epoch {
                    "STALE_FENCING_EPOCH"
                } else {
                    "FORGED_FENCING_EPOCH"
                }));
            }
            if !event["context"].is_null() || !event["decision_at"].is_null() {
                return Err(JournalIntegrityError::reject("INVALID_LOCAL_EVENT"));
            }
            if LOCAL_FORBIDDEN_PAYLOAD_KEYS
                .iter()
                .any(|key| payload.contains_key(*key))
            {
                return Err(JournalIntegrityError::block("TRANSITION_REQUIRES_LEASE_CONTEXT"));
            }
            if let Some(capacity) = &self.session_capacity {
                let count = state.records.len();
                let action = payload
                    .get("action")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                if !capacity.admits(count, state.reserved_session_events, action) {
                    return Err(JournalIntegrityError::block("JOURNAL_LIMIT"));
                }
                if count >= capacity.ordinary && matches!(action, "session_open" | "session_close") {
                    state.reserved_session_events += 1;
                }
            }
            return Ok(());
        }
        self.time(state, &event["decision_at"])?;
        if event.get("admission").is_none_or(Value::is_null) {
            return Err(JournalIntegrityError::block("ADMITTED_CONTEXT_MISSING"));
        }
        // Trusted historical context admission and the governance state
        // machine wire in with the Layer 4 evaluators. Until then no
        // governance event may replay or publish.
        Err(JournalIntegrityError::block("HISTORICAL_CONTEXT_MISSING"))
    }

    fn receipt_body(&self, event: &Value, raw: &[u8], mode: &str) -> Value {
        let mut body = json!({
            "record_type": "cas_receipt",
            "journal_format": JOURNAL_FORMAT,
            "project_id": self.root.project_id(),
            "journal_id": self.journal_id,
            "sequence": event["sequence"],
            "previous_event_sha256": event["previous_event_sha256"],
            "event_sha256": event["event_sha256"],
            "event_bytes_sha256": sha256_bytes(raw),
            "payload_sha256": sha256_canonical(&event["payload"])
                .expect("admitted payload is canonical I-JSON"),
            "fencing_epoch": event["fencing_epoch"],
            "kind": event["kind"],
            "decision_at": event["decision_at"],
            "decision_context_sha256": null,
            "lease_binding": null,
            "evidence_binding": null,
            "provider_request_id": null,
            "mode": mode,
            "recovery_evidence": null,
            "recovery_decision_at": null,
            "recovery_binding": null,
            "recovery_snapshot_sha256": if mode == "RECOVERED" {
                json!(sha256_bytes(raw))
            } else {
                json!(null)
            },
        });
        if !event["context"].is_null() {
            body["decision_context_sha256"] = event["context"]["decision_context_sha256"].clone();
        }
        if event.get("admission").is_some_and(|admission| !admission.is_null()) {
            body["admission"] = event["admission"].clone();
            body["decision_context_sha256"] = event["admission"]["canonical_sha256"].clone();
        }
        body
    }

    fn scan(&self, directory: &ContainedDirectory) -> Result<State, JournalIntegrityError> {
        self.scan_prefix(directory, None)
    }

    fn scan_prefix(&self, directory: &ContainedDirectory, interrupted: Option<i64>) -> Result<State, JournalIntegrityError> {
        let (events, receipts) = self.entries(directory, interrupted)?;
        let mut state = State::default();
        let last_sequence = events.iter().next_back().copied();
        for sequence in &events {
            let tail = Some(*sequence) == last_sequence;
            let (raw, event) = self.read_record(directory, &self.event_path(*sequence)?, tail, false)?;
            let mut keys: Vec<&str> = EVENT_KEYS.to_vec();
            if event.get("admission").is_some() {
                keys.push("admission");
            }
            closed(&event, &keys, "INVALID_EVENT")?;
            if event["kind"] == json!("LOCAL")
                && event.get("admission").is_some_and(|admission| !admission.is_null())
            {
                return Err(JournalIntegrityError::reject("INVALID_LOCAL_EVENT"));
            }
            if event["record_type"] != json!("journal_event")
                || event["journal_format"] != json!(JOURNAL_FORMAT)
                || event["project_id"] != json!(self.root.project_id())
                || event["journal_id"] != json!(self.journal_id)
            {
                return Err(JournalIntegrityError::reject("JOURNAL_IDENTITY_MISMATCH"));
            }
            if int(&event["sequence"], "INVALID_SEQUENCE", 1)? != *sequence {
                return Err(JournalIntegrityError::reject("SEQUENCE_GAP"));
            }
            let expected_prev = state.records.last().map(|record| record.event_sha256.clone());
            if event["previous_event_sha256"] != json!(expected_prev) {
                return Err(JournalIntegrityError::reject("CHAIN_BROKEN"));
            }
            let digest = sha(&event["event_sha256"], "INVALID_DIGEST")?;
            let mut body = event.as_object().unwrap().clone();
            body.remove("event_sha256");
            if sha256_canonical(&Value::Object(body))
                .map_err(|_| JournalIntegrityError::reject("DIGEST_MISMATCH"))?
                != digest
            {
                return Err(JournalIntegrityError::reject("DIGEST_MISMATCH"));
            }
            let kind = event["kind"]
                .as_str()
                .filter(|kind| KINDS.contains(kind))
                .ok_or_else(|| JournalIntegrityError::reject("INVALID_EVENT_KIND"))?;
            self.apply(&mut state, &event)?;
            if !event["evidence_binding"].is_null() {
                return Err(JournalIntegrityError::reject("EVIDENCE_BINDING_MISMATCH"));
            }
            let mut body = self.receipt_body(&event, &raw, "COMMITTED");
            let (receipt_digest, receipt_bytes) = if !receipts.contains(sequence) {
                if !tail {
                    return Err(JournalIntegrityError::reject("RECEIPT_MISSING"));
                }
                return Err(JournalIntegrityError::block("RECEIPT_PENDING"));
            } else {
                let (receipt_bytes, receipt) =
                    self.read_record(directory, &self.receipt_path(*sequence)?, tail, true)?;
                let receipt_digest = sha(
                    receipt.get("receipt_sha256").unwrap_or(&Value::Null),
                    "INVALID_DIGEST",
                )?;
                let mut receipt_body = receipt.as_object().unwrap().clone();
                receipt_body.remove("receipt_sha256");
                if sha256_canonical(&Value::Object(receipt_body))
                    .map_err(|_| JournalIntegrityError::reject("RECEIPT_DIGEST_MISMATCH"))?
                    != receipt_digest
                {
                    return Err(JournalIntegrityError::reject("RECEIPT_DIGEST_MISMATCH"));
                }
                if receipt["mode"] == json!("RECOVERED") {
                    let (snapshot_raw, _) = self.read_record(
                        directory, &self.recovery_path(*sequence)?, tail, false,
                    )?;
                    if snapshot_raw != raw {
                        return Err(JournalIntegrityError::reject("RECOVERY_SNAPSHOT_MISMATCH"));
                    }
                    let recovery = receipt.get("recovery_evidence").unwrap_or(&Value::Null);
                    let recovered_at =
                        receipt.get("recovery_decision_at").unwrap_or(&Value::Null);
                    if !recovery.is_null() {
                        // Authenticated recovery reconciliation wires in
                        // with the Layer 4 evidence evaluators.
                        return Err(JournalIntegrityError::reject("INVALID_RECOVERY"));
                    }
                    if !recovered_at.is_null() {
                        return Err(JournalIntegrityError::block(
                            "RECOVERY_REQUIRES_RECONCILIATION",
                        ));
                    }
                    body = self.receipt_body(&event, &raw, "RECOVERED");
                } else if directory.entry_exists(
                    self.recovery_path(*sequence)?.file_name().expect("recovery filename"),
                )? {
                    return Err(JournalIntegrityError::reject("UNEXPECTED_RECOVERY_SNAPSHOT"));
                }
                let mut receipt_body = receipt.as_object().unwrap().clone();
                receipt_body.remove("receipt_sha256");
                if Value::Object(receipt_body) != body {
                    return Err(JournalIntegrityError::reject("RECEIPT_MISMATCH"));
                }
                (receipt_digest, receipt_bytes)
            };
            state.records.push(JournalRecord {
                sequence: *sequence,
                fencing_epoch: event["fencing_epoch"].as_i64().unwrap_or(0),
                previous_event_sha256: expected_prev,
                event_sha256: digest,
                canonical_bytes: raw,
                canonical_receipt_bytes: receipt_bytes,
                kind: kind.to_string(),
                receipt_sha256: Some(receipt_digest),
            });
        }
        Ok(state)
    }

    pub fn replay(&self) -> Result<ReplayState, JournalIntegrityError> {
        let state = match self.open_store(false)? {
            Some(directory) => self.scan(&directory)?,
            None => State::default(),
        };
        Ok(ReplayState {
            records: state.records,
            max_epoch: state.max_epoch,
            unresolved: Vec::new(),
            reserved_session_events: state.reserved_session_events,
        })
    }

    fn write(
        directory: &ContainedDirectory,
        path: &Path,
        raw: &[u8],
        failure: &str,
        exclusive_event: bool,
    ) -> Result<(), JournalIntegrityError> {
        let name = path.file_name().expect("journal entry path includes a filename");
        let mut file = directory.create_file(name).map_err(|error| {
            if exclusive_event && error.kind() == std::io::ErrorKind::AlreadyExists {
                JournalIntegrityError::reject("CAS_SEQUENCE_CONFLICT")
            } else {
                JournalIntegrityError::block(failure)
            }
        })?;
        use std::io::Write;
        file.write_all(raw).map_err(|_| {
            if exclusive_event {
                JournalIntegrityError::block("PARTIAL_APPEND")
            } else {
                JournalIntegrityError::block(failure)
            }
        })?;
        file.sync_all().map_err(|_| {
            if exclusive_event {
                JournalIntegrityError::block("PARTIAL_APPEND")
            } else {
                JournalIntegrityError::block(failure)
            }
        })?;
        Ok(())
    }

    pub fn commit_cas(
        &self,
        expected_sequence: i64,
        expected_prev_sha: Option<&str>,
        fencing_epoch: i64,
        payload: &Value,
        kind: &str,
        decision_at: Option<&str>,
    ) -> Result<JournalRecord, JournalIntegrityError> {
        self.commit_prepared(expected_sequence, expected_prev_sha, fencing_epoch, payload, (kind, decision_at), |_| Ok(()))
    }

    pub(crate) fn commit_prepared(
        &self,
        expected_sequence: i64,
        expected_prev_sha: Option<&str>,
        fencing_epoch: i64,
        payload: &Value,
        (kind, decision_at): (&str, Option<&str>),
        prepare: impl FnOnce(&str) -> Result<(), JournalIntegrityError>,
    ) -> Result<JournalRecord, JournalIntegrityError> {
        int(&json!(expected_sequence), "INVALID_SEQUENCE", 1)?;
        int(&json!(fencing_epoch), "INVALID_FENCING_EPOCH", 0)?;
        if let Some(previous) = expected_prev_sha {
            sha(&json!(previous), "INVALID_DIGEST")?;
        }
        let directory = self.open_store(false)?;
        let mut state = match &directory {
            Some(directory) => self.scan(directory)?,
            None => State::default(),
        };
        if expected_sequence != state.records.len() as i64 + 1 {
            return Err(JournalIntegrityError::reject("CAS_SEQUENCE_CONFLICT"));
        }
        let previous = state.records.last().map(|record| record.event_sha256.clone());
        if expected_prev_sha != previous.as_deref() {
            return Err(JournalIntegrityError::reject("CAS_DIGEST_CONFLICT"));
        }
        if !KINDS.contains(&kind) {
            return Err(JournalIntegrityError::reject("INVALID_EVENT_KIND"));
        }
        let snapshot = canonicalize(payload)
            .map_err(|_| JournalIntegrityError::reject("INVALID_PAYLOAD"))?;
        let snapshot = parse_ijson(&snapshot)
            .map_err(|_| JournalIntegrityError::reject("INVALID_PAYLOAD"))?;
        object(&snapshot, "INVALID_PAYLOAD")?;
        let mut event = json!({
            "record_type": "journal_event",
            "journal_format": JOURNAL_FORMAT,
            "project_id": self.root.project_id(),
            "journal_id": self.journal_id,
            "sequence": expected_sequence,
            "previous_event_sha256": previous,
            "fencing_epoch": fencing_epoch,
            "kind": kind,
            "decision_at": decision_at,
            "context": null,
            "payload": snapshot,
            "evidence_binding": null,
        });
        if kind != "LOCAL" {
            // Governance publication requires a loader-admitted decision
            // context; the trusted admission adapter wires in at Layer 4.
            return Err(JournalIntegrityError::block("ADMITTED_CONTEXT_MISSING"));
        }
        self.apply(&mut state, &event)?;
        event["event_sha256"] = json!(sha256_canonical(&event)
            .map_err(|_| JournalIntegrityError::reject("INVALID_PAYLOAD"))?);
        let raw = canonicalize(&event)
            .map_err(|_| JournalIntegrityError::reject("INVALID_PAYLOAD"))?;
        let mut body = self.receipt_body(&event, raw.as_bytes(), "COMMITTED");
        body["receipt_sha256"] = json!(sha256_canonical(&body)
            .map_err(|_| JournalIntegrityError::reject("INVALID_PAYLOAD"))?);
        let receipt_raw = canonicalize(&body)
            .map_err(|_| JournalIntegrityError::reject("INVALID_PAYLOAD"))?;
        if raw.len() > self.record_limit(&event) || receipt_raw.len() > MAX_RECORD_BYTES {
            return Err(JournalIntegrityError::block("RECORD_LIMIT"));
        }
        let directory = match directory {
            Some(directory) => directory,
            None => {
                let created = self.open_store(true)?
                    .ok_or_else(|| JournalIntegrityError::block("JOURNAL_UNREADABLE"))?;
                if !self.scan(&created)?.records.is_empty() {
                    return Err(JournalIntegrityError::reject("CAS_SEQUENCE_CONFLICT"));
                }
                created
            }
        };
        prepare(event["event_sha256"].as_str().expect("prepared event digest"))?;
        Self::write(
            &directory,
            &self.event_path(expected_sequence)?,
            raw.as_bytes(),
            "EVENT_WRITE_FAILED",
            true,
        )?;
        Self::write(
            &directory,
            &self.receipt_path(expected_sequence)?,
            receipt_raw.as_bytes(),
            "RECEIPT_WRITE_FAILED",
            false,
        )?;
        directory.sync().map_err(|_| JournalIntegrityError::block("RECEIPT_WRITE_FAILED"))?;
        Ok(JournalRecord {
            sequence: expected_sequence,
            fencing_epoch,
            previous_event_sha256: previous,
            event_sha256: event["event_sha256"].as_str().unwrap().to_string(),
            canonical_bytes: raw.into_bytes(),
            canonical_receipt_bytes: receipt_raw.into_bytes(),
            kind: kind.to_string(),
            receipt_sha256: body["receipt_sha256"].as_str().map(str::to_string),
        })
    }

    /// Verifies the protected prefix before removing an interrupted append.
    pub(crate) fn discard_tail(&self, sequence: i64, previous: Option<&str>, expected: &str) -> Result<(), JournalIntegrityError> {
        int(&json!(sequence), "INVALID_SEQUENCE", 1)?;
        let directory = self.open_store(false)?.ok_or_else(|| JournalIntegrityError::block("JOURNAL_UNREADABLE"))?;
        let prefix = self.scan_prefix(&directory, Some(sequence))?;
        if prefix.records.len() as i64 + 1 != sequence
            || prefix.records.last().map(|record| record.event_sha256.as_str()) != previous
        {
            return Err(JournalIntegrityError::reject("PROTECTED_HEAD_MISMATCH"));
        }
        let event_path = self.event_path(sequence)?;
        let event_name = event_path.file_name().expect("journal entry filename");
        if directory.entry_exists(event_name)? {
            match self.read_record(&directory, &event_path, true, false) {
                Ok((_, event)) if event["event_sha256"].as_str() == Some(expected) => {}
                Err(error) if error.reason == "TORN_OR_INFLIGHT_EVENT" => {}
                _ => return Err(JournalIntegrityError::reject("PROTECTED_HEAD_MISMATCH")),
            }
        }
        for kind in ["receipt", "event"] {
            let name = format!("{sequence:012}.{kind}.json");
            match directory.remove_file(std::ffi::OsStr::new(&name)) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(JournalIntegrityError::block("JOURNAL_UNREADABLE")),
            }
        }
        directory.sync().map_err(|_| JournalIntegrityError::block("JOURNAL_UNREADABLE"))
    }

    pub fn check_integrity(&self) -> Vec<Finding> {
        match self.replay() {
            Ok(state) => state.integrity_findings(),
            Err(error) => vec![integrity_finding(
                if error.exit_code == 3 {
                    Status::Blocked
                } else {
                    Status::Fail
                },
                vec![error.reason],
                &error.message,
            )],
        }
    }
}
