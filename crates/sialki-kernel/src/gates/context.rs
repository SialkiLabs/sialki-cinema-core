//! Indexed offline evidence admission across candidate and installation
//! boundaries.
//!
//! The installation trust index is operator controlled, never supplied by
//! a candidate. Hash pins establish exact admitted bytes, not signatures
//! or consent. No trust entries are auto created. A missing context is
//! unevaluable (None); an invalid supplied context fails closed as
//! CONTEXT_INVALID with exit 3, while containment errors propagate
//! unchanged.

use crate::canonical::{canonicalize, parse_ijson, sha256_bytes, sha256_canonical};
use crate::gates::containment::{
    read_contained_bytes, ContainmentError, ProjectRoot, MAX_CONTAINED_BYTES,
};
use crate::gates::digests::check_digests;
use crate::gates::identity::revision_key;
use crate::gates::report::Status;
use crate::gates::schemas::KernelSchemas;
use serde_json::{json, Value};
use std::collections::{btree_map::Entry, BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;

const ID_KEYS: [&str; 13] = [
    "approval_id",
    "rights_record_id",
    "tombstone_id",
    "evidence_id",
    "journal_id",
    "bible_id",
    "safety_review_id",
    "manifest_id",
    "certification_id",
    "request_id",
    "packet_id",
    "review_id",
    "claim_id",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct DecisionTime {
    year: u32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
    micro: u32,
}

impl DecisionTime {
    pub(super) fn offset_minutes(self, minutes: i64) -> Option<Self> {
        let date = time::Date::from_calendar_date(
            self.year as i32,
            time::Month::try_from(self.month as u8).ok()?,
            self.day as u8,
        )
        .ok()?;
        let utc = date
            .with_hms_micro(
                self.hour as u8,
                self.minute as u8,
                self.second as u8,
                self.micro,
            )
            .ok()?
            .assume_utc();
        let result = utc.checked_add(time::Duration::seconds(minutes.checked_mul(60)?))?;
        (1..=9999)
            .contains(&result.year())
            .then(|| Self::from_utc(result))
    }

    pub(crate) fn from_utc(now: time::OffsetDateTime) -> Self {
        Self {
            year: u32::try_from(now.year()).unwrap_or(0),
            month: now.month() as u32,
            day: u32::from(now.day()),
            hour: u32::from(now.hour()),
            minute: u32::from(now.minute()),
            second: u32::from(now.second()),
            micro: now.microsecond(),
        }
    }
}

fn decision_time_pattern() -> &'static regex::Regex {
    static PATTERN: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    PATTERN.get_or_init(|| {
        regex::Regex::new(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$")
            .expect("static decision time pattern")
    })
}

pub fn decision_time(value: &str) -> Result<DecisionTime, String> {
    let invalid =
        || "Decision timestamps require UTC-Z and at most six fractional digits".to_string();
    if !decision_time_pattern().is_match(value) {
        return Err(invalid());
    }
    let core = &value[..value.len() - 1];
    let (stamp, fraction) = match core.split_once('.') {
        Some((stamp, fraction)) => (stamp, fraction),
        None => (core, ""),
    };
    let parts: Vec<u32> = stamp
        .split(['-', 'T', ':'])
        .map(|part| part.parse::<u32>().map_err(|_| invalid()))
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
    if year < 1 || day < 1 || day > month_days || hour > 23 || minute > 59 || second > 59 {
        return Err(invalid());
    }
    let micro = format!("{fraction:0<6}")
        .parse::<u32>()
        .map_err(|_| invalid())?;
    Ok(DecisionTime {
        year,
        month,
        day,
        hour,
        minute,
        second,
        micro,
    })
}

#[cfg(test)]
thread_local! {
    pub(crate) static RECORD_DECODES: std::cell::RefCell<Option<Vec<String>>> = const {
        std::cell::RefCell::new(None)
    };
}

fn json_object(raw: &[u8]) -> Result<Value, String> {
    let text =
        std::str::from_utf8(raw).map_err(|_| "Indexed records must be UTF-8 JSON".to_string())?;
    #[cfg(test)]
    RECORD_DECODES.with_borrow_mut(|decodes| {
        if let Some(decodes) = decodes {
            decodes.push(sha256_bytes(raw));
        }
    });
    let value = parse_ijson(text)?;
    if !value.is_object() {
        return Err("Indexed records must be JSON objects".to_string());
    }
    Ok(value)
}

fn cached_contained_json<'a>(
    cache: &'a mut BTreeMap<String, Arc<Value>>,
    raw_sha256: String,
    raw: &[u8],
) -> Result<&'a Arc<Value>, AdmitError> {
    match cache.entry(raw_sha256) {
        Entry::Occupied(entry) => Ok(entry.into_mut()),
        Entry::Vacant(entry) => {
            let value = json_object(raw).map_err(|_| AdmitError::Invalid)?;
            Ok(entry.insert(Arc::new(value)))
        }
    }
}

pub(super) fn exact_i64(value: &Value) -> Option<i64> {
    const LIMIT: i64 = 9_007_199_254_740_991;
    value.as_i64().filter(|i| (-LIMIT..=LIMIT).contains(i))
}

#[derive(Debug, Clone)]
pub struct TrustedEvidence {
    pub canonical_bytes: Vec<u8>,
    pub raw_sha256: String,
    record: Value,
}

impl TrustedEvidence {
    pub fn record(&self) -> Value {
        self.record.clone()
    }

    pub fn record_ref(&self) -> &Value {
        &self.record
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecordLocation {
    Record(usize),
    WorkItem {
        record_index: usize,
        item_index: usize,
    },
    Ambiguous,
}

fn insert_record_location(
    index: &mut BTreeMap<String, RecordLocation>,
    id: &str,
    location: RecordLocation,
) {
    index
        .entry(id.to_string())
        .and_modify(|existing| *existing = RecordLocation::Ambiguous)
        .or_insert(location);
}

fn index_record(index: &mut BTreeMap<String, RecordLocation>, record_index: usize, record: &Value) {
    let mut seen = [""; ID_KEYS.len() + 1];
    let mut seen_len = 0usize;
    for key in std::iter::once("artifact_id").chain(ID_KEYS) {
        if let Some(id) = record.get(key).and_then(Value::as_str) {
            if !seen[..seen_len].contains(&id) {
                seen[seen_len] = id;
                seen_len += 1;
                insert_record_location(index, id, RecordLocation::Record(record_index));
            }
        }
    }
    if let Some(items) = record.get("work_items").and_then(Value::as_array) {
        for (item_index, item) in items.iter().enumerate() {
            if let Some(id) = item.get("work_item_id").and_then(Value::as_str) {
                insert_record_location(
                    index,
                    id,
                    RecordLocation::WorkItem {
                        record_index,
                        item_index,
                    },
                );
            }
        }
    }
}

fn index_trusted_evidence(
    evidence: &[(String, TrustedEvidence)],
) -> BTreeMap<String, Option<usize>> {
    let mut index = BTreeMap::new();
    for (position, (evidence_id, _)) in evidence.iter().enumerate() {
        index
            .entry(evidence_id.clone())
            .and_modify(|existing| *existing = None)
            .or_insert(Some(position));
    }
    index
}

#[derive(Debug)]
pub struct DecisionContext {
    data: Value,
    raw_sha256: String,
    indexed_records: Vec<(String, Value)>,
    record_index: BTreeMap<String, RecordLocation>,
    revisions: HashMap<Vec<String>, Option<usize>>,
    trusted_evidence: Vec<(String, TrustedEvidence)>,
    trusted_evidence_index: BTreeMap<String, Option<usize>>,
    index_authenticated: bool,
    contained_content: BTreeMap<String, Vec<u8>>,
    contained_json: BTreeMap<String, Arc<Value>>,
}

impl DecisionContext {
    pub fn data(&self) -> Value {
        self.data.clone()
    }

    pub fn data_ref(&self) -> &Value {
        &self.data
    }

    pub fn raw_sha256(&self) -> &str {
        &self.raw_sha256
    }

    pub fn records(&self) -> Vec<(String, Value)> {
        self.indexed_records.clone()
    }

    pub fn indexed_records_slice(&self) -> &[(String, Value)] {
        &self.indexed_records
    }

    pub fn graph_complete(&self) -> bool {
        self.index_authenticated && self.data["graph_complete"] == json!(true)
    }

    pub fn trusted_evidence_ref(&self, evidence_id: &str) -> Option<&TrustedEvidence> {
        let index = (*self.trusted_evidence_index.get(evidence_id)?)?;
        self.trusted_evidence.get(index).map(|(_, item)| item)
    }

    pub fn evidence(&self, evidence_id: &str) -> Option<&TrustedEvidence> {
        self.trusted_evidence_ref(evidence_id)
    }

    pub fn trusted_evidence(&self) -> Vec<(String, Value)> {
        self.trusted_evidence
            .iter()
            .map(|(key, item)| (key.clone(), item.record()))
            .collect()
    }

    pub fn trusted_evidence_slice(&self) -> &[(String, TrustedEvidence)] {
        &self.trusted_evidence
    }

    pub fn record_ref(&self, record_id: &str) -> Option<&Value> {
        match self.record_index.get(record_id).copied()? {
            RecordLocation::Record(record_index) => self
                .indexed_records
                .get(record_index)
                .map(|(_, record)| record),
            RecordLocation::WorkItem {
                record_index,
                item_index,
            } => self
                .indexed_records
                .get(record_index)
                .and_then(|(_, record)| record.get("work_items"))
                .and_then(Value::as_array)
                .and_then(|items| items.get(item_index)),
            RecordLocation::Ambiguous => None,
        }
    }

    pub fn record(&self, record_id: &str) -> Option<Value> {
        self.record_ref(record_id).cloned()
    }

    pub fn resolve_revision(&self, pointer: &Value) -> Option<Value> {
        self.revision(pointer).cloned()
    }

    pub(crate) fn revision(&self, pointer: &Value) -> Option<&Value> {
        let index = (*self.revisions.get(&revision_key(pointer)?)?)?;
        Some(&self.indexed_records[index].1)
    }

    pub fn content_bytes(&self, pointer: &Value) -> Option<&[u8]> {
        let envelope = self.revision(pointer)?;
        self.contained_content
            .get(envelope["content_path"].as_str()?)
            .map(Vec::as_slice)
    }

    pub(crate) fn matches_content_path(&self, pointer: &Value, path: &str) -> bool {
        self.revision(pointer)
            .and_then(|record| record["content_path"].as_str())
            == Some(path)
            && self.contained_content.contains_key(path)
    }

    pub fn content_record(&self, pointer: &Value) -> Option<Value> {
        let path = self.revision(pointer)?["content_path"].as_str()?;
        self.contained_json
            .get(path)
            .map(|payload| payload.as_ref().clone())
            .or_else(|| json_object(self.contained_content.get(path)?).ok())
    }

    pub fn content_record_shared(&self, pointer: &Value) -> Option<Arc<Value>> {
        let path = self.revision(pointer)?["content_path"].as_str()?;
        self.contained_json.get(path).map(Arc::clone).or_else(|| {
            json_object(self.contained_content.get(path)?)
                .ok()
                .map(Arc::new)
        })
    }
}

fn tag_schema(tag: &str) -> Option<(&'static str, Option<&'static str>)> {
    match tag {
        "approval" => Some(("approval-and-rights", Some("approval"))),
        "right" => Some(("approval-and-rights", Some("right"))),
        "tombstone" => Some(("approval-and-rights", Some("tombstone"))),
        "runtime_evidence" => Some(("work-journal", Some("runtime_evidence"))),
        "fact_check_disposition" => Some(("approval-and-rights", Some("fact_check_disposition"))),
        "participant_safety_review" => {
            Some(("approval-and-rights", Some("participant_safety_review")))
        }
        "drift_audit" => Some(("production-bible", Some("drift_audit_manifest"))),
        "audio_certification" => Some(("production-bible", Some("audio_certification_record"))),
        "generation_request" => Some(("production-bible", Some("three_layer_generation_request"))),
        "blind_packet" => Some(("blind-critic-packet", Some("packet"))),
        "blind_review" => Some(("blind-critic-packet", Some("review"))),
        _ => None,
    }
}

fn trust_schema() -> Value {
    let id = json!({
        "type": "string",
        "pattern": "^[A-Z][A-Z0-9]*-[A-Za-z0-9][A-Za-z0-9_-]{0,95}$",
        "maxLength": 110,
    });
    let hash = json!({"type": "string", "pattern": "^[a-f0-9]{64}$"});
    json!({
        "type": "object", "additionalProperties": false,
        "required": ["schema_version", "evidence", "contexts"],
        "properties": {
            "schema_version": {"const": "1.1.0"},
            "evidence": {"type": "array", "maxItems": 10000, "uniqueItems": true, "items": {
                "type": "object", "additionalProperties": false,
                "required": ["project_id", "evidence_id", "issuer_id", "content_sha256"],
                "properties": {"project_id": id, "evidence_id": id,
                               "issuer_id": id, "content_sha256": hash}}},
            "contexts": {"type": "array", "maxItems": 10000, "uniqueItems": true, "items": {
                "type": "object", "additionalProperties": false,
                "required": ["project_id", "content_sha256"],
                "properties": {"project_id": id, "content_sha256": hash}}},
        },
    })
}

enum AdmitError {
    Containment(ContainmentError),
    Invalid,
}

impl From<ContainmentError> for AdmitError {
    fn from(error: ContainmentError) -> Self {
        AdmitError::Containment(error)
    }
}

pub fn load_decision_context(
    root: &ProjectRoot,
    installation_root: &ProjectRoot,
    context_path: Option<&Path>,
) -> Result<Option<DecisionContext>, ContainmentError> {
    load_context(root, context_path, || {
        if installation_root.real_path() == root.real_path() {
            return Ok(None);
        }
        let path = Path::new(crate::state::TRUST_INDEX_FILE);
        if !installation_root.real_path().join(path).exists() {
            return Ok(None);
        }
        Ok(Some(read_contained_bytes(
            path,
            installation_root,
            MAX_CONTAINED_BYTES,
        )?))
    })
}

pub(crate) fn load_private_context(
    root: &ProjectRoot,
    private: &crate::state::PrivateState,
) -> Result<Option<DecisionContext>, ContainmentError> {
    load_context(root, None, || {
        private
            .read_private(
                Path::new(crate::state::TRUST_INDEX_FILE),
                MAX_CONTAINED_BYTES,
            )
            .map_err(|_| AdmitError::Invalid)
    })
}

fn load_context(
    root: &ProjectRoot,
    context_path: Option<&Path>,
    trust: impl FnOnce() -> Result<Option<Vec<u8>>, AdmitError>,
) -> Result<Option<DecisionContext>, ContainmentError> {
    let default_path = root
        .root_path()
        .join(".cinema-council")
        .join("context.json");
    let path = context_path.unwrap_or(&default_path);
    match path.symlink_metadata() {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => {
            return Err(ContainmentError::new(
                "Runtime context path could not be inspected",
                "CONTEXT_INVALID",
            ))
        }
        Ok(_) => {}
    }
    match trust().and_then(|raw| admit(root, path, raw.as_deref())) {
        Ok(context) => Ok(Some(context)),
        Err(AdmitError::Containment(error)) => Err(error),
        Err(AdmitError::Invalid) => Err(ContainmentError::new(
            "Runtime context or evidence admission failed",
            "CONTEXT_INVALID",
        )),
    }
}

fn admit_schema(
    work: &mut super::evaluation::Evaluation,
    value: &Value,
    validate: impl FnOnce() -> bool,
) -> Result<(), AdmitError> {
    if work.meter(value) && validate() {
        Ok(())
    } else {
        Err(AdmitError::Invalid)
    }
}

fn admit(
    root: &ProjectRoot,
    path: &Path,
    trust: Option<&[u8]>,
) -> Result<DecisionContext, AdmitError> {
    let trust = trust
        .map(json_object)
        .transpose()
        .map_err(|_| AdmitError::Invalid)?
        .unwrap_or_else(|| json!({"schema_version": "1.1.0", "evidence": [], "contexts": []}));
    let schemas = KernelSchemas::load().map_err(|_| AdmitError::Invalid)?;
    // Admission and I-01 have structural limits independent of semantic evaluation.
    let mut admission = super::evaluation::Evaluation::with_budget(250_000);
    admit_schema(&mut admission, &trust, || {
        schemas.is_valid_value(&trust, &trust_schema())
    })?;
    let raw_context = read_contained_bytes(path, root, MAX_CONTAINED_BYTES)?;
    let data = json_object(&raw_context).map_err(|_| AdmitError::Invalid)?;
    admit_schema(&mut admission, &data, || {
        schemas.is_valid(&data, "work-journal", Some("decision_context"))
    })?;
    if data["project_id"].as_str() != Some(root.project_id()) {
        return Err(AdmitError::Invalid);
    }
    let at = decision_time(data["decision_at"].as_str().ok_or(AdmitError::Invalid)?)
        .map_err(|_| AdmitError::Invalid)?;

    let mut paths: HashSet<String> = HashSet::new();
    let mut identities: HashSet<(String, String)> = HashSet::new();
    let mut records = Vec::new();
    let mut record_index = BTreeMap::new();
    let mut revisions = HashMap::new();
    let mut contents: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut contained_json = BTreeMap::new();
    let mut json_contents = BTreeMap::new();
    let mut total_bytes = raw_context.len();
    let mut admitted: Vec<(String, TrustedEvidence)> = Vec::new();

    for entry in data["records"].as_array().ok_or(AdmitError::Invalid)? {
        let relative = entry["path"].as_str().ok_or(AdmitError::Invalid)?;
        if !paths.insert(relative.to_lowercase()) {
            return Err(AdmitError::Invalid);
        }
        let raw = read_contained_bytes(Path::new(relative), root, MAX_CONTAINED_BYTES)?;
        let raw_sha256 = sha256_bytes(&raw);
        if raw_sha256 != entry["content_sha256"].as_str().unwrap_or("") {
            return Err(AdmitError::Invalid);
        }
        let record = cached_contained_json(&mut contained_json, raw_sha256.clone(), &raw)?
            .as_ref()
            .clone();
        if record["project_id"].as_str() != Some(root.project_id()) {
            return Err(AdmitError::Invalid);
        }
        let tag = record.get("record_type").and_then(Value::as_str);
        let (schema_name, definition) = if let Some(mapped) = tag.and_then(tag_schema) {
            mapped
        } else if record.get("kind").is_some() && record.get("artifact_id").is_some() {
            ("artifact-envelope", None)
        } else if record.get("bible_id").is_some() {
            ("production-bible", None)
        } else if record.get("journal_id").is_some() {
            ("work-journal", None)
        } else {
            return Err(AdmitError::Invalid);
        };
        admit_schema(&mut admission, &record, || {
            schemas.is_valid(&record, schema_name, definition)
        })?;
        total_bytes += raw.len();
        if schema_name == "artifact-envelope" {
            let content_path = record["content_path"].as_str().ok_or(AdmitError::Invalid)?;
            if !contents.contains_key(content_path) {
                let bytes =
                    read_contained_bytes(Path::new(content_path), root, MAX_CONTAINED_BYTES)?;
                total_bytes += bytes.len();
                contents.insert(content_path.to_string(), bytes);
            }
            let content = &contents[content_path];
            if check_digests(&record, None, Some(content))
                .iter()
                .any(|finding| finding.status != Status::Pass)
            {
                return Err(AdmitError::Invalid);
            }
            if record["media_type"] == json!("application/json")
                && !json_contents.contains_key(content_path)
            {
                let payload =
                    cached_contained_json(&mut contained_json, sha256_bytes(content), content)?;
                if let Some((payload_schema, payload_definition)) = payload
                    .get("record_type")
                    .and_then(Value::as_str)
                    .and_then(tag_schema)
                {
                    if payload["project_id"].as_str() != Some(root.project_id()) {
                        return Err(AdmitError::Invalid);
                    }
                    admit_schema(&mut admission, payload, || {
                        schemas.is_valid(payload, payload_schema, payload_definition)
                    })?;
                }
                json_contents.insert(content_path.to_string(), Arc::clone(payload));
            }
        }
        if total_bytes > MAX_CONTAINED_BYTES {
            return Err(AdmitError::Invalid);
        }
        let label = tag.unwrap_or(schema_name).to_string();
        let identity = if record.get("artifact_id").is_some() {
            Some((
                label,
                format!(
                    "{}@{}",
                    record["artifact_id"].as_str().unwrap_or(""),
                    record["revision_id"].as_str().unwrap_or("")
                ),
            ))
        } else {
            ID_KEYS
                .iter()
                .find(|key| record.get(**key).is_some())
                .map(|key| {
                    (
                        label.clone(),
                        record[*key].as_str().unwrap_or("").to_string(),
                    )
                })
        };
        let identity = identity.ok_or(AdmitError::Invalid)?;
        if !identities.insert(identity) {
            return Err(AdmitError::Invalid);
        }
        let is_evidence = tag == Some("runtime_evidence");
        let canonical = canonicalize(&record).map_err(|_| AdmitError::Invalid)?;
        if is_evidence {
            let mut body = record.as_object().ok_or(AdmitError::Invalid)?.clone();
            body.remove("content_sha256");
            if sha256_canonical(&Value::Object(body)).map_err(|_| AdmitError::Invalid)?
                != record["content_sha256"].as_str().unwrap_or("")
            {
                return Err(AdmitError::Invalid);
            }
            let checked = decision_time(record["checked_at"].as_str().ok_or(AdmitError::Invalid)?)
                .map_err(|_| AdmitError::Invalid)?;
            if checked > at {
                return Err(AdmitError::Invalid);
            }
            if let Some(expiry) = record["expires_at"].as_str() {
                if decision_time(expiry).map_err(|_| AdmitError::Invalid)? <= at {
                    return Err(AdmitError::Invalid);
                }
            }
            let pin = json!({
                "project_id": root.project_id(),
                "evidence_id": record["evidence_id"],
                "issuer_id": record["issuer_id"],
                "content_sha256": raw_sha256,
            });
            if trust["evidence"]
                .as_array()
                .ok_or(AdmitError::Invalid)?
                .contains(&pin)
            {
                admitted.push((
                    record["evidence_id"]
                        .as_str()
                        .ok_or(AdmitError::Invalid)?
                        .to_string(),
                    TrustedEvidence {
                        canonical_bytes: canonical.into_bytes(),
                        raw_sha256,
                        record: record.clone(),
                    },
                ));
            }
        }
        if let Some(key) = revision_key(&record) {
            revisions
                .entry(key)
                .and_modify(|index| *index = None)
                .or_insert(Some(records.len()));
        }
        index_record(&mut record_index, records.len(), &record);
        records.push((relative.to_string(), record));
    }

    let raw_sha256 = sha256_bytes(&raw_context);
    let context_pin = json!({"project_id": root.project_id(), "content_sha256": raw_sha256});
    let index_authenticated = trust["contexts"]
        .as_array()
        .ok_or(AdmitError::Invalid)?
        .contains(&context_pin);
    canonicalize(&data).map_err(|_| AdmitError::Invalid)?;
    let trusted_evidence_index = index_trusted_evidence(&admitted);
    Ok(DecisionContext {
        data,
        raw_sha256,
        indexed_records: records,
        record_index,
        revisions,
        trusted_evidence: admitted,
        trusted_evidence_index,
        index_authenticated,
        contained_content: contents,
        contained_json: json_contents,
    })
}

#[cfg(test)]
impl DecisionContext {
    pub(crate) fn from_test_parts(
        data: Value,
        raw_sha256: String,
        indexed_records: Vec<(String, Value)>,
        trusted_evidence: Vec<(String, Value)>,
        index_authenticated: bool,
        contained_content: BTreeMap<String, Vec<u8>>,
    ) -> Self {
        let mut record_index = BTreeMap::new();
        let mut revisions = HashMap::new();
        for (position, (_, record)) in indexed_records.iter().enumerate() {
            if let Some(key) = revision_key(record) {
                revisions
                    .entry(key)
                    .and_modify(|index| *index = None)
                    .or_insert(Some(position));
            }
            index_record(&mut record_index, position, record);
        }
        let trusted_evidence: Vec<(String, TrustedEvidence)> = trusted_evidence
            .into_iter()
            .map(|(id, record)| {
                let canonical = canonicalize(&record).unwrap_or_default().into_bytes();
                let digest = sha256_bytes(&canonical);
                (
                    id,
                    TrustedEvidence {
                        canonical_bytes: canonical,
                        raw_sha256: digest,
                        record,
                    },
                )
            })
            .collect();
        let trusted_evidence_index = index_trusted_evidence(&trusted_evidence);
        Self {
            data,
            raw_sha256,
            indexed_records,
            record_index,
            revisions,
            trusted_evidence,
            trusted_evidence_index,
            index_authenticated,
            contained_content,
            contained_json: BTreeMap::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admission_stops_before_the_schema_callback_on_aggregate_exhaustion() {
        let mut work = super::super::evaluation::Evaluation::with_budget(250_000);
        assert!(admit_schema(&mut work, &json!([null]), || true).is_ok());
        let oversized = json!({"unknown":vec![Value::Null;249_997]});
        assert!(admit_schema(&mut work, &oversized, || panic!("schema reached")).is_err());
        assert!(work.budget_exceeded);
    }

    #[test]
    fn raw_numbers_are_classified_before_rounding() {
        let decode = |token: &str| json_object(format!(r#"{{"move_min":{token}}}"#).as_bytes());
        for token in ["10.0000000000000001", "-10.0000000000000001", "1e20",
            "9007199254740992.0", "1e-9999", "1e999999999999999999999", "90071992547409911e-1"] {
            assert!(decode(token).is_err(), "{token}");
        }
        for token in ["11", "11.0", "11.000", "1.1e1", "1100e-2", "0.011E+3"] {
            assert_eq!(decode(token).unwrap(), json!({"move_min":11}));
        }
        assert_eq!(decode("-0.0").unwrap()["move_min"].as_i64(), Some(0));
        assert_eq!(decode("900719925474099100e-2").unwrap()["move_min"].as_i64(), Some(9_007_199_254_740_991));
        let value = json_object(br#"{"dimensions_m":[1.5],"label":"10.0000000000000001"}"#).unwrap();
        assert_eq!(value["dimensions_m"][0], json!(1.5));
        assert_eq!(exact_i64(&value["dimensions_m"][0]), None);
    }

    #[test]
    fn exact_integer_boundaries_reject_fractional_and_unsafe_values() {
        for n in [-9_007_199_254_740_991i64, -11, 0, 11, 9_007_199_254_740_991] {
            assert_eq!(exact_i64(&json!(n)), Some(n));
            assert_eq!(exact_i64(&json!(n as f64)), None);
        }
        for n in [
            json!(9_007_199_254_740_992i64),
            json!(-9_007_199_254_740_992.0),
            json!(1.5),
            json!(false),
            json!("11"),
            Value::Null,
        ] {
            assert_eq!(exact_i64(&n), None);
        }
        for raw in [r#"{"n":9007199254740992}"#, r#"{"n":9007199254740992.0}"#] {
            assert!(json_object(raw.as_bytes()).is_err());
        }
    }

    fn scan_record_linear(context: &DecisionContext, record_id: &str) -> Option<Value> {
        let mut matches = Vec::new();
        for (_, record) in context.indexed_records_slice() {
            if std::iter::once("artifact_id")
                .chain(ID_KEYS)
                .any(|key| record.get(key).and_then(Value::as_str) == Some(record_id))
            {
                matches.push(record.clone());
            }
            if let Some(items) = record.get("work_items").and_then(Value::as_array) {
                for item in items {
                    if item.get("work_item_id").and_then(Value::as_str) == Some(record_id) {
                        matches.push(item.clone());
                    }
                }
            }
        }
        if matches.len() == 1 {
            matches.pop()
        } else {
            None
        }
    }

    #[test]
    fn record_ref_matches_record_for_unique_missing_work_item_and_ambiguous_ids() {
        let unique_env = json!({"artifact_id": "ART-01", "revision_id": "REV-01"});
        let multi_key_same_id = json!({"artifact_id": "CLM-SINGLE", "claim_id": "CLM-SINGLE"});
        let dup_a = json!({"approval_id": "APR-DUP", "label": "a"});
        let dup_b = json!({"approval_id": "APR-DUP", "label": "b"});
        let work_unique = json!({"work_item_id": "WRK-01"});
        let work_dup_a = json!({"work_item_id": "WRK-DUP", "label": "a"});
        let work_dup_b = json!({"work_item_id": "WRK-DUP", "label": "b"});
        let work_collides_top = json!({"work_item_id": "CLM-COLLIDE"});
        let top_collides_work = json!({"claim_id": "CLM-COLLIDE"});
        let journal = json!({
            "journal_id": "JRN-01",
            "work_items": [work_unique, work_dup_a, work_dup_b, work_collides_top],
        });
        let records = vec![
            ("art.json".to_string(), unique_env),
            ("single.json".to_string(), multi_key_same_id),
            ("dup-a.json".to_string(), dup_a),
            ("dup-b.json".to_string(), dup_b),
            ("top-collide.json".to_string(), top_collides_work),
            ("journal.json".to_string(), journal),
        ];
        let context = DecisionContext::from_test_parts(
            json!({"graph_complete": true}),
            "0".repeat(64),
            records,
            Vec::new(),
            true,
            BTreeMap::new(),
        );

        for id in [
            "ART-01",
            "CLM-SINGLE",
            "JRN-01",
            "WRK-01",
            "NOPE-01",
            "APR-DUP",
            "WRK-DUP",
            "CLM-COLLIDE",
        ] {
            let expected = scan_record_linear(&context, id);
            assert_eq!(
                context.record_ref(id),
                expected.as_ref(),
                "record_ref mismatch for {id}"
            );
            assert_eq!(context.record(id), expected, "record mismatch for {id}");
        }

        assert!(std::ptr::eq(
            context.record_ref("ART-01").unwrap(),
            &context.indexed_records_slice()[0].1
        ));
        assert!(std::ptr::eq(
            context.record_ref("WRK-01").unwrap(),
            &context.indexed_records_slice()[5].1["work_items"][0]
        ));
    }

    #[test]
    fn trusted_evidence_ref_handles_unique_missing_and_duplicate_ids() {
        let evd_unique = json!({"evidence_id": "EVD-01", "kind": "human_authentication"});
        let evd_dup_a = json!({"evidence_id": "EVD-DUP", "kind": "human_authentication", "n": 1});
        let evd_dup_b = json!({"evidence_id": "EVD-DUP", "kind": "human_authentication", "n": 2});
        let context = DecisionContext::from_test_parts(
            json!({"graph_complete": true}),
            "0".repeat(64),
            Vec::new(),
            vec![
                ("EVD-01".to_string(), evd_unique.clone()),
                ("EVD-DUP".to_string(), evd_dup_a),
                ("EVD-DUP".to_string(), evd_dup_b),
            ],
            true,
            BTreeMap::new(),
        );

        let admitted = context.trusted_evidence_ref("EVD-01").unwrap();
        assert_eq!(admitted.record_ref(), &evd_unique);
        assert!(std::ptr::eq(
            admitted,
            &context.trusted_evidence_slice()[0].1
        ));
        assert!(std::ptr::eq(context.evidence("EVD-01").unwrap(), admitted));
        assert!(context.trusted_evidence_ref("EVD-404").is_none());
        assert!(context.evidence("EVD-404").is_none());
        assert!(context.trusted_evidence_ref("EVD-DUP").is_none());
        assert!(context.evidence("EVD-DUP").is_none());
    }
}
