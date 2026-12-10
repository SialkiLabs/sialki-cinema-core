#![allow(dead_code)]
//! Shared admission fixture builder for Step 2b gate tests.
//!
//! Builds a contained project tree plus a separate installation trust
//! index, mirroring the observed oracle admission boundary: authority
//! lives outside the candidate project.

use serde_json::{json, Map, Value};
use sialki_kernel::canonical::{canonicalize, sha256_bytes, sha256_canonical};
use sialki_kernel::gates::containment::ProjectRoot;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub const WHEN: &str = "2026-11-22T00:00:00Z";
pub const LATER: &str = "2026-11-23T00:00:00Z";

static COUNTER: AtomicU64 = AtomicU64::new(0);

pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new() -> TempDir {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "sialki-admission-{}-{nanos}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        TempDir(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn pointer(record: &Value) -> Value {
    let mut out = Map::new();
    for key in [
        "project_id",
        "artifact_id",
        "revision_id",
        "content_sha256",
        "dependency_manifest_sha256",
    ] {
        out.insert(key.into(), record[key].clone());
    }
    Value::Object(out)
}

pub fn envelope(artifact_id: &str, content_path: &str, content: &[u8], kind: &str) -> Value {
    json!({
        "schema_version": "1.1.0",
        "project_id": "PRJ-TEST",
        "format": "feature",
        "artifact_id": artifact_id,
        "revision_id": format!("REV-{}", &artifact_id[4..]),
        "kind": kind,
        "content_path": content_path,
        "media_type": "application/json",
        "content_sha256": sha256_bytes(content),
        "dependency_manifest_sha256": sha256_canonical(&json!([])).unwrap(),
        "lifecycle_state": "DRAFT",
        "dependencies": [],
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
    })
}

pub fn evidence(evidence_id: &str, kind: &str, subject: Option<Value>, details: Value) -> Value {
    let mut record = json!({
        "record_type": "runtime_evidence",
        "schema_version": "1.1.0",
        "project_id": "PRJ-TEST",
        "evidence_id": evidence_id,
        "kind": kind,
        "subject": subject,
        "checked_at": WHEN,
        "expires_at": LATER,
        "issuer_id": "ISS-01",
        "verified": true,
        "details": details,
    });
    let digest = sha256_canonical(&record).unwrap();
    record["content_sha256"] = json!(digest);
    record
}

pub struct IndexedFixture {
    pub dir: TempDir,
    pub root: ProjectRoot,
    pub installation: ProjectRoot,
    entries: Vec<(String, Value)>,
    trusted_ids: Vec<String>,
}

impl IndexedFixture {
    pub fn new() -> IndexedFixture {
        let dir = TempDir::new();
        let project = dir.path().join("project");
        let installation = dir.path().join("installation");
        for folder in [&project, &installation] {
            std::fs::create_dir_all(folder.join(".cinema-council")).unwrap();
        }
        let root = ProjectRoot::new("PRJ-TEST", &project).unwrap();
        let install = ProjectRoot::new("PRJ-INSTALL", &installation).unwrap();
        IndexedFixture {
            dir,
            root,
            installation: install,
            entries: Vec::new(),
            trusted_ids: Vec::new(),
        }
    }

    pub fn content(&self, path: &str, raw: &[u8]) {
        let destination = self.root.root_path().join(path);
        std::fs::create_dir_all(destination.parent().unwrap()).unwrap();
        std::fs::write(destination, raw).unwrap();
    }

    pub fn add(&mut self, path: &str, record: Value, trusted: bool) {
        let raw = canonicalize(&record).unwrap();
        self.content(path, raw.as_bytes());
        if trusted {
            self.trusted_ids
                .push(record["evidence_id"].as_str().unwrap().to_string());
        }
        self.entries.push((path.to_string(), record));
    }

    pub fn remove_entry(&mut self, path: &str) {
        self.entries.retain(|(entry, _)| entry != path);
    }

    pub fn load(&self, authenticated: bool) -> Option<sialki_kernel::gates::context::DecisionContext> {
        self.write_context(authenticated, json!({}));
        sialki_kernel::gates::context::load_decision_context(&self.root, &self.installation, None)
            .unwrap()
    }

    pub fn write_context(&self, authenticated: bool, overrides: Value) -> Vec<u8> {
        let records: Vec<Value> = self
            .entries
            .iter()
            .map(|(path, _)| {
                let raw = std::fs::read(self.root.root_path().join(path)).unwrap();
                json!({"path": path, "content_sha256": sha256_bytes(&raw)})
            })
            .collect();
        let mut data = json!({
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
        if let Some(overrides) = overrides.as_object() {
            for (key, value) in overrides {
                data[key] = value.clone();
            }
        }
        let raw = canonicalize(&data).unwrap().into_bytes();
        self.content(".cinema-council/context.json", &raw);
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
        if authenticated {
            pins["contexts"].as_array_mut().unwrap().push(json!({
                "project_id": "PRJ-TEST",
                "content_sha256": sha256_bytes(&raw),
            }));
        }
        let pin_raw = canonicalize(&pins).unwrap();
        std::fs::write(
            self.installation
                .root_path()
                .join(".cinema-council/trusted-evidence.json"),
            pin_raw.as_bytes(),
        )
        .unwrap();
        raw
    }
}

pub fn span(scene_id: &str, line: i64) -> Value {
    json!({
        "path": "script.txt", "scene_id": scene_id,
        "start_line": line, "end_line": line,
        "start_page": null, "end_page": null,
    })
}

pub fn character(identity: &str) -> Value {
    json!({
        "character_id": identity, "canonical_name": identity, "subject_type": "FICTIONAL",
        "drama": {"want": "Find truth", "need": "Trust", "stakes": "Friendship",
                  "opposition_ids": [], "arc": "Growth", "relationship_ids": []},
        "psychology": {"values": [], "belief": "Trust", "pressure_choices": [],
                       "evidence_ids": [], "invented_diagnosis": false},
        "voice": {"register": "Quiet", "cadence": "Even", "lexicon": [],
                  "subtext_tactics": [], "pronunciation": [], "voice_rights_ids": []},
        "visual": {"silhouette": "Upright", "physical_details": [], "palette": [],
                   "hair_makeup": "Natural", "immutable_traits": [], "permitted_variations": []},
        "casting": {"age_range": {"minimum": 18, "maximum": 35}, "performance_requirements": [],
                    "language_dialect": [], "physical_vocal_requirements": [], "accessibility": [],
                    "intimacy_stunt_boundaries": [], "availability_ids": []},
        "likeness_consent_status": "NOT_REQUIRED", "rights_record_ids": [], "ai_turnaround_anchors": [],
    })
}

pub fn location() -> Value {
    json!({
        "location_id": "LOC-01", "name": "Room",
        "physical": {"interior_exterior": "INT", "dimensions_m": [3, 3, 3],
                     "power_spec": "Test only", "acoustic_constraints": [], "accessibility": [],
                     "permits_rights_ids": [], "hazards": [], "capacity": 2, "timezone": "UTC"},
        "ai": {"environment_anchors": [], "lighting_anchors": [], "geography": "Room",
               "immutable_features": [], "lighting_states": [], "lock_prompt": "Keep room"},
    })
}

pub fn bible(version: &str, empty: bool) -> Value {
    let mut result = json!({
        "schema_version": version, "project_id": "PRJ-TEST", "format": "feature",
        "bible_id": "BIB-01", "revision_id": "REV-BIBLE", "status": "DEVELOPMENT",
        "script_revision": null,
        "track_policy": {"physical": "IN_SCOPE", "ai": "OUT_OF_SCOPE", "generation_authorized": false},
        "world_rules": [], "timelines": [], "causality_edges": [], "scenes": [],
        "characters": [], "wardrobe": [], "props": [], "locations": [],
        "storyboards": [], "animatic_keyframes": [], "rights_record_ids": [], "approval_ids": [],
        "documentary": null, "stage": null, "commercial": null,
    });
    if version == "1.1.0" {
        result["continuity_exports"] = json!([]);
        result["drift_audits"] = json!([]);
        result["audio_certifications"] = json!([]);
        result["generation_requests"] = json!([]);
    }
    if !empty {
        result["characters"] = json!([character("CHR-01")]);
        result["locations"] = json!([location()]);
        result["timelines"] = json!([{
            "timeline_id": "TML-01", "label": "Main", "time_basis": "relative_story",
            "story_days": [{"day_id": "DAY-01", "label": "First", "ordinal": 1}],
            "events": [],
        }]);
        for index in 1..=3i64 {
            let identity = format!("SCN-0{index}");
            result["scenes"].as_array_mut().unwrap().push(json!({
                "scene_id": identity, "scene_number": index.to_string(),
                "presentation_order": 3 - index, "timeline_id": "TML-01",
                "story_day_id": "DAY-01", "location_id": "LOC-01",
                "character_ids": ["CHR-01"], "shot_ids": [],
                "script_span": span(&identity, index), "facts": [], "information_states": [],
            }));
            result["timelines"][0]["events"].as_array_mut().unwrap().push(json!({
                "event_id": format!("EVT-0{index}"), "scene_id": identity,
                "story_day_id": "DAY-01", "chronological_order": index,
                "description": "A recorded event",
            }));
        }
    }
    result
}

pub fn board(index: i64, v11: bool) -> Value {
    let mut result = json!({
        "shot_id": format!("SHT-0{}", index + 1), "beat": "Enter", "emotion": "Concern",
        "frame": "medium", "composition": "Centered",
        "camera": {"movement": "static", "lens_mm": 50, "sensor_format": "Test"},
        "movement_reason": "Observe", "action": "Enter", "eye_trace": "Center",
        "duration": {"frames": 24, "frame_rate": {"numerator": 24, "denominator": 1}},
        "cut_type": "cut", "sound": "Room", "light_color": "Warm", "production_note": "Local test",
    });
    if v11 {
        result["sequence_index"] = json!(index);
    }
    result
}

pub fn prop(identity: &str) -> Value {
    let mut beats = Vec::new();
    for (i, function) in ["SETUP", "RELOAD", "PAYOFF"].iter().enumerate() {
        let n = i as i64 + 1;
        beats.push(json!({
            "beat_id": format!("BT-{identity}-{n}"), "function": function,
            "scene_id": format!("SCN-0{n}"), "shot_id": null,
            "event_id": format!("EVT-0{n}"),
            "reloads_beat_id": if n == 1 { Value::Null } else { json!(format!("BT-{identity}-{}", n - 1)) },
            "action": "Use", "state_before": format!("state{}", n - 1), "state_after": format!("state{n}"),
        }));
    }
    let mut custody = Vec::new();
    for n in 1..=3i64 {
        custody.push(json!({
            "record_id": format!("CST-{identity}-{n}"), "scene_id": format!("SCN-0{n}"),
            "owner_character_id": "CHR-01", "custodian_id": "HUM-01",
            "reset_state": format!("state{}", n - 1), "consumed": false, "duplicate_ids": [],
        }));
    }
    json!({
        "prop_id": identity, "name": "Object", "category": "HERO", "safety_boundary": "Inert",
        "beats": beats, "custody": custody, "anchors": [], "ai_lock_prompt": "Keep object",
    })
}

pub fn wardrobe(identity: &str, owner: &str) -> Value {
    json!({
        "wardrobe_id": identity, "character_id": owner, "garment_pieces": ["Coat"],
        "fitting_refs": [],
        "phases": [{
            "phase_id": format!("PHS-{identity}"),
            "range": {"story_day_ids": ["DAY-01"], "scene_ids": ["SCN-01"], "shot_ids": [],
                      "start_page": null, "end_page": null},
            "psychological_color_arc": "Stable", "palette": ["#112233"], "distressing": "None",
            "wetness": "DRY", "damage": "None", "multiples": 1, "reset_instruction": "No change",
            "ai_wardrobe_lock_prompt": "Keep garment", "anchors": [], "approval_ids": [],
        }],
        "custodian_id": "HUM-01",
    })
}

pub fn change_note(note_id: &str, scene_id: &str) -> Value {
    json!({
        "note_id": note_id, "scene_id": scene_id, "note_text": "Authorized continuity change",
        "authorized_by": {"approver_type": "human", "human_id": "HUM-01", "authority": "founder"},
        "seat_loop": "seat_4_change_loop",
    })
}

pub fn continuity_snapshot(snapshot_id: &str, notes: Vec<Value>, crosswalk: Vec<Value>) -> Value {
    let revision = json!({
        "project_id": "PRJ-TEST", "artifact_id": "ART-BIBLE", "revision_id": "REV-BIBLE",
        "content_sha256": sha256_bytes(b"bible"),
        "dependency_manifest_sha256": sha256_canonical(&json!([])).unwrap(),
    });
    json!({
        "snapshot_id": snapshot_id, "source_revision": revision, "target_revision": revision,
        "change_notes": notes, "inherited_script_days": [], "span_crosswalk": crosswalk,
        "created_at": WHEN,
    })
}

/// Index a candidate Bible with actual script bytes and an admitted subject.
pub fn indexed_bible(candidate: &mut Value) -> (IndexedFixture, Value) {
    let mut fixture = IndexedFixture::new();
    let raw = b"INT ROOM\nA enters\nA leaves\nEnd\n";
    fixture.content("script.txt", raw);
    let mut script = envelope("ART-SCRIPT", "script.txt", raw, "script");
    script["media_type"] = json!("text/plain");
    fixture.add("script-envelope.json", script.clone(), false);
    candidate["script_revision"] = pointer(&script);
    let payload_raw = canonicalize(candidate).unwrap();
    fixture.content("ART-BIBLE.json", payload_raw.as_bytes());
    let subject = envelope("ART-BIBLE", "ART-BIBLE.json", payload_raw.as_bytes(), "production_bible");
    fixture.add("ART-BIBLE-envelope.json", subject.clone(), false);
    (fixture, subject)
}

pub fn human() -> Value {
    json!({"approver_type": "human", "human_id": "HUM-01", "authority": "founder"})
}

pub fn auth_evidence(evidence_id: &str, subject: &Value) -> Value {
    evidence(
        evidence_id,
        "human_authentication",
        Some(subject.clone()),
        json!({"human_id": "HUM-01", "authority": "founder", "authentication_method": "in_person"}),
    )
}

pub fn approval_record(
    approval_id: &str,
    approval_type: &str,
    subject: &Value,
    operations: &[&str],
) -> Value {
    json!({
        "record_type": "approval", "schema_version": "1.1.0", "project_id": "PRJ-TEST",
        "approval_id": approval_id, "approval_type": approval_type, "subject": subject,
        "approver": human(), "status": "ACTIVE", "issued_at": WHEN, "expires_at": LATER,
        "scope": {"format": "feature", "operations": operations, "artifact_ids": [subject["artifact_id"]]},
        "policy_version": "1.1.0", "evidence_refs": ["EVD-AUTH"],
        "decision_reason": "Local test lock", "revocation": null, "cost_terms": null,
    })
}

pub fn right_record(rights_record_id: &str, right_kind: &str, subject: &Value) -> Value {
    json!({
        "record_type": "right", "schema_version": "1.1.0", "project_id": "PRJ-TEST",
        "rights_record_id": rights_record_id, "subject": subject, "right_kind": right_kind,
        "consent_status": "NOT_REQUIRED", "rights_status": "CLEARED",
        "scope": {"territories": ["WORLDWIDE"], "media": ["text"], "purposes": ["local_authoring"],
                  "start_at": WHEN, "end_at": LATER, "provider_routes": ["local_only"],
                  "attribution": "Local test"},
        "holder_id": "HUM-01", "evidence_refs": ["EVD-AUTH"], "verified_by": human(),
        "verified_at": WHEN, "cultural_gate": null, "revocation": null,
    })
}

/// Script envelope wired for an approval lock and a rights clearance gate.
pub fn governance_fixture() -> (IndexedFixture, Value, Value, Value) {
    let mut fixture = IndexedFixture::new();
    let raw = b"INT ROOM\nA enters\nA leaves\nEnd\n";
    fixture.content("script.txt", raw);
    let mut script = envelope("ART-SCRIPT", "script.txt", raw, "script");
    script["media_type"] = json!("text/plain");
    script["approval_refs"] = json!(["APR-LOCK", "APR-CLEAR"]);
    script["rights_refs"] = json!(["RGT-01"]);
    fixture.add("script-envelope.json", script.clone(), false);
    let subject = pointer(&script);
    let lock = approval_record("APR-LOCK", "script_lock", &subject, &["lock"]);
    fixture.add("APR-LOCK.json", lock.clone(), false);
    let clear = approval_record("APR-CLEAR", "rights_consent_clearance", &subject, &["rights_use"]);
    fixture.add("APR-CLEAR.json", clear.clone(), false);
    let right = right_record("RGT-01", "original_authorship", &subject);
    fixture.add("RGT-01.json", right.clone(), false);
    fixture.add("EVD-AUTH.json", auth_evidence("EVD-AUTH", &subject), true);
    (fixture, script, lock, right)
}