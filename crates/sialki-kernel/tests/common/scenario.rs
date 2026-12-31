use super::{hash_bytes, reports::*, sha256_canonical};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;

pub fn template() -> Value {
    serde_json::from_str(include_str!("task_8b.json")).unwrap()
}

pub fn write(root: &Path, trust: &Path, project: &str, draft: &str, value: Value) -> Value {
    let encoded = serde_json::to_string(&value)
        .unwrap()
        .replace("PRJ-TEST", project)
        .replace("ART-SCRIPT", draft);
    let mut data: Value = serde_json::from_str(&encoded).unwrap();
    let mut context = data["context"].take();
    let mut entries = data["records"].take();
    let mut evidence = vec![];
    let mut pins = json!({});
    let untrusted = data["untrusted"].clone();
    let mut store = |name: &str, row: &Value| {
        let path = format!("{name}.json");
        let bytes = serde_json::to_vec(row).unwrap();
        fs::write(root.join(&path), &bytes).unwrap();
        let digest = hash_bytes(&bytes);
        context["records"]
            .as_array_mut()
            .unwrap()
            .push(json!({"path":path,"content_sha256":digest}));
        if row["evidence_id"].is_string() && untrusted != name {
            evidence.push(json!({"project_id":project,"evidence_id":row["evidence_id"],"issuer_id":row["issuer_id"],"content_sha256":digest}));
        }
    };
    for (key, kind, life, refs) in [
        ("script", "script", "LOCKED", json!(["APR-LOCK"])),
        ("anchor", "canon_asset", "DRAFT", json!(["APR-CLEAR"])),
        ("build", "canon_asset", "DRAFT", json!(["APR-VOICE"])),
        ("consent", "rights_record", "DRAFT", json!([])),
        ("bible", "production_bible", "DRAFT", json!([])),
        ("card", "budget", "APPROVED", json!(["APR-COST"])),
        ("plan", "schedule", "DRAFT", json!([])),
        ("extra", "breakdown", "DRAFT", json!([])),
    ] {
        if key != "script" && data.get(key).is_none() {
            continue;
        }
        let mut env = data["envelope"].clone();
        let name = key.to_ascii_uppercase();
        let (path, raw) = if key == "script" {
            env["media_type"] = json!("text/plain");
            (
                env["content_path"].as_str().unwrap().to_string(),
                data["source"].as_str().unwrap().as_bytes().to_vec(),
            )
        } else if key == "build" {
            env["artifact_id"] = json!("ART-BUILD");
            env["media_type"] = json!("audio/wav");
            let wav = b"RIFF(\0\0\0WAVEfmt \x10\0\0\0\x01\0\x02\0\x80\xbb\0\0\0\xee\x02\0\x04\0\x10\0data\x04\0\0\0\0\0\0\0";
            ("build.wav".to_string(), wav.to_vec())
        } else {
            env["artifact_id"] = json!(format!("ART-{name}"));
            (
                format!("{key}-body.json"),
                serde_json::to_vec(&data[key]).unwrap(),
            )
        };
        fs::write(root.join(&path), &raw).unwrap();
        env["content_path"] = json!(path);
        env["kind"] = json!(kind);
        env["revision_id"] = json!(format!("REV-{name}"));
        env["approval_refs"] = refs;
        env["lifecycle_state"] = json!(life);
        env["content_sha256"] = json!(hash_bytes(&raw));
        env["dependency_manifest_sha256"] = json!(hash_bytes(b"[]"));
        if let Some(fields) = data["overrides"][key].as_object() {
            for (k, v) in fields {
                env[k] = v.clone();
            }
        }
        let mut pin = json!({});
        for field in [
            "project_id",
            "artifact_id",
            "revision_id",
            "content_sha256",
            "dependency_manifest_sha256",
        ] {
            pin[field] = env[field].clone();
        }
        pins[key] = pin.clone();
        for item in [&mut data, &mut entries] {
            *item = serde_json::from_str(
                &serde_json::to_string(item)
                    .unwrap()
                    .replace(&format!("\"${key}\""), &pin.to_string()),
            )
            .unwrap();
        }
        if matches!(key, "script" | "card") || data["report_plan"] == true && key == "plan" {
            let mut rules = vec!["SCHEMA", "I-01", "I-02", "I-03", "I-04", "I-06"];
            if key != "script" {
                rules.push("COST-01");
            }
            if key == "plan" && data["full_plan"] == true {
                rules.extend(["PROD-01", "PROD-02", "PROD-03", "PROD-04"]);
            }
            if data["omit_cost"] == true {
                rules.retain(|rule| *rule != "COST-01");
            }
            let field = |k: &str| pin[k].as_str().unwrap().to_string();
            let at = "2026-11-22T00:00:00Z".to_string();
            let report = build_report(&ReportRequest {
                project_id: project.to_string(),
                subcommand: "envelope".into(),
                started_at: at.clone(),
                finished_at: at,
                candidate: Some(CandidatePin {
                    artifact_id: field("artifact_id"),
                    revision_id: field("revision_id"),
                    content_sha256: field("content_sha256"),
                    dependency_manifest_sha256: field("dependency_manifest_sha256"),
                }),
                checks: rules
                    .into_iter()
                    .map(|rule| Finding {
                        rule: rule.into(),
                        status: Status::Pass,
                        evidence: vec![field("content_sha256")],
                        message: "Verified".into(),
                    })
                    .collect(),
                strict: false,
            })
            .unwrap();
            let mut report_env = data["envelope"].clone();
            let path = format!("{key}-proof.json");
            let raw = serde_json::to_vec(&report).unwrap();
            fs::write(root.join(&path), &raw).unwrap();
            report_env["kind"] = json!("validation_report");
            report_env["content_path"] = json!(path);
            report_env["content_sha256"] = json!(hash_bytes(&raw));
            report_env["dependency_manifest_sha256"] = pin["dependency_manifest_sha256"].clone();
            report_env["artifact_id"] = json!(format!("ART-PROOF-{name}"));
            report_env["revision_id"] = json!(format!("REV-PROOF-{name}"));
            let mut proof = json!({});
            for field in pin.as_object().unwrap().keys() {
                proof[field] = report_env[field].clone();
            }
            env["validation_report_ref"] = proof;
            store(&format!("{key}-report"), &report_env);
        }
        store(key, &env);
        if data["duplicate"] == key {
            env["revision_id"] = json!("REV-OTHER");
            env["artifact_id"] = json!("ART-OTHER");
            store("other", &env);
        }
    }
    if let Some(journal) = entries.get_mut("journal") {
        let mut other = data["envelope"].clone();
        other["kind"] = json!("research");
        other["artifact_id"] = json!("ART-OTHER");
        other["revision_id"] = json!("REV-OTHER");
        other["content_path"] = json!("other-body.json");
        other["content_sha256"] = json!(hash_bytes(b"{}"));
        other["dependency_manifest_sha256"] = json!(hash_bytes(b"[]"));
        fs::write(root.join("other-body.json"), b"{}").unwrap();
        store("other", &other);
        let mut pin = json!({});
        for field in pins["script"].as_object().unwrap().keys() {
            pin[field] = other[field].clone();
        }
        journal["invalidation_reports"][0]["changed_revision"] = pin;
        let mut body = journal.clone();
        body.as_object_mut().unwrap().remove("event_sha256");
        journal["event_sha256"] = json!(sha256_canonical(&body).unwrap());
    }
    for (name, record) in entries.as_object_mut().unwrap() {
        if record["evidence_id"].is_string() {
            record["content_sha256"] = json!(sha256_canonical(record).unwrap());
        }
        store(name, record);
    }
    fs::create_dir_all(root.join(".cinema-council")).unwrap();
    let raw = serde_json::to_vec(&context).unwrap();
    fs::write(root.join(".cinema-council/context.json"), &raw).unwrap();
    fs::create_dir_all(trust.parent().unwrap()).unwrap();
    fs::write(trust,serde_json::to_vec(&json!({"schema_version":"1.1.0","contexts":[{"project_id":project,"content_sha256":hash_bytes(&raw)}],"evidence":evidence})).unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(trust.parent().unwrap(), fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(trust, fs::Permissions::from_mode(0o600)).unwrap();
    }
    pins
}
