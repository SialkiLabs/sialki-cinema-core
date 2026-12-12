use base64::{engine::general_purpose::STANDARD as B64, Engine};
use prost::Message;
use serde_json::{json, Value};
use sialki_desktop::{dispatch, AppState};
use sialki_proto::v1::{
    PrivacyMode, StudioDocument, StudioRequest as Req, StudioResponse as Reply,
};

#[derive(Default)]
struct Client {
    state: AppState,
    doc: StudioDocument,
}
impl Client {
    fn send(&mut self, name: &'static str, mut req: Req) -> Result<Reply, Value> {
        if req.revision.is_empty() {
            req.revision = format!("{}:{}", self.doc.peer, self.doc.vector_sha256);
        }
        let result = tauri::async_runtime::block_on(dispatch(
            self.state.clone(),
            name,
            B64.encode(req.encode_to_vec()),
        ))?;
        let reply = Reply::decode(B64.decode(result).unwrap().as_slice()).unwrap();
        if let Some(d) = &reply.document {
            self.doc = d.clone();
        }
        Ok(reply)
    }
    fn get(&mut self, name: &'static str) -> Reply {
        self.send(name, Req::default()).unwrap()
    }
    fn script() -> Self {
        let mut c = Client::default();
        c.get("studio_status");
        assert_eq!(c.doc.privacy(), PrivacyMode::Sovereign);
        c.send(
            "studio_load_fountain",
            Req {
                source: "INT. ROOM - DAY\n\nRain falls.\n".into(),
                ..Req::default()
            },
        )
        .unwrap();
        c
    }
}

#[test]
fn edits_preserve_identity_and_checkout_is_read_only() {
    let mut c = Client::script();
    let old = c.doc.clone();
    let points = c.get("studio_history_frontiers").points;
    let id = old.blocks[2].id.clone();
    c.send(
        "studio_update_block",
        Req {
            id: id.clone(),
            source: "Snow falls.".into(),
            ..Default::default()
        },
    )
    .unwrap();
    c.send(
        "studio_move_block",
        Req {
            id: id.clone(),
            index: 0,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(id, c.doc.blocks[0].id);
    let current = c.doc.clone();
    let reply = c
        .send(
            "studio_history_checkout",
            Req {
                points: points.clone(),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(reply.preview, old.fountain);
    assert!(c
        .send(
            "studio_history_checkout",
            Req {
                points: [points.clone(), points].concat(),
                ..Default::default()
            }
        )
        .is_err());
    c.get("studio_get_document");
    assert_eq!(current, c.doc);
    assert!(c
        .send(
            "studio_delete_block",
            Req {
                id: id.clone(),
                revision: "stale".into(),
                ..Default::default()
            }
        )
        .is_err());
    c.send(
        "studio_delete_block",
        Req {
            id,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(c.doc.block_count, 2);
    c.send(
        "studio_insert_block",
        Req {
            index: 2,
            source: "Wind.".into(),
            ..Default::default()
        },
    )
    .unwrap();
    c.send(
        "studio_upsert_title",
        Req {
            key: "Title".into(),
            source: "Clouds".into(),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(c.doc.titles["Title"], "Clouds");
}

#[test]
fn sync_and_corruption_rollback() {
    let mut a = Client::script();
    let mut b = Client::default();
    b.get("studio_status");
    let snapshot = a.get("studio_sync_export_snapshot").artifact_base64;
    b.send(
        "studio_sync_import",
        Req {
            format: "snapshot".into(),
            envelope_base64: snapshot.clone(),
            ..Default::default()
        },
    )
    .unwrap();
    assert_ne!(a.doc.peer, b.doc.peer);
    assert_eq!(a.doc.fountain, b.doc.fountain);
    a.send(
        "studio_insert_block",
        Req {
            index: 3,
            source: "Silence.".into(),
            ..Default::default()
        },
    )
    .unwrap();
    let update = a
        .send(
            "studio_sync_export_updates",
            Req {
                envelope_base64: b.doc.vector_base64.clone(),
                ..Default::default()
            },
        )
        .unwrap();
    let before = b.doc.clone();
    for (kind, data) in [
        ("snapshot", snapshot),
        ("updates", update.artifact_base64.clone()),
    ] {
        let mut bytes = B64.decode(data).unwrap();
        assert_eq!(&bytes[..5], b"SCKD\x01");
        bytes[6] ^= 1;
        assert!(b
            .send(
                "studio_sync_import",
                Req {
                    format: kind.into(),
                    envelope_base64: B64.encode(bytes),
                    ..Default::default()
                }
            )
            .is_err());
        b.get("studio_get_document");
        assert_eq!(before, b.doc);
    }
    b.send(
        "studio_sync_import",
        Req {
            format: "updates".into(),
            envelope_base64: update.artifact_base64,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(a.doc.fountain, b.doc.fountain);
}

#[test]
fn real_gates_and_spans() {
    let mut c = Client::script();
    let bad = c
        .send(
            "studio_validate",
            Req {
                format: "fdx".into(),
                source: "<bad>".into(),
                ..Default::default()
            },
        )
        .unwrap()
        .report
        .unwrap();
    assert_eq!(bad.process_exit_code, 2);
    assert_eq!(bad.checks[0].rule_id, "I-16");
    c.send(
        "studio_insert_block",
        Req {
            index: 0,
            source: "We see rain.".into(),
            ..Default::default()
        },
    )
    .unwrap();
    let report = c.get("studio_validate").report.unwrap();
    assert!(report.checks.iter().any(|v| v.line == 1 && v.line_end == 1));
}

#[test]
fn print_and_interchange() {
    let mut c = Client::script();
    let pdf = c.get("studio_export_pdf");
    assert_eq!(pdf, c.get("studio_export_pdf"));
    assert_eq!(pdf.page_count, 1);
    let raw = B64.decode(pdf.artifact_base64).unwrap();
    assert!(raw.starts_with(b"%PDF-"));
    assert_eq!(pdf.sha256, sialki_kernel::canonical::sha256_bytes(&raw));
    for format in ["fdx", "fountain"] {
        let file = c
            .send(
                "studio_export_interchange",
                Req {
                    format: format.into(),
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(String::from_utf8(B64.decode(file.artifact_base64).unwrap())
            .unwrap()
            .contains("Rain falls."));
    }
}

#[test]
fn local_capabilities_only() {
    let conf: Value = serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
    let cap: Value = serde_json::from_str(include_str!("../capabilities/default.json")).unwrap();
    assert_eq!(conf["app"]["withGlobalTauri"], false);
    assert_eq!(
        conf["app"]["security"],
        json!({"csp":"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; connect-src 'none'","capabilities":["default"],"assetProtocol":{"enable":false,"scope":[]}})
    );
    assert!(conf["build"].get("devUrl").is_none());
    assert_eq!(cap["windows"], json!(["main"]));
    assert!(cap.get("remote").is_none());
    assert_eq!(
        cap["permissions"],
        json!([
            "allow-studio-status",
            "allow-studio-load-fountain",
            "allow-studio-get-document",
            "allow-studio-upsert-title",
            "allow-studio-insert-block",
            "allow-studio-update-block",
            "allow-studio-move-block",
            "allow-studio-delete-block",
            "allow-studio-validate",
            "allow-studio-sync-export-snapshot",
            "allow-studio-sync-export-updates",
            "allow-studio-sync-import",
            "allow-studio-history-frontiers",
            "allow-studio-history-checkout",
            "allow-studio-export-pdf",
            "allow-studio-export-interchange"
        ])
    );
}
