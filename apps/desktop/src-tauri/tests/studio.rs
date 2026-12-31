use sialki_desktop::export::{save, FOLDER};
use sialki_kernel::canonical::sha256_bytes;
use sialki_proto::v1::KernelError;
use std::fs;

fn fixture() -> std::path::PathBuf {
    let home = std::env::temp_dir().join(format!("studio-{}", getrandom::u64().unwrap()));
    fs::create_dir(&home).unwrap();
    #[cfg(unix)]
    let home = home.canonicalize().unwrap();
    home
}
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
    fn send(&mut self, name: &'static str, mut req: Req) -> Result<Reply, KernelError> {
        if req.revision.is_empty() {
            req.revision = format!("{}:{}", self.doc.peer, self.doc.vector_sha256);
        }
        let result = tauri::async_runtime::block_on(dispatch(
            &self.state,
            name,
            &tauri::ipc::InvokeBody::Raw(req.encode_to_vec()),
        ));
        let reply = Reply::decode(result.as_slice()).unwrap();
        if let Some(err) = reply.error {
            return Err(err);
        }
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
    let snapshot = a.get("studio_sync_export_snapshot").envelope;
    b.send(
        "studio_sync_import",
        Req {
            format: "snapshot".into(),
            envelope: snapshot.clone(),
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
                envelope: b.doc.vector.clone(),
                ..Default::default()
            },
        )
        .unwrap();
    let before = b.doc.clone();
    for (kind, data) in [("snapshot", snapshot), ("updates", update.envelope.clone())] {
        let mut bytes = data;
        assert_eq!(&bytes[..5], b"SCKD\x01");
        bytes[6] ^= 1;
        assert!(b
            .send(
                "studio_sync_import",
                Req {
                    format: kind.into(),
                    envelope: bytes,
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
            envelope: update.envelope,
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
    assert!(report
        .checks
        .iter()
        .any(|v| v.line == 1 && v.line_end == Some(1)));
}

#[test]
fn file_backup_restores_history_and_rejects_corruption_and_stale_exports() {
    let home = fixture();
    let mut writer = Client {
        state: AppState::with_export_home(home.clone()),
        ..Default::default()
    };
    writer.get("studio_status");
    let insert = |source: &str| Req {
        source: source.into(),
        ..Default::default()
    };
    writer.send("studio_insert_block", insert("Rain.")).unwrap();
    let past = writer.doc.fountain.clone();
    let points = writer.get("studio_history_frontiers").points;
    let stale = format!("{}:{}", writer.doc.peer, writer.doc.vector_sha256);
    writer.send("studio_insert_block", insert("Wind.")).unwrap();
    let export = Req {
        format: "sckd".into(),
        ..Default::default()
    };
    assert_eq!(
        writer
            .send(
                "studio_export_interchange",
                Req {
                    revision: stale,
                    ..export.clone()
                }
            )
            .unwrap_err()
            .code,
        "VECTOR"
    );
    assert!(!home.join(FOLDER).exists());
    let receipt = writer.send("studio_export_interchange", export).unwrap();
    assert!(receipt.saved_name.ends_with(".sckd"));
    assert!(receipt.envelope.is_empty());
    let bytes = fs::read(home.join(FOLDER).join(receipt.saved_name)).unwrap();
    assert_eq!(receipt.sha256, sha256_bytes(&bytes));
    let current = writer.doc.fountain.clone();
    drop(writer);

    let mut reader = Client::script();
    let before = reader.doc.clone();
    let restore = |envelope| Req {
        format: "snapshot".into(),
        envelope,
        ..Default::default()
    };
    let mut damaged = bytes.clone();
    damaged.pop();
    assert!(reader.send("studio_sync_import", restore(damaged)).is_err());
    reader.get("studio_get_document");
    assert_eq!(reader.doc, before);
    reader.send("studio_sync_import", restore(bytes)).unwrap();
    assert_eq!(reader.doc.fountain, current);
    reader.send("studio_insert_block", insert("Sun.")).unwrap();
    let earlier = reader
        .send(
            "studio_history_checkout",
            Req {
                points,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(earlier.preview, past);
    fs::remove_dir_all(home).unwrap();
}

#[test]
fn print_and_interchange() {
    let home = fixture();
    let dir = home.join(FOLDER);
    let mut c = Client {
        state: AppState::with_export_home(home.clone()),
        ..Default::default()
    };
    c.get("studio_status");
    c.send(
        "studio_load_fountain",
        Req {
            source: "INT. ROOM - DAY\n\nRain falls.\n".into(),
            ..Default::default()
        },
    )
    .unwrap();
    let pdf = c.get("studio_export_pdf");
    let again = c.get("studio_export_pdf");
    assert_ne!(pdf.saved_name, again.saved_name);
    assert_eq!(pdf.sha256, again.sha256);
    assert_eq!(pdf.page_count, 1);
    let raw = fs::read(dir.join(&pdf.saved_name)).unwrap();
    assert_eq!(raw, fs::read(dir.join(&again.saved_name)).unwrap());
    assert!(pdf.envelope.is_empty());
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
        let raw = fs::read(dir.join(&file.saved_name)).unwrap();
        assert_eq!(sha256_bytes(&raw), file.sha256);
        assert_eq!(
            raw,
            sialki_kernel::service::studio_export(c.doc.fountain.as_bytes(), format == "fdx")
                .unwrap()
        );
        assert!(String::from_utf8(raw).unwrap().contains("Rain falls."));
    }
    fs::remove_dir_all(home).unwrap();
}

#[test]
fn exports_are_confined_and_never_overwrite() {
    let home = fixture();
    let dir = home.join(FOLDER);
    let stem = format!("screenplay-{}", "a".repeat(32));
    let name = format!("{stem}.fountain");
    for path in [
        "other.fountain".into(),
        format!("../{name}"),
        format!("{name}:secret"),
        format!("{stem}.exe"),
        format!("{stem}.pdf"),
    ] {
        assert!(save(&home, &path, "fountain", b"test").is_err());
    }
    assert!(save(&home, &format!("{stem}.exe"), "exe", b"test").is_err());
    assert!(save(
        &home,
        &name,
        "fountain",
        &vec![0; sialki_crdt::MAX_BLOB + 1]
    )
    .is_err());
    assert!(!dir.exists());
    save(&home, &name, "fountain", b"first").unwrap();
    assert!(save(&home, &name, "fountain", b"second").is_err());
    assert_eq!(fs::read(dir.join(&name)).unwrap(), b"first");
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    assert!(save(&dir.join(".."), &name, "fountain", b"redirect").is_err());
    fs::remove_dir_all(home).unwrap();
}

#[test]
fn redirected_export_directory_is_refused() {
    let home = fixture();
    let target = home.join("other");
    fs::create_dir(&target).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&target, home.join(FOLDER)).unwrap();
    #[cfg(windows)]
    {
        // Junctions work in Windows CI without the symbolic link privilege.
        assert!(std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J", "Sialki Studio Exports", "other"])
            .current_dir(&home)
            .status()
            .unwrap()
            .success());
    }
    let name = format!("screenplay-{}.fdx", "b".repeat(32));
    assert!(save(&home, &name, "fdx", b"<FinalDraft/>").is_err());
    assert_eq!(fs::read_dir(target).unwrap().count(), 0);
    fs::remove_dir_all(home).unwrap();
}

#[test]
fn local_capabilities_only() {
    let conf: Value = serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
    let cap: Value = serde_json::from_str(include_str!("../capabilities/default.json")).unwrap();
    assert_eq!(conf["app"]["withGlobalTauri"], false);
    assert_eq!(
        conf["app"]["security"],
        json!({"csp":"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; connect-src ipc://localhost http://ipc.localhost","capabilities":["default"],"assetProtocol":{"enable":false,"scope":[]}})
    );
    assert!(!conf["app"]["security"]["csp"]
        .as_str()
        .unwrap()
        .contains("unsafe-inline"));
    assert!(conf["build"].get("devUrl").is_none());
    assert_eq!(cap["windows"], json!(["main"]));
    assert_eq!(cap["local"], true);
    assert!(cap.get("remote").is_none());
    assert_eq!(
        cap["permissions"],
        json!([
            "core:event:allow-listen",
            "core:event:allow-unlisten",
            "core:window:allow-destroy",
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
