#![forbid(unsafe_code)]

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use prost::Message;
use serde_json::{json, Value};
use sialki_crdt::{
    decode_vector, encode_vector, studio::Studio, CrdtError, Document, Edit, ID, MAX_BLOB,
    MAX_FIELD,
};
use sialki_kernel::canonical::sha256_bytes as hash;
use sialki_kernel::service;
use sialki_proto::v1::{
    PrivacyMode, StudioBlock, StudioDocument, StudioPoint, StudioRequest as Request,
    StudioResponse as Response,
};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};

type Result<T> = std::result::Result<T, CrdtError>;
type Session = Arc<Mutex<Option<Arc<Studio>>>>;

#[derive(Clone, Default)]
pub struct AppState {
    session: Session,
    busy: Arc<AtomicBool>,
}

fn peer() -> Result<u64> {
    getrandom::u64().map_err(|_| CrdtError::Worker)
}

fn document(doc: &Document) -> Result<StudioDocument> {
    let vector = encode_vector(&doc.vector())?;
    let blocks: Vec<_> = doc
        .blocks()?
        .into_iter()
        .map(|(id, source)| StudioBlock {
            id: id.to_string(),
            source,
        })
        .collect();
    Ok(StudioDocument {
        titles: doc.titles()?,
        block_count: blocks.len() as u32,
        blocks,
        fountain: doc.fountain().into(),
        source_bytes: doc.fountain().len() as u32,
        peer: doc.peer().to_string(),
        privacy: PrivacyMode::Sovereign as i32,
        vector_sha256: hash(&vector),
        vector_base64: B64.encode(vector),
    })
}

fn artifact(bytes: Vec<u8>, pages: usize) -> Response {
    Response {
        sha256: hash(&bytes),
        artifact_base64: B64.encode(bytes),
        page_count: pages as u32,
        ..Default::default()
    }
}

fn decode(input: &str) -> Result<Vec<u8>> {
    if input.len() > MAX_BLOB.div_ceil(3) * 4 {
        return Err(CrdtError::BlobLimit);
    }
    B64.decode(input).map_err(|_| CrdtError::Envelope)
}

// Limit repeated messages before allocating the next frontier.
fn request(encoded: &str) -> Result<Request> {
    use prost::encoding::{decode_key, DecodeContext};
    if encoded.len() > 8 * 1024 * 1024 {
        return Err(CrdtError::BlobLimit);
    }
    let raw = B64.decode(encoded).map_err(|_| CrdtError::Envelope)?;
    let mut bytes = raw.as_slice();
    let mut req = Request::default();
    let mut seen = 0u16;
    while !bytes.is_empty() {
        let (tag, wire) = decode_key(&mut bytes).map_err(|_| CrdtError::Envelope)?;
        if tag > 8 || (tag == 7 && req.points.len() >= 256) || (tag != 7 && seen & (1 << tag) != 0)
        {
            return Err(CrdtError::Envelope);
        }
        seen |= 1 << tag;
        req.merge_field(tag, wire, &mut bytes, DecodeContext::default())
            .map_err(|_| CrdtError::Envelope)?;
    }
    if req.source.len() > MAX_BLOB
        || req.key.len() > 64
        || req.id.len() > 128
        || req.format.len() > 16
        || req.revision.len() > 96
        || req.points.iter().any(|p| p.peer.len() > 20)
    {
        return Err(CrdtError::FieldLimit);
    }
    Ok(req)
}

fn execute(state: &AppState, command: &str, req: Request) -> Result<Response> {
    use CrdtError::*;
    let mut session = state.session.lock().map_err(|_| Worker)?;
    if session.is_none() {
        *session = Some(Arc::new(Studio::new(Document::new(peer()?)?)));
    }
    let studio = session.as_ref().ok_or(Worker)?.clone();
    let mut response = Response::default();
    if !matches!(command, "studio_status" | "studio_get_document") {
        let revision = studio.view(|d| {
            Ok(format!(
                "{}:{}",
                d.peer(),
                hash(&encode_vector(&d.vector())?)
            ))
        })?;
        if req.revision != revision {
            return Err(InvalidVector);
        }
    }
    let index = req.index as usize;
    match command {
        "studio_status" | "studio_get_document" => {}
        "studio_load_fountain" => {
            *session = Some(Arc::new(Studio::from_fountain(peer()?, &req.source)?))
        }
        "studio_upsert_title" => studio.commit(&[Edit::Title {
            key: &req.key,
            value: &req.source,
        }])?,
        "studio_insert_block" => studio.commit(&[Edit::Insert {
            index,
            source: &req.source,
        }])?,
        "studio_update_block" | "studio_delete_block" | "studio_move_block" => {
            if req.source.len() > MAX_FIELD {
                return Err(FieldLimit);
            }
            let (id, old) = studio.view(|d| {
                d.blocks()?
                    .into_iter()
                    .find(|(id, _)| id.to_string() == req.id)
                    .ok_or(InvalidPosition)
            })?;
            studio.commit(&[match command {
                "studio_move_block" => Edit::Move { id, to: index },
                "studio_delete_block" => Edit::Delete { id },
                _ => Edit::Splice {
                    id,
                    at: 0,
                    delete: old.chars().count(),
                    insert: &req.source,
                },
            }])?;
        }
        "studio_validate" => {
            let output = match req.format.as_str() {
                "" | "fountain" => studio.validate()?,
                "fdx" => {
                    sialki_kernel::gates::runner::run_script_bytes(req.source.as_bytes(), "fdx")
                        .map_err(|_| Validation)?
                }
                _ => return Err(Validation),
            };
            response.report = Some(service::studio_report(output).map_err(|_| Validation)?);
            return Ok(response);
        }
        "studio_sync_export_snapshot" => return Ok(artifact(studio.snapshot()?, 0)),
        "studio_sync_export_updates" => {
            if req.envelope_base64.len() > 4200 {
                return Err(InvalidVector);
            }
            return Ok(artifact(
                studio.updates(&decode_vector(&decode(&req.envelope_base64)?)?)?,
                0,
            ));
        }
        "studio_sync_import" => {
            let bytes = decode(&req.envelope_base64)?;
            match req.format.as_str() {
                "snapshot" => {
                    *session = Some(Arc::new(Studio::new(Document::restore(peer()?, &bytes)?)))
                }
                "updates" => studio.sync(&bytes)?,
                _ => return Err(Envelope),
            }
        }
        "studio_history_frontiers" => {
            response.points = studio.view(|d| {
                Ok(d.frontiers()
                    .iter()
                    .map(|id| StudioPoint {
                        peer: id.peer.to_string(),
                        counter: id.counter,
                    })
                    .collect())
            })?;
            return Ok(response);
        }
        "studio_history_checkout" => {
            let ids = req
                .points
                .iter()
                .map(|p| {
                    Ok(ID {
                        peer: p.peer.parse().map_err(|_| InvalidFrontiers)?,
                        counter: p.counter,
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            response.preview = studio.view(|d| d.checkout_ids(&ids))?;
            return Ok(response);
        }
        "studio_export_pdf" => {
            let (bytes, pages) = studio.print()?;
            return Ok(artifact(bytes, pages));
        }
        "studio_export_interchange" => {
            let fdx = match req.format.as_str() {
                "fdx" => true,
                "fountain" => false,
                _ => return Err(Validation),
            };
            return Ok(artifact(
                service::studio_export(studio.fountain()?.as_bytes(), fdx)
                    .map_err(|_| Validation)?,
                0,
            ));
        }
        _ => return Err(Validation),
    }
    response.document = Some(session.as_ref().ok_or(Worker)?.view(document)?);
    Ok(response)
}

fn error(e: CrdtError) -> Value {
    use CrdtError::*;
    let (code, message) = match e {
        Busy => ("BUSY", "Wait for the active command to finish."),
        InvalidVector => (
            "VECTOR",
            "Check the receiver vector or refresh the current revision.",
        ),
        Worker => ("WORKER", "Studio could not finish the operation."),
        BlobLimit | FieldLimit | ElementLimit | MemoryLimit | HistoryLimit => {
            ("LIMIT", "The input exceeds a Studio limit.")
        }
        Envelope | Integrity | Version | Codec | MissingDependencies | InvalidPeer => {
            ("SYNC", "Check the envelope, peer and required history.")
        }
        InvalidFrontiers => ("HISTORY", "Use a valid set of history IDs."),
        InvalidPosition => ("POSITION", "Select a current block and position."),
        Render(_) | Validation => (
            "VALIDATION",
            "Check the source and gate findings. Export requires lossless conversion.",
        ),
        InvalidDocument => ("DOCUMENT", "This edit would change the Fountain structure."),
    };
    json!({"code":code,"message":message})
}

struct Permit(Arc<AtomicBool>);
impl Drop for Permit {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

pub async fn dispatch(
    state: AppState,
    command: &'static str,
    payload: String,
) -> std::result::Result<String, Value> {
    if state.busy.swap(true, Ordering::Acquire) {
        return Err(error(CrdtError::Busy));
    }
    let permit = Permit(state.busy.clone());
    tauri::async_runtime::spawn_blocking(move || {
        let _permit = permit;
        request(&payload)
            .and_then(|req| execute(&state, command, req))
            .map(|reply| B64.encode(reply.encode_to_vec()))
            .map_err(error)
    })
    .await
    .map_err(|_| error(CrdtError::Worker))?
}

fn local_page(url: &tauri::Url) -> bool {
    let origin = if cfg!(windows) {
        "http://tauri.localhost/"
    } else {
        "tauri://localhost/"
    };
    url.as_str() == origin || url.as_str().strip_prefix(origin) == Some("index.html")
}

macro_rules! commands {
    ($($name:ident),+ $(,)?) => {
        $(
        #[tauri::command]
        async fn $name(state:tauri::State<'_,AppState>,payload:String)->std::result::Result<String,Value>{
            dispatch(state.inner().clone(),stringify!($name),payload).await
        }
        )+
        pub fn run(){
            tauri::Builder::default()
                .manage(AppState::default())
                .setup(|app| {
                    tauri::WebviewWindowBuilder::from_config(app, &app.config().app.windows[0])?
                        .on_navigation(local_page)
                        .on_new_window(|_,_| tauri::webview::NewWindowResponse::Deny)
                        .build()?;
                    Ok(())
                })
                .invoke_handler(tauri::generate_handler![$($name),+])
                .run(tauri::generate_context!())
                .expect("Studio startup failed");
        }
    };
}

commands!(
    studio_status,
    studio_load_fountain,
    studio_get_document,
    studio_upsert_title,
    studio_insert_block,
    studio_update_block,
    studio_move_block,
    studio_delete_block,
    studio_validate,
    studio_sync_export_snapshot,
    studio_sync_export_updates,
    studio_sync_import,
    studio_history_frontiers,
    studio_history_checkout,
    studio_export_pdf,
    studio_export_interchange,
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_remote_navigation() {
        let local = if cfg!(windows) {
            "http://tauri.localhost/"
        } else {
            "tauri://localhost/"
        };
        assert!(local_page(&local.parse().unwrap()));
        for url in [
            "https://example.org/",
            "http://tauri.localhost.example.org/",
            "file:///local",
            "http://tauri.localhost/other",
        ] {
            assert!(!local_page(&url.parse().unwrap()));
        }
    }

    #[test]
    fn reject_duplicate_fields_and_excess_frontiers() {
        assert!(request(&B64.encode([10, 0, 10, 0])).is_err());
        assert!(request(&B64.encode([58, 0].repeat(257))).is_err());
        assert!(request("not base64").is_err());
        assert!(request(&B64.encode([0])).is_err());
    }

    #[test]
    fn errors_hide_details_and_busy_commands_fail_closed() {
        assert!(!error(CrdtError::Render("private".into()))
            .to_string()
            .contains("private"));
        let state = AppState::default();
        state.busy.store(true, Ordering::Release);
        let err = tauri::async_runtime::block_on(dispatch(state, "studio_status", String::new()))
            .unwrap_err();
        assert_eq!(err["code"], "BUSY");
    }
}
