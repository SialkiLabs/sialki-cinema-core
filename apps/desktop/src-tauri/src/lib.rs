#![forbid(unsafe_code)]

pub mod draft_limits;
pub mod export;
pub mod project_input;
use prost::Message;
use sialki_crdt::{
    decode_vector, encode_vector, studio::Studio, CrdtError, Document, Edit, ID, MAX_BLOB,
    MAX_FIELD,
};
use sialki_kernel::canonical::sha256_bytes as hash;
use sialki_kernel::service;
use sialki_proto::v1::KernelError;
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
    home: Option<Arc<std::path::PathBuf>>,
    session: Session,
    busy: Arc<AtomicBool>,
}

impl AppState {
    pub fn with_export_home(home: std::path::PathBuf) -> Self {
        Self {
            home: Some(Arc::new(home)),
            ..Default::default()
        }
    }

    fn home(&self) -> Result<std::path::PathBuf> {
        self.home
            .as_deref()
            .cloned()
            .or_else(std::env::home_dir)
            .ok_or(CrdtError::Worker)
    }

    // The permit serializes every session access. This lock protects only an Arc swap.
    fn slot(&self) -> std::sync::MutexGuard<'_, Option<Arc<Studio>>> {
        self.session.lock().unwrap_or_else(|err| {
            self.session.clear_poison();
            err.into_inner()
        })
    }

    fn replace(&self, doc: Studio) -> Arc<Studio> {
        let studio = Arc::new(doc);
        let old = self.slot().replace(studio.clone());
        drop(old);
        studio
    }

    fn current(&self) -> Result<Arc<Studio>> {
        let current = self.slot().clone();
        match current {
            Some(studio) => Ok(studio),
            None => Ok(self.replace(Studio::new(Document::new(peer()?)?))),
        }
    }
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
        vector,
    })
}

fn sync_packet(bytes: Vec<u8>) -> Response {
    Response {
        sha256: hash(&bytes),
        envelope: bytes,
        ..Default::default()
    }
}

pub const MAX_REQUEST: usize = 6 * 1024 * 1024;
const MAX_VECTOR: usize = 38 + 256 * 12;

fn field<'a>(bytes: &mut &'a [u8], max: usize) -> Result<&'a [u8]> {
    let len = prost::decode_length_delimiter(&mut *bytes).map_err(|_| CrdtError::Envelope)?;
    if len > max {
        return Err(CrdtError::FieldLimit);
    }
    let (data, tail) = bytes.split_at_checked(len).ok_or(CrdtError::Envelope)?;
    *bytes = tail;
    Ok(data)
}

fn point(mut bytes: &[u8]) -> Result<StudioPoint> {
    use prost::encoding::{decode_key, decode_varint, WireType::*};
    use CrdtError::Envelope;
    let mut result = StudioPoint::default();
    let mut seen = 0;
    while !bytes.is_empty() {
        let (tag, wire) = decode_key(&mut bytes).map_err(|_| Envelope)?;
        match (tag, wire) {
            (1, LengthDelimited) if seen & 1 == 0 => {
                let peer = field(&mut bytes, 20)?;
                if peer.is_empty() || !peer.iter().all(u8::is_ascii_digit) {
                    return Err(Envelope);
                }
                result.peer = std::str::from_utf8(peer).map_err(|_| Envelope)?.to_owned();
                if result.peer.parse::<u64>().is_err() {
                    return Err(Envelope);
                }
                seen |= 1;
            }
            (2, Varint) if seen & 2 == 0 => {
                result.counter = decode_varint(&mut bytes)
                    .map_err(|_| Envelope)?
                    .try_into()
                    .map_err(|_| Envelope)?;
                seen |= 2;
            }
            _ => return Err(Envelope),
        }
    }
    // Zero counters are omitted in canonical proto3 messages.
    if seen & 1 == 0 {
        return Err(Envelope);
    }
    Ok(result)
}

fn request(mut bytes: &[u8], command: &str) -> Result<Request> {
    use prost::encoding::{decode_key, decode_varint, DecodeContext, WireType::*};
    use CrdtError::Envelope;
    if bytes.len() > MAX_REQUEST {
        return Err(CrdtError::BlobLimit);
    }
    let mut req = Request::default();
    let mut seen = 0u16;
    while !bytes.is_empty() {
        let (tag, wire) = decode_key(&mut bytes).map_err(|_| Envelope)?;
        if tag > 9 || (tag != 7 && seen & (1 << tag) != 0) {
            return Err(Envelope);
        }
        seen |= 1 << tag;
        if tag == 5 && wire == Varint {
            req.index = decode_varint(&mut bytes)
                .map_err(|_| Envelope)?
                .try_into()
                .map_err(|_| Envelope)?;
            continue;
        }
        if wire != LengthDelimited {
            return Err(Envelope);
        }
        if tag == 7 {
            if req.points.len() >= 256 {
                return Err(Envelope);
            }
            req.points.push(point(field(&mut bytes, 33)?)?);
            continue;
        }
        let limit = match tag {
            1 => 96,
            2 if matches!(command, "studio_load_fountain" | "studio_validate") => MAX_BLOB,
            2 => MAX_FIELD,
            3 => 64,
            4 => 128,
            8 => 16,
            9 if command == "studio_sync_export_updates" => MAX_VECTOR,
            9 if command == "studio_sync_import" => MAX_BLOB,
            _ => return Err(Envelope),
        };
        // Inspect the borrowed length before Prost materializes the value.
        let mut probe = bytes;
        field(&mut probe, limit)?;
        req.merge_field(tag, wire, &mut bytes, DecodeContext::default())
            .map_err(|_| Envelope)?;
    }
    Ok(req)
}

fn execute(state: &AppState, command: &str, req: Request) -> Result<Response> {
    use CrdtError::*;
    let mut studio = state.current()?;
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
            studio = state.replace(Studio::from_fountain(peer()?, &req.source)?)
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
            let result = match req.format.as_str() {
                "" | "fountain" => {
                    service::studio_report(studio.fountain()?.as_bytes(), "fountain")
                }
                "fdx" => service::studio_report(req.source.as_bytes(), "fdx"),
                _ => return Err(Validation),
            };
            response.report = Some(result.map_err(|_| Validation)?);
            return Ok(response);
        }
        "studio_sync_export_snapshot" => return Ok(sync_packet(studio.snapshot()?)),
        "studio_sync_export_updates" => {
            return Ok(sync_packet(studio.updates(&decode_vector(&req.envelope)?)?));
        }
        "studio_sync_import" => {
            let bytes = req.envelope;
            match req.format.as_str() {
                "snapshot" => {
                    studio = state.replace(Studio::new(Document::restore(peer()?, &bytes)?))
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
            if !matches!(req.format.as_str(), "" | "pdf") {
                return Err(Validation);
            }
            let (bytes, pages) = studio.print()?;
            return export::artifact(&state.home()?, "pdf", bytes, pages);
        }
        "studio_export_interchange" => {
            if req.format == "sckd" {
                return export::backup(&state.home()?, &studio);
            }
            let fdx = match req.format.as_str() {
                "fdx" => true,
                "fountain" => false,
                _ => return Err(Validation),
            };
            let bytes = service::studio_export(studio.fountain()?.as_bytes(), fdx)
                .map_err(|_| Validation)?;
            return export::artifact(&state.home()?, &req.format, bytes, 0);
        }
        _ => return Err(Validation),
    }
    response.document = Some(studio.view(document)?);
    Ok(response)
}

fn error(e: CrdtError) -> KernelError {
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
    KernelError {
        code: code.into(),
        message: message.into(),
    }
}

struct Permit(Arc<AtomicBool>);
impl Drop for Permit {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

fn failed(err: CrdtError) -> Vec<u8> {
    Response {
        error: Some(error(err)),
        ..Default::default()
    }
    .encode_to_vec()
}

fn admit(state: &AppState, body: &tauri::ipc::InvokeBody) -> Result<Permit> {
    let tauri::ipc::InvokeBody::Raw(raw) = body else {
        return Err(CrdtError::Envelope);
    };
    if raw.len() > MAX_REQUEST {
        return Err(CrdtError::BlobLimit);
    }
    state
        .busy
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .map_err(|_| CrdtError::Busy)?;
    Ok(Permit(state.busy.clone()))
}

pub async fn dispatch(
    state: &AppState,
    command: &'static str,
    body: &tauri::ipc::InvokeBody,
) -> Vec<u8> {
    let permit = match admit(state, body) {
        Ok(p) => p,
        Err(err) => return failed(err),
    };
    let tauri::ipc::InvokeBody::Raw(raw) = body else {
        return failed(CrdtError::Envelope);
    };
    // Request borrows Tauri storage. Only an admitted worker gets an owned copy.
    let raw = raw.clone();
    let state = state.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let _permit = permit;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            #[cfg(test)]
            if command == "panic_test" {
                let _guard = state.slot();
                panic!("test worker failure");
            }
            #[cfg(test)]
            if command == "panic_doc" {
                state
                    .current()
                    .unwrap()
                    .view::<()>(|_| panic!("document failure"))
                    .unwrap();
            }
            request(&raw, command)
                .and_then(|req| execute(&state, command, req))
                .map(|reply| reply.encode_to_vec())
                .unwrap_or_else(failed)
        }));
        result.unwrap_or_else(|_| {
            let current = state.slot().clone();
            if let Some(studio) = current {
                if studio.recover().is_err() {
                    state.slot().take();
                }
            }
            failed(CrdtError::Worker)
        })
    })
    .await
    .unwrap_or_else(|_| failed(CrdtError::Worker))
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
        async fn $name(state:tauri::State<'_,AppState>,request:tauri::ipc::Request<'_>)->std::result::Result<tauri::ipc::Response,()>{
            Ok(tauri::ipc::Response::new(dispatch(&state,stringify!($name),request.body()).await))
        }
        )+
        pub fn run(){
            tauri::Builder::default()
                .manage(AppState::default())
                .on_window_event(|window, event| {
                    // Protect startup and listener failures. Confirmed discard uses destroy.
                    if cfg!(desktop) && window.label() == "main" {
                        if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                            api.prevent_close();
                        }
                    }
                })
                .setup(|app| {
                    tauri::WebviewWindowBuilder::from_config(app, &app.config().app.windows[0])?
                        // The runtime installs the window event handlers during build.
                        .visible(false)
                        .on_navigation(local_page)
                        .on_new_window(|_,_| tauri::webview::NewWindowResponse::Deny)
                        .build()?
                        .show()?;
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
    fn strict_wire_and_point_boundaries() {
        let decode = |data: &[u8]| request(data, "studio_history_checkout");
        for raw in [
            &[10, 0, 10, 0][..],
            &[0],
            &[58, 4, 10],
            &[58, 3, 10, 2, 49],
            &[56, 0],
            &[50, 0],
        ] {
            assert!(decode(raw).is_err());
        }
        let mut nested = vec![10, 1, b'1'];
        for extra in [
            &[10, 1, b'2'][..],
            &[16, 1, 16, 2],
            &[24, 1],
            &[18, 0],
            &[8, 0],
            &[16, 128],
        ] {
            let item = [nested.as_slice(), extra].concat();
            assert!(decode(&[&[58, item.len() as u8][..], &item].concat()).is_err());
        }
        nested = vec![10, 21];
        nested.extend([b'1'; 21]);
        assert!(point(&nested).is_err());
        let raw = [58, 3, 10, 1, b'1'];
        assert_eq!(decode(&raw.repeat(256)).unwrap().points.len(), 256);
        assert!(decode(&raw.repeat(257)).is_err());
    }

    #[test]
    fn transport_rejects_before_copy_and_recovers_after_panic() {
        use tauri::ipc::InvokeBody;
        let state = AppState::default();
        let body = InvokeBody::Raw(vec![]);
        let call = |cmd, data: &InvokeBody| {
            Response::decode(tauri::async_runtime::block_on(dispatch(&state, cmd, data)).as_slice())
                .unwrap()
        };
        assert!(admit(&state, &InvokeBody::Raw(vec![0; MAX_REQUEST])).is_ok());
        assert_eq!(
            call("studio_status", &InvokeBody::Raw(vec![0; MAX_REQUEST + 1]))
                .error
                .unwrap()
                .code,
            "LIMIT"
        );
        assert!(call("studio_status", &InvokeBody::default())
            .error
            .is_some());
        let guard = admit(&state, &body).unwrap();
        assert_eq!(call("studio_status", &body).error.unwrap().code, "BUSY");
        drop(guard);
        let before = call("studio_status", &body).document.unwrap();
        assert_eq!(call("panic_test", &body).error.unwrap().code, "WORKER");
        assert_eq!(call("studio_status", &body).document.unwrap(), before);
        assert_eq!(call("panic_doc", &body).error.unwrap().code, "WORKER");
        assert_eq!(call("studio_status", &body).document.unwrap(), before);
        assert!(!error(CrdtError::Render("private".into()))
            .message
            .contains("private"));
    }
}
