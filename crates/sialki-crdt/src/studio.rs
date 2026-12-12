//! In process studio operations. Only immutable source leaves the document lock.
use super::{
    ContainerID, CrdtError::*, Document, Edit, Result, VersionVector, MAX_BLOB, MAX_ELEMENTS,
    MAX_TITLES,
};
use sialki_kernel::gates::{
    fdx::ingest_fdx,
    fountain::{parse_fountain, Kind, ParsedScript},
    runner::{run_script_bytes, RunnerOutput},
};
use std::sync::{
    mpsc::{sync_channel, SyncSender, TrySendError},
    Mutex, OnceLock,
};

struct Job {
    source: String,
    reply: SyncSender<Result<Vec<u8>>>,
}

fn renderer() -> Result<&'static SyncSender<Job>> {
    static WORKER: OnceLock<Option<SyncSender<Job>>> = OnceLock::new();
    WORKER
        .get_or_init(|| {
            let (tx, rx) = sync_channel::<Job>(1);
            std::thread::Builder::new()
                .name("studio-pdf".into())
                .stack_size(4 * 1024 * 1024)
                .spawn(move || {
                    for job in rx {
                        let result = std::panic::catch_unwind(|| {
                            sialki_kernel::service::render_studio_pdf(job.source.as_bytes())
                                .map_err(|e| Render(e.code))
                        })
                        .unwrap_or(Err(Worker));
                        let _ = job.reply.send(result);
                    }
                })
                .ok()?;
            Some(tx)
        })
        .as_ref()
        .ok_or(Worker)
}

pub struct Studio(Mutex<Document>);

impl Studio {
    pub fn new(doc: Document) -> Self {
        Self(Mutex::new(doc))
    }

    /// Admit canonical Fountain, preserving body lines and refusing lossy metadata conversion.
    pub fn from_fountain(peer: u64, source: &str) -> Result<Self> {
        if source.len() > MAX_BLOB {
            return Err(BlobLimit);
        }
        if source.lines().count() > MAX_ELEMENTS + MAX_TITLES + 1 {
            return Err(ElementLimit);
        }
        let parsed = parse_fountain(source.as_bytes()).map_err(|_| Validation)?;
        let mut edits = Vec::new();
        let mut skip = 0;
        for element in parsed.elements.iter().take_while(|e| e.kind == Kind::Title) {
            let (key, value) = element.text.split_once(": ").ok_or(Validation)?;
            edits.push(Edit::Title { key, value });
            skip = element.line_end + 1;
        }
        edits.extend(
            source
                .lines()
                .skip(skip)
                .enumerate()
                .map(|(index, source)| Edit::Insert { index, source }),
        );
        let mut doc = Document::new(peer)?;
        doc.commit(&edits)?;
        let mut normalized = source.replace("\r\n", "\n");
        if !normalized.is_empty() && !normalized.ends_with('\n') {
            normalized.push('\n');
        }
        if doc.fountain() != normalized {
            return Err(Validation);
        }
        Ok(Self::new(doc))
    }

    pub fn block_id(&self, index: usize) -> Result<ContainerID> {
        self.0.lock().map_err(|_| Worker)?.block_id(index)
    }

    pub fn vector(&self) -> Result<VersionVector> {
        Ok(self.0.lock().map_err(|_| Worker)?.vector())
    }

    pub fn updates(&self, from: &VersionVector) -> Result<Vec<u8>> {
        self.0.lock().map_err(|_| Worker)?.updates(from)
    }

    pub fn commit(&self, edits: &[Edit<'_>]) -> Result<()> {
        self.0.lock().map_err(|_| Worker)?.commit(edits)
    }

    pub fn sync(&self, bytes: &[u8]) -> Result<()> {
        self.0.lock().map_err(|_| Worker)?.sync(bytes)
    }

    pub fn snapshot(&self) -> Result<Vec<u8>> {
        self.0.lock().map_err(|_| Worker)?.snapshot()
    }

    pub fn fountain(&self) -> Result<String> {
        Ok(self.0.lock().map_err(|_| Worker)?.fountain().to_owned())
    }

    pub fn ast(&self) -> Result<ParsedScript> {
        parse_fountain(self.fountain()?.as_bytes()).map_err(|_| Validation)
    }

    pub fn validate(&self) -> Result<RunnerOutput> {
        run_script_bytes(self.fountain()?.as_bytes(), "fountain").map_err(|_| Validation)
    }

    pub fn validate_fdx(raw: &[u8]) -> Result<(ParsedScript, RunnerOutput)> {
        if raw.len() > MAX_BLOB {
            return Err(BlobLimit);
        }
        let ast = ingest_fdx(raw).map_err(|_| Validation)?;
        let report = run_script_bytes(raw, "fdx").map_err(|_| Validation)?;
        Ok((ast, report))
    }

    pub fn pdf(&self) -> Result<Vec<u8>> {
        let (reply, rx) = sync_channel(1);
        renderer()?
            .try_send(Job {
                source: self.fountain()?,
                reply,
            })
            .map_err(|e| match e {
                TrySendError::Full(_) => Busy,
                TrySendError::Disconnected(_) => Worker,
            })?;
        rx.recv().map_err(|_| Worker)?
    }
}
