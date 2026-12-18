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
    mpsc::{sync_channel, Receiver, SyncSender, TrySendError},
    Mutex,
};
use std::thread::{self, JoinHandle, ThreadId};

/// Each title occupies exactly one line. Compare the parser spans and text
/// against the canonical map projection before admitting any body elements.
pub(super) fn verify_projection(source: &str, titles: usize, body_start: usize) -> Result<()> {
    let parsed = parse_fountain(source.as_bytes()).map_err(|_| InvalidDocument)?;
    let mut offset = 0;
    for (i, element) in parsed.elements.iter().enumerate() {
        if i < titles {
            if element.kind != Kind::Title
                || element.line_start != i + 1
                || element.line_end != i + 1
                || element.byte_start != offset
                || source.get(offset..element.byte_end) != Some(element.text.as_str())
            {
                return Err(InvalidDocument);
            }
            offset = element.byte_end + 1;
        } else if element.kind == Kind::Title || element.byte_start < body_start {
            return Err(InvalidDocument);
        }
    }
    if parsed.elements.len() < titles || offset + usize::from(titles > 0) != body_start {
        return Err(InvalidDocument);
    }
    Ok(())
}

type PrintResult = Result<(Vec<u8>, usize)>;

struct Job {
    source: String,
    reply: SyncSender<PrintResult>,
}

struct PdfWorker {
    tx: SyncSender<Job>,
    handle: JoinHandle<()>,
}

struct Renderer(Mutex<Option<PdfWorker>>);

static RENDERER: Renderer = Renderer(Mutex::new(None));

fn spawn_worker(rx: Receiver<Job>) -> std::io::Result<JoinHandle<()>> {
    thread::Builder::new()
        .name("studio-pdf".into())
        .stack_size(4 * 1024 * 1024)
        .spawn(move || {
            for job in rx {
                let result = std::panic::catch_unwind(|| {
                    sialki_kernel::service::studio_print(job.source.as_bytes())
                        .map_err(|e| Render(e.code))
                })
                .unwrap_or(Err(Worker));
                let _ = job.reply.send(result);
            }
        })
}

impl Renderer {
    // The worker never takes this mutex. Reap it before allowing a replacement.
    fn retire(slot: &mut Option<PdfWorker>) {
        if let Some(PdfWorker { tx, handle }) = slot.take() {
            drop(tx);
            let _ = handle.join();
        }
    }

    fn submit(
        &self,
        job: Job,
        spawn: impl FnOnce(Receiver<Job>) -> std::io::Result<JoinHandle<()>>,
    ) -> Result<ThreadId> {
        let mut slot = self.0.lock().map_err(|_| Worker)?;
        if slot.is_none() {
            let (tx, rx) = sync_channel(1);
            let handle = spawn(rx).map_err(|_| Worker)?;
            *slot = Some(PdfWorker { tx, handle });
        }
        let worker = slot.as_ref().ok_or(Worker)?;
        match worker.tx.try_send(job) {
            Ok(()) => Ok(worker.handle.thread().id()),
            Err(TrySendError::Full(_)) => Err(Busy),
            Err(TrySendError::Disconnected(_)) => {
                Self::retire(&mut slot);
                Err(Worker)
            }
        }
    }

    fn receive(&self, id: ThreadId, rx: Receiver<PrintResult>) -> PrintResult {
        if let Ok(result) = rx.recv() {
            return result;
        }
        let mut slot = self.0.lock().map_err(|_| Worker)?;
        // A delayed failure from an older request must leave a replacement alive.
        if slot.as_ref().is_some_and(|w| w.handle.thread().id() == id) {
            Self::retire(&mut slot);
        }
        Err(Worker)
    }
}

pub struct Studio(Mutex<Document>);

impl Studio {
    /// Revalidate the last committed snapshot after an unwind inside the lock.
    pub fn recover(&self) -> Result<()> {
        if let Err(poison) = self.0.lock() {
            let mut doc = poison.into_inner();
            let restored = super::isolated(|| Document::restore(doc.peer(), &doc.snapshot()?))?;
            *doc = restored;
            self.0.clear_poison();
        }
        Ok(())
    }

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

    pub fn view<T>(&self, read: impl FnOnce(&Document) -> Result<T>) -> Result<T> {
        let doc = self.0.lock().map_err(|_| Worker)?;
        read(&doc)
    }

    pub fn pdf(&self) -> Result<Vec<u8>> {
        self.print().map(|(pdf, _)| pdf)
    }

    pub fn print(&self) -> PrintResult {
        let (reply, rx) = sync_channel(1);
        let id = RENDERER.submit(
            Job {
                source: self.fountain()?,
                reply,
            },
            spawn_worker,
        )?;
        RENDERER.receive(id, rx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> (Job, Receiver<PrintResult>) {
        let (reply, rx) = sync_channel(1);
        (
            Job {
                source: String::new(),
                reply,
            },
            rx,
        )
    }

    fn echo(rx: Receiver<Job>) -> std::io::Result<JoinHandle<()>> {
        thread::Builder::new().spawn(move || {
            for job in rx {
                job.reply.send(Ok((job.source.into_bytes(), 1))).unwrap();
            }
        })
    }

    #[test]
    fn transient_spawn_failure_allows_retry() {
        let renderer = Renderer(Mutex::new(None));
        assert_eq!(
            renderer.submit(request().0, |_| Err(std::io::Error::other("spawn failed"))),
            Err(Worker)
        );
        let (job, rx) = request();
        let id = renderer.submit(job, echo).unwrap();
        assert_eq!(renderer.receive(id, rx), Ok((vec![], 1)));
    }

    #[test]
    fn disconnected_worker_is_reaped_before_replacement() {
        let renderer = Renderer(Mutex::new(None));
        let (done, exited) = sync_channel(1);
        let (job, lost) = request();
        let old = renderer
            .submit(job, |rx| {
                thread::Builder::new().spawn(move || {
                    drop(rx.recv().unwrap());
                    drop(rx);
                    done.send(()).unwrap();
                })
            })
            .unwrap();
        exited.recv().unwrap();
        assert_eq!(renderer.submit(request().0, echo), Err(Worker));
        let (job, rx) = request();
        let new = renderer.submit(job, echo).unwrap();
        assert_ne!(old, new);
        assert_eq!(renderer.receive(old, lost), Err(Worker));
        assert_eq!(renderer.receive(new, rx), Ok((vec![], 1)));
        let (job, rx) = request();
        assert_eq!(renderer.submit(job, echo), Ok(new));
        assert_eq!(renderer.receive(new, rx), Ok((vec![], 1)));
    }

    #[test]
    fn one_active_one_queued_and_lost_replies_allow_retry() {
        let renderer = Renderer(Mutex::new(None));
        let (started, running) = sync_channel(1);
        let (stop, wait) = sync_channel(1);
        let (job, first) = request();
        let id = renderer
            .submit(job, |rx| {
                thread::Builder::new().spawn(move || {
                    let _active = rx.recv().unwrap();
                    started.send(()).unwrap();
                    wait.recv().unwrap();
                })
            })
            .unwrap();
        running.recv().unwrap();
        let (job, second) = request();
        assert_eq!(renderer.submit(job, echo), Ok(id));
        assert_eq!(renderer.submit(request().0, echo), Err(Busy));
        stop.send(()).unwrap();
        assert_eq!(renderer.receive(id, first), Err(Worker));
        let (job, rx) = request();
        let new = renderer.submit(job, echo).unwrap();
        assert_ne!(new, id);
        assert_eq!(renderer.receive(id, second), Err(Worker));
        assert_eq!(renderer.receive(new, rx), Ok((vec![], 1)));
    }
}
