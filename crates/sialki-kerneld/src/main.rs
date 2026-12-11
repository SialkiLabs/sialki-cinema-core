//! Daemon entry point for the authenticated local kernel service.

#[cfg(unix)]
#[path = "platform_unix.rs"]
mod platform;
#[cfg(windows)]
#[path = "platform_windows.rs"]
mod platform;

use hmac::{Hmac, Mac};
use prost::Message;
use sha2::Sha256;
use sialki_kernel::service::Service;
use sialki_kernel::state::PrivateState;
use sialki_proto::v1::{
    KernelClientHello, KernelClientProof, KernelError, KernelRequest, KernelResponse,
    KernelServerHello,
};
use std::future::{poll_fn, Future};
use std::io::{self, Read};
use std::path::PathBuf;
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Semaphore;

const FRAME_LIMIT: usize = 64 * 1024 * 1024;
const CREDENTIAL_SIZE: usize = 32;
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const PRELUDE_TIMEOUT: Duration = Duration::from_secs(1);
const PRELUDE_LIMIT: usize = 128;
const SERVER_LABEL: &[u8] = b"sialki-ipc-v1 server\0";
const CLIENT_LABEL: &[u8] = b"sialki-ipc-v1 client\0";

struct Options {
    root: PathBuf,
    state_dir: PathBuf,
    endpoint: PathBuf,
    parent_pid: u32,
}

impl Options {
    fn parse() -> Result<Option<Self>, &'static str> {
        let mut root = None;
        let mut state_dir = None;
        let mut endpoint = None;
        let mut parent_pid = None;
        let mut args = std::env::args_os().skip(1);
        while let Some(arg) = args.next() {
            match arg.to_str() {
                Some("--version") => return Ok(None),
                Some("--root") if root.is_none() => root = args.next().map(PathBuf::from),
                Some("--state-dir") if state_dir.is_none() => {
                    state_dir = args.next().map(PathBuf::from)
                }
                Some("--endpoint") if endpoint.is_none() => {
                    endpoint = args.next().map(PathBuf::from);
                }
                Some("--parent-pid") if parent_pid.is_none() => {
                    parent_pid = args
                        .next()
                        .and_then(|arg| arg.to_str()?.parse::<u32>().ok())
                        .filter(|&pid| pid > 1);
                }
                _ => return Err("invalid command line argument"),
            }
        }
        Ok(Some(Self {
            root: root.ok_or("--root requires a project directory")?,
            state_dir: state_dir.ok_or("--state-dir requires an operator private directory")?,
            endpoint: endpoint.ok_or("--endpoint requires a private IPC address")?,
            parent_pid: parent_pid.ok_or("--parent-pid requires the launcher PID")?,
        }))
    }
}

struct Daemon {
    bearer: [u8; CREDENTIAL_SIZE],
    service: Arc<Mutex<Service>>,
    handshakes: Arc<Semaphore>,
    operations: Semaphore,
}

impl Daemon {
    fn accept(self: &Arc<Self>, mut stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static) {
        let Ok(handshake) = self.handshakes.clone().try_acquire_owned() else {
            return;
        };
        let daemon = self.clone();
        tokio::spawn(async move {
            let result =
                tokio::time::timeout(PRELUDE_TIMEOUT, daemon.authenticate(&mut stream)).await;
            drop(handshake);
            if matches!(result, Ok(Ok(()))) {
                if let Ok(_permit) = daemon.operations.try_acquire() {
                    if daemon.exchange(&mut stream).await.is_ok() {
                        // Allow the client to finish reading a buffered named pipe response.
                        let _ = tokio::time::timeout(PRELUDE_TIMEOUT, stream.read_u8()).await;
                    }
                }
            }
        });
    }

    fn mac(&self, label: &[u8], client: &[u8], server: &[u8]) -> Hmac<Sha256> {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.bearer).expect("fixed HMAC key");
        mac.update(label);
        mac.update(client);
        mac.update(server);
        mac
    }

    async fn authenticate(
        &self,
        stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    ) -> io::Result<()> {
        let raw = read_frame(stream, PRELUDE_LIMIT).await?;
        let hello = KernelClientHello::decode(raw.as_slice()).map_err(io::Error::other)?;
        if hello.client_nonce.len() != CREDENTIAL_SIZE {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut nonce = [0; CREDENTIAL_SIZE];
        getrandom::fill(&mut nonce).map_err(|error| io::Error::other(error.to_string()))?;
        let proof = self
            .mac(SERVER_LABEL, &hello.client_nonce, &nonce)
            .finalize()
            .into_bytes();
        let reply = KernelServerHello {
            server_nonce: nonce.to_vec(),
            server_proof: proof.to_vec(),
        };
        write_frame(stream, &reply.encode_to_vec()).await?;
        let raw = read_frame(stream, PRELUDE_LIMIT).await?;
        let proof = KernelClientProof::decode(raw.as_slice()).map_err(io::Error::other)?;
        self.mac(CLIENT_LABEL, &hello.client_nonce, &nonce)
            .verify_slice(&proof.client_proof)
            .map_err(|_| io::ErrorKind::PermissionDenied.into())
    }

    async fn exchange(&self, stream: &mut (impl AsyncRead + AsyncWrite + Unpin)) -> io::Result<()> {
        let mut frame = tokio::time::timeout(IO_TIMEOUT, read_frame(stream, FRAME_LIMIT)).await??;
        let decoded = KernelRequest::decode(frame.as_slice());
        frame.fill(0);
        let mut request = decoded.map_err(io::Error::other)?;
        let valid = request.transport_bearer.len() == self.bearer.len()
            && bool::from(request.transport_bearer.ct_eq(&self.bearer));
        request.transport_bearer.fill(0);
        request.transport_bearer.clear();
        if !valid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "invalid kernel transport credential",
            ));
        }
        let service = self.service.clone();
        let mut response = tokio::task::spawn_blocking(move || {
            Ok::<_, io::Error>(
                service
                    .lock()
                    .map_err(|_| io::Error::other("Kernel service lock failed"))?
                    .handle(request),
            )
        })
        .await
        .map_err(io::Error::other)??;
        if response.encoded_len() > FRAME_LIMIT {
            response = KernelResponse {
                error: Some(KernelError {
                    code: "FRAME_LIMIT".into(),
                    message: "Kernel response exceeds the IPC frame limit".into(),
                }),
                result: None,
            };
        }
        tokio::time::timeout(IO_TIMEOUT, write_frame(stream, &response.encode_to_vec())).await?
    }
}

async fn read_frame(reader: &mut (impl AsyncRead + Unpin), limit: usize) -> io::Result<Vec<u8>> {
    let size = reader.read_u32().await? as usize;
    if size == 0 || size > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid kernel frame size",
        ));
    }
    let mut frame = vec![0; size];
    reader.read_exact(&mut frame).await?;
    Ok(frame)
}

async fn write_frame(writer: &mut (impl AsyncWrite + Unpin), frame: &[u8]) -> io::Result<()> {
    writer.write_u32(frame.len() as u32).await?;
    writer.write_all(frame).await?;
    writer.flush().await
}

fn run(options: Options) -> Result<(), Box<dyn std::error::Error>> {
    platform::check_parent(options.parent_pid)?;
    platform::watch_parent(options.parent_pid)?;
    let mut stdin = io::stdin();
    let mut bearer = [0; CREDENTIAL_SIZE];
    let mut proof = [0; CREDENTIAL_SIZE];
    let mut seed = [0; CREDENTIAL_SIZE];
    stdin.read_exact(&mut bearer)?;
    stdin.read_exact(&mut proof)?;
    stdin.read_exact(&mut seed)?;

    let (parent_closed, parent_eof) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("launcher-lifetime".into())
        .spawn(move || {
            // EOF, read failure or unexpected extra bytes end the launch lease.
            let _ = stdin.read(&mut [0]);
            let _ = parent_closed.send(());
        })?;

    let service =
        Service::open(&options.root, &options.state_dir, seed, proof).map_err(io::Error::other)?;
    seed.fill(0);
    proof.fill(0);
    let daemon = Arc::new(Daemon {
        bearer,
        service: Arc::new(Mutex::new(service)),
        handshakes: Arc::new(Semaphore::new(16)),
        operations: Semaphore::new(4),
    });
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?;
    runtime.block_on(async {
        let mut parent_eof = pin!(parent_eof);
        let mut serving = pin!(platform::serve(&options.endpoint, &daemon));
        poll_fn(|context| {
            if parent_eof.as_mut().poll(context).is_ready() {
                Poll::Ready(Ok(()))
            } else {
                serving.as_mut().poll(context)
            }
        })
        .await
    })?;
    Ok(())
}

fn main() -> std::process::ExitCode {
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--provision-state")) {
        let mut args = std::env::args_os().skip(2);
        let result = match (args.next(), args.next()) {
            (Some(path), None) => PrivateState::provision(&PathBuf::from(path)),
            _ => Err("--provision-state requires one absolute private directory".into()),
        };
        return match result {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("sialki-kerneld: {error}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    match Options::parse() {
        Ok(None) => {
            println!("sialki-kerneld {}", env!("CARGO_PKG_VERSION"));
            std::process::ExitCode::SUCCESS
        }
        Ok(Some(options)) => match run(options) {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("sialki-kerneld: {error}");
                std::process::ExitCode::FAILURE
            }
        },
        Err(error) => {
            eprintln!("sialki-kerneld: {error}");
            std::process::ExitCode::from(2)
        }
    }
}
