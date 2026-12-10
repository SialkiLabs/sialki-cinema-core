//! Daemon entry point for the authenticated local kernel service.

#[cfg(unix)]
#[path = "platform_unix.rs"]
mod platform;
#[cfg(windows)]
#[path = "platform_windows.rs"]
mod platform;

use prost::Message;
use sialki_kernel::service::Service;
use sialki_proto::v1::{KernelError, KernelRequest, KernelResponse};
use std::future::{poll_fn, Future};
use std::io::{self, Read};
use std::path::PathBuf;
use std::pin::pin;
use std::task::Poll;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const FRAME_LIMIT: usize = 64 * 1024 * 1024;
const CREDENTIAL_SIZE: usize = 32;
const IO_TIMEOUT: Duration = Duration::from_secs(10);

struct Options {
    root: PathBuf,
    endpoint: PathBuf,
    parent_pid: u32,
}

impl Options {
    fn parse() -> Result<Option<Self>, &'static str> {
        let mut root = None;
        let mut endpoint = None;
        let mut parent_pid = None;
        let mut args = std::env::args_os().skip(1);
        while let Some(arg) = args.next() {
            match arg.to_str() {
                Some("--version") => return Ok(None),
                Some("--root") if root.is_none() => root = args.next().map(PathBuf::from),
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
            endpoint: endpoint.ok_or("--endpoint requires a private IPC address")?,
            parent_pid: parent_pid.ok_or("--parent-pid requires the launcher PID")?,
        }))
    }
}

struct Daemon {
    bearer: [u8; CREDENTIAL_SIZE],
    service: Service,
}

impl Daemon {
    async fn exchange(
        &mut self,
        stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    ) -> io::Result<()> {
        let mut frame = tokio::time::timeout(IO_TIMEOUT, read_frame(stream)).await??;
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
        let mut response = self.service.handle(request);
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

async fn read_frame(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let size = reader.read_u32().await? as usize;
    if size == 0 || size > FRAME_LIMIT {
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

    let service = Service::open(&options.root, seed, proof).map_err(io::Error::other)?;
    seed.fill(0);
    proof.fill(0);
    let mut daemon = Daemon { bearer, service };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?;
    runtime.block_on(async {
        let mut parent_eof = pin!(parent_eof);
        let mut parent_watch = pin!(platform::watch_parent(options.parent_pid));
        let mut serving = pin!(platform::serve(&options.endpoint, &mut daemon));
        poll_fn(|context| {
            if parent_eof.as_mut().poll(context).is_ready()
                || parent_watch.as_mut().poll(context).is_ready()
            {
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
