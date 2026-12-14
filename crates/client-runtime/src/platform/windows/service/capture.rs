//! The fixed network service is the single Windows capture writer. The
//! authorized core consumes flow evidence over SYSTEM-only local pipes.

use super::application_capture::{
    QUALIFICATION, QUALIFIED,
    wfp::{self, Filters, Policy, Redirect, RedirectFailure},
};
use super::security::{self, Descriptor};
use anyhow::{Result, ensure};
use peko_client_core::{
    application_scope::{Scope, ScopeMode},
    capture_wire::{
        MAX_FRAME, PROTO_TCP, encode_activate, encode_control_hello, encode_flow_header,
    },
};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    os::windows::io::{AsRawHandle, AsRawSocket},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{
        TcpListener, TcpSocket, TcpStream,
        windows::named_pipe::{NamedPipeServer, ServerOptions},
    },
    task::JoinSet,
    time::{interval, timeout},
};
use uuid::Uuid;
use windows_sys::Win32::{
    Foundation::HANDLE,
    Networking::WinSock::{SO_EXCLUSIVEADDRUSE, SOL_SOCKET, WSAGetLastError, setsockopt},
    System::Pipes::GetNamedPipeClientProcessId,
};

const MAX_FLOWS: usize = 64;
const HANDSHAKE: Duration = Duration::from_secs(8);

pub(super) const PREPARING: u8 = 0;
pub(super) const PREPARED: u8 = 1;
pub(super) const ACTIVE: u8 = 2;
pub(super) const CLOSED: u8 = 3;
pub(super) const RESERVED: u8 = 4;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Request {
    pub(super) generation: Uuid,
    pub(super) scope: Scope,
    pub(super) order: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Reserve {
    pub(super) capture: Request,
    pub(super) directory: PathBuf,
    pub(super) config: PathBuf,
    pub(super) config_digest: [u8; 32],
}

pub(super) struct Pending {
    pub(super) instance: String,
    runtime: tokio::runtime::Runtime,
    resources: Prepared,
}

struct Prepared {
    authority: FlowAuthority,
    policy_bytes: Vec<u8>,
    control: NamedPipeServer,
    flow: NamedPipeServer,
    flow_path: String,
    v4: TcpListener,
    v6: TcpListener,
    _core: [File; 2],
}

struct FlowAuthority {
    generation: Uuid,
    restricted: bool,
    policy: Policy,
    diagnostics: Arc<Diagnostics>,
}

#[derive(Default)]
struct Diagnostics {
    records: AtomicU64,
    endpoints: AtomicU64,
    identity: AtomicU64,
    identity_forwarded: AtomicU64,
    filters_lost: AtomicBool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Counts {
    pub(super) records: u64,
    pub(super) endpoints: u64,
    pub(super) identity: u64,
    #[serde(default)]
    pub(super) identity_forwarded: u64,
    #[serde(default)]
    pub(super) filters_lost: bool,
}

impl Diagnostics {
    fn rejected(&self, reason: RedirectFailure) {
        let counter = match reason {
            RedirectFailure::Untrusted | RedirectFailure::OutOfScope => return,
            RedirectFailure::Records => &self.records,
            RedirectFailure::Endpoints => &self.endpoints,
            RedirectFailure::Identity => &self.identity,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    fn counts(&self) -> Counts {
        Counts {
            records: self.records.load(Ordering::Relaxed),
            endpoints: self.endpoints.load(Ordering::Relaxed),
            identity: self.identity.load(Ordering::Relaxed),
            identity_forwarded: self.identity_forwarded.load(Ordering::Relaxed),
            filters_lost: self.filters_lost.load(Ordering::Relaxed),
        }
    }
}

impl Pending {
    pub(super) fn prepare(
        request: Request,
        installed: &Path,
        windows: &Path,
        caller: HANDLE,
    ) -> Result<Self> {
        // This check runs before the privileged runtime snapshot or any
        // listener/filter creation. Only qualified packages may arm WFP.
        ensure!(QUALIFIED, "{QUALIFICATION}");
        let apps = {
            let _caller = super::runtime::Impersonation::pipe(caller)?;
            Policy::resolve_apps(&request.scope)?
        };
        let helper = installed.join("peko-tun-launcher.exe");
        let core = installed.join(super::runtime::CORE_EXE);
        let system_resolver = windows.join("System32").join("svchost.exe");
        let policy = Policy::prepare(
            request.generation,
            &request.scope,
            apps,
            &[&helper, &core, &system_resolver],
        )?;
        let core = super::runtime::verify_core(installed)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let instance = Uuid::new_v4().simple().to_string();
        let acl = Descriptor::new("O:SYD:P(A;;GA;;;SY)")?;
        let base = format!(r"\\.\pipe\Peko.Capture.{instance}");
        let flow_path = format!("{base}.flow");
        let resources = {
            let _enter = runtime.enter();
            let v4 = listener(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0))?;
            let v6 = listener(SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 0))?;
            let policy_bytes = policy.encode(
                std::process::id(),
                [v4.local_addr()?.port(), v6.local_addr()?.port()],
            )?;
            Prepared {
                authority: FlowAuthority {
                    generation: request.generation,
                    restricted: request.scope.mode != ScopeMode::All,
                    policy,
                    diagnostics: Arc::new(Diagnostics::default()),
                },
                policy_bytes,
                control: server(&format!("{base}.control"), &acl, true)?,
                flow: server(&flow_path, &acl, true)?,
                flow_path,
                v4,
                v6,
                _core: core,
            }
        };
        Ok(Self {
            instance,
            runtime,
            resources,
        })
    }
}

pub(super) struct Worker {
    command: Arc<AtomicU8>,
    ready: Arc<AtomicU8>,
    generation: Uuid,
    diagnostics: Arc<Diagnostics>,
    join: Option<std::thread::JoinHandle<Result<()>>>,
}

impl Worker {
    pub(super) fn start(prepared: Pending, core_pid: u32) -> Result<Self> {
        let Pending {
            runtime,
            resources: prepared,
            ..
        } = prepared;
        let generation = prepared.authority.generation;
        let diagnostics = prepared.authority.diagnostics.clone();
        let command = Arc::new(AtomicU8::new(PREPARING));
        let ready = Arc::new(AtomicU8::new(PREPARING));
        let task_command = command.clone();
        let task_ready = ready.clone();
        let join = std::thread::Builder::new()
            .name("windows-application-capture".into())
            .spawn(move || {
                let rundown = super::rundown::Rundown::begin(generation)?;
                let result =
                    runtime.block_on(serve(prepared, core_pid, task_command, task_ready.clone()));
                drop(runtime);
                rundown.closed()?;
                // All native resources have unwound, including the dynamic
                // BFE handle. A failed handle close exits the service first.
                task_ready.store(CLOSED, Ordering::Release);
                result
            })?;
        Ok(Self {
            command,
            ready,
            generation,
            diagnostics,
            join: Some(join),
        })
    }

    pub(super) fn finished(&self) -> bool {
        self.join
            .as_ref()
            .is_some_and(|thread| thread.is_finished())
    }

    pub(super) fn close(&mut self) -> Result<()> {
        self.command.store(CLOSED, Ordering::Release);
        if let Some(join) = self.join.take() {
            join.join()
                .map_err(|_| anyhow::anyhow!("Windows capture worker stopped unexpectedly"))??;
        }
        Ok(())
    }

    pub(super) fn control(&self, generation: Uuid, command: u8) -> Result<()> {
        ensure!(
            generation == self.generation,
            "Windows capture generation changed"
        );
        match command {
            ACTIVE => {
                ensure!(
                    self.ready.load(Ordering::Acquire) == PREPARED,
                    "Windows capture was not prepared"
                );
                self.command
                    .compare_exchange(PREPARING, ACTIVE, Ordering::AcqRel, Ordering::Acquire)
                    .map_err(|_| anyhow::anyhow!("Windows capture command already used"))?;
            }
            CLOSED => self.command.store(CLOSED, Ordering::Release),
            _ => anyhow::bail!("Invalid Windows capture command"),
        }
        Ok(())
    }

    pub(super) fn state(&self) -> (Uuid, u8) {
        (self.generation, self.ready.load(Ordering::Acquire))
    }

    pub(super) fn diagnostics(&self) -> (Uuid, Counts) {
        (self.generation, self.diagnostics.counts())
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

async fn serve(
    prepared: Prepared,
    core_pid: u32,
    command: Arc<AtomicU8>,
    ready: Arc<AtomicU8>,
) -> Result<()> {
    let acl = Descriptor::new("O:SYD:P(A;;GA;;;SY)")?;
    let Prepared {
        authority,
        mut policy_bytes,
        mut control,
        flow: mut first_flow,
        flow_path,
        v4,
        v6,
        _core,
    } = prepared;

    timeout(HANDSHAKE, async {
        control.connect().await?;
        verify_core(&control, core_pid)?;
        control
            .write_all(&encode_control_hello(
                authority.generation,
                authority.restricted,
            ))
            .await?;
        receive_generation(&mut control, authority.generation).await
    })
    .await??;
    ready.store(PREPARED, Ordering::Release);
    let mut preparation = interval(Duration::from_millis(50));
    loop {
        match command.load(Ordering::Acquire) {
            ACTIVE => break,
            CLOSED => return Ok(()),
            _ => preparation.tick().await,
        };
    }
    timeout(HANDSHAKE, async {
        control.write_all(&encode_activate()).await?;
        receive_generation(&mut control, authority.generation).await
    })
    .await??;
    if command.load(Ordering::Acquire) == CLOSED {
        return Ok(());
    }

    let mut active = JoinSet::new();
    let mut filters = Filters::activate(&mut policy_bytes, &acl)?;
    ensure!(
        filters.live(),
        "Windows capture rules did not survive activation"
    );
    ready.store(ACTIVE, Ordering::Release);
    let mut liveness = interval(Duration::from_millis(200));
    let mut heartbeat = interval(Duration::from_secs(1));
    let mut awaiting_reply = false;
    let result = loop {
        tokio::select! {
            biased;
            _ = liveness.tick() => {
                if command.load(Ordering::Acquire) == CLOSED {
                    break Ok(());
                }
                if !filters.live() {
                    authority.diagnostics.filters_lost.store(true, Ordering::Relaxed);
                    break Err(anyhow::anyhow!("Windows capture session lost"));
                }
            }
            reply = control.read_u8(), if awaiting_reply => {
                ensure!(reply? == 1, "Windows capture heartbeat rejected");
                awaiting_reply = false;
            }
            _ = heartbeat.tick() => {
                ensure!(!awaiting_reply, "Windows capture core did not acknowledge its lease");
                timeout(Duration::from_millis(200), control.write_u8(1)).await??;
                awaiting_reply = true;
            }
            joined = active.join_next(), if !active.is_empty() => { let _ = joined; }
            accepted = v4.accept(), if active.len() < MAX_FLOWS => {
                launch(accepted?.0, &authority, &mut first_flow, &flow_path, &acl, core_pid, &mut active)?;
            }
            accepted = v6.accept(), if active.len() < MAX_FLOWS => {
                launch(accepted?.0, &authority, &mut first_flow, &flow_path, &acl, core_pid, &mut active)?;
            }
        }
    };
    filters.close()?;
    active.shutdown().await;
    result
}

fn listener(addr: SocketAddr) -> Result<TcpListener> {
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    let exclusive = 1i32;
    // SAFETY: The unbound TCP socket and DWORD-sized option are live for
    // this synchronous call. Exclusive address use must precede bind.
    if unsafe {
        setsockopt(
            socket.as_raw_socket() as _,
            SOL_SOCKET,
            SO_EXCLUSIVEADDRUSE,
            (&raw const exclusive).cast(),
            size_of::<i32>() as i32,
        )
    } != 0
    {
        // SAFETY: Read this thread's error immediately before releasing
        // the socket or making another Winsock call.
        return Err(std::io::Error::from_raw_os_error(unsafe { WSAGetLastError() }).into());
    }
    socket.bind(addr)?;
    Ok(socket.listen(MAX_FLOWS as u32)?)
}

async fn receive_generation(pipe: &mut NamedPipeServer, expected: Uuid) -> Result<()> {
    let mut generation = [0u8; 16];
    pipe.read_exact(&mut generation).await?;
    ensure!(
        generation == *expected.as_bytes(),
        "Windows capture generation changed"
    );
    Ok(())
}

fn server(name: &str, acl: &Descriptor, first: bool) -> Result<NamedPipeServer> {
    let mut attributes = acl.attributes();
    // SAFETY: This synchronous creation consumes no backing storage. The
    // terminated pipe name is owned by Tokio for the call, and attributes
    // borrows the live, non-inheritable SECURITY_DESCRIPTOR.
    let pipe = unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .max_instances(MAX_FLOWS + 1)
            .create_with_security_attributes_raw(name, (&raw mut attributes).cast())
    }?;
    Ok(pipe)
}

fn verify_core(pipe: &NamedPipeServer, expected: u32) -> Result<()> {
    let mut pid = 0;
    // SAFETY: The connected server handle and caller-owned output stay live
    // through the call. The lease retains the spawned process handle while
    // this worker runs, including during teardown.
    let code = unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &raw mut pid) };
    ensure!(
        code != 0 && pid == expected && pid != 0,
        "Unverified Windows capture core peer"
    );
    Ok(())
}

fn launch(
    socket: TcpStream,
    authority: &FlowAuthority,
    pending_pipe: &mut NamedPipeServer,
    flow_path: &str,
    acl: &Descriptor,
    core_pid: u32,
    tasks: &mut JoinSet<Result<()>>,
) -> Result<()> {
    let socket = socket.into_std()?;
    // The first local connection may be ordinary traffic. A missing or
    // mismatched WFP context is dropped before contacting the core.
    let redirect = match authority.policy.verified_tcp(&socket) {
        Ok(redirect) => redirect,
        Err(reason) => {
            authority.diagnostics.rejected(reason);
            return Ok(());
        }
    };
    let image = verified_image(&redirect);
    if image.is_none() {
        if authority.restricted {
            authority.diagnostics.rejected(RedirectFailure::Identity);
            return Ok(());
        }
        authority
            .diagnostics
            .identity_forwarded
            .fetch_add(1, Ordering::Relaxed);
    }
    let socket = TcpStream::from_std(socket)?;
    let next = server(flow_path, acl, false)?;
    let pipe = std::mem::replace(pending_pipe, next);
    tasks.spawn(relay(
        socket,
        pipe,
        core_pid,
        authority.generation,
        redirect,
        image,
    ));
    Ok(())
}

fn verified_image(redirect: &Redirect) -> Option<String> {
    if redirect.pid == 0 || redirect.id.is_empty() {
        return None;
    }
    let origin = security::process(redirect.pid).ok()?;
    let path = security::image(&origin).ok()?;
    wfp::verify_local_drive(&path).ok()?;
    (wfp::app_id(&path).ok()? == redirect.id)
        .then(|| path.into_os_string().into_string().ok())
        .flatten()
}

async fn relay(
    mut socket: TcpStream,
    mut pipe: NamedPipeServer,
    core_pid: u32,
    generation: Uuid,
    redirect: Redirect,
    image: Option<String>,
) -> Result<()> {
    timeout(HANDSHAKE, async {
        pipe.connect().await?;
        verify_core(&pipe, core_pid)?;
        pipe.write_u32(redirect.records.len().try_into()?).await?;
        pipe.write_all(&redirect.records).await?;
        let frame = flow_header(generation, &redirect, image.as_deref())?;
        for chunk in frame.chunks(MAX_FRAME) {
            pipe.write_u16(chunk.len().try_into()?).await?;
            pipe.write_all(chunk).await?;
        }
        Ok::<(), anyhow::Error>(())
    })
    .await??;
    let (tcp_read, tcp_write) = socket.split();
    let (pipe_read, pipe_write) = tokio::io::split(pipe);
    tokio::try_join!(
        write_body(tcp_read, pipe_write),
        read_body(pipe_read, tcp_write),
    )?;
    Ok(())
}

// Named pipes have no TCP half-close. Zero-length frames carry directional
// EOF, while the opposite direction remains usable until its own EOF.
async fn write_body(
    mut read: impl AsyncRead + Unpin,
    mut write: impl AsyncWrite + Unpin,
) -> Result<()> {
    let mut buffer = [0; MAX_FRAME];
    loop {
        let size = read.read(&mut buffer).await?;
        write.write_u16(size.try_into()?).await?;
        if size == 0 {
            return Ok(());
        }
        write.write_all(&buffer[..size]).await?;
    }
}

async fn read_body(
    mut read: impl AsyncRead + Unpin,
    mut write: impl AsyncWrite + Unpin,
) -> Result<()> {
    let mut buffer = [0; MAX_FRAME];
    loop {
        let size = read.read_u16().await? as usize;
        ensure!(size <= buffer.len(), "Invalid Windows capture frame");
        if size == 0 {
            return Ok(write.shutdown().await?);
        }
        read.read_exact(&mut buffer[..size]).await?;
        write.write_all(&buffer[..size]).await?;
    }
}

fn flow_header(generation: Uuid, redirect: &Redirect, image: Option<&str>) -> Result<Vec<u8>> {
    encode_flow_header(
        generation,
        PROTO_TCP,
        redirect.source,
        redirect.destination,
        image,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::windows::named_pipe::ClientOptions;

    #[test]
    fn application_capture_windows_counts_only_attributable_failures() {
        let diagnostics = Diagnostics::default();
        diagnostics.rejected(RedirectFailure::Untrusted);
        diagnostics.rejected(RedirectFailure::OutOfScope);
        diagnostics.rejected(RedirectFailure::Records);
        diagnostics.rejected(RedirectFailure::Identity);
        diagnostics.rejected(RedirectFailure::Identity);
        assert_eq!(
            diagnostics.counts(),
            Counts {
                records: 1,
                endpoints: 0,
                identity: 2,
                identity_forwarded: 0,
                filters_lost: false,
            }
        );
    }

    #[tokio::test]
    async fn application_capture_windows_loopback_listener_uses_exclusive_address() {
        use windows_sys::Win32::Networking::WinSock::getsockopt;

        let listener = listener(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0)).unwrap();
        let mut option = 0i32;
        let mut size = size_of::<i32>() as i32;
        // SAFETY: The bound socket and both writable i32 values are alive
        // through this synchronous read of the effective Winsock option.
        let result = unsafe {
            getsockopt(
                listener.as_raw_socket() as _,
                SOL_SOCKET,
                SO_EXCLUSIVEADDRUSE,
                (&raw mut option).cast(),
                &raw mut size,
            )
        };
        assert_eq!(result, 0);
        assert_eq!(size, 4);
        assert_ne!(option, 0);
    }

    #[tokio::test]
    async fn application_capture_windows_pipe_peer_pid_is_required() {
        let name = format!(r"\\.\pipe\Peko.Capture.Test.{}", Uuid::new_v4());
        let server = ServerOptions::new()
            .first_pipe_instance(true)
            .reject_remote_clients(true)
            .create(&name)
            .unwrap();
        let _client = ClientOptions::new().open(&name).unwrap();
        server.connect().await.unwrap();
        assert!(verify_core(&server, std::process::id()).is_ok());
        assert!(verify_core(&server, std::process::id().wrapping_add(1)).is_err());
    }

    #[tokio::test]
    async fn application_capture_windows_half_close_preserves_response() {
        let (mut local, tcp) = tokio::io::duplex(1_024);
        let (mut peer, pipe) = tokio::io::duplex(1_024);
        let (tcp_read, tcp_write) = tokio::io::split(tcp);
        let (pipe_read, pipe_write) = tokio::io::split(pipe);
        let transfer = async {
            tokio::try_join!(
                write_body(tcp_read, pipe_write),
                read_body(pipe_read, tcp_write),
            )
            .unwrap();
        };
        let send_request = async {
            local.write_all(b"request").await.unwrap();
            local.shutdown().await.unwrap();
            let mut reply = Vec::new();
            local.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"response");
        };
        let respond = async {
            let mut request = [0; 11];
            peer.read_exact(&mut request).await.unwrap();
            assert_eq!(&request, b"\0\x07request\0\0");
            peer.write_all(b"\0\x08response\0\0").await.unwrap();
        };
        timeout(Duration::from_secs(2), async {
            tokio::join!(transfer, send_request, respond);
        })
        .await
        .unwrap();
    }
}
