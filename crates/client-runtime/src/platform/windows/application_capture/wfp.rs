use super::super::security::Descriptor;
use anyhow::{Context, Result, ensure};
use peko_client_core::application_scope::{Scope, ScopeMode};
use std::{
    ffi::c_void,
    fs::{File, OpenOptions},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream},
    os::windows::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawSocket,
    },
    path::{Component, Path, Prefix},
    ptr::{null, null_mut},
};
use uuid::Uuid;
use windows_sys::{
    Win32::{
        Foundation::{FWP_E_CALLOUT_NOT_FOUND, HANDLE},
        NetworkManagement::WindowsFilteringPlatform as wfp,
        Networking::WinSock as winsock,
        Storage::FileSystem::{
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
            FILE_READ_ATTRIBUTES, FILE_SHARE_READ, GetBinaryTypeW, GetDriveTypeW,
        },
        System::Rpc::RPC_C_AUTHN_WINNT,
    },
    core::GUID,
};

const V4: GUID = GUID::from_u128(0xa593a47e_acec_43d8_9673_b0d5129b702e);
const V6: GUID = GUID::from_u128(0x257a8745_f63e_43ef_afff_f5e86de9922a);
const MAX_IMAGE: usize = 65_534;
const MAX_POLICY: usize = 256 * 1024;
const MAX_APPS: usize = 128;
const FLOW_PREFIX: usize = 298;

struct Allocation<T>(*mut T);

impl<T> Drop for Allocation<T> {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: The WFP getter transferred its allocation to this guard.
            // The slot is writable, and the pointer is released only here.
            unsafe { wfp::FwpmFreeMemory0((&raw mut self.0).cast::<*mut c_void>()) };
        }
    }
}

pub(crate) fn app_id(path: &Path) -> Result<Vec<u8>> {
    let mut path: Vec<u16> = path.as_os_str().encode_wide().collect();
    ensure!(!path.contains(&0), "Invalid Windows application path");
    path.push(0);
    let mut result = Allocation::<wfp::FWP_BYTE_BLOB>(null_mut());
    // SAFETY: path is NUL-terminated. WFP initializes an owned allocation
    // through the writable pointer slot, including on partial failure.
    status(unsafe { wfp::FwpmGetAppIdFromFileName0(path.as_ptr(), &raw mut result.0) })?;
    ensure!(!result.0.is_null(), "WFP returned no application identity");
    // SAFETY: A successful WFP result points to an initialized blob and
    // owns the associated data for the lifetime of result.
    let blob = unsafe { &*result.0 };
    let size = blob.size as usize;
    ensure!(
        !blob.data.is_null() && size != 0 && size <= MAX_IMAGE && size.is_multiple_of(2),
        "Invalid WFP application identity"
    );
    // SAFETY: WFP supplied this byte length and pointer together. Copy out
    // before freeing the allocation, with no alignment requirement for u8.
    Ok(unsafe { std::slice::from_raw_parts(blob.data, size) }.to_vec())
}

fn local_drive(path: &Path) -> Result<u8> {
    let mut components = path.components();
    let Some(Component::Prefix(prefix)) = components.next() else {
        anyhow::bail!("Windows capture requires a local drive path");
    };
    let drive = match prefix.kind() {
        Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => drive,
        _ => anyhow::bail!("Windows capture requires a local drive path"),
    };
    ensure!(
        components.next() == Some(Component::RootDir),
        "Windows capture requires an absolute drive path"
    );
    for component in components {
        let Component::Normal(name) = component else {
            anyhow::bail!("Windows capture path has a non-file component");
        };
        ensure!(
            !name.encode_wide().any(|c| c == 0 || c == u16::from(b':')),
            "Windows capture path contains a device stream"
        );
    }
    Ok(drive)
}

pub(crate) fn verify_local_drive(path: &Path) -> Result<()> {
    let drive = local_drive(path)?;
    let root = [u16::from(drive), b':' as u16, b'\\' as u16, 0];
    // SAFETY: The terminated root buffer is borrowed only during this call.
    let kind = unsafe { GetDriveTypeW(root.as_ptr()) };
    // GetDriveTypeW values for removable, fixed, CD-ROM and RAM disk.
    ensure!(
        matches!(kind, 2 | 3 | 5 | 6),
        "Windows capture executable must be on a local volume"
    );
    Ok(())
}

/// Resolve the executable with the user's file access.
pub(crate) fn local_app_id(path: &Path) -> Result<Vec<u8>> {
    verify_local_drive(path)?;
    let canonical = path.canonicalize()?;
    verify_local_drive(&canonical)?;
    let _directories = pin_directories(&canonical)?;
    let image = pin_path(&canonical, false)?;
    ensure!(
        image.metadata()?.is_file(),
        "Windows capture path is not a file"
    );
    let wide: Vec<u16> = canonical.as_os_str().encode_wide().chain([0]).collect();
    let mut binary_type = 0;
    // SAFETY: The terminated path and writable type slot stay live through
    // the synchronous Windows image-type query.
    ensure!(
        unsafe { GetBinaryTypeW(wide.as_ptr(), &raw mut binary_type) } != 0,
        "Windows capture path is not an executable image"
    );
    app_id(&canonical)
}

fn pin_path(path: &Path, directory: bool) -> Result<File> {
    let mut options = OpenOptions::new();
    options.share_mode(FILE_SHARE_READ);
    if directory {
        options
            .access_mode(FILE_READ_ATTRIBUTES)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
    } else {
        options
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_dir() == directory
            && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
        "Windows capture path changed or uses a reparse point"
    );
    Ok(file)
}

fn pin_directories(path: &Path) -> Result<Vec<File>> {
    let parents: Vec<_> = path.ancestors().skip(1).take(129).collect();
    ensure!(
        parents.len() <= 128,
        "Windows capture path exceeds the supported depth"
    );
    // Hold the canonical namespace from the root down during both path-based
    // executable checks. Share only reads so a pending rename/reparse edit
    // fails preparation instead of choosing a different executable.
    parents
        .into_iter()
        .rev()
        .map(|directory| pin_path(directory, true))
        .collect()
}

fn status(code: u32) -> Result<()> {
    ensure!(code == 0, "Windows Filtering Platform error {code:#010x}");
    Ok(())
}

pub(crate) struct Policy {
    generation: Uuid,
    proof: Uuid,
    mode: ScopeMode,
    bypass: Vec<Vec<u8>>,
    apps: Vec<Vec<u8>>,
}

impl Policy {
    pub(crate) fn resolve_apps(scope: &Scope) -> Result<Vec<Vec<u8>>> {
        ensure!(
            scope.app_ids.len() <= MAX_APPS,
            "Too many Windows application identities"
        );
        scope
            .app_ids
            .iter()
            .map(|path| local_app_id(Path::new(path)))
            .collect()
    }

    pub(crate) fn prepare(
        generation: Uuid,
        scope: &Scope,
        apps: Vec<Vec<u8>>,
        bypass: &[&Path],
    ) -> Result<Self> {
        ensure!(!generation.is_nil(), "Missing capture generation");
        ensure!(
            bypass.len() + apps.len() <= MAX_APPS && apps.len() == scope.app_ids.len(),
            "Too many Windows application identities"
        );
        let bypass = bypass
            .iter()
            .map(|path| app_id(path))
            .collect::<Result<Vec<_>>>()?;
        ensure!(
            scope.mode != ScopeMode::Only || !apps.is_empty(),
            "Empty selected Windows applications"
        );
        ensure!(
            scope.mode != ScopeMode::Only || !apps.iter().any(|id| bypass.contains(id)),
            "A selected Windows application is reserved for system or capture traffic"
        );
        Ok(Self {
            generation,
            proof: Uuid::new_v4(),
            mode: scope.mode,
            bypass,
            apps,
        })
    }

    pub(crate) fn encode(&self, pid: u32, ports: [u16; 2]) -> Result<Vec<u8>> {
        ensure!(
            pid != 0 && !ports.contains(&0),
            "Missing Windows capture listener"
        );
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"CAP1");
        bytes.extend_from_slice(self.generation.as_bytes());
        bytes.extend_from_slice(self.proof.as_bytes());
        bytes.extend_from_slice(&pid.to_le_bytes());
        for port in ports {
            bytes.extend_from_slice(&port.to_le_bytes());
        }
        bytes.push(match self.mode {
            ScopeMode::All => 0,
            ScopeMode::Only => 1,
            ScopeMode::Exclude => 2,
        });
        bytes.push(self.bypass.len().try_into()?);
        bytes.extend_from_slice(&u16::try_from(self.apps.len())?.to_le_bytes());
        for id in self.bypass.iter().chain(&self.apps) {
            bytes.extend_from_slice(&u16::try_from(id.len())?.to_le_bytes());
            bytes.extend_from_slice(id);
        }
        ensure!(
            bytes.len() <= MAX_POLICY,
            "Windows application scope exceeds WFP limits"
        );
        Ok(bytes)
    }

    pub(crate) fn verified_tcp(&self, stream: &TcpStream) -> Result<Redirect, RedirectFailure> {
        let mut context = vec![0; FLOW_PREFIX + MAX_IMAGE];
        let mut records = vec![0; 64 * 1024];
        let context = query(
            stream,
            winsock::SIO_QUERY_WFP_CONNECTION_REDIRECT_CONTEXT,
            &mut context,
        )
        .map_err(|_| RedirectFailure::Untrusted)?;
        self.authenticate(context)?;
        let records = query(
            stream,
            winsock::SIO_QUERY_WFP_CONNECTION_REDIRECT_RECORDS,
            &mut records,
        )
        .map_err(|_| RedirectFailure::Records)?;
        let peer = stream.peer_addr().map_err(|_| RedirectFailure::Endpoints)?;
        self.decode(context, records, peer)
    }

    fn authenticate(&self, context: &[u8]) -> Result<(), RedirectFailure> {
        if context.len() >= 36
            && &context[..4] == b"WFP1"
            && &context[4..20] == self.generation.as_bytes()
            && &context[20..36] == self.proof.as_bytes()
        {
            Ok(())
        } else {
            Err(RedirectFailure::Untrusted)
        }
    }

    fn decode(
        &self,
        context: &[u8],
        records: &[u8],
        peer: SocketAddr,
    ) -> Result<Redirect, RedirectFailure> {
        self.authenticate(context)?;
        if records.is_empty() {
            return Err(RedirectFailure::Records);
        }
        if context.len() < FLOW_PREFIX {
            return Err(RedirectFailure::Endpoints);
        }
        let source = endpoint(&context[40..168]).map_err(|_| RedirectFailure::Endpoints)?;
        let destination = endpoint(&context[168..296]).map_err(|_| RedirectFailure::Endpoints)?;
        if !source.ip().is_loopback() || source.is_ipv4() != destination.is_ipv4() || source != peer
        {
            return Err(RedirectFailure::Endpoints);
        }
        let pid = u32::from_le_bytes(context[36..40].try_into().expect("four PID bytes"));
        let size =
            u16::from_le_bytes(context[296..298].try_into().expect("two length bytes")) as usize;
        let id = &context[FLOW_PREFIX..];
        if id.len() != size
            || size > MAX_IMAGE
            || !size.is_multiple_of(2)
            || (self.mode != ScopeMode::All && (pid == 0 || id.is_empty()))
        {
            return Err(RedirectFailure::Identity);
        }
        let selected = self.apps.iter().any(|app| app == id);
        if self.bypass.iter().any(|app| app == id)
            || (self.mode == ScopeMode::Only && !selected)
            || (self.mode == ScopeMode::Exclude && selected)
        {
            return Err(RedirectFailure::OutOfScope);
        }
        Ok(Redirect {
            source,
            destination,
            pid,
            id: id.to_vec(),
            records: records.to_vec(),
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum RedirectFailure {
    Untrusted,
    Records,
    Endpoints,
    Identity,
    OutOfScope,
}

pub(crate) struct Redirect {
    pub(crate) source: SocketAddr,
    pub(crate) destination: SocketAddr,
    pub(crate) pid: u32,
    pub(crate) id: Vec<u8>,
    pub(crate) records: Vec<u8>,
}

fn endpoint(raw: &[u8]) -> Result<SocketAddr> {
    let family = u16::from_le_bytes(raw[..2].try_into()?);
    let port = u16::from_be_bytes(raw[2..4].try_into()?);
    let addr = match family {
        winsock::AF_INET => SocketAddr::new(
            Ipv4Addr::from(<[u8; 4]>::try_from(&raw[4..8])?).into(),
            port,
        ),
        winsock::AF_INET6 => {
            ensure!(raw[24..28] == [0; 4], "Scoped IPv6 capture is unsupported");
            SocketAddr::new(
                Ipv6Addr::from(<[u8; 16]>::try_from(&raw[8..24])?).into(),
                port,
            )
        }
        _ => anyhow::bail!("Invalid Windows capture address family"),
    };
    ensure!(
        port != 0 && !addr.ip().is_unspecified(),
        "Incomplete Windows capture endpoint"
    );
    Ok(addr)
}

fn query<'a>(stream: &TcpStream, code: u32, output: &'a mut [u8]) -> Result<&'a [u8]> {
    let mut length = 0;
    // SAFETY: Stream keeps the socket alive. The bounded byte buffer and
    // output length are writable for this synchronous query. The two query
    // IOCTLs take no input, overlapped storage or completion callback.
    let result = unsafe {
        winsock::WSAIoctl(
            stream.as_raw_socket() as _,
            code,
            null(),
            0,
            output.as_mut_ptr().cast(),
            output.len().try_into()?,
            &raw mut length,
            null_mut(),
            None,
        )
    };
    if result != 0 {
        // SAFETY: Capture this thread's Winsock error immediately on failure.
        let error = unsafe { winsock::WSAGetLastError() };
        anyhow::bail!("Windows redirect evidence unavailable ({error})");
    }
    output
        .get(..length as usize)
        .filter(|value| !value.is_empty())
        .context("Windows returned no redirect evidence")
}

/// Only the fixed service worker owns this dynamic session. Closing it or
/// losing the service process causes BFE to roll back its instance resources.
pub(crate) struct Filters {
    engine: HANDLE,
    keys: [GUID; 2],
    owns_objects: bool,
}

impl Filters {
    fn open(display: wfp::FWPM_DISPLAY_DATA0, keys: [GUID; 2], flags: u32) -> Result<Self> {
        let session = wfp::FWPM_SESSION0 {
            displayData: display,
            flags,
            txnWaitTimeoutInMSec: 2_000,
            ..Default::default()
        };
        let mut owner = Self {
            engine: null_mut(),
            keys,
            owns_objects: flags & wfp::FWPM_SESSION_FLAG_DYNAMIC != 0,
        };
        // SAFETY: This is a local authenticated session. The initialized
        // session and output slot remain valid through the synchronous call.
        status(unsafe {
            wfp::FwpmEngineOpen0(
                null(),
                RPC_C_AUTHN_WINNT,
                null(),
                &session,
                &mut owner.engine,
            )
        })?;
        ensure!(!owner.engine.is_null(), "BFE returned no session");
        Ok(owner)
    }

    pub(crate) fn prove_absent() -> Result<()> {
        let mut probe = Self::open(wfp::FWPM_DISPLAY_DATA0::default(), [V4, V6], 0)?;
        // SAFETY: This handle is owned by the proof. Both fixed management
        // callouts are queried in one read transaction. BFE cannot delete
        // either callout before deleting any filter that references it.
        unsafe {
            status(wfp::FwpmTransactionBegin0(
                probe.engine,
                wfp::FWPM_TXN_READ_ONLY,
            ))?;
            for key in &probe.keys {
                let mut result = Allocation::<wfp::FWPM_CALLOUT0>(null_mut());
                let code = wfp::FwpmCalloutGetByKey0(probe.engine, key, &raw mut result.0);
                ensure!(
                    code == FWP_E_CALLOUT_NOT_FOUND as u32 && result.0.is_null(),
                    "Windows capture callout absence unconfirmed ({code:#010x})"
                );
            }
            status(wfp::FwpmTransactionCommit0(probe.engine))?;
        }
        probe.close()
    }

    pub(crate) fn activate(bytes: &mut [u8], acl: &Descriptor) -> Result<Self> {
        let label = [67u16, 79, 82, 32, 65, 76, 69, 0]; // COR ALE
        let display = wfp::FWPM_DISPLAY_DATA0 {
            name: label.as_ptr().cast_mut(),
            ..Default::default()
        };
        let owner = Self::open(
            display,
            [fresh_key(), fresh_key()],
            wfp::FWPM_SESSION_FLAG_DYNAMIC,
        )?;
        // SAFETY: owner exclusively owns an active dynamic BFE session; no
        // request uses its handle concurrently. Drop aborts any failed batch.
        status(unsafe { wfp::FwpmTransactionBegin0(owner.engine, 0) })?;
        let sublayer = wfp::FWPM_SUBLAYER0 {
            subLayerKey: fresh_key(),
            displayData: display,
            weight: 0x100,
            ..Default::default()
        };
        let mut blob = wfp::FWP_BYTE_BLOB {
            size: bytes.len().try_into()?,
            data: bytes.as_mut_ptr(),
        };
        let context = wfp::FWPM_PROVIDER_CONTEXT0 {
            providerContextKey: fresh_key(),
            displayData: display,
            r#type: wfp::FWPM_GENERAL_CONTEXT,
            Anonymous: wfp::FWPM_PROVIDER_CONTEXT0_0 {
                dataBuffer: &mut blob,
            },
            ..Default::default()
        };
        let acl = acl.raw();
        // SAFETY: All structures point to initialized call-scoped data. The
        // ACL belongs to the caller for this whole synchronous installation.
        unsafe {
            status(wfp::FwpmSubLayerAdd0(owner.engine, &sublayer, acl))?;
            status(wfp::FwpmProviderContextAdd0(
                owner.engine,
                &context,
                acl,
                null_mut(),
            ))?;
        }
        for (index, (layer, key)) in [
            (wfp::FWPM_LAYER_ALE_CONNECT_REDIRECT_V4, V4),
            (wfp::FWPM_LAYER_ALE_CONNECT_REDIRECT_V6, V6),
        ]
        .into_iter()
        .enumerate()
        {
            let callout = wfp::FWPM_CALLOUT0 {
                calloutKey: key,
                displayData: display,
                applicableLayer: layer,
                flags: wfp::FWPM_CALLOUT_FLAG_USES_PROVIDER_CONTEXT,
                ..Default::default()
            };
            // SAFETY: Same session, ACL and call-scoped metadata as above.
            unsafe {
                status(wfp::FwpmCalloutAdd0(
                    owner.engine,
                    &callout,
                    acl,
                    null_mut(),
                ))?;
            }
            ensure!(
                owner.registered(&key),
                "Windows capture callout is not registered"
            );
            let mut protocol = wfp::FWPM_FILTER_CONDITION0 {
                fieldKey: wfp::FWPM_CONDITION_IP_PROTOCOL,
                matchType: wfp::FWP_MATCH_EQUAL,
                conditionValue: wfp::FWP_CONDITION_VALUE0 {
                    r#type: wfp::FWP_UINT8,
                    Anonymous: wfp::FWP_CONDITION_VALUE0_0 { uint8: 6 },
                },
            };
            let filter = wfp::FWPM_FILTER0 {
                filterKey: owner.keys[index],
                displayData: display,
                flags: wfp::FWPM_FILTER_FLAG_HAS_PROVIDER_CONTEXT
                    | wfp::FWPM_FILTER_FLAG_PERMIT_IF_CALLOUT_UNREGISTERED,
                layerKey: layer,
                subLayerKey: sublayer.subLayerKey,
                numFilterConditions: 1,
                filterCondition: &mut protocol,
                action: wfp::FWPM_ACTION0 {
                    // Bypass must continue WFP classification. A terminating
                    // callout treats CONTINUE as a block.
                    r#type: wfp::FWP_ACTION_CALLOUT_UNKNOWN,
                    Anonymous: wfp::FWPM_ACTION0_0 { calloutKey: key },
                },
                Anonymous: wfp::FWPM_FILTER0_0 {
                    providerContextKey: context.providerContextKey,
                },
                ..Default::default()
            };
            // SAFETY: WFP copies the filter and protocol data before returning.
            status(unsafe { wfp::FwpmFilterAdd0(owner.engine, &filter, acl, null_mut()) })?;
        }
        // SAFETY: This is the only transaction for the live dynamic handle.
        status(unsafe { wfp::FwpmTransactionCommit0(owner.engine) })?;
        Ok(owner)
    }

    pub(crate) fn live(&self) -> bool {
        [V4, V6].iter().all(|key| self.registered(key))
            && self.keys.iter().all(|key| {
                let mut result = Allocation::<wfp::FWPM_FILTER0>(null_mut());
                // SAFETY: self owns the dynamic handle, key is initialized, and
                // result adopts any API allocation until leaving this closure.
                let code = unsafe { wfp::FwpmFilterGetByKey0(self.engine, key, &raw mut result.0) };
                code == 0 && !result.0.is_null()
            })
    }

    fn registered(&self, key: &GUID) -> bool {
        let mut result = Allocation::<wfp::FWPM_CALLOUT0>(null_mut());
        // SAFETY: Session and key stay live. result adopts the returned
        // allocation until the flags have been checked.
        let code = unsafe { wfp::FwpmCalloutGetByKey0(self.engine, key, &raw mut result.0) };
        // SAFETY: A successful, non-null getter output is initialized by BFE.
        code == 0
            && !result.0.is_null()
            && unsafe { (*result.0).flags } & wfp::FWPM_CALLOUT_FLAG_REGISTERED != 0
    }

    pub(crate) fn close(&mut self) -> Result<()> {
        close_owned(&mut self.engine, |engine| {
            // SAFETY: The handle belongs to this guard alone. Close also
            // aborts an outstanding transaction without deleting other owners.
            status(unsafe { wfp::FwpmEngineClose0(engine) })
        })
    }
}

fn close_owned(engine: &mut HANDLE, close: impl FnOnce(HANDLE) -> Result<()>) -> Result<()> {
    if !engine.is_null() {
        close(*engine)?;
        *engine = null_mut();
    }
    Ok(())
}

impl Drop for Filters {
    fn drop(&mut self) {
        if self.close().is_err() && self.owns_objects {
            // BFE rundown must retire the still-owned session before another
            // service lease can be accepted. A bridge loss is not a close ACK.
            std::process::abort();
        }
    }
}

fn fresh_key() -> GUID {
    GUID::from_u128(Uuid::new_v4().as_u128())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::BTreeSet, fs, net::TcpListener};

    fn context(policy: &Policy, id: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0; FLOW_PREFIX];
        bytes[..4].copy_from_slice(b"WFP1");
        bytes[4..20].copy_from_slice(policy.generation.as_bytes());
        bytes[20..36].copy_from_slice(policy.proof.as_bytes());
        bytes[36..40].copy_from_slice(&1234u32.to_le_bytes());
        bytes[40..48].copy_from_slice(&[2, 0, 0x9c, 0x41, 127, 0, 0, 1]);
        bytes[168..176].copy_from_slice(&[2, 0, 0x01, 0xbb, 198, 51, 100, 23]);
        bytes[296..298].copy_from_slice(&(id.len() as u16).to_le_bytes());
        bytes.extend_from_slice(id);
        bytes
    }

    #[test]
    fn application_capture_windows_exact_ale_ids_and_generation() {
        let root = tempfile::tempdir().unwrap();
        let first = root.path().join("first").join("same.exe");
        let second = root.path().join("second").join("same.exe");
        for image in [&first, &second] {
            fs::create_dir(image.parent().unwrap()).unwrap();
            fs::write(image, b"disposable path identity fixture").unwrap();
        }
        let first_id = app_id(&first).unwrap();
        let second_id = app_id(&second).unwrap();
        assert_ne!(first_id, second_id);
        let mut scope = Scope {
            mode: ScopeMode::Only,
            app_ids: BTreeSet::from([first.to_str().unwrap().into()]),
        };
        let only = Policy::prepare(Uuid::new_v4(), &scope, vec![first_id.clone()], &[]).unwrap();
        let peer = "127.0.0.1:40001".parse().unwrap();
        let token = [1, 2];
        let selected = context(&only, &first_id);
        let flow = only.decode(&selected, &token, peer).unwrap();
        assert_eq!(flow.source, "127.0.0.1:40001".parse().unwrap());
        assert_eq!(flow.destination, "198.51.100.23:443".parse().unwrap());
        assert_eq!(flow.records, token);
        assert!(
            only.decode(&context(&only, &second_id), &token, peer)
                .is_err()
        );
        assert!(only.decode(&context(&only, &[]), &token, peer).is_err());
        assert!(only.decode(&selected, &[], peer).is_err());
        assert!(
            only.decode(&selected, &token, "127.0.0.1:40002".parse().unwrap())
                .is_err()
        );

        scope.mode = ScopeMode::Exclude;
        let excluded =
            Policy::prepare(Uuid::new_v4(), &scope, vec![first_id.clone()], &[]).unwrap();
        assert!(excluded.decode(&selected, &token, peer).is_err());
        assert!(
            excluded
                .decode(&context(&excluded, &first_id), &token, peer)
                .is_err()
        );
        assert!(
            excluded
                .decode(&context(&excluded, &second_id), &token, peer)
                .is_ok()
        );
        let mut forged = context(&excluded, &second_id);
        forged[20] ^= 1;
        assert!(excluded.decode(&forged, &token, peer).is_err());
    }

    #[test]
    fn application_capture_windows_redirect_requires_attested_source_address() {
        let policy = Policy::prepare(Uuid::new_v4(), &Scope::default(), Vec::new(), &[]).unwrap();
        let mut source = context(&policy, &[]);
        source[44..48].copy_from_slice(&[192, 0, 2, 8]);
        assert!(
            policy
                .decode(&source, &[1], "127.0.0.1:40001".parse().unwrap())
                .is_err(),
            "the accepted peer port alone cannot attest the original source"
        );
        let mut v6 = context(&policy, &[]);
        v6[40..42].copy_from_slice(&23u16.to_le_bytes());
        v6[44..56].fill(0);
        v6[63] = 1;
        v6[168..170].copy_from_slice(&23u16.to_le_bytes());
        v6[172..192].fill(0);
        v6[176] = 0x20;
        v6[177] = 0x01;
        v6[191] = 0x01;
        assert!(
            policy
                .decode(&v6, &[1], "[::1]:40001".parse().unwrap())
                .is_ok()
        );
        v6[63] = 0;
        assert!(
            policy
                .decode(&v6, &[1], "[::1]:40001".parse().unwrap())
                .is_err()
        );
        v6[63] = 1;
        v6[42..44].fill(0);
        assert!(
            policy
                .decode(&v6, &[1], "[::1]:40001".parse().unwrap())
                .is_err()
        );
    }

    #[test]
    fn application_capture_windows_plain_tcp_cannot_supply_wfp_context() {
        use std::io::Write;

        let policy = Policy::prepare(Uuid::new_v4(), &Scope::default(), Vec::new(), &[]).unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut caller = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        caller.write_all(&context(&policy, &[])).unwrap();
        let accepted = listener.accept().unwrap().0;
        assert!(policy.verified_tcp(&accepted).is_err());
    }

    #[test]
    fn application_capture_windows_requires_local_file_path() {
        for path in [
            r"\\server\share\app.exe",
            r"\\?\UNC\server\share\app.exe",
            r"\\.\C:\app.exe",
            r"\\?\GLOBALROOT\Device\HarddiskVolume1\app.exe",
            r"C:app.exe",
            r"C:\app.exe:stream",
        ] {
            assert!(local_drive(Path::new(path)).is_err(), "{path}");
        }
        assert_eq!(local_drive(Path::new(r"C:\Apps\例.exe")).unwrap(), b'C');
        assert_eq!(local_drive(Path::new(r"\\?\C:\Apps\例.exe")).unwrap(), b'C');
        assert!(local_app_id(&std::env::current_exe().unwrap()).is_ok());
    }

    #[test]
    fn application_capture_windows_keeps_file_pinned_while_verifying_path() {
        let root = tempfile::tempdir().unwrap();
        let original = root.path().join("image.exe");
        let moved = root.path().join("renamed.exe");
        fs::write(&original, "stable image fixture").unwrap();
        let image = pin_path(&original, false).unwrap();
        assert!(fs::rename(&original, &moved).is_err());
        drop(image);
        fs::rename(&original, &moved).unwrap();
    }

    #[test]
    fn application_capture_windows_failed_filter_close_retains_handle_for_retry() {
        let expected = std::ptr::dangling_mut();
        let mut handle: HANDLE = expected;
        assert!(close_owned(&mut handle, |_| anyhow::bail!("fixture close failure")).is_err());
        assert_eq!(handle, expected);
        close_owned(&mut handle, |handle| {
            assert_eq!(handle, expected);
            Ok(())
        })
        .unwrap();
        close_owned(&mut handle, |_| panic!("already closed")).unwrap();
    }

    #[test]
    fn application_capture_windows_rejects_oversized_policy_before_opening_bfe() {
        let policy = Policy {
            generation: Uuid::new_v4(),
            proof: Uuid::new_v4(),
            mode: ScopeMode::Only,
            bypass: Vec::new(),
            apps: vec![vec![b'X'; MAX_IMAGE]; 5],
        };
        assert!(policy.encode(1, [30001, 30002]).is_err());
    }
}
