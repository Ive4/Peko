//! Source-level gate for the separately built transparent proxy candidate.

use anyhow::{Result, ensure};
use peko_client_core::capture_wire::{
    UNIX_CAPTURE_WIRE_CONTRACT, UnixTransportContract, encode_flow_header,
};
use std::os::{fd::AsRawFd, unix::net::UnixStream};
use uuid::Uuid;

#[allow(dead_code)]
const QUALIFICATION: &[u8] = include_bytes!("../../../native/macos/Qualification.json");

#[allow(dead_code)]
pub(crate) const QUALIFIED: bool = false;

#[allow(dead_code)]
pub(crate) const WIRE_CONTRACT: UnixTransportContract = UNIX_CAPTURE_WIRE_CONTRACT;

#[allow(dead_code)]
pub(crate) fn verify_peer_pid(stream: &UnixStream, expected_pid: u32) -> Result<()> {
    let mut pid: libc::pid_t = 0;
    let mut length = std::mem::size_of_val(&pid) as libc::socklen_t;
    // SAFETY: `stream` stays open across the synchronous getsockopt call and
    // `pid`/`length` are stack-allocated writable buffers.
    let status = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            (&mut pid as *mut libc::pid_t).cast(),
            &mut length,
        )
    };
    ensure!(
        status == 0
            && length as usize == std::mem::size_of::<libc::pid_t>()
            && pid > 1
            && pid as u32 == expected_pid,
        "Unverified macOS capture peer"
    );
    Ok(())
}

#[allow(dead_code)]
pub(crate) fn encode_transparent_flow(
    generation: Uuid,
    protocol: u8,
    source: std::net::SocketAddr,
    destination: std::net::SocketAddr,
    image: Option<&str>,
) -> Result<Vec<u8>> {
    encode_flow_header(generation, protocol, source, destination, image)
}

#[cfg(test)]
pub(crate) fn assert_unqualified() {
    use peko_client_core::capture_wire::{
        ENV_UNIX_CAPTURE_PEER_PID, ENV_UNIX_CAPTURE_SOCKET, PROTO_TCP, decode_flow_header,
        encode_activate, encode_control_hello,
    };

    let qualification: serde_json::Value = serde_json::from_slice(QUALIFICATION).unwrap();
    assert_eq!(qualification["verifiedBuilds"], serde_json::json!([]));
    assert!(!QUALIFIED);
    assert_eq!(WIRE_CONTRACT, UNIX_CAPTURE_WIRE_CONTRACT);
    assert_eq!(WIRE_CONTRACT.socket_env, ENV_UNIX_CAPTURE_SOCKET);
    assert_eq!(WIRE_CONTRACT.peer_pid_env, ENV_UNIX_CAPTURE_PEER_PID);

    let (a, _b) = UnixStream::pair().unwrap();
    let pid = std::process::id();
    assert!(verify_peer_pid(&a, pid).is_ok());
    assert!(verify_peer_pid(&a, pid.wrapping_add(1)).is_err());

    let generation = Uuid::new_v4();
    let hello = encode_control_hello(generation, false);
    assert_eq!(&hello[..4], b"CWP1");
    assert_eq!(&encode_activate(), b"ACT1");
    let header = encode_transparent_flow(
        generation,
        PROTO_TCP,
        "127.0.0.1:52000".parse().unwrap(),
        "93.184.216.34:443".parse().unwrap(),
        Some("/Applications/Example.app/Contents/MacOS/Example"),
    )
    .unwrap();
    let decoded = decode_flow_header(&header).unwrap();
    assert_eq!(
        decoded.image.as_deref(),
        Some("/Applications/Example.app/Contents/MacOS/Example")
    );
}
