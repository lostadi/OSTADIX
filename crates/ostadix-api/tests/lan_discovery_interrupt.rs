//! Regression: an interrupted receive must not end LAN discovery.
//!
//! The discovery responder's socket has a 1 s receive timeout, and signal(7)
//! says a recv_from on such a socket is never restarted after a signal handler
//! runs, even with SA_RESTART. Android installs bionic's debuggerd, profiler
//! and fdtrack handlers in every process, so this happens in the field: a
//! Pixel 10 Pro node logged "LAN discovery responder stopped: Interrupted
//! system call (os error 4)" three minutes after it started.
#![cfg(unix)]

use std::net::{Ipv4Addr, UdpSocket};
use std::os::unix::thread::JoinHandleExt;
use std::thread;
use std::time::Duration;

use ostadix_api::hosted_remote::{
    spawn_lan_discovery_responder, LanNodeAdvertisementV1, DEFAULT_LAN_BOOTSTRAP_PORT,
    DEFAULT_LAN_NODE_PORT,
};

extern "C" fn ignore_signal(_: libc::c_int) {}

#[test]
fn discovery_responder_survives_an_interrupted_receive() {
    // SAFETY: installs a no-op handler for a signal nothing else in this test binary uses.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = ignore_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
        action.sa_flags = libc::SA_RESTART;
        libc::sigemptyset(&mut action.sa_mask);
        assert_eq!(
            libc::sigaction(libc::SIGUSR1, &action, std::ptr::null_mut()),
            0
        );
    }

    let port = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let advertisement = LanNodeAdvertisementV1::pairing_required(
        "ostadix-test-node",
        "test-node.local",
        DEFAULT_LAN_NODE_PORT,
        DEFAULT_LAN_BOOTSTRAP_PORT,
        true,
    )
    .unwrap();
    let responder = spawn_lan_discovery_responder(advertisement.clone(), port).unwrap();

    // Interrupt it several times; at least one lands while it waits in recv_from.
    for _ in 0..5 {
        thread::sleep(Duration::from_millis(50));
        // SAFETY: the handle is neither joined nor detached, so the pthread_t is live.
        unsafe { libc::pthread_kill(responder.as_pthread_t(), libc::SIGUSR1) };
    }
    thread::sleep(Duration::from_millis(100));
    assert!(
        !responder.is_finished(),
        "discovery responder exited after an interrupted receive"
    );

    // Ask it exactly the way a real client does, over the wire.
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let request = serde_json::to_vec(&serde_json::json!({
        "schema": advertisement.schema,
        "request": "discover",
    }))
    .unwrap();
    client
        .send_to(&request, (Ipv4Addr::LOCALHOST, port))
        .unwrap();
    let mut buffer = [0_u8; 2048];
    let (length, _) = client
        .recv_from(&mut buffer)
        .expect("an interrupted responder must keep answering discovery requests");
    let answered: LanNodeAdvertisementV1 = serde_json::from_slice(&buffer[..length]).unwrap();
    assert_eq!(answered, advertisement);
}
