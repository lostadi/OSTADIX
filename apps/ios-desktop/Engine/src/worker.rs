//! Explicit Hosted V1 pairing. Only the in-process Wasm engine is exposed.
use anyhow::{ensure, Context, Result};
use ostadix_api::{hosted_remote::*, value::OValue};
use std::{
    ffi::{c_char, CStr, CString},
    fs,
    io::{ErrorKind, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener},
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread,
    time::Duration,
};
const NAME: &str = "iphone16pro";
const TIMEOUT: Duration = Duration::from_secs(4);
type Outcome = HostedOperationOutcomeV1;
type Stage = HostedFailureStageV1;
type Response = HostedResponseV1;

fn profile() -> Result<NodeProfileV1> {
    let mut p = NodeProfileV1::local(NAME, 1)?;
    p.catalogued_backends.retain(|e| {
        matches!(
            e.canonical_name.as_str(),
            "text" | "javascript" | "html" | "latex" | "markdown"
        )
    });
    p.max_source_bytes = super::MAX_INPUT as u64;
    p.max_output_bytes = super::MAX_OUTPUT as u64;
    p.execution_isolation = "foreground-wasmi-fresh-store-64MiB-750M-fuel".into();
    p.backend_catalog_sha256 = canonical_hosted_sha256(&(
        &p.catalogued_backends,
        &p.execution_isolation,
        sha256_hex(include_bytes!("../../Wasm/ostadix.wasm")),
    ))?;
    p.validate()?;
    Ok(p)
}

fn run(p: &NodeProfileV1, op: RemotePreparedOperationV1) -> Result<HostedOperationReceiptV1> {
    op.validate_structure()?;
    let start = unix_time_ms()?;
    let src = op.source_utf8.as_bytes();
    let digest = sha256_hex(src);
    let mut outcome = if op.source_sha256 != digest {
        Outcome::failed(
            Stage::Admission,
            "source-digest-mismatch",
            "Source digest mismatch",
        )
    } else if op.expected_backend_catalog_sha256 != p.backend_catalog_sha256 {
        Outcome::failed(
            Stage::Admission,
            "backend-catalog-mismatch",
            "Mobile catalog changed",
        )
    } else if src.len() > super::MAX_INPUT || src.contains(&0) {
        Outcome::failed(
            Stage::Admission,
            "invalid-mobile-input",
            "Expected at most 16 KiB of UTF-8 without NULs",
        )
    } else if start >= op.deadline_unix_ms {
        Outcome::failed(Stage::Deadline, "deadline-expired", "Already expired")
    } else {
        match super::bridge(src, 4) {
            Ok(s) => {
                let value = OValue::text(s);
                if canonical_hosted_bytes(&value)?.len() as u64
                    > op.output_limit_bytes.min(p.max_output_bytes)
                {
                    Outcome::failed(Stage::Output, "output-limit", "Result exceeds output limit")
                } else {
                    Outcome::Succeeded { value }
                }
            }
            Err(e) => Outcome::failed(Stage::Evaluate, "mobile-wasm", e),
        }
    };
    let finish = unix_time_ms()?;
    if finish > op.deadline_unix_ms && matches!(&outcome, Outcome::Succeeded { .. }) {
        outcome = Outcome::failed(Stage::Deadline, "deadline-exceeded", "Result finished late");
    }
    HostedOperationReceiptV1::issue(
        &p.node_id,
        &op,
        digest,
        &p.backend_catalog_sha256,
        start,
        finish,
        outcome,
    )
}

fn answer(p: &NodeProfileV1, req: HostedRequestV1, last: &Mutex<String>) -> Result<Response> {
    req.validate()?;
    Ok(match req {
        HostedRequestV1::Profile { .. } => Response::Profile { profile: p.clone() },
        HostedRequestV1::Doctor { .. } => {
            let ready = super::bridge(b"text^(available)_text", 4)
                .is_ok_and(|s| s.starts_with("available\n\nWASM32"));
            Response::Doctor {
                doctor: NodeDoctorV1 {
                    schema: NODE_DOCTOR_SCHEMA_V1.into(),
                    node_id: p.node_id.clone(),
                    ready,
                    backend_catalog_sha256: p.backend_catalog_sha256.clone(),
                    profile_sha256: canonical_hosted_sha256(p)?,
                    shim_directory: String::new(),
                    checks: vec![NodeDoctorCheckV1 {
                        name: "mobile-wasm".into(),
                        ok: ready,
                        detail: "WASI Preview 1, embedded OSTADIX and QuickJS, no subprocesses"
                            .into(),
                    }],
                },
            }
        }
        HostedRequestV1::Run { operation, .. } => {
            let receipt = run(p, operation)?;
            let text = match &receipt.outcome {
                Outcome::Succeeded { value } => value.splice_repr(),
                Outcome::Failed { message, .. } => format!("Failed · {message}"),
            };
            if let Ok(mut msg) = last.lock() {
                *msg = format!(
                    "{} ms · source {}\n\n{}",
                    receipt
                        .finished_unix_ms
                        .saturating_sub(receipt.started_unix_ms),
                    &receipt.source_sha256[..12],
                    text.chars().take(2048).collect::<String>()
                );
            }
            Response::Run { receipt }
        }
    })
}
fn fault(message: String) -> Response {
    Response::Error {
        error: HostedProtocolErrorV1::new("mobile-worker", message),
    }
}

struct Service {
    active: AtomicBool,
    addr: SocketAddr,
    last: Mutex<String>,
}
static SERVICE: Mutex<Option<Arc<Service>>> = Mutex::new(None);
fn private(ip: Ipv4Addr) -> bool {
    ip.is_private() || (ip.octets()[0] == 100 && (64..128).contains(&ip.octets()[1]))
}
fn serve(dir: &Path, ip: Ipv4Addr, port: u16) -> Result<Arc<Service>> {
    ensure!(
        private(ip) || (cfg!(not(target_os = "ios")) && ip.is_loopback()),
        "Use a private address"
    );
    let tls = build_server_config(&ServerTlsIdentity {
        client_ca_path: dir.join("ca.pem"),
        cert_path: dir.join("server.pem"),
        key_path: dir.join("key.pem"),
    })
    .context("Worker identity unavailable")?;
    let pin = certificate_leaf_sha256(dir.join("client.pem"))?;
    let allowed = fs::read_to_string(dir.join("allow.txt"))?
        .split_whitespace()
        .map(str::parse::<Ipv4Addr>)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    ensure!(!allowed.is_empty(), "Missing controller address");
    let listener = TcpListener::bind((ip, port)).context("Cannot bind the selected address")?;
    listener.set_nonblocking(true)?;
    let state = Arc::new(Service {
        active: AtomicBool::new(true),
        addr: listener.local_addr()?,
        last: Mutex::new(String::new()),
    });
    let flag = Arc::clone(&state);
    thread::Builder::new()
        .name("ostadix-hosted-v1".into())
        .stack_size(4 * 1024 * 1024)
        .spawn(move || {
            struct Exit(Arc<Service>);
            impl Drop for Exit {
                fn drop(&mut self) {
                    self.0.active.store(false, Ordering::Release);
                }
            }
            let _exit = Exit(flag.clone());
            let alive = || flag.active.load(Ordering::Acquire);
            let Ok(p) = profile() else { return };
            while alive() {
                let (tcp, peer) = match listener.accept() {
                    Ok(pair) => pair,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(80));
                        continue;
                    }
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => break,
                };
                let std::net::IpAddr::V4(client) = peer.ip() else {
                    continue;
                };
                if !allowed.contains(&client) || tcp.set_nonblocking(false).is_err() {
                    continue;
                }
                let transaction = || -> Result<()> {
                    let mut stream = accept_mutual_tls(tcp, tls.clone(), TIMEOUT, TIMEOUT)?;
                    ensure!(peer_principal_sha256(&stream)? == pin, "Unexpected client");
                    ensure!(alive(), "Worker stopped");
                    let Some(req) = read_hosted_frame::<_, HostedRequestV1>(&mut stream)? else {
                        return Ok(());
                    };
                    ensure!(alive(), "Worker stopped");
                    let reply = answer(&p, req, &flag.last)
                        .unwrap_or_else(|_| fault("Invalid request".into()));
                    ensure!(alive(), "Worker stopped");
                    write_hosted_response(&mut stream, &reply, fault)?;
                    stream.conn.send_close_notify();
                    stream.flush()?;
                    Ok(())
                };
                let _ = transaction();
            }
        })?;
    Ok(state)
}

fn reply(f: impl FnOnce() -> Result<String> + std::panic::UnwindSafe) -> *mut c_char {
    let data = std::panic::catch_unwind(f)
        .unwrap_or_else(|_| Err(anyhow::anyhow!("Worker error")))
        .unwrap_or_else(|e| format!("Offline · {e}"));
    CString::new(data)
        .unwrap_or_else(|_| c"Offline".to_owned())
        .into_raw()
}

/// # Safety
/// Pointers must be terminated UTF-8 strings. Release returned text with ostadix_free.
#[no_mangle]
pub unsafe extern "C" fn ostadix_worker_start(
    dir: *const c_char,
    ip: *const c_char,
) -> *mut c_char {
    reply(|| {
        ensure!(
            !dir.is_null() && !ip.is_null(),
            "Missing pairing information"
        );
        let dir = Path::new(unsafe { CStr::from_ptr(dir) }.to_str()?);
        let ip = unsafe { CStr::from_ptr(ip) }.to_str()?.parse()?;
        let mut service = SERVICE
            .lock()
            .map_err(|_| anyhow::anyhow!("Worker unavailable"))?;
        if let Some(old) = service
            .as_ref()
            .filter(|s| s.active.load(Ordering::Acquire))
        {
            return Ok(format!("Online · {}", old.addr));
        }
        let state = serve(dir, ip, 7337)?;
        let message = format!("Online · {}", state.addr);
        *service = Some(state);
        Ok(message)
    })
}
#[no_mangle]
pub extern "C" fn ostadix_worker_stop() {
    if let Ok(mut worker) = SERVICE.lock() {
        if let Some(old) = worker.take() {
            old.active.store(false, Ordering::Release);
        }
    }
}
#[no_mangle]
pub extern "C" fn ostadix_worker_status() -> *mut c_char {
    reply(|| {
        let service = SERVICE
            .lock()
            .map_err(|_| anyhow::anyhow!("Worker unavailable"))?;
        let state = service
            .as_ref()
            .filter(|s| s.active.load(Ordering::Acquire))
            .context("Stopped")?;
        let last = state
            .last
            .lock()
            .map_err(|_| anyhow::anyhow!("Report unavailable"))?;
        Ok(format!("Online · {}\n{}", state.addr, last))
    })
}

#[cfg(test)]
mod test {
    use super::*;
    #[test]
    fn profile_and_admission() -> Result<()> {
        let p = profile()?;
        assert!(p
            .catalogued_backends
            .iter()
            .all(|e| e.canonical_name != "bash"));
        assert_eq!(p.max_source_bytes, 16384);
        let op = RemotePreparedOperationV1::new(
            "test",
            "test-1",
            "text^(ok)_text",
            p.backend_catalog_sha256.clone(),
            unix_time_ms()? + 30000,
            1024,
        )?;
        for (scenario, code) in [
            "source-digest-mismatch",
            "backend-catalog-mismatch",
            "deadline-expired",
            "invalid-mobile-input",
        ]
        .iter()
        .enumerate()
        {
            let mut modified = op.clone();
            match scenario {
                0 => modified.source_utf8.push(' '),
                1 => modified.expected_backend_catalog_sha256 = "0".repeat(64),
                2 => modified.deadline_unix_ms = 1,
                _ => {
                    modified.source_utf8 = "a".repeat(16385);
                    modified.source_sha256 = sha256_hex(modified.source_utf8.as_bytes());
                }
            }
            let r = run(&p, modified)?;
            r.validate()?;
            assert!(matches!(r.outcome,Outcome::Failed{code:ref c,..} if c==code));
        }
        assert!(!private(Ipv4Addr::UNSPECIFIED));
        assert!(!private("203.0.113.5".parse()?));
        Ok(())
    }
    #[test]
    #[ignore = "use Scripts/test_worker.sh for ephemeral TLS identities"]
    fn paired_round_trip() -> Result<()> {
        let root = std::path::PathBuf::from(std::env::var("WORKER_TEST_DIR")?);
        let service = serve(&root, Ipv4Addr::LOCALHOST, 0)?;
        let client = |peer: &str| {
            HostedNodeClient::new(
                service.addr.to_string(),
                ClientTlsIdentity {
                    ca_path: root.join("ca.pem"),
                    cert_path: root.join(peer).join("client-cert.pem"),
                    key_path: root.join(peer).join("client-key.pem"),
                    server_name: format!("{NAME}.local"),
                },
            )
        };
        assert!(client("other").profile().is_err());
        let real = client("paired");
        let p = real.profile()?;
        assert_eq!(p, profile()?);
        assert!(real.doctor()?.ready);
        let submit = |source: &str, bytes: u64| -> Result<HostedOperationReceiptV1> {
            real.run(RemotePreparedOperationV1::new(
                "test",
                "run",
                source,
                &p.backend_catalog_sha256,
                unix_time_ms()? + 30000,
                bytes,
            )?)
        };
        assert!(matches!(
            submit("text^(abc)_text", 1)?.outcome,
            Outcome::Failed {
                stage: Stage::Output,
                ..
            }
        ));
        assert!(matches!(
            submit("bash^(true)_bash", 1024)?.outcome,
            Outcome::Failed {
                stage: Stage::Evaluate,
                ..
            }
        ));
        let receipt = submit(include_str!("../../WorkerExamples/Placement.O"), 4096)?;
        receipt.validate()?;
        assert!(
            matches!(receipt.outcome,Outcome::Succeeded{ref value} if value.splice_repr().contains("Modeled latency  586 us"))
        );
        assert!(service.last.lock().unwrap().contains("Wasm fuel used"));
        service.active.store(false, Ordering::Release);
        thread::sleep(Duration::from_millis(220));
        assert!(real.profile().is_err());
        Ok(())
    }
}
