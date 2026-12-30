//! End-to-end `RADIUS/DTLS` (RFC 7360) cert-keyed integration tests.
//!
//! Includes both:
//!
//! 1. An in-process multi-client cert-keyed test (when `client` is also
//!    enabled) verifying two distinct leaf certificates sharing one CA
//!    dispatch to their respective [`Client`] records concurrently over a
//!    single DTLS UDP port.
//! 2. An external `radclient -> radsecproxy (type dtls) -> Server`
//!    integration test mirroring `tests/radsec_e2e.rs` (self-skips on
//!    hosts without `radclient` or a DTLS-capable `radsecproxy`).

#![cfg(all(feature = "server", feature = "dtls"))]
#![allow(
    clippy::doc_markdown,
    clippy::similar_names,
    clippy::struct_field_names,
    clippy::too_many_lines,
    clippy::needless_raw_string_hashes
)]

use std::collections::HashMap;
use std::future::Future;
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use radius_tokio::server::{Client, ClientStore, Handler, HandlerResult, Request, Server};
use radius_tokio::tls::{DtlsContext, PeerCertificate};
use radius_tokio::Code;

struct EchoClientId;

impl Handler for EchoClientId {
    fn handle(&self, request: Request<'_>) -> impl Future<Output = HandlerResult> + Send {
        let mut reply = request.reply(Code::ACCESS_ACCEPT);
        let tag = request.client().id().to_string();
        reply.add_attribute(18, tag.as_bytes()).unwrap();
        std::future::ready(HandlerResult::Reply(reply))
    }
}

struct SanDtlsStore {
    clients_by_name: HashMap<String, Arc<Client>>,
}

impl ClientStore for SanDtlsStore {
    #[allow(clippy::manual_async_fn)]
    fn lookup_udp(&self, _src: SocketAddr) -> impl Future<Output = Option<Arc<Client>>> + Send {
        async { None }
    }

    fn admit_dtls(&self, _src: SocketAddr) -> impl Future<Output = bool> + Send {
        std::future::ready(true)
    }

    fn lookup_dtls_by_cert(
        &self,
        _src: SocketAddr,
        peer: &PeerCertificate,
    ) -> impl Future<Output = Option<Arc<Client>>> + Send {
        let hit = self
            .clients_by_name
            .iter()
            .find(|(name, _)| peer.matches_hostname(name, false))
            .map(|(_, client)| Arc::clone(client));
        async move { hit }
    }
}

struct Pki {
    server_chain_pem: Vec<u8>,
    server_key_pem: Vec<u8>,
    alice_chain_pem: Vec<u8>,
    alice_key_pem: Vec<u8>,
    bob_chain_pem: Vec<u8>,
    bob_key_pem: Vec<u8>,
    ca_pem: Vec<u8>,
}

fn build_pki() -> Pki {
    use radius_tokio::pki::{CertificateAuthority, SubjectAltName};
    use std::net::IpAddr;

    let ca = CertificateAuthority::new("dtls-ck-ca").unwrap();
    let server = ca
        .issue_server(
            "dtls.test",
            &[
                SubjectAltName::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                SubjectAltName::Dns("localhost".into()),
                SubjectAltName::Dns("dtls.test".into()),
            ],
        )
        .unwrap();
    let alice = ca
        .issue_client("alice", &[SubjectAltName::Dns("alice".into())])
        .unwrap();
    let bob = ca
        .issue_client("bob", &[SubjectAltName::Dns("bob".into())])
        .unwrap();

    Pki {
        server_chain_pem: server.chain_pem,
        server_key_pem: server.key_pem,
        alice_chain_pem: alice.chain_pem,
        alice_key_pem: alice.key_pem,
        bob_chain_pem: bob.chain_pem,
        bob_key_pem: bob.key_pem,
        ca_pem: ca.cert_pem().unwrap(),
    }
}

#[cfg(feature = "client")]
#[tokio::test(flavor = "current_thread")]
async fn dtls_cert_keyed_in_process_dispatches_to_matching_client() {
    use radius_tokio::client::{ClientConfig, DtlsClient, Request as ClientRequest};
    use radius_tokio::AttributesView;

    let pki = build_pki();
    let dtls_addr = ephemeral_udp().await;
    let server_ctx =
        DtlsContext::server(&pki.server_chain_pem, &pki.server_key_pem, &pki.ca_pem).unwrap();

    let alice_record = Arc::new(Client::new(b"radius/dtls".as_slice()));
    let bob_record = Arc::new(Client::new(b"radius/dtls".as_slice()));
    let alice_id = alice_record.id().to_string();
    let bob_id = bob_record.id().to_string();
    assert_ne!(alice_id, bob_id);

    let mut clients_by_name = HashMap::new();
    clients_by_name.insert("alice".into(), alice_record);
    clients_by_name.insert("bob".into(), bob_record);

    let server = Server::builder()
        .clients(SanDtlsStore { clients_by_name })
        .handler(EchoClientId)
        .listen_dtls(dtls_addr, server_ctx)
        .build()
        .unwrap();
    let shutdown = server.shutdown_handle();
    let server_task = tokio::spawn(server.run());
    tokio::task::yield_now().await;

    let alice_ctx =
        DtlsContext::client(&pki.alice_chain_pem, &pki.alice_key_pem, &pki.ca_pem).unwrap();
    let bob_ctx = DtlsContext::client(&pki.bob_chain_pem, &pki.bob_key_pem, &pki.ca_pem).unwrap();
    let cfg = ClientConfig {
        initial_timeout: Duration::from_secs(1),
        connect_timeout: Duration::from_secs(2),
        ..ClientConfig::default()
    };

    let (alice_cli, bob_cli) = tokio::join!(
        DtlsClient::connect(dtls_addr, &alice_ctx, "dtls.test", cfg),
        DtlsClient::connect(dtls_addr, &bob_ctx, "dtls.test", cfg),
    );
    let alice_cli = alice_cli.unwrap();
    let bob_cli = bob_cli.unwrap();

    let (alice_resp, bob_resp) = tokio::join!(
        alice_cli.send(ClientRequest::access()),
        bob_cli.send(ClientRequest::access()),
    );
    let alice_resp = alice_resp.unwrap();
    let bob_resp = bob_resp.unwrap();

    let reply_msg = |resp: &radius_tokio::client::Response| -> Vec<u8> {
        resp.attributes()
            .attributes_iter()
            .flatten()
            .find(|a| a.attribute_type() == 18)
            .unwrap()
            .value()
            .to_vec()
    };
    assert_eq!(reply_msg(&alice_resp), alice_id.as_bytes());
    assert_eq!(reply_msg(&bob_resp), bob_id.as_bytes());

    alice_cli.close().await.unwrap();
    bob_cli.close().await.unwrap();
    shutdown.shutdown();
    server_task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn dtls_cert_keyed_radsecproxy_dispatches_to_correct_client() {
    if !radclient_available() {
        eprintln!("radclient not on PATH; skipping cert-keyed DTLS end-to-end test");
        return;
    }
    let Some(rsp) = dtls_proxy_path() else {
        eprintln!("DTLS-capable radsecproxy not found; skipping cert-keyed DTLS end-to-end test");
        return;
    };

    let pki = build_pki();
    let alice_secret = "dtls-secret-alice";
    let bob_secret = "dtls-secret-bob";
    let client_secret = "testing123";

    let tmp = tempdir_unique("dtls-ck-e2e").expect("create tempdir");
    let ca_path = write_file(&tmp, "ca.pem", &pki.ca_pem);
    let alice_cert_path = write_file(&tmp, "alice.pem", &pki.alice_chain_pem);
    let alice_key_path = write_file(&tmp, "alice.key", &pki.alice_key_pem);
    let bob_cert_path = write_file(&tmp, "bob.pem", &pki.bob_chain_pem);
    let bob_key_path = write_file(&tmp, "bob.key", &pki.bob_key_pem);

    let dtls_addr = ephemeral_udp().await;
    let proxy_udp_addr = ephemeral_udp().await;

    let dtls_ctx = DtlsContext::server(&pki.server_chain_pem, &pki.server_key_pem, &pki.ca_pem)
        .expect("build server dtls ctx");

    let alice_client = Arc::new(Client::new(alice_secret.as_bytes()));
    let bob_client = Arc::new(Client::new(bob_secret.as_bytes()));
    let alice_id = alice_client.id().to_string();
    let bob_id = bob_client.id().to_string();
    let mut clients_by_name = HashMap::new();
    clients_by_name.insert("alice".to_string(), alice_client);
    clients_by_name.insert("bob".to_string(), bob_client);

    let server = Server::builder()
        .clients(SanDtlsStore { clients_by_name })
        .handler(EchoClientId)
        .listen_dtls(dtls_addr, dtls_ctx)
        .build()
        .expect("server builds");
    let shutdown = server.shutdown_handle();
    let server_task = tokio::spawn(server.run());
    tokio::time::sleep(Duration::from_millis(50)).await;

    let cfg_path = tmp.join("radsecproxy.conf");
    let config = format!(
        r#"# Auto-generated by dtls_e2e integration test.
LogLevel 1
LogDestination stderr

tls tls_alice {{
    CACertificateFile {ca}
    CertificateFile   {alice_cert}
    CertificateKeyFile {alice_key}
}}

tls tls_bob {{
    CACertificateFile {ca}
    CertificateFile   {bob_cert}
    CertificateKeyFile {bob_key}
}}

ListenUDP {proxy_listen}

client 127.0.0.1 {{
    type udp
    secret {client_secret}
}}

server srv_alice {{
    host {dtls_host}
    port {dtls_port}
    type dtls
    secret {alice_secret}
    tls tls_alice
    CertificateNameCheck off
    StatusServer off
}}

server srv_bob {{
    host {dtls_host}
    port {dtls_port}
    type dtls
    secret {bob_secret}
    tls tls_bob
    CertificateNameCheck off
    StatusServer off
}}

realm /@alice$/ {{
    server srv_alice
}}

realm /@bob$/ {{
    server srv_bob
}}
"#,
        ca = ca_path.display(),
        alice_cert = alice_cert_path.display(),
        alice_key = alice_key_path.display(),
        bob_cert = bob_cert_path.display(),
        bob_key = bob_key_path.display(),
        proxy_listen = proxy_udp_addr,
        dtls_host = dtls_addr.ip(),
        dtls_port = dtls_addr.port(),
        client_secret = client_secret,
        alice_secret = alice_secret,
        bob_secret = bob_secret,
    );
    std::fs::write(&cfg_path, config).expect("write radsecproxy.conf");

    let mut proxy = Command::new(rsp)
        .args(["-f", "-d", "2", "-c", cfg_path.to_str().unwrap()])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn radsecproxy");

    tokio::time::sleep(Duration::from_millis(300)).await;
    if let Ok(Some(status)) = proxy.try_wait() {
        let out = proxy.wait_with_output().ok();
        let stderr = out
            .as_ref()
            .map(|o| String::from_utf8_lossy(&o.stderr).into_owned())
            .unwrap_or_default();
        shutdown.shutdown();
        let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
        let _ = std::fs::remove_dir_all(&tmp);
        panic!("radsecproxy exited early ({status}): {stderr}");
    }

    let alice_out = run_radclient(proxy_udp_addr, client_secret, "alice@alice").await;
    let bob_out = run_radclient(proxy_udp_addr, client_secret, "bob@bob").await;

    let _ = proxy.kill();
    let proxy_out = proxy.wait_with_output().ok();
    shutdown.shutdown();
    let _ = std::fs::remove_dir_all(&tmp);
    tokio::time::timeout(Duration::from_secs(2), server_task)
        .await
        .expect("DTLS server shutdown timed out")
        .expect("DTLS server task failed")
        .expect("DTLS server failed");

    let proxy_stderr = proxy_out
        .as_ref()
        .map(|o| String::from_utf8_lossy(&o.stderr).into_owned())
        .unwrap_or_default();

    assert_ne!(alice_id, bob_id);
    for (label, out, expected) in [("alice", alice_out, alice_id), ("bob", bob_out, bob_id)] {
        let out = out.expect("run radclient");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "{label} radclient exited with {:?}\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}\n--- proxy stderr ---\n{proxy_stderr}",
            out.status.code(),
        );
        assert!(
            stdout.contains("Access-Accept"),
            "{label}: expected Access-Accept through cert-keyed DTLS\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}\n--- proxy stderr ---\n{proxy_stderr}",
        );
        assert!(
            stdout
                .lines()
                .any(|line| line.split_once('=').is_some_and(|(name, value)| {
                    name.trim() == "Reply-Message" && value.trim().trim_matches('"') == expected
                })),
            "{label}: expected client ID {expected} in Reply-Message\n{stdout}",
        );
    }
}

fn radclient_available() -> bool {
    Command::new("radclient")
        .arg("-v")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn dtls_proxy_path() -> Option<&'static str> {
    for candidate in [
        "radsecproxy",
        "/usr/sbin/radsecproxy",
        "/usr/local/sbin/radsecproxy",
    ] {
        let Ok(version) = Command::new(candidate).arg("-v").output() else {
            continue;
        };
        if version.status.success()
            && [&version.stdout, &version.stderr].iter().any(|output| {
                String::from_utf8_lossy(output)
                    .split_ascii_whitespace()
                    .any(|word| word.eq_ignore_ascii_case("dtls"))
            })
        {
            return Some(candidate);
        }
    }
    None
}

fn write_file(dir: &std::path::Path, name: &str, bytes: &[u8]) -> std::path::PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, bytes).expect("write pki file");
    path
}

async fn run_radclient(
    proxy: SocketAddr,
    secret: &str,
    user: &str,
) -> std::io::Result<std::process::Output> {
    let target = format!("{}:{}", proxy.ip(), proxy.port());
    let secret = secret.to_string();
    let user = user.to_string();
    tokio::task::spawn_blocking(move || -> std::io::Result<std::process::Output> {
        let mut child = Command::new("radclient")
            .args(["-x", "-r", "1", "-t", "5", &target, "auth", &secret])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        {
            let stdin = child.stdin.as_mut().expect("piped stdin");
            writeln!(stdin, "User-Name = \"{user}\"")?;
            writeln!(stdin, "User-Password = \"pw\"")?;
        }
        child.wait_with_output()
    })
    .await
    .expect("blocking task joined")
}

async fn ephemeral_udp() -> SocketAddr {
    let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let a = s.local_addr().unwrap();
    drop(s);
    a
}

fn tempdir_unique(prefix: &str) -> std::io::Result<std::path::PathBuf> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let path = std::env::temp_dir().join(format!("{prefix}-{pid}-{nanos}-{n}"));
    std::fs::create_dir_all(&path)?;
    Ok(path)
}
