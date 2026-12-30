//! End-to-end EAP-TLS check driven by hostap's `eapol_test`.
//!
//! Sister to [`eapol_test_md5`](../../../../tests/eapol_test_md5.rs)
//! and [`eapol_test_mschapv2`](../../../../tests/eapol_test_mschapv2.rs)
//! in the core crate, but the method state machine under test is
//! the [`radius_tokio_eap::eap_tls::EapTls`] driver wired through
//! [`radius_tokio_eap::EapHandler`].
//!
//! What we assert:
//!
//! * A real TLS 1.2 / 1.3 handshake completes between `eapol_test`'s
//!   `wpa_supplicant` frontend and our in-process `TlsConnection`,
//!   carried over EAP-Message fragments inside RADIUS.
//! * The server's reply chain (`Access-Challenge x N -> Access-Accept`)
//!   round-trips `State` (RFC 2865 section 5.24) and `Message-Authenticator`
//!   (RFC 3579 / RFC 9716).
//! * The final `Access-Accept` carries usable `MS-MPPE-Send-Key` /
//!   `MS-MPPE-Recv-Key` VSAs derived from the RFC 5216 / RFC 9190
//!   keying-material export.
//! * The supplicant signals
//!   `EAP authentication completed successfully` - i.e. it accepted
//!   our server certificate (signed by the test CA) and we accepted
//!   its client certificate (signed by the same CA).
//!
//! Skipped with a printed notice on hosts that don't have
//! `eapol_test` on `PATH` so the test stays green in minimal CI
//! containers.

#![cfg(feature = "eap-tls")]

use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use radius_tokio::pki::{CertificateAuthority, SubjectAltName};
use radius_tokio::server::{Client, IpCidr, Server, StaticClients};
use radius_tokio::tls::{TlsConnection, TlsContext};
use radius_tokio_eap::eap_tls::{EapTls, EapTlsFactory};
use radius_tokio_eap::framing::{Frame, Reassembler};
use radius_tokio_eap::method::{EapMethod, MethodFactory, MethodOutcome};
use radius_tokio_eap::EapHandler;

const SHARED_SECRET: &str = "testing123";
const IDENTITY: &str = "alice";

// The `_pem` postfix on every field is intentional: it distinguishes
// the wire-encoded PEM blobs from any future parsed/typed forms.
#[allow(clippy::struct_field_names)]
struct Pki {
    server_chain_pem: Vec<u8>,
    server_key_pem: Vec<u8>,
    client_chain_pem: Vec<u8>,
    client_key_pem: Vec<u8>,
    ca_pem: Vec<u8>,
}

fn build_pki() -> Pki {
    use std::net::IpAddr;
    let ca = CertificateAuthority::new("radius-tokio-eap-test-ca").unwrap();
    let server = ca
        .issue_server(
            "radius.test",
            &[
                SubjectAltName::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                SubjectAltName::Dns("localhost".into()),
                SubjectAltName::Dns("radius.test".into()),
            ],
        )
        .unwrap();
    let client = ca
        .issue_client(IDENTITY, &[SubjectAltName::Dns(IDENTITY.into())])
        .unwrap();
    Pki {
        server_chain_pem: server.chain_pem,
        server_key_pem: server.key_pem,
        client_chain_pem: client.chain_pem,
        client_key_pem: client.key_pem,
        ca_pem: ca.cert_pem().unwrap(),
    }
}

fn write_file(dir: &std::path::Path, name: &str, bytes: &[u8]) -> std::path::PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, bytes).expect("write pki file");
    path
}

fn eapol_test_available() -> bool {
    Command::new("eapol_test")
        .arg("-v")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok()
}

async fn server_tls_flight(method: &mut EapTls, response: &[u8]) -> Vec<u8> {
    let mut reassembler = Reassembler::new();
    let mut next_response = response;
    for _ in 0..1024 {
        let MethodOutcome::Continue(request) = method.step(next_response, &[]).await.unwrap()
        else {
            panic!("EAP-TLS succeeded before the final acknowledgment");
        };
        let frame = Frame::parse(&request).unwrap();
        if reassembler.push(&frame).unwrap() {
            assert!(!frame.flags.more_fragments());
            return reassembler.take();
        }
        assert!(frame.flags.more_fragments());
        next_response = &[0];
    }
    panic!("TLS flight did not finish");
}

async fn client_finished_pair(frame_mtu: usize) -> (EapTls, TlsConnection, Vec<u8>) {
    let pki = build_pki();
    let server_ctx =
        TlsContext::server(&pki.server_chain_pem, &pki.server_key_pem, &pki.ca_pem).unwrap();
    let client_ctx =
        TlsContext::client(&pki.client_chain_pem, &pki.client_key_pem, &pki.ca_pem).unwrap();
    let mut method = EapTls::new(&server_ctx).unwrap().with_frame_mtu(frame_mtu);
    let mut client = TlsConnection::connect(&client_ctx, "radius.test").unwrap();
    assert!(matches!(
        method.start(&[]).await.unwrap(),
        MethodOutcome::Continue(_)
    ));

    for _ in 0..20 {
        client.process().unwrap();
        let response = peer_tls_response(&mut client);
        if !client.is_handshaking() {
            assert!(client.is_tls13());
            return (method, client, response);
        }
        let ciphertext = server_tls_flight(&mut method, &response).await;
        client.feed_input(&ciphertext).unwrap();
    }
    panic!("TLS handshake did not finish");
}

async fn established_pair_with_mtu(frame_mtu: usize) -> (EapTls, TlsConnection) {
    let (mut method, mut client, response) = client_finished_pair(frame_mtu).await;
    let ciphertext = server_tls_flight(&mut method, &response).await;
    assert!(!method.tls().is_handshaking());
    client.feed_input(&ciphertext).unwrap();
    let mut commitment = [0xff];
    assert_eq!(client.read(&mut commitment).unwrap(), 1);
    assert_eq!(commitment, [0x00]);
    (method, client)
}

async fn established_pair() -> (EapTls, TlsConnection) {
    established_pair_with_mtu(usize::MAX).await
}

#[tokio::test]
async fn eap_tls13_exports_rfc9190_keys() {
    let (mut method, client) = established_pair().await;
    let mut key_material = [0u8; 128];
    client
        .export_keying_material(
            "EXPORTER_EAP_TLS_Key_Material",
            Some(&[0x0d]),
            &mut key_material,
        )
        .unwrap();
    let MethodOutcome::Success { msk, emsk } = method.step(&[0], &[]).await.unwrap() else {
        panic!("EAP-TLS did not succeed after the final acknowledgment");
    };
    assert_eq!(msk.as_slice(), &key_material[..64]);
    assert_eq!(emsk.as_slice(), &key_material[64..]);
    assert!(matches!(
        method.step(&[0], &[]).await.unwrap(),
        MethodOutcome::Failure
    ));
}

#[tokio::test]
async fn eap_tls13_fragmented_handshake_and_commitment_succeed_after_ack() {
    let (mut method, _) = established_pair_with_mtu(7).await;
    assert!(matches!(
        method.step(&[0], &[]).await.unwrap(),
        MethodOutcome::Success { .. }
    ));
}

#[tokio::test]
async fn eap_tls13_rejects_data_instead_of_fragment_ack() {
    let (mut method, _, response) = client_finished_pair(7).await;
    let MethodOutcome::Continue(request) = method.step(&response, &[]).await.unwrap() else {
        panic!("expected a fragment of the protected success indication");
    };
    assert!(Frame::parse(&request).unwrap().flags.more_fragments());
    assert!(matches!(
        method.step(&[0, 23], &[]).await.unwrap(),
        MethodOutcome::Failure
    ));
    assert!(matches!(
        method.step(&[0], &[]).await.unwrap(),
        MethodOutcome::Failure
    ));
}

#[tokio::test]
async fn eap_tls13_ignores_reserved_ack_bits() {
    let (mut method, _) = established_pair().await;
    assert!(matches!(
        method.step(&[0x1f], &[]).await.unwrap(),
        MethodOutcome::Success { .. }
    ));
}

#[tokio::test]
async fn eap_tls13_requires_a_final_ack() {
    let invalid_responses: &[&[u8]] = &[&[], &[0x20], &[0x80, 0, 0, 0, 0], &[0xc0, 0, 0, 0, 2, 0]];
    for response in invalid_responses {
        let (mut method, _) = established_pair().await;
        assert!(matches!(
            method.step(response, &[]).await,
            Ok(MethodOutcome::Failure) | Err(_)
        ));
        assert!(matches!(
            method.step(&[0], &[]).await.unwrap(),
            MethodOutcome::Failure
        ));
    }
}

fn peer_tls_response(client: &mut TlsConnection) -> Vec<u8> {
    let mut ciphertext = vec![0u8; 64 * 1024];
    let length = client.take_output(&mut ciphertext).unwrap();
    assert!(length > 0);
    let mut response = vec![0u8];
    response.extend_from_slice(&ciphertext[..length]);
    response
}

#[tokio::test]
async fn eap_tls13_rejects_application_data_instead_of_final_ack() {
    let (mut method, mut client) = established_pair().await;
    assert_eq!(client.write(b"unexpected application data").unwrap(), 27);
    let response = peer_tls_response(&mut client);
    assert!(matches!(
        method.step(&response, &[]).await,
        Ok(MethodOutcome::Failure) | Err(_)
    ));
    assert!(matches!(
        method.step(&[0], &[]).await.unwrap(),
        MethodOutcome::Failure
    ));
}

#[tokio::test]
async fn eap_tls13_rejects_encrypted_fatal_alert_instead_of_final_ack() {
    let (mut method, mut client) = established_pair().await;
    let mut invalid_record = vec![23, 3, 3, 0, 17];
    invalid_record.extend_from_slice(&[0u8; 17]);
    client.feed_input(&invalid_record).unwrap();
    assert!(client.read(&mut [0u8; 1]).is_err());
    let response = peer_tls_response(&mut client);
    assert_eq!(response[1], 23);
    assert!(matches!(
        method.step(&response, &[]).await,
        Ok(MethodOutcome::Failure) | Err(_)
    ));
    assert!(matches!(
        method.step(&[0], &[]).await.unwrap(),
        MethodOutcome::Failure
    ));
}

#[tokio::test]
async fn eap_tls13_rejects_application_data_coalesced_with_finished() {
    let (mut method, mut client, mut response) = client_finished_pair(usize::MAX).await;
    assert_eq!(client.write(b"unexpected application data").unwrap(), 27);
    response.extend_from_slice(&peer_tls_response(&mut client)[1..]);
    assert!(matches!(
        method.step(&response, &[]).await,
        Ok(MethodOutcome::Failure) | Err(_)
    ));
    assert!(matches!(
        method.step(&[0], &[]).await.unwrap(),
        MethodOutcome::Failure
    ));
}

#[tokio::test]
async fn eap_tls13_rejects_close_notify_coalesced_with_finished() {
    let (mut method, mut client, mut response) = client_finished_pair(usize::MAX).await;
    assert!(client.shutdown());
    response.extend_from_slice(&peer_tls_response(&mut client)[1..]);
    assert!(matches!(
        method.step(&response, &[]).await,
        Ok(MethodOutcome::Failure) | Err(_)
    ));
    assert!(matches!(
        method.step(&[0], &[]).await.unwrap(),
        MethodOutcome::Failure
    ));
}

#[tokio::test]
async fn eap_tls13_rejects_fatal_alert_coalesced_with_finished() {
    let (mut method, mut client, mut response) = client_finished_pair(usize::MAX).await;
    let mut invalid_record = vec![23, 3, 3, 0, 17];
    invalid_record.extend_from_slice(&[0u8; 17]);
    client.feed_input(&invalid_record).unwrap();
    assert!(client.read(&mut [0u8; 1]).is_err());
    response.extend_from_slice(&peer_tls_response(&mut client)[1..]);
    assert!(matches!(
        method.step(&response, &[]).await,
        Ok(MethodOutcome::Failure) | Err(_)
    ));
    assert!(matches!(
        method.step(&[0], &[]).await.unwrap(),
        MethodOutcome::Failure
    ));
}

#[test]
fn eap_tls_rejects_contexts_without_verified_client_certificates() {
    let pki = build_pki();
    let unauthenticated =
        TlsContext::server_without_client_auth(&pki.server_chain_pem, &pki.server_key_pem).unwrap();
    assert!(radius_tokio_eap::eap_tls::EapTls::new(&unauthenticated).is_err());
    assert!(EapTlsFactory::new(Arc::new(unauthenticated))
        .create()
        .is_err());

    let authenticated =
        TlsContext::server(&pki.server_chain_pem, &pki.server_key_pem, &pki.ca_pem).unwrap();
    assert!(radius_tokio_eap::eap_tls::EapTls::new(&authenticated).is_ok());
    assert!(EapTlsFactory::new(Arc::new(authenticated)).create().is_ok());

    let client =
        TlsContext::client(&pki.client_chain_pem, &pki.client_key_pem, &pki.ca_pem).unwrap();
    assert!(radius_tokio_eap::eap_tls::EapTls::new(&client).is_err());
}

#[tokio::test(flavor = "current_thread")]
async fn eapol_test_eap_tls_succeeds() {
    if !eapol_test_available() {
        eprintln!("eapol_test not on PATH; skipping end-to-end EAP-TLS test");
        return;
    }

    let pki = build_pki();

    // mTLS context: server presents its cert, validates the peer
    // against the test CA. This is the default `TlsContext::server`
    // path (not the `server_without_client_auth` variant) since
    // EAP-TLS authentication *is* the client certificate.
    let tls_ctx = TlsContext::server(&pki.server_chain_pem, &pki.server_key_pem, &pki.ca_pem)
        .expect("build server tls ctx");

    let factory = EapTlsFactory::new(Arc::new(tls_ctx));
    let handler = EapHandler::new(factory);

    let client = Arc::new(Client::new(SHARED_SECRET.as_bytes()));
    let store = StaticClients::builder()
        .add(IpCidr::host(Ipv4Addr::LOCALHOST.into()), client)
        .build();

    // Pick an ephemeral port by binding-then-dropping a probe socket.
    let probe = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bind_addr: SocketAddr = probe.local_addr().unwrap();
    drop(probe);

    let server = Server::builder()
        .clients(store)
        .handler(handler)
        .listen_udp(bind_addr)
        .build()
        .expect("server builds");
    let shutdown = server.shutdown_handle();
    let server_task = tokio::spawn(server.run());

    // Give the listener a beat to come up.
    tokio::time::sleep(Duration::from_millis(50)).await;

    let port = bind_addr.port();
    let tmp_dir = {
        let mut p = std::env::temp_dir();
        p.push(format!("radius-tokio-eap-tls-{}", std::process::id()));
        std::fs::create_dir_all(&p).expect("create tmpdir");
        p
    };
    let ca_path = write_file(&tmp_dir, "ca.pem", &pki.ca_pem);
    let cert_path = write_file(&tmp_dir, "client.pem", &pki.client_chain_pem);
    let key_path = write_file(&tmp_dir, "client.key", &pki.client_key_pem);
    let conf_path = tmp_dir.join("eapol_test.conf");
    {
        let mut f = std::fs::File::create(&conf_path).expect("write conf");
        // wpa_supplicant config: 802.1X / EAP-TLS with the test PKI.
        // `key_mgmt=IEEE8021X` selects the wired/EAPOL flow.
        writeln!(
            f,
            "network={{\n\
             \tkey_mgmt=IEEE8021X\n\
             \teap=TLS\n\
             \tidentity=\"{IDENTITY}\"\n\
             \tca_cert=\"{ca}\"\n\
             \tclient_cert=\"{cert}\"\n\
             \tprivate_key=\"{key}\"\n\
             }}",
            ca = ca_path.display(),
            cert = cert_path.display(),
            key = key_path.display(),
        )
        .expect("write conf");
    }

    let conf_str = conf_path.to_str().expect("utf-8 conf path").to_owned();
    let result = tokio::task::spawn_blocking(move || -> std::io::Result<std::process::Output> {
        Command::new("eapol_test")
            // -c: supplicant config
            // -a: AS IP, -p: AS port, -s: shared secret
            // -t 10: timeout (EAP-TLS handshake is heavier than MD5)
            // -r 0: don't re-authenticate.
            // (No -n: EAP-TLS *does* yield MPPE keys; let eapol_test
            // validate they're present.)
            .args([
                "-c",
                &conf_str,
                "-a",
                "127.0.0.1",
                "-p",
                &port.to_string(),
                "-s",
                SHARED_SECRET,
                "-t",
                "10",
                "-r",
                "0",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
    })
    .await
    .expect("blocking task joined")
    .expect("eapol_test spawned");

    shutdown.shutdown();
    let _ = server_task.await;
    let _ = std::fs::remove_dir_all(&tmp_dir);

    let stdout = String::from_utf8_lossy(&result.stdout);
    let stderr = String::from_utf8_lossy(&result.stderr);

    assert!(
        result.status.success(),
        "eapol_test exited with {:?}\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}",
        result.status.code(),
    );
    let success =
        stdout.contains("SUCCESS") || stdout.contains("EAP authentication completed successfully");
    assert!(
        success,
        "expected EAP success in eapol_test output\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}",
    );
}
