//! In-process integration tests for the multiplexed UDP client.

use std::sync::Arc;
use std::time::Duration;

use radius_tokio::client::{ClientConfig, ClientError, Request, UdpClient};
use radius_tokio::typed::{VsaAttr, WBytes};
use radius_tokio::{attributes, mppe, AttributesView, Code, Reply};
use tokio::net::UdpSocket;

fn config() -> ClientConfig {
    ClientConfig {
        initial_timeout: Duration::from_millis(50),
        max_retries: 1,
        max_in_flight_per_target: 64,
        ..ClientConfig::default()
    }
}

#[tokio::test]
async fn access_accept_mppe_keys_decrypt_with_original_authenticator() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = server.local_addr().unwrap();
    let mock = tokio::spawn(async move {
        let mut packet = [0; 4096];
        let (_, source) = server.recv_from(&mut packet).await.unwrap();
        let auth = packet[4..20].try_into().unwrap();
        let mut reply = Reply::new(Code::ACCESS_ACCEPT, packet[1]);
        reply
            .add_mppe_keys(&[0x11; 32], &[0x22; 32], &auth, b"secret")
            .unwrap();
        server
            .send_to(reply.seal_for(&auth, b"secret").as_bytes(), source)
            .await
            .unwrap();
        auth
    });
    let client = UdpClient::bind("127.0.0.1:0".parse().unwrap(), config())
        .await
        .unwrap();
    let reply = client
        .send(target, b"secret", Request::access())
        .await
        .unwrap();
    assert_eq!(reply.code(), Code::ACCESS_ACCEPT);
    assert_eq!(reply.request_authenticator(), &mock.await.unwrap());
    for (vendor_type, expected) in [(16, [0x11; 32]), (17, [0x22; 32])] {
        let value = attributes::first_vsa(
            reply.attributes().raw_attributes(),
            VsaAttr::<WBytes>::new(311, vendor_type),
        )
        .unwrap();
        let key = mppe::mppe_key_decrypt(value, b"secret", reply.request_authenticator()).unwrap();
        assert_eq!(key.as_bytes(), expected);
    }
}

#[tokio::test]
async fn concurrent_requests_accept_out_of_order_replies() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = server.local_addr().unwrap();
    let mock = tokio::spawn(async move {
        let mut requests = Vec::new();
        let mut packet = [0; 4096];
        for _ in 0..32 {
            let (length, source) = server.recv_from(&mut packet).await.unwrap();
            let auth = packet[4..20].try_into().unwrap();
            assert_eq!(
                radius_tokio::message_authenticator::verify(&packet[..length], &auth, b"secret"),
                radius_tokio::message_authenticator::Verification::Valid
            );
            requests.push((packet[1], auth, source));
        }
        for (identifier, auth, source) in requests.into_iter().rev() {
            let mut reply = Reply::new(Code::ACCESS_CHALLENGE, identifier);
            reply.add_state(&[identifier]).unwrap();
            server
                .send_to(reply.seal_for(&auth, b"secret").as_bytes(), source)
                .await
                .unwrap();
        }
    });
    let client = Arc::new(
        UdpClient::bind("127.0.0.1:0".parse().unwrap(), config())
            .await
            .unwrap(),
    );
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..32 {
        let client = Arc::clone(&client);
        tasks.spawn(async move {
            let reply = client
                .send(target, b"secret", Request::access())
                .await
                .unwrap();
            assert_eq!(reply.code(), Code::ACCESS_CHALLENGE);
            assert_eq!(
                reply.attributes().state(),
                Some([reply.identifier()].as_slice())
            );
        });
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(task) = tasks.join_next().await {
            task.unwrap();
        }
        mock.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn invalid_reply_then_padded_reject_still_completes() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = server.local_addr().unwrap();
    let mock = tokio::spawn(async move {
        let mut packet = [0; 4096];
        let (_, source) = server.recv_from(&mut packet).await.unwrap();
        let auth = packet[4..20].try_into().unwrap();
        let invalid = Reply::new(Code::ACCESS_ACCEPT, packet[1]).seal_for(&auth, b"wrong");
        server.send_to(invalid.as_bytes(), source).await.unwrap();
        let valid = Reply::new(Code::ACCESS_REJECT, packet[1]).seal_for(&auth, b"secret");
        let mut bytes = valid.as_bytes().to_vec();
        bytes.extend_from_slice(&[0xaa; 5]);
        server.send_to(&bytes, source).await.unwrap();
    });
    let client = UdpClient::bind("127.0.0.1:0".parse().unwrap(), config())
        .await
        .unwrap();
    let reply = client
        .send(target, b"secret", Request::access())
        .await
        .unwrap();
    assert_eq!(reply.code(), Code::ACCESS_REJECT);
    mock.await.unwrap();
}

#[tokio::test]
async fn timeout_retransmits_identical_bytes() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = server.local_addr().unwrap();
    let mock = tokio::spawn(async move {
        let mut packet = [0; 4096];
        let (length, _) = server.recv_from(&mut packet).await.unwrap();
        let first = packet[..length].to_vec();
        let (length, _) = server.recv_from(&mut packet).await.unwrap();
        assert_eq!(first, packet[..length]);
    });
    let client = UdpClient::bind("127.0.0.1:0".parse().unwrap(), config())
        .await
        .unwrap();
    assert!(matches!(
        client.send(target, b"secret", Request::accounting()).await,
        Err(ClientError::Timeout)
    ));
    mock.await.unwrap();
}

#[tokio::test]
async fn status_server_timeout_sends_fresh_probes_not_retransmits() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = server.local_addr().unwrap();
    let mock = tokio::spawn(async move {
        let mut seen = Vec::new();
        let mut packet = [0; 4096];
        for _ in 0..3 {
            let (length, source) = server.recv_from(&mut packet).await.unwrap();
            let bytes = packet[..length].to_vec();
            let auth: [u8; 16] = bytes[4..20].try_into().unwrap();
            assert_eq!(bytes[0], Code::STATUS_SERVER.0);
            assert_eq!(
                radius_tokio::message_authenticator::verify(&bytes, &auth, b"secret"),
                radius_tokio::message_authenticator::Verification::Valid
            );
            seen.push((bytes[1], auth, bytes, source));
        }
        // RFC 5997 §4.1: every probe must carry a fresh Identifier and
        // Request Authenticator rather than retransmitting identical bytes.
        assert_ne!(seen[0].0, seen[1].0);
        assert_ne!(seen[1].0, seen[2].0);
        assert_ne!(seen[0].1, seen[1].1);
        assert_ne!(seen[1].1, seen[2].1);
        assert_ne!(seen[0].2, seen[1].2);

        // Answering the third fresh probe completes the exchange.
        let (id, auth, _, source) = &seen[2];
        let reply = Reply::new(Code::ACCESS_ACCEPT, *id).seal_for(auth, b"secret");
        server.send_to(reply.as_bytes(), source).await.unwrap();
    });
    let client = UdpClient::bind(
        "127.0.0.1:0".parse().unwrap(),
        ClientConfig {
            initial_timeout: Duration::from_millis(50),
            max_retries: 2,
            backoff_multiplier: 1,
            ..ClientConfig::default()
        },
    )
    .await
    .unwrap();
    let mut probe = Request::status_server();
    probe.add_attribute(32, b"nas-01").unwrap();
    let response = client.send(target, b"secret", probe).await.unwrap();
    assert_eq!(response.code(), Code::ACCESS_ACCEPT);
    mock.await.unwrap();
}
