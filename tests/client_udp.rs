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
        // RFC 5997 section 4.1: every probe must carry a fresh Identifier and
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

#[cfg(feature = "server")]
#[tokio::test]
async fn identical_accounting_updates_advance_across_many_endpoints() {
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use radius_tokio::server::{
        Client, Handler, HandlerResult, IpCidr, ListenerRole, Request as ServerRequest, Server,
        StaticClients,
    };

    struct AcctCounter(Arc<AtomicUsize>);
    impl Handler for AcctCounter {
        fn handle(
            &self,
            request: ServerRequest<'_>,
        ) -> impl std::future::Future<Output = HandlerResult> + Send {
            self.0.fetch_add(1, Ordering::SeqCst);
            std::future::ready(HandlerResult::Reply(
                request.reply(Code::ACCOUNTING_RESPONSE),
            ))
        }
    }

    let secret = b"secret";
    let calls = Arc::new(AtomicUsize::new(0));
    let probe_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = probe_sock.local_addr().unwrap();
    drop(probe_sock);

    let store = StaticClients::builder()
        .add(
            IpCidr::host(Ipv4Addr::LOCALHOST.into()),
            Arc::new(Client::new(secret.as_slice())),
        )
        .build();
    let server = Server::builder()
        .clients(store)
        .handler(AcctCounter(Arc::clone(&calls)))
        .listen_udp_with(server_addr, ListenerRole::Acct)
        .build()
        .unwrap();
    let shutdown = server.shutdown_handle();
    let server_task = tokio::spawn(server.run());
    tokio::time::sleep(Duration::from_millis(50)).await;

    let client = UdpClient::bind(
        "127.0.0.1:0".parse().unwrap(),
        ClientConfig {
            initial_timeout: Duration::from_secs(1),
            max_retries: 0,
            ..ClientConfig::default()
        },
    )
    .await
    .unwrap();

    // First accounting update to `server_addr`.
    let make_acct = || {
        let mut req = Request::accounting();
        req.add_attribute(40, &3u32.to_be_bytes()).unwrap(); // Interim-Update
        req.add_attribute(44, b"sess-1").unwrap();
        req
    };
    let resp1 = client.send(server_addr, secret, make_acct()).await.unwrap();
    assert_eq!(resp1.code(), Code::ACCOUNTING_RESPONSE);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Contact 1,024 additional endpoints within the default `max_tracked_peers`
    // (16,384) and `idle_cursor_ttl` (60s) limits. `server_addr`'s exact cursor
    // remains retained throughout.
    for idx in 0..1024u16 {
        let mut port = 20000 + idx;
        if port == server_addr.port() {
            port = 30000 + idx;
        }
        let other = SocketAddr::from(([127, 0, 0, 1], port));
        let fut = client.send(other, secret, Request::access());
        tokio::pin!(fut);
        tokio::select! {
            _ = &mut fut => {}
            () = tokio::task::yield_now() => {}
        }
    }

    // Second identical accounting update to `server_addr` gets identifier 1
    // so the server processes it instead of treating it as a duplicate.
    let resp2 = client.send(server_addr, secret, make_acct()).await.unwrap();
    assert_eq!(resp2.code(), Code::ACCOUNTING_RESPONSE);
    assert_ne!(resp1.identifier(), resp2.identifier());
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    // Advance by 128 more identical accounting updates and another 1,024
    // distinct endpoints; the cursor remains exact and monotonic.
    let mut expected_calls = 2;
    for _ in 0..128 {
        let resp = client.send(server_addr, secret, make_acct()).await.unwrap();
        assert_eq!(resp.code(), Code::ACCOUNTING_RESPONSE);
        expected_calls += 1;
    }
    assert_eq!(calls.load(Ordering::SeqCst), expected_calls);

    for idx in 0..1024u16 {
        let mut port = 22000 + idx;
        if port == server_addr.port() {
            port = 32000 + idx;
        }
        let other = SocketAddr::from(([127, 0, 0, 1], port));
        let fut = client.send(other, secret, Request::access());
        tokio::pin!(fut);
        tokio::select! {
            _ = &mut fut => {}
            () = tokio::task::yield_now() => {}
        }
    }

    let resp_final = client.send(server_addr, secret, make_acct()).await.unwrap();
    assert_eq!(resp_final.code(), Code::ACCOUNTING_RESPONSE);
    assert_eq!(calls.load(Ordering::SeqCst), expected_calls + 1);

    shutdown.shutdown();
    server_task.await.unwrap().unwrap();
}

#[cfg(feature = "server")]
#[tokio::test]
async fn small_tracked_peer_limit_rejects_excess_peers_and_recovers_after_ttl() {
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use radius_tokio::server::{
        Client, Handler, HandlerResult, IpCidr, ListenerRole, Request as ServerRequest, Server,
        StaticClients,
    };

    struct AcctCounter(Arc<AtomicUsize>);
    impl Handler for AcctCounter {
        fn handle(
            &self,
            request: ServerRequest<'_>,
        ) -> impl std::future::Future<Output = HandlerResult> + Send {
            self.0.fetch_add(1, Ordering::SeqCst);
            std::future::ready(HandlerResult::Reply(
                request.reply(Code::ACCOUNTING_RESPONSE),
            ))
        }
    }

    let secret = b"secret";
    let calls = Arc::new(AtomicUsize::new(0));
    let mut probes = Vec::new();
    for _ in 0..3 {
        probes.push(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    }
    let addrs: Vec<_> = probes
        .into_iter()
        .map(|sock| {
            let addr = sock.local_addr().unwrap();
            drop(sock);
            addr
        })
        .collect();

    let server = Server::builder()
        .clients(
            StaticClients::builder()
                .add(
                    IpCidr::host(Ipv4Addr::LOCALHOST.into()),
                    Arc::new(Client::new(secret.as_slice())),
                )
                .build(),
        )
        .handler(AcctCounter(Arc::clone(&calls)))
        .listen_udp_with(addrs[0], ListenerRole::Acct)
        .listen_udp_with(addrs[1], ListenerRole::Acct)
        .listen_udp_with(addrs[2], ListenerRole::Acct)
        .build()
        .unwrap();
    let shutdown = server.shutdown_handle();
    let server_task = tokio::spawn(server.run());
    tokio::time::sleep(Duration::from_millis(50)).await;

    let ttl = Duration::from_millis(80);
    let client = UdpClient::bind(
        "127.0.0.1:0".parse().unwrap(),
        ClientConfig {
            initial_timeout: Duration::from_secs(1),
            max_retries: 0,
            idle_cursor_ttl: ttl,
            max_tracked_peers: 2,
            ..ClientConfig::default()
        },
    )
    .await
    .unwrap();

    let make_acct = || {
        let mut req = Request::accounting();
        req.add_attribute(40, &3u32.to_be_bytes()).unwrap();
        req.add_attribute(44, b"sess-cap").unwrap();
        req
    };

    // First two endpoints occupy the 2 tracked cursor slots.
    let r0 = client.send(addrs[0], secret, make_acct()).await.unwrap();
    let r1 = client.send(addrs[1], secret, make_acct()).await.unwrap();
    assert_eq!(r0.identifier(), 0);
    assert_eq!(r1.identifier(), 0);

    // A third new endpoint fails loudly with PeerLimit instead of evicting
    // an unexpired cursor and causing silent accounting deduplication.
    let err = client.send(addrs[2], secret, make_acct()).await;
    assert!(matches!(err, Err(ClientError::PeerLimit)));

    // Both retained endpoints continue delivering identical updates with
    // advancing identifiers (2/2 processed on each).
    let r0_next = client.send(addrs[0], secret, make_acct()).await.unwrap();
    let r1_next = client.send(addrs[1], secret, make_acct()).await.unwrap();
    assert_eq!(r0_next.identifier(), 1);
    assert_eq!(r1_next.identifier(), 1);
    assert_eq!(calls.load(Ordering::SeqCst), 4);

    // Once `idle_cursor_ttl` expires, idle cursors are reclaimed and the
    // third endpoint is admitted.
    tokio::time::sleep(ttl + Duration::from_millis(30)).await;
    let r2 = client.send(addrs[2], secret, make_acct()).await.unwrap();
    assert_eq!(r2.code(), Code::ACCOUNTING_RESPONSE);
    assert_eq!(calls.load(Ordering::SeqCst), 5);

    shutdown.shutdown();
    server_task.await.unwrap().unwrap();
}

#[cfg(feature = "server")]
#[tokio::test]
async fn accounting_cursors_do_not_collide_across_many_endpoints() {
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use radius_tokio::server::{
        Client, Handler, HandlerResult, IpCidr, ListenerRole, Request as ServerRequest, Server,
        StaticClients,
    };

    struct AcctCounter(Arc<AtomicUsize>);
    impl Handler for AcctCounter {
        fn handle(
            &self,
            request: ServerRequest<'_>,
        ) -> impl std::future::Future<Output = HandlerResult> + Send {
            self.0.fetch_add(1, Ordering::SeqCst);
            std::future::ready(HandlerResult::Reply(
                request.reply(Code::ACCOUNTING_RESPONSE),
            ))
        }
    }

    let secret = b"secret";
    let calls = Arc::new(AtomicUsize::new(0));
    let mut addrs = Vec::with_capacity(64);
    let mut builder = Server::builder()
        .clients(
            StaticClients::builder()
                .add(
                    IpCidr::host(Ipv4Addr::LOCALHOST.into()),
                    Arc::new(Client::new(secret.as_slice())),
                )
                .build(),
        )
        .handler(AcctCounter(Arc::clone(&calls)));

    // Bind 32 independent accounting listeners on loopback.
    let mut probes = Vec::with_capacity(32);
    for _ in 0..32 {
        probes.push(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    }
    for probe in probes {
        let addr = probe.local_addr().unwrap();
        drop(probe);
        addrs.push(addr);
        builder = builder.listen_udp_with(addr, ListenerRole::Acct);
    }

    let server = builder.build().unwrap();
    let shutdown = server.shutdown_handle();
    let server_task = tokio::spawn(server.run());
    tokio::time::sleep(Duration::from_millis(50)).await;

    let client = UdpClient::bind(
        "127.0.0.1:0".parse().unwrap(),
        ClientConfig {
            initial_timeout: Duration::from_secs(1),
            max_retries: 0,
            ..ClientConfig::default()
        },
    )
    .await
    .unwrap();

    let make_acct = || {
        let mut req = Request::accounting();
        req.add_attribute(40, &3u32.to_be_bytes()).unwrap();
        req.add_attribute(44, b"sess-cross").unwrap();
        req
    };

    // First accounting update to every listener (id 0).
    for &addr in &addrs {
        let r = client.send(addr, secret, make_acct()).await.unwrap();
        assert_eq!(r.code(), Code::ACCOUNTING_RESPONSE);
        assert_eq!(r.identifier(), 0);
    }

    // Drive `busy_addr` through the remaining 255 identifiers (256 total
    // requests on `busy_addr`, wrapping its cursor back to 0) plus 1,024
    // transient endpoints.
    let busy_addr = addrs[0];
    for expected_id in 1..=u8::MAX {
        let r = client.send(busy_addr, secret, make_acct()).await.unwrap();
        assert_eq!(r.code(), Code::ACCOUNTING_RESPONSE);
        assert_eq!(r.identifier(), expected_id);
    }
    let mut transient_port = 24000u16;
    let mut churned = 0usize;
    while churned < 1024 {
        let other = SocketAddr::from(([127, 0, 0, 1], transient_port));
        transient_port = transient_port.wrapping_add(1);
        if addrs.contains(&other) {
            continue;
        }
        let fut = client.send(other, secret, Request::access());
        tokio::pin!(fut);
        tokio::select! {
            _ = &mut fut => {}
            () = tokio::task::yield_now() => {}
        }
        churned += 1;
    }

    // Every other listener must still advance cleanly to identifier 1
    // with zero deduplication suppression.
    for &addr in &addrs[1..] {
        let r = client.send(addr, secret, make_acct()).await.unwrap();
        assert_eq!(r.code(), Code::ACCOUNTING_RESPONSE);
        assert_eq!(r.identifier(), 1);
    }

    let expected_total = 32 + 255 + 31;
    assert_eq!(calls.load(Ordering::SeqCst), expected_total);

    shutdown.shutdown();
    server_task.await.unwrap().unwrap();
}
