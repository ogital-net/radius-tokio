//! UDP transport for the [`Server`](super::Server).
//!
//! Each bound address gets its own `recv_from` task. The task:
//!
//! 1. Reads a datagram into a reusable scratch buffer.
//! 2. Checks the source via [`ClientStore::lookup_udp_now`]. Static
//!    clients and resolved cache entries are handled inline. A separate
//!    bounded task set resolves misses without blocking the receive loop.
//! 3. **Spawns** a Tokio task that owns the datagram bytes and runs
//!    the rest of the pipeline: header parse, authenticator
//!    verification (Acct/CoA/Disconnect zeroed-request and
//!    Message-Authenticator), dedup cache lookup, handler dispatch,
//!    reply seal, cache insert, and `send_to`.
//!
//! # Why spawn just past the admission gate?
//!
//! Profiling shows ~90 % of per-packet cycles are in MD5 / HMAC-MD5:
//! one HMAC over the inbound Message-Authenticator, one HMAC over
//! the sealed reply's Message-Authenticator, and one MD5 for the
//! Response Authenticator. With everything serialized on the recv
//! task, throughput is capped at single-core HMAC speed regardless
//! of how many runtime workers Tokio has. Spawning right after the
//! admission check lets a multi-thread runtime fan that crypto out
//! across cores.
//!
//! [`CachedStore`](super::CachedStore) keeps both positive and negative
//! hits off the lookup workers. A saturated backend therefore cannot
//! consume the handler slots needed by already-known clients.
//!
//! Note that this design assumes a multi-thread Tokio runtime. On a
//! `current_thread` runtime, spawned tasks still share the recv
//! task's thread - there is no parallelism win, only a small
//! per-packet scheduling cost. Consumers running single-threaded
//! workloads on hot hardware should pick the `multi_thread` flavor.
//!
//! Send and receive share the single `UdpSocket` - Tokio's
//! [`UdpSocket`] supports concurrent `send_to` from many tasks on
//! the same socket without an additional mutex.
//!
//! # Allocations
//!
//! Immediate denials and excess work are dropped before copying. Each
//! pending lookup owns one datagram, moved into the packet task on
//! admission. Immediate hits only copy when a packet slot is available.

use std::borrow::Cow;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::codec::header::MAX_PACKET_LEN;
#[cfg(feature = "metrics")]
use crate::obs::metrics;

use super::dedup::DedupCache;
use super::handler::Handler;
use super::pipeline::{self, Dispatched, StatusServerContext, Validated};
use super::role::ListenerRole;
use super::status::{StatusServerPolicy, StatusTransport};
use super::store::ClientStore;

/// Default lifetime for an entry in the dedup / retransmit cache.
/// RFC 5080 section 2.2.2 suggests "long enough to outlast the NAS retry
/// interval"; 30s comfortably covers every NAS we care about.
pub(crate) const DEFAULT_DEDUP_TTL: Duration = Duration::from_secs(30);

/// Default per-listener cap on concurrently spawned UDP packet tasks.
/// Prevents slow handlers or spoofed-source bursts from accumulating
/// unbounded Tokio tasks and datagram buffers in memory.
pub(crate) const DEFAULT_MAX_IN_FLIGHT: usize = 1024;
pub(crate) const DEFAULT_MAX_PENDING_LOOKUPS: usize = 32;

/// Resolves once `shutdown` becomes `true` (or its sender drops).
async fn wait_for_shutdown(shutdown: &mut watch::Receiver<bool>) {
    if *shutdown.borrow_and_update() {
        return;
    }
    while shutdown.changed().await.is_ok() {
        if *shutdown.borrow() {
            return;
        }
    }
}

/// Run the UDP receive loop on `socket` until `shutdown` flips to
/// `true`. Owned by [`Server::run`](super::Server::run).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve_udp<S, H>(
    socket: UdpSocket,
    store: Arc<S>,
    handler: Arc<H>,
    cache: Arc<DedupCache>,
    role: ListenerRole,
    status_policy: Arc<StatusServerPolicy>,
    max_in_flight: usize,
    max_pending_lookups: usize,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()>
where
    S: ClientStore,
    H: Handler,
{
    let socket = Arc::new(socket);
    // Captured once: the bound address never changes after
    // `bind()`, so exposing it through `Request::dst()` is just a
    // copy. For wildcard binds this is `0.0.0.0:port` /
    // `[::]:port` - see `Request::dst` for the caveat.
    let local_addr = socket.local_addr()?;
    let mut buf = vec![0u8; MAX_PACKET_LEN];
    let mut packets = JoinSet::new();
    let mut lookups = JoinSet::new();
    let result = loop {
        let (src, client, datagram) = tokio::select! {
            biased;
            () = wait_for_shutdown(&mut shutdown) => break Ok(()),
            _ = packets.join_next(), if !packets.is_empty() => continue,
            Some(result) = lookups.join_next(), if !lookups.is_empty() => {
                let Ok((src, client, datagram)) = result else {
                    count!(metrics::PACKETS_DROPPED, "reason" => "lookup_failed");
                    continue;
                };
                (src, client, Cow::Owned(datagram))
            }
            res = socket.recv_from(&mut buf) => {
                // Tokio's I/O driver retries `WouldBlock`/`EINTR`
                // internally, so any error surfaced here is terminal
                // for the socket (e.g. ENOTCONN, EBADF). Bubble it up.
                let (len, src) = match res {
                    Ok(received) => received,
                    Err(error) => break Err(error),
                };

                let Poll::Ready(client) = store.lookup_udp_now(src) else {
                    if lookups.len() >= max_pending_lookups {
                        debug!(event = "drop", reason = "lookup_capacity", %src, len);
                        count!(metrics::PACKETS_DROPPED, "reason" => "lookup_capacity");
                        continue;
                    }
                    let store = Arc::clone(&store);
                    let datagram = buf[..len].to_vec();
                    lookups.spawn(async move { (src, store.lookup_udp(src).await, datagram) });
                    continue;
                };
                (src, client, Cow::Borrowed(&buf[..len]))
            }
        };
        let Some(client) = client else {
            debug!(event = "drop", reason = "unknown_client", %src, len = datagram.len());
            count!(metrics::PACKETS_DROPPED, "reason" => "unknown_client");
            continue;
        };
        if packets.len() >= max_in_flight {
            debug!(event = "drop", reason = "overloaded", %src, len = datagram.len());
            count!(metrics::PACKETS_DROPPED, "reason" => "overloaded");
            continue;
        }
        let datagram = datagram.into_owned();
        let socket = Arc::clone(&socket);
        let handler = Arc::clone(&handler);
        let cache = Arc::clone(&cache);
        let status_policy = Arc::clone(&status_policy);
        packets.spawn(async move {
            process_packet(
                &socket,
                datagram,
                src,
                local_addr,
                client,
                &handler,
                &cache,
                role,
                &status_policy,
            )
            .await;
        });
    };
    lookups.shutdown().await;
    while packets.join_next().await.is_some() {}
    result
}

/// Spawned per-packet pipeline: parse the header, validate
/// authenticators, consult the dedup cache, and on a clean miss
/// either short-circuit a Status-Server probe through the
/// configured policy or invoke the handler and send the sealed
/// reply. Owns the datagram `Vec` produced by the recv loop.
#[allow(
    clippy::too_many_lines,
    clippy::used_underscore_binding,
    clippy::too_many_arguments
)]
async fn process_packet<H>(
    socket: &Arc<UdpSocket>,
    datagram: Vec<u8>,
    src: SocketAddr,
    dst: SocketAddr,
    client: Arc<super::client::Client>,
    handler: &Arc<H>,
    cache: &Arc<DedupCache>,
    role: ListenerRole,
    status_policy: &StatusServerPolicy,
) where
    H: Handler,
{
    let datagram = datagram.as_slice();

    // Steps 2-4: header parse, request-authenticator check,
    // Message-Authenticator check. All transport-agnostic; the
    // shared pipeline returns a single verdict we trace + act on.
    let (header, attrs) = match pipeline::validate(datagram, &client) {
        Validated::Ok { header, attrs } => {
            // Step 2.5: per-listener role admission filter. Mirrors
            // the per-socket type filter every production RADIUS
            // server applies (FreeRADIUS' "Invalid packet code N
            // sent to socket type auth", `radsecproxy`'s separate
            // `listenUDP` / `listenAccountingUDP` accept paths).
            // Runs after authenticator validation so we don't waste
            // a drop event on garbage from the network, but before
            // dedup / handler dispatch so a misrouted packet can
            // never reach application code.
            if !role.accepts(header.code) {
                debug!(
                    event = "drop",
                    reason = "code_not_allowed_on_role",
                    %src,
                    client = ?client.id(),
                    code = header.code.0,
                    id = header.identifier,
                    role = ?role,
                );
                count!(
                    metrics::PACKETS_DROPPED,
                    "reason" => "code_not_allowed_on_role"
                );
                return;
            }
            (header, attrs)
        }
        Validated::MalformedHeader(_e) => {
            debug!(
                event = "drop",
                reason = "malformed_header",
                %src,
                client = ?client.id(),
                error = %_e,
            );
            count!(metrics::PACKETS_DROPPED, "reason" => "malformed_header");
            return;
        }
        Validated::BadRequestAuthenticator {
            code: _code,
            identifier: _identifier,
        } => {
            debug!(
                event = "drop",
                reason = "bad_request_authenticator",
                %src,
                client = ?client.id(),
                code = _code.0,
                id = _identifier,
            );
            count!(metrics::PACKETS_DROPPED, "reason" => "bad_request_authenticator");
            return;
        }
        Validated::MissingMessageAuthenticator {
            code: _code,
            identifier: _identifier,
        } => {
            debug!(
                event = "drop",
                reason = "missing_message_authenticator",
                %src,
                client = ?client.id(),
                code = _code.0,
                id = _identifier,
            );
            count!(
                metrics::PACKETS_DROPPED,
                "reason" => "missing_message_authenticator"
            );
            return;
        }
        Validated::BadMessageAuthenticator {
            code: _code,
            identifier: _identifier,
        } => {
            debug!(
                event = "drop",
                reason = "bad_message_authenticator",
                %src,
                client = ?client.id(),
                code = _code.0,
                id = _identifier,
            );
            count!(metrics::PACKETS_DROPPED, "reason" => "bad_message_authenticator");
            return;
        }
    };

    // Steps 5-6: dedup lookup + (on miss) Status-Server
    // short-circuit or handler dispatch + seal + cache insert.
    // All transport-agnostic.
    debug!(
        event = "request",
        %src,
        client = ?client.id(),
        code = header.code.0,
        id = header.identifier,
        len = datagram.len(),
    );
    count!(metrics::REQUESTS_DISPATCHED, "code" => header.code.0.to_string());

    let outcome = pipeline::dispatch_validated(
        header,
        attrs,
        src,
        dst,
        &client,
        handler.as_ref(),
        cache,
        Some(StatusServerContext {
            role,
            transport: StatusTransport::Udp,
            policy: status_policy,
        }),
    )
    .await;

    match outcome {
        Dispatched::DedupCapacity => {
            debug!(event = "drop", reason = "dedup_capacity", %src);
            count!(metrics::PACKETS_DROPPED, "reason" => "dedup_capacity");
        }
        Dispatched::Replay {
            bytes,
            code: _code,
            identifier: _identifier,
        } => {
            debug!(
                event = "dedup_hit",
                %src,
                client = ?client.id(),
                code = _code.0,
                id = _identifier,
                reply_len = bytes.len(),
            );
            count!(metrics::DEDUP_HITS);
            let _ = socket.send_to(&bytes, src).await;
        }
        Dispatched::Reply {
            sealed,
            code: _code,
            identifier: _identifier,
        } => {
            let bytes = sealed.as_bytes();
            let _reply_code = bytes.first().copied().unwrap_or(0);
            match socket.send_to(bytes, src).await {
                Ok(_n) => {
                    debug!(
                        event = "reply_sent",
                        code = _code.0,
                        reply_code = _reply_code,
                        id = _identifier,
                        len = _n,
                    );
                    count!(metrics::REPLIES_SENT, "code" => _reply_code.to_string());
                }
                Err(_e) => {
                    debug!(
                        event = "reply_send_error",
                        code = _code.0,
                        id = _identifier,
                        error = %_e,
                    );
                    count!(metrics::SEND_ERRORS);
                }
            }
        }
        Dispatched::HandlerDrop {
            code: _code,
            identifier: _identifier,
        } => {
            debug!(event = "handler_drop", code = _code.0, id = _identifier);
            count!(metrics::PACKETS_DROPPED, "reason" => "handler_drop");
        }
        Dispatched::StatusServerReply {
            sealed,
            identifier: _identifier,
            role: _role,
        } => {
            let bytes = sealed.as_bytes();
            let _reply_code = bytes.first().copied().unwrap_or(0);
            match socket.send_to(bytes, src).await {
                Ok(_n) => {
                    debug!(
                        event = "status_server_reply",
                        %src,
                        client = ?client.id(),
                        role = ?_role,
                        reply_code = _reply_code,
                        id = _identifier,
                        len = _n,
                    );
                    count!(
                        metrics::STATUS_SERVER_REPLIES,
                        "transport" => "udp",
                        "role" => match _role {
                            ListenerRole::Auth => "auth",
                            ListenerRole::Acct => "acct",
                            ListenerRole::Any => "any",
                        },
                    );
                }
                Err(_e) => {
                    debug!(
                        event = "status_server_reply_send_error",
                        %src,
                        id = _identifier,
                        error = %_e,
                    );
                    count!(metrics::SEND_ERRORS);
                }
            }
        }
        Dispatched::StatusServerDisabledPerClient {
            identifier: _identifier,
        } => {
            debug!(
                event = "drop",
                reason = "status_server_disabled_per_client",
                %src,
                client = ?client.id(),
                id = _identifier,
            );
            count!(
                metrics::PACKETS_DROPPED,
                "reason" => "status_server_disabled_per_client",
            );
        }
        Dispatched::StatusServerDisabled {
            identifier: _identifier,
        } => {
            debug!(
                event = "drop",
                reason = "status_server_disabled",
                %src,
                client = ?client.id(),
                id = _identifier,
            );
            count!(
                metrics::PACKETS_DROPPED,
                "reason" => "status_server_disabled",
            );
        }
        Dispatched::ProxyStateError {
            code: _code,
            identifier: _identifier,
        } => {
            debug!(
                event = "drop",
                reason = "proxy_state_error",
                %src,
                client = ?client.id(),
                code = _code.0,
                id = _identifier,
            );
            count!(metrics::PACKETS_DROPPED, "reason" => "proxy_state_error");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::header::{Code, Header};
    use crate::codec::{authenticator, message_authenticator};
    use crate::server::client::Client;
    use crate::server::handler::{HandlerResult, Request};
    use crate::server::store::{IpCidr, StaticClients};
    use std::net::Ipv4Addr;
    use std::sync::Mutex;
    use tokio::net::UdpSocket as TokioUdp;
    use tokio::sync::Semaphore;

    /// Test-only wrapper that picks `ListenerRole::Auth` and the
    /// default Status-Server policy. Keeps the existing test bodies
    /// readable now that `serve_udp` carries listener role +
    /// Status-Server policy.
    async fn serve_udp_test<S, H>(
        socket: UdpSocket,
        store: Arc<S>,
        handler: Arc<H>,
        cache: Arc<DedupCache>,
        rx: watch::Receiver<bool>,
    ) -> io::Result<()>
    where
        S: ClientStore,
        H: Handler,
    {
        serve_udp(
            socket,
            store,
            handler,
            cache,
            ListenerRole::Auth,
            Arc::new(StatusServerPolicy::Enabled),
            DEFAULT_MAX_IN_FLIGHT,
            DEFAULT_MAX_PENDING_LOOKUPS,
            rx,
        )
        .await
    }

    /// A handler that always returns Access-Accept and counts calls.
    struct AcceptCounter {
        calls: Mutex<usize>,
    }

    impl Handler for AcceptCounter {
        fn handle(
            &self,
            request: Request<'_>,
        ) -> impl std::future::Future<Output = HandlerResult> + Send {
            *self.calls.lock().unwrap() += 1;
            std::future::ready(HandlerResult::Reply(request.reply(Code::ACCESS_ACCEPT)))
        }
    }

    async fn bind_loopback() -> (TokioUdp, SocketAddr) {
        let sock = TokioUdp::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        (sock, addr)
    }

    #[tokio::test(flavor = "current_thread")]
    async fn shutdown_drains_admitted_packet_tasks() {
        use tokio::sync::Semaphore;

        struct DrainHandler {
            entered: Semaphore,
            release: Semaphore,
        }

        impl Handler for DrainHandler {
            async fn handle(&self, request: Request<'_>) -> HandlerResult {
                self.entered.add_permits(1);
                self.release.acquire().await.unwrap().forget();
                HandlerResult::Reply(request.reply(Code::ACCESS_ACCEPT))
            }
        }

        let secret = b"shared";
        let (socket, addr) = bind_loopback().await;
        let store = StaticClients::builder()
            .add(
                IpCidr::host(Ipv4Addr::LOCALHOST.into()),
                Arc::new(Client::new(secret.as_slice())),
            )
            .build();
        let handler = Arc::new(DrainHandler {
            entered: Semaphore::new(0),
            release: Semaphore::new(0),
        });
        let (shutdown, rx) = watch::channel(false);
        let task = tokio::spawn(serve_udp_test(
            socket,
            Arc::new(store),
            handler.clone(),
            Arc::new(DedupCache::new(DEFAULT_DEDUP_TTL)),
            rx,
        ));
        let (sender, _) = bind_loopback().await;
        let (_, packet) = build_access_request(7, secret);
        sender.send_to(&packet, addr).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), handler.entered.acquire())
            .await
            .unwrap()
            .unwrap()
            .forget();
        shutdown.send(true).unwrap();
        tokio::task::yield_now().await;
        assert!(!task.is_finished(), "shutdown must wait for the handler");
        handler.release.add_permits(1);
        let mut reply = [0; 4096];
        tokio::time::timeout(Duration::from_secs(1), sender.recv_from(&mut reply))
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(reply[0], Code::ACCESS_ACCEPT.0);
        assert!(
            TokioUdp::bind(addr).await.is_ok(),
            "drained listener must release its socket"
        );
    }

    fn build_access_request(identifier: u8, secret: &[u8]) -> ([u8; 16], Vec<u8>) {
        let req_auth = authenticator::random_request_authenticator();
        let mut pkt = vec![Code::ACCESS_REQUEST.0, identifier, 0, 0];
        pkt.extend_from_slice(&req_auth);
        // User-Name = "alice"
        pkt.extend_from_slice(&[1, 7, b'a', b'l', b'i', b'c', b'e']);
        let len = u16::try_from(pkt.len()).unwrap();
        pkt[2..4].copy_from_slice(&len.to_be_bytes());
        // Splice in a Message-Authenticator slot so the secure path
        // exercises the M-A verify branch on the request side.
        let mut buf = crate::codec::PacketBuffer::from_bytes(&pkt).unwrap();
        let value_off = message_authenticator::append_zeroed_slot(&mut buf).unwrap();
        buf.patch_length();
        let tag = message_authenticator::compute(buf.as_bytes(), &req_auth, secret);
        message_authenticator::patch(&mut buf, value_off, &tag);
        (req_auth, buf.as_bytes().to_vec())
    }

    /// Same shape as [`build_access_request`] but **without** a
    /// Message-Authenticator attribute. Models a legacy NAS that
    /// predates RFC 5080 section 2.2.2 hardening.
    fn build_access_request_no_ma(identifier: u8) -> ([u8; 16], Vec<u8>) {
        let req_auth = authenticator::random_request_authenticator();
        let mut pkt = vec![Code::ACCESS_REQUEST.0, identifier, 0, 0];
        pkt.extend_from_slice(&req_auth);
        pkt.extend_from_slice(&[1, 7, b'a', b'l', b'i', b'c', b'e']);
        let len = u16::try_from(pkt.len()).unwrap();
        pkt[2..4].copy_from_slice(&len.to_be_bytes());
        (req_auth, pkt)
    }

    #[tokio::test(flavor = "current_thread")]
    async fn happy_path_access_accept() {
        let (server_sock, server_addr) = bind_loopback().await;
        let secret = b"shared".to_vec();
        let client = Arc::new(Client::new(secret.as_slice()));
        let store = Arc::new(
            StaticClients::builder()
                .add(
                    IpCidr::host(Ipv4Addr::LOCALHOST.into()),
                    Arc::clone(&client),
                )
                .build(),
        );
        let handler = Arc::new(AcceptCounter {
            calls: Mutex::new(0),
        });
        let cache = Arc::new(DedupCache::new(DEFAULT_DEDUP_TTL));
        let (tx, rx) = watch::channel(false);

        let server = tokio::spawn(serve_udp_test(
            server_sock,
            store,
            Arc::clone(&handler),
            Arc::clone(&cache),
            rx,
        ));

        // Client side: bind, send, await reply.
        let client_sock = TokioUdp::bind("127.0.0.1:0").await.unwrap();
        let (req_auth, datagram) = build_access_request(7, &secret);
        client_sock.send_to(&datagram, server_addr).await.unwrap();

        let mut buf = vec![0u8; MAX_PACKET_LEN];
        let (len, _) =
            tokio::time::timeout(Duration::from_secs(1), client_sock.recv_from(&mut buf))
                .await
                .expect("server replied within timeout")
                .unwrap();
        let reply = &buf[..len];

        // Reply should be Access-Accept(2), identifier 7, with valid
        // Response Authenticator + Message-Authenticator.
        let (header, _) = Header::parse(reply).unwrap();
        assert_eq!(header.code, Code::ACCESS_ACCEPT);
        assert_eq!(header.identifier, 7);
        assert!(authenticator::verify_response(reply, &req_auth, &secret));
        assert_eq!(
            message_authenticator::verify(reply, &req_auth, &secret),
            message_authenticator::Verification::Valid,
        );
        assert_eq!(*handler.calls.lock().unwrap(), 1);

        tx.send(true).unwrap();
        server.await.unwrap().unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn unknown_client_is_dropped() {
        let (server_sock, server_addr) = bind_loopback().await;
        let store = Arc::new(StaticClients::builder().build()); // empty
        let handler = Arc::new(AcceptCounter {
            calls: Mutex::new(0),
        });
        let cache = Arc::new(DedupCache::new(DEFAULT_DEDUP_TTL));
        let (tx, rx) = watch::channel(false);
        let server = tokio::spawn(serve_udp_test(server_sock, store, handler, cache, rx));

        let client_sock = TokioUdp::bind("127.0.0.1:0").await.unwrap();
        let (_, datagram) = build_access_request(1, b"shared");
        client_sock.send_to(&datagram, server_addr).await.unwrap();

        let mut buf = vec![0u8; MAX_PACKET_LEN];
        let res =
            tokio::time::timeout(Duration::from_millis(100), client_sock.recv_from(&mut buf)).await;
        assert!(res.is_err(), "no reply expected for unknown client");

        tx.send(true).unwrap();
        server.await.unwrap().unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn duplicate_request_is_replayed_from_cache() {
        let (server_sock, server_addr) = bind_loopback().await;
        let secret = b"shared".to_vec();
        let client = Arc::new(Client::new(secret.as_slice()));
        let store = Arc::new(
            StaticClients::builder()
                .add(
                    IpCidr::host(Ipv4Addr::LOCALHOST.into()),
                    Arc::clone(&client),
                )
                .build(),
        );
        let handler = Arc::new(AcceptCounter {
            calls: Mutex::new(0),
        });
        let cache = Arc::new(DedupCache::new(DEFAULT_DEDUP_TTL));
        let (tx, rx) = watch::channel(false);
        let server = tokio::spawn(serve_udp_test(
            server_sock,
            store,
            Arc::clone(&handler),
            Arc::clone(&cache),
            rx,
        ));

        let client_sock = TokioUdp::bind("127.0.0.1:0").await.unwrap();
        let (_, datagram) = build_access_request(11, &secret);

        let mut buf1 = vec![0u8; MAX_PACKET_LEN];
        client_sock.send_to(&datagram, server_addr).await.unwrap();
        let (n1, _) =
            tokio::time::timeout(Duration::from_secs(1), client_sock.recv_from(&mut buf1))
                .await
                .unwrap()
                .unwrap();

        // Replay the exact same datagram.
        let mut buf2 = vec![0u8; MAX_PACKET_LEN];
        client_sock.send_to(&datagram, server_addr).await.unwrap();
        let (n2, _) =
            tokio::time::timeout(Duration::from_secs(1), client_sock.recv_from(&mut buf2))
                .await
                .unwrap()
                .unwrap();

        assert_eq!(buf1[..n1], buf2[..n2], "replayed reply must be identical");
        assert_eq!(
            *handler.calls.lock().unwrap(),
            1,
            "handler runs once even for duplicate requests",
        );

        tx.send(true).unwrap();
        server.await.unwrap().unwrap();
    }

    /// Captures `event = "..."` fields from `tracing` events into a
    /// shared vector, and notifies waiters whenever the vector
    /// grows. Lets tests wait deterministically for an expected
    /// event instead of sleeping.
    #[cfg(feature = "tracing")]
    #[derive(Default)]
    struct EventSink {
        events: std::sync::Mutex<Vec<(tracing::Level, String)>>,
        notify: tokio::sync::Notify,
    }

    #[cfg(feature = "tracing")]
    impl EventSink {
        fn snapshot(&self) -> Vec<(tracing::Level, String)> {
            self.events.lock().unwrap().clone()
        }

        /// Block (async) until `pred` is satisfied by the captured
        /// event list, or `timeout` elapses. Polls only on each
        /// `notify` wakeup, so it never spins.
        async fn wait_for<F>(&self, timeout: Duration, mut pred: F) -> bool
        where
            F: FnMut(&[(tracing::Level, String)]) -> bool,
        {
            let deadline = tokio::time::Instant::now() + timeout;
            loop {
                let notified = self.notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if pred(&self.events.lock().unwrap()) {
                    return true;
                }
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    return false;
                }
                if tokio::time::timeout_at(deadline, &mut notified)
                    .await
                    .is_err()
                {
                    return pred(&self.events.lock().unwrap());
                }
            }
        }
    }

    #[cfg(feature = "tracing")]
    impl tracing::Subscriber for EventSink {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            use std::fmt::Debug;
            use tracing::field::{Field, Visit};

            struct V<'a> {
                level: tracing::Level,
                sink: &'a std::sync::Mutex<Vec<(tracing::Level, String)>>,
                pushed: bool,
            }
            impl Visit for V<'_> {
                fn record_str(&mut self, field: &Field, value: &str) {
                    if field.name() == "event" {
                        self.sink.lock().unwrap().push((self.level, value.into()));
                        self.pushed = true;
                    }
                }
                fn record_debug(&mut self, _: &Field, _: &dyn Debug) {}
            }
            let m = event.metadata();
            let mut v = V {
                level: *m.level(),
                sink: &self.events,
                pushed: false,
            };
            event.record(&mut v);
            if v.pushed {
                self.notify.notify_waiters();
            }
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    /// Keep at least two registered `tracing::Dispatch` instances alive
    /// for the lifetime of the test binary so `tracing-core` leaves its
    /// single-dispatcher fast path (`has_just_one`). Without this, a
    /// parallel non-tracing UDP test on another thread can register a
    /// callsite for the first time via its thread-local `NoSubscriber`
    /// and permanently cache `Interest::never()`, causing thread-local
    /// `set_default` tests to miss events intermittently.
    #[cfg(feature = "tracing")]
    fn ensure_multi_dispatch_tracing() {
        use std::sync::OnceLock;

        struct InterestAnchor;
        impl tracing::Subscriber for InterestAnchor {
            fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
                false
            }
            fn register_callsite(
                &self,
                _: &'static tracing::Metadata<'static>,
            ) -> tracing::subscriber::Interest {
                tracing::subscriber::Interest::sometimes()
            }
            fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
                tracing::span::Id::from_u64(1)
            }
            fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
            fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
            fn event(&self, _: &tracing::Event<'_>) {}
            fn enter(&self, _: &tracing::span::Id) {}
            fn exit(&self, _: &tracing::span::Id) {}
        }

        static ANCHOR: OnceLock<(tracing::Dispatch, tracing::Dispatch)> = OnceLock::new();
        ANCHOR.get_or_init(|| {
            (
                tracing::Dispatch::new(InterestAnchor),
                tracing::Dispatch::new(InterestAnchor),
            )
        });
    }

    #[cfg(feature = "tracing")]
    #[tokio::test(flavor = "current_thread")]
    async fn tracing_emits_request_and_reply_events() {
        ensure_multi_dispatch_tracing();
        let sink = Arc::new(EventSink::default());
        let _guard = tracing::subscriber::set_default(Arc::clone(&sink));

        let (server_sock, server_addr) = bind_loopback().await;
        let secret = b"shared".to_vec();
        let client = Arc::new(Client::new(secret.as_slice()));
        let store = Arc::new(
            StaticClients::builder()
                .add(
                    IpCidr::host(Ipv4Addr::LOCALHOST.into()),
                    Arc::clone(&client),
                )
                .build(),
        );
        let handler = Arc::new(AcceptCounter {
            calls: Mutex::new(0),
        });
        let cache = Arc::new(DedupCache::new(DEFAULT_DEDUP_TTL));
        let (tx, rx) = watch::channel(false);
        let server = tokio::spawn(serve_udp_test(server_sock, store, handler, cache, rx));

        let client_sock = TokioUdp::bind("127.0.0.1:0").await.unwrap();
        let (_, datagram) = build_access_request(42, &secret);
        client_sock.send_to(&datagram, server_addr).await.unwrap();
        let mut buf = vec![0u8; MAX_PACKET_LEN];
        let _ = tokio::time::timeout(Duration::from_secs(1), client_sock.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();

        // Wait deterministically for both expected events before
        // shutting the server down. The reply datagram is observed
        // by the client *before* the `reply_sent` event is emitted
        // (the span exits after `send_to` returns), so a naive
        // "recv then shutdown" race can drop the trailing event.
        let saw_both = sink
            .wait_for(Duration::from_secs(1), |evs| {
                let names: Vec<&str> = evs.iter().map(|(_, n)| n.as_str()).collect();
                names.contains(&"request") && names.contains(&"reply_sent")
            })
            .await;

        tx.send(true).unwrap();
        server.await.unwrap().unwrap();

        assert!(
            saw_both,
            "expected request + reply_sent events, got {:?}",
            sink.snapshot(),
        );
    }

    #[cfg(feature = "tracing")]
    #[tokio::test(flavor = "current_thread")]
    async fn tracing_unknown_client_emits_debug_drop() {
        ensure_multi_dispatch_tracing();
        let sink = Arc::new(EventSink::default());
        let _guard = tracing::subscriber::set_default(Arc::clone(&sink));

        let (server_sock, server_addr) = bind_loopback().await;
        // Empty store -> every source IP is unknown.
        let store = Arc::new(StaticClients::builder().build());
        let handler = Arc::new(AcceptCounter {
            calls: Mutex::new(0),
        });
        let cache = Arc::new(DedupCache::new(DEFAULT_DEDUP_TTL));
        let (tx, rx) = watch::channel(false);
        let server = tokio::spawn(serve_udp_test(server_sock, store, handler, cache, rx));

        let client_sock = TokioUdp::bind("127.0.0.1:0").await.unwrap();
        client_sock
            .send_to(
                &[
                    1u8, 0, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                ],
                server_addr,
            )
            .await
            .unwrap();

        // Wait deterministically for the DEBUG drop event instead
        // of sleeping a fixed duration. The 1 s ceiling is a hard
        // upper bound for an in-process loopback packet; missing
        // it indicates a real regression, not load-induced jitter.
        let saw_drop = sink
            .wait_for(Duration::from_secs(1), |evs| {
                evs.iter()
                    .any(|(lvl, name)| *lvl == tracing::Level::DEBUG && name == "drop")
            })
            .await;

        tx.send(true).unwrap();
        server.await.unwrap().unwrap();

        assert!(
            saw_drop,
            "expected DEBUG drop event, got {:?}",
            sink.snapshot(),
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn strict_client_drops_access_request_missing_message_authenticator() {
        // Default `Client::new(...)` requires Message-Authenticator
        // on Access-Request. A legacy-shaped packet (no M-A slot)
        // must be dropped without a reply.
        let (server_sock, server_addr) = bind_loopback().await;
        let secret = b"shared".to_vec();
        let client = Arc::new(Client::new(secret.as_slice()));
        let store = Arc::new(
            StaticClients::builder()
                .add(
                    IpCidr::host(Ipv4Addr::LOCALHOST.into()),
                    Arc::clone(&client),
                )
                .build(),
        );
        let handler = Arc::new(AcceptCounter {
            calls: Mutex::new(0),
        });
        let cache = Arc::new(DedupCache::new(DEFAULT_DEDUP_TTL));
        let (tx, rx) = watch::channel(false);
        let server = tokio::spawn(serve_udp_test(server_sock, store, handler, cache, rx));

        let client_sock = TokioUdp::bind("127.0.0.1:0").await.unwrap();
        let (_, datagram) = build_access_request_no_ma(3);
        client_sock.send_to(&datagram, server_addr).await.unwrap();

        let mut buf = vec![0u8; MAX_PACKET_LEN];
        let res =
            tokio::time::timeout(Duration::from_millis(150), client_sock.recv_from(&mut buf)).await;
        assert!(res.is_err(), "strict client must drop missing-MA request");

        tx.send(true).unwrap();
        server.await.unwrap().unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn legacy_client_accepts_access_request_missing_message_authenticator() {
        // Opt-out flag set: the same legacy-shaped packet now
        // round-trips to Access-Accept.
        let (server_sock, server_addr) = bind_loopback().await;
        let secret = b"shared".to_vec();
        let client = Arc::new(Client::new(secret.as_slice()).allow_missing_message_authenticator());
        let store = Arc::new(
            StaticClients::builder()
                .add(
                    IpCidr::host(Ipv4Addr::LOCALHOST.into()),
                    Arc::clone(&client),
                )
                .build(),
        );
        let handler = Arc::new(AcceptCounter {
            calls: Mutex::new(0),
        });
        let cache = Arc::new(DedupCache::new(DEFAULT_DEDUP_TTL));
        let (tx, rx) = watch::channel(false);
        let server = tokio::spawn(serve_udp_test(
            server_sock,
            store,
            Arc::clone(&handler),
            cache,
            rx,
        ));

        let client_sock = TokioUdp::bind("127.0.0.1:0").await.unwrap();
        let (req_auth, datagram) = build_access_request_no_ma(4);
        client_sock.send_to(&datagram, server_addr).await.unwrap();

        let mut buf = vec![0u8; MAX_PACKET_LEN];
        let (len, _) =
            tokio::time::timeout(Duration::from_secs(1), client_sock.recv_from(&mut buf))
                .await
                .expect("legacy-mode client must receive a reply")
                .unwrap();
        let reply = &buf[..len];
        let (header, _) = Header::parse(reply).unwrap();
        assert_eq!(header.code, Code::ACCESS_ACCEPT);
        assert_eq!(header.identifier, 4);
        assert!(authenticator::verify_response(reply, &req_auth, &secret));
        assert_eq!(*handler.calls.lock().unwrap(), 1);

        tx.send(true).unwrap();
        server.await.unwrap().unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn legacy_client_still_drops_invalid_message_authenticator() {
        // The opt-out only relaxes the *Absent* case. A *present*
        // M-A with the wrong tag must still be discarded - RFC
        // 3579 section 3.2 leaves no room there.
        let (server_sock, server_addr) = bind_loopback().await;
        let secret = b"shared".to_vec();
        let client = Arc::new(Client::new(secret.as_slice()).allow_missing_message_authenticator());
        let store = Arc::new(
            StaticClients::builder()
                .add(
                    IpCidr::host(Ipv4Addr::LOCALHOST.into()),
                    Arc::clone(&client),
                )
                .build(),
        );
        let handler = Arc::new(AcceptCounter {
            calls: Mutex::new(0),
        });
        let cache = Arc::new(DedupCache::new(DEFAULT_DEDUP_TTL));
        let (tx, rx) = watch::channel(false);
        let server = tokio::spawn(serve_udp_test(server_sock, store, handler, cache, rx));

        let client_sock = TokioUdp::bind("127.0.0.1:0").await.unwrap();
        // Build a properly-MA'd request, then corrupt the tag's
        // last byte.
        let (_, mut datagram) = build_access_request(5, &secret);
        let last = datagram.len() - 1;
        datagram[last] ^= 0xFF;
        client_sock.send_to(&datagram, server_addr).await.unwrap();

        let mut buf = vec![0u8; MAX_PACKET_LEN];
        let res =
            tokio::time::timeout(Duration::from_millis(150), client_sock.recv_from(&mut buf)).await;
        assert!(res.is_err(), "invalid MA must always be dropped");

        tx.send(true).unwrap();
        server.await.unwrap().unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn udp_drops_excess_packets_when_in_flight_limit_reached() {
        struct GateHandler {
            entered: Semaphore,
            release: Semaphore,
            calls: Mutex<usize>,
        }

        impl Handler for GateHandler {
            async fn handle(&self, request: Request<'_>) -> HandlerResult {
                *self.calls.lock().unwrap() += 1;
                self.entered.add_permits(1);
                let _ = self.release.acquire().await.unwrap();
                HandlerResult::Reply(request.reply(Code::ACCESS_ACCEPT))
            }
        }

        let (server_sock, server_addr) = bind_loopback().await;
        let secret = b"shared".to_vec();
        let client = Arc::new(Client::new(secret.as_slice()));
        let store = Arc::new(
            StaticClients::builder()
                .add(IpCidr::host(Ipv4Addr::LOCALHOST.into()), client)
                .build(),
        );
        let handler = Arc::new(GateHandler {
            entered: Semaphore::new(0),
            release: Semaphore::new(0),
            calls: Mutex::new(0),
        });
        let cache = Arc::new(DedupCache::new(DEFAULT_DEDUP_TTL));
        let (tx, rx) = watch::channel(false);
        let server = tokio::spawn(serve_udp(
            server_sock,
            store,
            Arc::clone(&handler),
            cache,
            ListenerRole::Auth,
            Arc::new(StatusServerPolicy::Enabled),
            1, // allow only 1 in-flight packet at a time
            DEFAULT_MAX_PENDING_LOOKUPS,
            rx,
        ));

        let client_sock = TokioUdp::bind("127.0.0.1:0").await.unwrap();
        let (_, req1) = build_access_request(1, &secret);
        let (_, req2) = build_access_request(2, &secret);
        let (_, req3) = build_access_request(3, &secret);

        // Request 1 occupies the single permit.
        client_sock.send_to(&req1, server_addr).await.unwrap();
        handler.entered.acquire().await.unwrap().forget();

        // Request 2 arrives while saturated and must be dropped.
        client_sock.send_to(&req2, server_addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(*handler.calls.lock().unwrap(), 1);

        // Release request 1 and observe its reply.
        handler.release.add_permits(1);
        let mut buf = vec![0u8; MAX_PACKET_LEN];
        let (len, _) =
            tokio::time::timeout(Duration::from_secs(1), client_sock.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
        let (hdr1, _) = Header::parse(&buf[..len]).unwrap();
        assert_eq!(hdr1.identifier, 1);

        // Permit is free again: request 3 succeeds.
        handler.release.add_permits(1);
        client_sock.send_to(&req3, server_addr).await.unwrap();
        let (len, _) =
            tokio::time::timeout(Duration::from_secs(1), client_sock.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
        let (hdr3, _) = Header::parse(&buf[..len]).unwrap();
        assert_eq!(hdr3.identifier, 3);
        assert_eq!(*handler.calls.lock().unwrap(), 2);

        tx.send(true).unwrap();
        server.await.unwrap().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn saturated_lookups_still_serve_cached_clients() {
        use crate::server::CachedStore;
        use tokio::time::timeout;

        struct Database {
            entered: Arc<Semaphore>,
            release: Arc<Semaphore>,
        }

        impl ClientStore for Database {
            async fn lookup_udp(&self, src: SocketAddr) -> Option<Arc<Client>> {
                if src.ip() != Ipv4Addr::LOCALHOST {
                    self.entered.add_permits(1);
                    self.release.acquire().await.unwrap().forget();
                }
                Some(Arc::new(Client::new(b"secret".as_slice())))
            }
        }

        let entered = Arc::new(Semaphore::new(0));
        let release = Arc::new(Semaphore::new(0));
        let store = Arc::new(CachedStore::with_defaults(Database {
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
        }));
        let (warm, warm_addr) = bind_loopback().await;
        store.lookup_udp(warm_addr).await.unwrap();
        let cold = TokioUdp::bind("127.0.0.2:0").await.unwrap();
        let other = TokioUdp::bind("127.0.0.3:0").await.unwrap();
        let (socket, addr) = bind_loopback().await;
        let (shutdown, rx) = watch::channel(false);
        let server = tokio::spawn(serve_udp(
            socket,
            store,
            Arc::new(AcceptCounter {
                calls: Mutex::new(0),
            }),
            Arc::new(DedupCache::new(DEFAULT_DEDUP_TTL)),
            ListenerRole::Auth,
            Arc::new(StatusServerPolicy::Enabled),
            1,
            1,
            rx,
        ));
        let (_, request) = build_access_request(9, b"secret");
        let mut reply = [0; MAX_PACKET_LEN];
        let deadline = Duration::from_secs(1);
        cold.send_to(&request, addr).await.unwrap();
        timeout(deadline, entered.acquire())
            .await
            .unwrap()
            .unwrap()
            .forget();
        other.send_to(&request, addr).await.unwrap();
        warm.send_to(&request, addr).await.unwrap();
        timeout(deadline, warm.recv_from(&mut reply))
            .await
            .expect("warm lookup blocked")
            .unwrap();
        assert_eq!(reply[0], Code::ACCESS_ACCEPT.0);
        assert_eq!(entered.available_permits(), 0);

        release.add_permits(1);
        timeout(deadline, cold.recv_from(&mut reply))
            .await
            .unwrap()
            .unwrap();
        other.send_to(&request, addr).await.unwrap();
        timeout(deadline, entered.acquire())
            .await
            .unwrap()
            .unwrap()
            .forget();
        shutdown.send(true).unwrap();
        timeout(deadline, server).await.unwrap().unwrap().unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn shutdown_cancels_pending_udp_store_lookup() {
        struct BlockingStore {
            entered: Arc<Semaphore>,
        }

        impl ClientStore for BlockingStore {
            fn lookup_udp(
                &self,
                _src: SocketAddr,
            ) -> impl std::future::Future<Output = Option<Arc<Client>>> + Send {
                let entered = Arc::clone(&self.entered);
                async move {
                    entered.add_permits(1);
                    std::future::pending::<Option<Arc<Client>>>().await
                }
            }
        }

        let (server_sock, server_addr) = bind_loopback().await;
        let entered = Arc::new(Semaphore::new(0));
        let store = Arc::new(BlockingStore {
            entered: Arc::clone(&entered),
        });
        let handler = Arc::new(AcceptCounter {
            calls: Mutex::new(0),
        });
        let cache = Arc::new(DedupCache::new(DEFAULT_DEDUP_TTL));
        let (tx, rx) = watch::channel(false);
        let server = tokio::spawn(serve_udp_test(server_sock, store, handler, cache, rx));

        let client_sock = TokioUdp::bind("127.0.0.1:0").await.unwrap();
        let (_, datagram) = build_access_request(1, b"secret");
        client_sock.send_to(&datagram, server_addr).await.unwrap();

        // Wait until `serve_udp` is parked inside `store.lookup_udp`.
        tokio::time::timeout(Duration::from_secs(1), entered.acquire())
            .await
            .expect("lookup_udp was not entered")
            .unwrap()
            .forget();

        // Trigger shutdown while `lookup_udp` is still pending.
        tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(1), server)
            .await
            .expect("serve_udp hung waiting for pending lookup_udp")
            .expect("server task panicked")
            .expect("serve_udp returned error");
    }
}
