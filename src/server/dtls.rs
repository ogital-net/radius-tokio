//! RADIUS/DTLS (RFC 7360) server transport over UDP.
//!
//! # Pipeline
//!
//! ```text
//!   recv_from(UDP) -> active 4-tuple? --yes--> route to session task
//!                         | no
//!                         v
//!                   ClientHello wire check -> session/handshake caps
//!                         | fail: drop              | full: drop
//!                         v                         v
//!                   no alloc, no SSL         no alloc, no SSL
//!                                                   |
//!                                                   v
//!                                      admit_dtls(peer):bool
//!                                           | false: drop
//!                                           v
//!                                      spawn session task
//!                                           |
//!                                           v
//!                                      DTLS 1.2 mTLS handshake
//!                                           |
//!                                           v
//!                                  lookup_dtls_by_cert(peer, cert)
//!                                           | None: close_notify
//!                                           v
//!                                      record / handler loop
//! ```
//!
//! # Handshake DoS and fragment-cache posture
//!
//! `aws-lc` (`DTLS_server_method`) omits server-side `HelloVerifyRequest`
//! (`DTLSv1_listen`), which RFC 6347 section 4.2.1 permits. To bound
//! state from unauthenticated UDP sources:
//!
//! 1. Non-`ClientHello` datagrams on unknown 4-tuples (including plain
//!    RADIUS/UDP packets per RFC 7360 section 3.2 and late post-close
//!    records) are dropped by a zero-allocation header check before
//!    consulting [`ClientStore`].
//! 2. Concurrent half-open handshakes (and their per-`SSL` fragment
//!    reassembly buffers) are capped by `max_pending_handshakes` and
//!    reaped after `handshake_timeout`.
//! 3. [`ClientStore::admit_dtls`] gates every new source before `SSL`
//!    state or datagram heap buffers are allocated, defaulting to deny.
//! 4. Established 4-tuples ignore spoofed epoch-0 `ClientHello` packets
//!    in the DTLS record layer without resetting the session or
//!    extending its idle timer (RFC 7360 section 5.1.1).

#![allow(clippy::doc_markdown, clippy::too_many_lines)]

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot, watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::codec::header::Header;
#[cfg(feature = "metrics")]
use crate::obs::metrics;
use crate::tls::{DtlsConnection, DtlsContext, HandshakeState};
use crate::transport::dtls::{
    looks_like_dtls_client_hello, sleep_optional, tls_to_io, MAX_DTLS_DATAGRAM_LEN,
    MAX_DTLS_PLAIN_LEN,
};
use crate::transport::udp::is_recoverable_recv_error;

use super::client::Client;
use super::dedup::DedupCache;
use super::handler::Handler;
use super::pipeline::{self, Dispatched, Validated};
use super::registry::ConnectionRegistry;
use super::role::ListenerRole;
use super::status::{StatusServerPolicy, StatusTransport};
use super::store::ClientStore;

pub(crate) const DEFAULT_MAX_DTLS_SESSIONS: usize = 4096;
pub(crate) const DEFAULT_MAX_PENDING_DTLS_HANDSHAKES: usize = 256;
pub(crate) const DEFAULT_DTLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const DEFAULT_DTLS_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
pub(crate) const DEFAULT_MAX_IN_FLIGHT_DTLS: usize = 8;

#[derive(Debug, Clone, Copy)]
pub(crate) struct DtlsServerConfig {
    pub(crate) max_sessions: usize,
    pub(crate) max_pending_handshakes: usize,
    pub(crate) handshake_timeout: Duration,
    pub(crate) idle_timeout: Duration,
    pub(crate) max_in_flight_per_session: usize,
}

impl Default for DtlsServerConfig {
    fn default() -> Self {
        Self {
            max_sessions: DEFAULT_MAX_DTLS_SESSIONS,
            max_pending_handshakes: DEFAULT_MAX_PENDING_DTLS_HANDSHAKES,
            handshake_timeout: DEFAULT_DTLS_HANDSHAKE_TIMEOUT,
            idle_timeout: DEFAULT_DTLS_IDLE_TIMEOUT,
            max_in_flight_per_session: DEFAULT_MAX_IN_FLIGHT_DTLS,
        }
    }
}

impl DtlsServerConfig {
    pub(crate) fn validate(self) -> io::Result<()> {
        let error = if self.max_sessions == 0 {
            "max_dtls_sessions must be at least 1"
        } else if self.max_pending_handshakes == 0 {
            "max_pending_dtls_handshakes must be at least 1"
        } else if self.handshake_timeout.is_zero() {
            "dtls_handshake_timeout must be non-zero"
        } else if self.idle_timeout.is_zero() {
            "dtls_idle_timeout must be non-zero"
        } else if !(1..=256).contains(&self.max_in_flight_per_session) {
            "max_in_flight_dtls_per_session must be between 1 and 256"
        } else {
            return Ok(());
        };
        Err(io::Error::new(io::ErrorKind::InvalidInput, error))
    }
}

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

enum Route {
    Sent,
    Full,
    Closed,
}

fn reap_session(
    sessions: &mut HashMap<SocketAddr, mpsc::Sender<Vec<u8>>>,
    joined: &Result<SocketAddr, tokio::task::JoinError>,
) {
    match joined {
        Ok(peer) => {
            if sessions.get(peer).is_some_and(mpsc::Sender::is_closed) {
                sessions.remove(peer);
            }
        }
        Err(_) => sessions.retain(|_, sender| !sender.is_closed()),
    }
}

#[allow(clippy::too_many_arguments, clippy::used_underscore_binding)]
pub(crate) async fn serve_dtls<S, H>(
    socket: UdpSocket,
    dtls_ctx: DtlsContext,
    store: Arc<S>,
    handler: Arc<H>,
    cache: Arc<DedupCache>,
    registry: Arc<ConnectionRegistry>,
    role: ListenerRole,
    status_policy: Arc<StatusServerPolicy>,
    config: DtlsServerConfig,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()>
where
    S: ClientStore,
    H: Handler,
{
    let socket = Arc::new(socket);
    let local_addr = socket.local_addr()?;
    let mut buf = vec![0u8; MAX_DTLS_DATAGRAM_LEN];
    let mut sessions_map = HashMap::new();
    let mut sessions_tasks = JoinSet::new();
    let handshake_permits = Arc::new(Semaphore::new(
        config.max_pending_handshakes.min(Semaphore::MAX_PERMITS),
    ));

    let result = loop {
        tokio::select! {
            biased;
            () = wait_for_shutdown(&mut shutdown) => {
                break Ok(());
            }
            Some(joined) = sessions_tasks.join_next(), if !sessions_tasks.is_empty() => {
                reap_session(&mut sessions_map, &joined);
            }
            res = socket.recv_from(&mut buf) => {
                let (len, peer) = match res {
                    Ok(received) => received,
                    Err(error) if is_recoverable_recv_error(&error) => continue,
                    Err(error) => break Err(error),
                };

                if let Some(sender) = sessions_map.get(&peer) {
                    let route = match sender.try_reserve() {
                        Ok(permit) => {
                            permit.send(buf[..len].to_vec());
                            Route::Sent
                        }
                        Err(mpsc::error::TrySendError::Full(())) => Route::Full,
                        Err(mpsc::error::TrySendError::Closed(())) => Route::Closed,
                    };
                    match route {
                        Route::Sent => continue,
                        Route::Full => {
                            debug!(event = "dtls_drop", reason = "overloaded", %peer, len);
                            count!(metrics::PACKETS_DROPPED, "reason" => "overloaded");
                            continue;
                        }
                        Route::Closed => {
                            sessions_map.remove(&peer);
                        }
                    }
                }

                // Unknown 4-tuple: reject plain RADIUS/UDP packets (RFC 7360
                // section 3.2) and stray post-close records before touching
                // `ClientStore` or allocating `SSL` state.
                if !looks_like_dtls_client_hello(&buf[..len]) {
                    debug!(event = "dtls_drop", reason = "non_client_hello", %peer, len);
                    count!(metrics::PACKETS_DROPPED, "reason" => "malformed_header");
                    continue;
                }

                while let Some(joined) = sessions_tasks.try_join_next() {
                    reap_session(&mut sessions_map, &joined);
                }

                if sessions_map.len() >= config.max_sessions {
                    debug!(event = "dtls_drop", reason = "session_limit", %peer);
                    count!(metrics::PACKETS_DROPPED, "reason" => "overloaded");
                    continue;
                }

                let Ok(handshake_permit) = Arc::clone(&handshake_permits).try_acquire_owned() else {
                    debug!(event = "dtls_drop", reason = "handshake_limit", %peer);
                    count!(metrics::PACKETS_DROPPED, "reason" => "overloaded");
                    continue;
                };

                let admitted = tokio::select! {
                    biased;
                    () = wait_for_shutdown(&mut shutdown) => break Ok(()),
                    admitted = store.admit_dtls(peer) => admitted,
                };
                if !admitted {
                    debug!(event = "dtls_admit_reject", %peer);
                    count!(metrics::DTLS_ADMIT_REJECTS);
                    continue;
                }

                let mut dtls = match DtlsConnection::accept(&dtls_ctx) {
                    Ok(conn) => conn,
                    Err(_e) => {
                        debug!(event = "dtls_handshake_failed", %peer, error = ?_e);
                        count!(metrics::DTLS_HANDSHAKE_FAILURES);
                        continue;
                    }
                };
                if let Err(_e) = dtls.feed_datagram(&buf[..len]) {
                    debug!(event = "dtls_handshake_failed", %peer, error = ?_e);
                    count!(metrics::DTLS_HANDSHAKE_FAILURES);
                    continue;
                }

                let queue_cap = config.max_in_flight_per_session.max(16);
                let (tx, rx) = mpsc::channel(queue_cap);
                sessions_map.insert(peer, tx);

                let socket = Arc::clone(&socket);
                let store = Arc::clone(&store);
                let handler = Arc::clone(&handler);
                let cache = Arc::clone(&cache);
                let registry = Arc::clone(&registry);
                let status_policy = Arc::clone(&status_policy);
                let session_shutdown = shutdown.clone();
                sessions_tasks.spawn(async move {
                    if let Err(_e) = handle_session(
                        socket,
                        dtls,
                        rx,
                        handshake_permit,
                        peer,
                        local_addr,
                        store,
                        handler,
                        cache,
                        registry,
                        role,
                        status_policy,
                        config,
                        session_shutdown,
                    )
                    .await
                    {
                        debug!(event = "dtls_session_error", %peer, error = ?_e);
                    }
                    peer
                });
            }
        }
    };

    if result.is_err() {
        sessions_tasks.abort_all();
    }
    while sessions_tasks.join_next().await.is_some() {}
    result
}

async fn flush_unconnected(
    dtls: &mut DtlsConnection,
    socket: &UdpSocket,
    peer: SocketAddr,
) -> io::Result<()> {
    while let Some(datagram) = dtls.peek_datagram() {
        socket.send_to(datagram, peer).await?;
        dtls.consume_datagram();
    }
    Ok(())
}

async fn shutdown_unconnected(dtls: &mut DtlsConnection, socket: &UdpSocket, peer: SocketAddr) {
    let _ = dtls.shutdown();
    let _ = tokio::time::timeout(
        Duration::from_secs(1),
        flush_unconnected(dtls, socket, peer),
    )
    .await;
}

async fn write_dtls_record(
    dtls: &mut DtlsConnection,
    socket: &UdpSocket,
    peer: SocketAddr,
    bytes: &[u8],
) -> io::Result<()> {
    flush_unconnected(dtls, socket, peer).await?;
    let written = dtls.write(bytes).map_err(tls_to_io)?;
    if written != bytes.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "DTLS write did not accept full RADIUS reply",
        ));
    }
    flush_unconnected(dtls, socket, peer).await
}

#[allow(clippy::too_many_arguments, clippy::used_underscore_binding)]
async fn handle_session<S, H>(
    socket: Arc<UdpSocket>,
    mut dtls: DtlsConnection,
    mut rx: mpsc::Receiver<Vec<u8>>,
    handshake_permit: OwnedSemaphorePermit,
    peer: SocketAddr,
    local: SocketAddr,
    store: Arc<S>,
    handler: Arc<H>,
    cache: Arc<DedupCache>,
    registry: Arc<ConnectionRegistry>,
    role: ListenerRole,
    status_policy: Arc<StatusServerPolicy>,
    config: DtlsServerConfig,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()>
where
    S: ClientStore,
    H: Handler,
{
    let hs_ok = run_handshake(
        &mut dtls,
        &socket,
        peer,
        &mut rx,
        config.handshake_timeout,
        &mut shutdown,
    )
    .await;
    // Release the pending-handshake slot as soon as negotiation finishes.
    drop(handshake_permit);

    if !hs_ok {
        rx.close();
        return Ok(());
    }

    let Some(peer_cert) = dtls.peer_certificate() else {
        debug!(event = "dtls_cert_missing", %peer);
        count!(metrics::DTLS_CERT_LOOKUP_FAILURES, "reason" => "missing");
        rx.close();
        shutdown_unconnected(&mut dtls, &socket, peer).await;
        return Ok(());
    };

    let Some(client) = (tokio::select! {
        biased;
        () = wait_for_shutdown(&mut shutdown) => {
            rx.close();
            shutdown_unconnected(&mut dtls, &socket, peer).await;
            return Ok(());
        }
        client = store.lookup_dtls_by_cert(peer, &peer_cert) => client,
    }) else {
        debug!(
            event = "dtls_cert_lookup_reject",
            %peer,
            subject = %peer_cert.subject_display(),
        );
        count!(
            metrics::DTLS_CERT_LOOKUP_FAILURES,
            "reason" => "unknown_cert",
        );
        rx.close();
        shutdown_unconnected(&mut dtls, &socket, peer).await;
        return Ok(());
    };

    debug!(event = "dtls_connected", %peer, client = ?client.id());
    count!(metrics::DTLS_SESSIONS);

    let (guard, close_rx) = registry.register(client.id());
    let session = Arc::new(Session {
        peer,
        local,
        client,
        handler,
        cache,
        role,
        status_policy,
    });
    let mut requests = JoinSet::new();
    let loop_result = run_record_loop(
        &mut dtls,
        &socket,
        &mut rx,
        session,
        &mut requests,
        config.max_in_flight_per_session,
        config.idle_timeout,
        close_rx,
        shutdown,
    )
    .await;

    // Close `rx` immediately so a reconnecting client reusing the same
    // source port sees `Closed` on the listener loop without waiting for
    // `JoinSet` cleanup.
    rx.close();
    drop(guard);
    requests.shutdown().await;
    shutdown_unconnected(&mut dtls, &socket, peer).await;
    loop_result
}

#[allow(clippy::used_underscore_binding)]
async fn run_handshake(
    dtls: &mut DtlsConnection,
    socket: &UdpSocket,
    peer: SocketAddr,
    rx: &mut mpsc::Receiver<Vec<u8>>,
    handshake_timeout: Duration,
    shutdown: &mut watch::Receiver<bool>,
) -> bool {
    let deadline = Instant::now() + handshake_timeout;
    loop {
        let state = match dtls.process() {
            Ok(state) => state,
            Err(_e) => {
                let _ = flush_unconnected(dtls, socket, peer).await;
                debug!(event = "dtls_handshake_failed", %peer, error = ?_e);
                count!(metrics::DTLS_HANDSHAKE_FAILURES);
                return false;
            }
        };
        if let Err(_e) = flush_unconnected(dtls, socket, peer).await {
            debug!(event = "dtls_handshake_failed", %peer, error = ?_e);
            count!(metrics::DTLS_HANDSHAKE_FAILURES);
            return false;
        }
        if state == HandshakeState::Established {
            return true;
        }

        let retry_after = dtls.timeout();
        tokio::select! {
            biased;
            () = wait_for_shutdown(shutdown) => return false,
            () = tokio::time::sleep_until(deadline) => {
                debug!(event = "dtls_handshake_timeout", %peer);
                count!(metrics::DTLS_HANDSHAKE_FAILURES);
                return false;
            }
            maybe_dgram = rx.recv() => {
                let Some(dgram) = maybe_dgram else { return false; };
                if let Err(_e) = dtls.feed_datagram(&dgram) {
                    debug!(event = "dtls_handshake_failed", %peer, error = ?_e);
                    count!(metrics::DTLS_HANDSHAKE_FAILURES);
                    return false;
                }
            }
            () = sleep_optional(retry_after) => {
                match dtls.handle_timeout() {
                    Ok(true) => {
                        if let Err(_e) = flush_unconnected(dtls, socket, peer).await {
                            debug!(event = "dtls_handshake_failed", %peer, error = ?_e);
                            count!(metrics::DTLS_HANDSHAKE_FAILURES);
                            return false;
                        }
                    }
                    Ok(false) => {}
                    Err(_e) => {
                        debug!(event = "dtls_handshake_failed", %peer, error = ?_e);
                        count!(metrics::DTLS_HANDSHAKE_FAILURES);
                        return false;
                    }
                }
            }
        }
    }
}

struct Session<H> {
    peer: SocketAddr,
    local: SocketAddr,
    client: Arc<Client>,
    handler: Arc<H>,
    cache: Arc<DedupCache>,
    role: ListenerRole,
    status_policy: Arc<StatusServerPolicy>,
}

#[allow(clippy::too_many_arguments, clippy::used_underscore_binding)]
async fn run_record_loop<H: Handler>(
    dtls: &mut DtlsConnection,
    socket: &UdpSocket,
    rx: &mut mpsc::Receiver<Vec<u8>>,
    session: Arc<Session<H>>,
    requests: &mut JoinSet<Dispatched>,
    max_in_flight: usize,
    idle_timeout: Duration,
    mut close_rx: oneshot::Receiver<()>,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    let peer = session.peer;
    let client = &session.client;
    let mut plain_buf = vec![0u8; MAX_DTLS_PLAIN_LEN];
    let mut idle_deadline = Instant::now() + idle_timeout;
    let mut draining = false;

    while !draining || !requests.is_empty() {
        tokio::select! {
            biased;
            _ = &mut close_rx => {
                debug!(event = "dtls_revoked", %peer, client = ?client.id());
                count!(metrics::DTLS_REVOCATIONS_APPLIED);
                return Ok(());
            }
            () = wait_for_shutdown(&mut shutdown), if !draining => {
                debug!(event = "dtls_shutdown", %peer, client = ?client.id());
                rx.close();
                draining = true;
            }
            () = tokio::time::sleep_until(idle_deadline), if !draining => {
                debug!(event = "dtls_idle_timeout", %peer, client = ?client.id());
                return Ok(());
            }
            Some(joined) = requests.join_next(), if !requests.is_empty() => {
                write_outcome(dtls, socket, peer, client, joined.map_err(io::Error::other)?).await?;
            }
            maybe_dgram = rx.recv(), if !draining => {
                let Some(dgram) = maybe_dgram else { return Ok(()); };
                dtls.feed_datagram(&dgram).map_err(tls_to_io)?;
                loop {
                    match dtls.read(&mut plain_buf) {
                        Ok(len) if len > 0 => {
                            flush_unconnected(dtls, socket, peer).await?;
                            // RFC 7360 section 5.1.1: refresh Last Traffic
                            // only on valid decrypted DTLS records.
                            idle_deadline = Instant::now() + idle_timeout;
                            let Some((header, attrs)) =
                                validate_packet(&plain_buf[..len], peer, client, session.role)?
                            else {
                                continue;
                            };
                            if requests.len() >= max_in_flight {
                                debug!(
                                    event = "dtls_drop",
                                    reason = "overloaded",
                                    %peer,
                                    client = ?client.id(),
                                    id = header.identifier,
                                );
                                count!(metrics::PACKETS_DROPPED, "reason" => "overloaded");
                                continue;
                            }
                            let attrs = attrs.to_vec();
                            let session = Arc::clone(&session);
                            requests.spawn(async move {
                                pipeline::dispatch_validated(
                                    header,
                                    &attrs,
                                    session.peer,
                                    session.local,
                                    &session.client,
                                    session.handler.as_ref(),
                                    &session.cache,
                                    Some(pipeline::StatusServerContext {
                                        role: session.role,
                                        transport: StatusTransport::Dtls,
                                        policy: &session.status_policy,
                                    }),
                                )
                                .await
                            });
                        }
                        Ok(_) => {
                            flush_unconnected(dtls, socket, peer).await?;
                            if dtls.received_close_notify() {
                                debug!(event = "dtls_closed", %peer);
                                return Ok(());
                            }
                            break;
                        }
                        Err(_e) => {
                            let _ = flush_unconnected(dtls, socket, peer).await;
                            debug!(event = "dtls_read_error", %peer, error = ?_e);
                            return Ok(());
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

#[allow(clippy::used_underscore_binding)]
#[cfg_attr(not(feature = "tracing"), allow(unused_variables))]
fn validate_packet<'a>(
    datagram: &'a [u8],
    peer: SocketAddr,
    client: &Client,
    role: ListenerRole,
) -> io::Result<Option<(Header, &'a [u8])>> {
    // RFC 7360 section 5.1.1 / section 10.7: malformed RADIUS headers or
    // failed authenticator checks inside a DTLS session tear the session
    // down rather than leaving a misconfigured session open.
    let (header, attrs) = match pipeline::validate(datagram, client) {
        Validated::Ok { header, attrs } => {
            if !role.accepts(header.code) {
                debug!(
                    event = "dtls_drop",
                    reason = "code_not_allowed_on_role",
                    %peer,
                    client = ?client.id(),
                    code = header.code.0,
                    id = header.identifier,
                    role = ?role,
                );
                count!(
                    metrics::PACKETS_DROPPED,
                    "reason" => "code_not_allowed_on_role"
                );
                return Ok(None);
            }
            (header, attrs)
        }
        Validated::MalformedHeader(_e) => {
            debug!(
                event = "dtls_drop",
                reason = "malformed_header",
                %peer,
                client = ?client.id(),
                error = %_e,
            );
            count!(metrics::PACKETS_DROPPED, "reason" => "malformed_header");
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed header",
            ));
        }
        Validated::BadRequestAuthenticator {
            code: _code,
            identifier: _identifier,
        } => {
            debug!(
                event = "dtls_drop",
                reason = "bad_request_authenticator",
                %peer,
                client = ?client.id(),
                code = _code.0,
                id = _identifier,
            );
            count!(metrics::PACKETS_DROPPED, "reason" => "bad_request_authenticator");
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "bad request authenticator",
            ));
        }
        Validated::MissingMessageAuthenticator {
            code: _code,
            identifier: _identifier,
        } => {
            debug!(
                event = "dtls_drop",
                reason = "missing_message_authenticator",
                %peer,
                client = ?client.id(),
                code = _code.0,
                id = _identifier,
            );
            count!(
                metrics::PACKETS_DROPPED,
                "reason" => "missing_message_authenticator"
            );
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing message authenticator",
            ));
        }
        Validated::BadMessageAuthenticator {
            code: _code,
            identifier: _identifier,
        } => {
            debug!(
                event = "dtls_drop",
                reason = "bad_message_authenticator",
                %peer,
                client = ?client.id(),
                code = _code.0,
                id = _identifier,
            );
            count!(metrics::PACKETS_DROPPED, "reason" => "bad_message_authenticator");
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "bad message authenticator",
            ));
        }
    };

    debug!(
        event = "dtls_request",
        %peer,
        client = ?client.id(),
        code = header.code.0,
        id = header.identifier,
        len = datagram.len(),
    );
    count!(metrics::REQUESTS_DISPATCHED, "code" => header.code.0.to_string());
    Ok(Some((header, attrs)))
}

#[allow(clippy::used_underscore_binding)]
#[cfg_attr(not(feature = "tracing"), allow(unused_variables))]
async fn write_outcome(
    dtls: &mut DtlsConnection,
    socket: &UdpSocket,
    peer: SocketAddr,
    client: &Client,
    outcome: Dispatched,
) -> io::Result<()> {
    match outcome {
        Dispatched::DedupCapacity => {
            debug!(
                event = "dtls_drop",
                reason = "dedup_capacity",
                %peer,
                client = ?client.id(),
            );
            count!(metrics::PACKETS_DROPPED, "reason" => "dedup_capacity");
            Ok(())
        }
        Dispatched::Replay {
            bytes,
            code: _code,
            identifier: _identifier,
        } => {
            // RFC 7360 section 5: re-encrypt cached RADIUS reply bytes
            // into a new DTLS record with a fresh sequence number.
            debug!(
                event = "dtls_dedup_hit",
                %peer,
                client = ?client.id(),
                id = _identifier,
                reply_len = bytes.len(),
            );
            count!(metrics::DEDUP_HITS);
            write_dtls_record(dtls, socket, peer, &bytes).await
        }
        Dispatched::Reply {
            sealed,
            code: _code,
            identifier: _identifier,
        } => {
            let bytes = sealed.as_bytes();
            let _reply_code = bytes.first().copied().unwrap_or(0);
            match write_dtls_record(dtls, socket, peer, bytes).await {
                Ok(()) => {
                    debug!(
                        event = "dtls_reply_sent",
                        code = _code.0,
                        reply_code = _reply_code,
                        id = _identifier,
                        len = bytes.len(),
                    );
                    count!(metrics::REPLIES_SENT, "code" => _reply_code.to_string());
                    Ok(())
                }
                Err(e) => {
                    debug!(
                        event = "dtls_reply_send_error",
                        code = _code.0,
                        id = _identifier,
                        error = %e,
                    );
                    count!(metrics::SEND_ERRORS);
                    Err(e)
                }
            }
        }
        Dispatched::HandlerDrop {
            code: _code,
            identifier: _identifier,
        } => {
            debug!(event = "handler_drop", code = _code.0, id = _identifier);
            count!(metrics::PACKETS_DROPPED, "reason" => "handler_drop");
            Ok(())
        }
        Dispatched::StatusServerReply {
            sealed,
            identifier: _identifier,
            role: _role,
        } => {
            let bytes = sealed.as_bytes();
            match write_dtls_record(dtls, socket, peer, bytes).await {
                Ok(()) => {
                    debug!(
                        event = "dtls_status_server_reply",
                        %peer,
                        client = ?client.id(),
                        id = _identifier,
                        len = bytes.len(),
                    );
                    count!(
                        metrics::STATUS_SERVER_REPLIES,
                        "transport" => "dtls",
                        "role" => match _role {
                            ListenerRole::Auth => "auth",
                            ListenerRole::Acct => "acct",
                            ListenerRole::Any => "any",
                        },
                    );
                    Ok(())
                }
                Err(e) => {
                    debug!(
                        event = "dtls_status_server_reply_send_error",
                        %peer,
                        id = _identifier,
                        error = %e,
                    );
                    count!(metrics::SEND_ERRORS);
                    Err(e)
                }
            }
        }
        Dispatched::StatusServerDisabledPerClient {
            identifier: _identifier,
        } => {
            debug!(
                event = "dtls_drop",
                reason = "status_server_disabled_per_client",
                %peer,
                client = ?client.id(),
                id = _identifier,
            );
            count!(
                metrics::PACKETS_DROPPED,
                "reason" => "status_server_disabled_per_client",
            );
            Ok(())
        }
        Dispatched::StatusServerDisabled {
            identifier: _identifier,
        } => {
            debug!(
                event = "dtls_drop",
                reason = "status_server_disabled",
                %peer,
                client = ?client.id(),
                id = _identifier,
            );
            count!(
                metrics::PACKETS_DROPPED,
                "reason" => "status_server_disabled",
            );
            Ok(())
        }
        Dispatched::ProxyStateError {
            code: _code,
            identifier: _identifier,
        } => {
            debug!(
                event = "dtls_drop",
                reason = "proxy_state_error",
                %peer,
                client = ?client.id(),
                code = _code.0,
                id = _identifier,
            );
            count!(metrics::PACKETS_DROPPED, "reason" => "proxy_state_error");
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::header::Code;
    use crate::codec::{authenticator, message_authenticator, PacketBuffer};
    use crate::crypto::tls::test_client::build_pki;
    use crate::server::client::Client;
    use crate::server::handler::{HandlerResult, Request};
    use crate::server::status::{StatusAction, StatusContext, StatusResponder};
    use crate::server::store::{IpCidr, StaticClients};
    use crate::transport::dtls::{AsyncDtls, DTLS_SECRET};
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::time::timeout;

    #[tokio::test]
    async fn failed_session_releases_its_slot_without_removing_a_reconnect() {
        let failed = SocketAddr::from((Ipv4Addr::LOCALHOST, 1000));
        let reconnected = SocketAddr::from((Ipv4Addr::LOCALHOST, 1001));
        let (stale, receiver) = mpsc::channel(1);
        let (live, _live_receiver) = mpsc::channel(1);
        let mut sessions = HashMap::from([(failed, stale), (reconnected, live)]);
        let task = tokio::spawn(async move {
            let _receiver = receiver;
            std::future::pending::<SocketAddr>().await
        });
        task.abort();
        reap_session(&mut sessions, &task.await);
        reap_session(&mut sessions, &Ok(reconnected));
        assert_eq!(sessions.len(), 1);
        assert!(sessions.contains_key(&reconnected));
    }

    struct CountingAccept {
        calls: AtomicUsize,
    }

    impl Handler for CountingAccept {
        fn handle(
            &self,
            request: Request<'_>,
        ) -> impl std::future::Future<Output = HandlerResult> + Send {
            self.calls.fetch_add(1, Ordering::SeqCst);
            std::future::ready(HandlerResult::Reply(request.reply(Code::ACCESS_ACCEPT)))
        }
    }

    fn build_access_request(identifier: u8, secret: &[u8]) -> ([u8; 16], Vec<u8>) {
        let req_auth = authenticator::random_request_authenticator();
        let mut pkt = vec![Code::ACCESS_REQUEST.0, identifier, 0, 0];
        pkt.extend_from_slice(&req_auth);
        pkt.extend_from_slice(&[1, 7, b'a', b'l', b'i', b'c', b'e']);
        let len = u16::try_from(pkt.len()).unwrap();
        pkt[2..4].copy_from_slice(&len.to_be_bytes());
        let mut buf = PacketBuffer::from_bytes(&pkt).unwrap();
        let value_off = message_authenticator::append_zeroed_slot(&mut buf).unwrap();
        buf.patch_length();
        let tag = message_authenticator::compute(buf.as_bytes(), &req_auth, secret);
        message_authenticator::patch(&mut buf, value_off, &tag);
        (req_auth, buf.as_bytes().to_vec())
    }

    fn build_status_server(identifier: u8, secret: &[u8]) -> ([u8; 16], Vec<u8>) {
        let req_auth = authenticator::random_request_authenticator();
        let mut pkt = vec![Code::STATUS_SERVER.0, identifier, 0, 0];
        pkt.extend_from_slice(&req_auth);
        let len = u16::try_from(pkt.len()).unwrap();
        pkt[2..4].copy_from_slice(&len.to_be_bytes());
        let mut buf = PacketBuffer::from_bytes(&pkt).unwrap();
        let value_off = message_authenticator::append_zeroed_slot(&mut buf).unwrap();
        buf.patch_length();
        let tag = message_authenticator::compute(buf.as_bytes(), &req_auth, secret);
        message_authenticator::patch(&mut buf, value_off, &tag);
        (req_auth, buf.as_bytes().to_vec())
    }

    async fn connect_peer(server_addr: SocketAddr, client_ctx: &DtlsContext) -> AsyncDtls {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sock.connect(server_addr).await.unwrap();
        let mut conn = AsyncDtls::new(
            sock,
            DtlsConnection::connect(client_ctx, "radsec.test").unwrap(),
        );
        conn.handshake_with_timeout(Duration::from_secs(2))
            .await
            .unwrap();
        conn
    }

    #[tokio::test(flavor = "current_thread")]
    async fn dedup_replay_reencrypts_fresh_dtls_sequence_number() {
        let pki = build_pki();
        let server_ctx =
            DtlsContext::server(&pki.server_chain_pem, &pki.server_key_pem, &pki.ca_pem).unwrap();
        let client_ctx =
            DtlsContext::client(&pki.client_chain_pem, &pki.client_key_pem, &pki.ca_pem).unwrap();

        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = socket.local_addr().unwrap();
        let store = Arc::new(
            StaticClients::builder()
                .add(
                    IpCidr::host(Ipv4Addr::LOCALHOST.into()),
                    Arc::new(Client::new(DTLS_SECRET)),
                )
                .build(),
        );
        let handler = Arc::new(CountingAccept {
            calls: AtomicUsize::new(0),
        });
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn(serve_dtls(
            socket,
            server_ctx,
            store,
            Arc::clone(&handler),
            Arc::new(DedupCache::new(Duration::from_secs(30))),
            Arc::new(ConnectionRegistry::new(
                crate::obs::metrics::DTLS_ACTIVE_SESSIONS,
            )),
            ListenerRole::Any,
            Arc::new(StatusServerPolicy::Enabled),
            DtlsServerConfig::default(),
            shutdown_rx,
        ));

        // Drive raw DtlsConnection over a socket so we can inspect wire
        // DTLS record sequence numbers (bytes 5..11) directly.
        let cli_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        cli_sock.connect(server_addr).await.unwrap();
        let mut dtls = DtlsConnection::connect(&client_ctx, "radsec.test").unwrap();
        let mut wire = vec![0u8; MAX_DTLS_DATAGRAM_LEN];
        loop {
            let state = dtls.process().unwrap();
            while let Some(pkt) = dtls.pop_datagram() {
                cli_sock.send(&pkt).await.unwrap();
            }
            if state == HandshakeState::Established {
                break;
            }
            let n = timeout(Duration::from_secs(2), cli_sock.recv(&mut wire))
                .await
                .unwrap()
                .unwrap();
            dtls.feed_datagram(&wire[..n]).unwrap();
        }

        let (req_auth, request) = build_access_request(9, DTLS_SECRET);
        dtls.write(&request).unwrap();
        cli_sock.send(&dtls.pop_datagram().unwrap()).await.unwrap();
        let n1 = timeout(Duration::from_secs(2), cli_sock.recv(&mut wire))
            .await
            .unwrap()
            .unwrap();
        let raw_ct_1 = wire[..n1].to_vec();
        dtls.feed_datagram(&raw_ct_1).unwrap();
        let mut plain1 = vec![0u8; MAX_DTLS_PLAIN_LEN];
        let p1_len = dtls.read(&mut plain1).unwrap();

        // Retransmit the identical RADIUS packet inside a new DTLS record.
        dtls.write(&request).unwrap();
        cli_sock.send(&dtls.pop_datagram().unwrap()).await.unwrap();
        let n2 = timeout(Duration::from_secs(2), cli_sock.recv(&mut wire))
            .await
            .unwrap()
            .unwrap();
        let raw_ct_2 = wire[..n2].to_vec();
        dtls.feed_datagram(&raw_ct_2).unwrap();
        let mut plain2 = vec![0u8; MAX_DTLS_PLAIN_LEN];
        let p2_len = dtls.read(&mut plain2).unwrap();

        assert_eq!(handler.calls.load(Ordering::SeqCst), 1);
        assert_eq!(&plain1[..p1_len], &plain2[..p2_len]);
        assert!(authenticator::verify_response(
            &plain1[..p1_len],
            &req_auth,
            DTLS_SECRET
        ));
        // RFC 7360 section 5: DTLS record sequence numbers (bytes 5..11)
        // must differ between initial reply and cached replay.
        assert_ne!(&raw_ct_1[5..11], &raw_ct_2[5..11]);

        let _ = shutdown_tx.send(true);
        server.await.unwrap().unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn ignores_spoofed_client_hello_on_active_4tuple_and_rejects_plain_radius() {
        let pki = build_pki();
        let server_ctx =
            DtlsContext::server(&pki.server_chain_pem, &pki.server_key_pem, &pki.ca_pem).unwrap();
        let client_ctx =
            DtlsContext::client(&pki.client_chain_pem, &pki.client_key_pem, &pki.ca_pem).unwrap();

        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = socket.local_addr().unwrap();
        let store = Arc::new(
            StaticClients::builder()
                .add(
                    IpCidr::host(Ipv4Addr::LOCALHOST.into()),
                    Arc::new(Client::new(DTLS_SECRET)),
                )
                .build(),
        );
        let handler = Arc::new(CountingAccept {
            calls: AtomicUsize::new(0),
        });
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn(serve_dtls(
            socket,
            server_ctx,
            store,
            Arc::clone(&handler),
            Arc::new(DedupCache::new(Duration::from_secs(30))),
            Arc::new(ConnectionRegistry::new(
                crate::obs::metrics::DTLS_ACTIVE_SESSIONS,
            )),
            ListenerRole::Any,
            Arc::new(StatusServerPolicy::Enabled),
            DtlsServerConfig::default(),
            shutdown_rx,
        ));

        // RFC 7360 section 3.2: plain RADIUS/UDP sent to DTLS port is ignored.
        let plain_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (_, plain_req) = build_access_request(1, DTLS_SECRET);
        plain_sock.send_to(&plain_req, server_addr).await.unwrap();
        let mut scratch = [0u8; 256];
        assert!(timeout(
            Duration::from_millis(60),
            plain_sock.recv_from(&mut scratch)
        )
        .await
        .is_err());
        assert_eq!(handler.calls.load(Ordering::SeqCst), 0);

        // Establish a real DTLS session, then inject a raw epoch-0 ClientHello
        // from the exact same 4-tuple. Active session must survive per
        // RFC 7360 section 5.1.1.
        let mut conn = connect_peer(server_addr, &client_ctx).await;
        let mut spoof = DtlsConnection::connect(&client_ctx, "radsec.test").unwrap();
        let _ = spoof.process().unwrap();
        let spoof_ch = spoof.pop_datagram().unwrap();
        conn.send_raw(&spoof_ch).await.unwrap();

        let (_, req) = build_access_request(2, DTLS_SECRET);
        conn.write_record(&req).await.unwrap();
        let reply = conn.read_record().await.unwrap().unwrap();
        assert_eq!(reply[0], Code::ACCESS_ACCEPT.0);

        let _ = shutdown_tx.send(true);
        server.await.unwrap().unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn validation_failure_tears_down_session_and_allows_immediate_reconnect() {
        let pki = build_pki();
        let server_ctx =
            DtlsContext::server(&pki.server_chain_pem, &pki.server_key_pem, &pki.ca_pem).unwrap();
        let client_ctx =
            DtlsContext::client(&pki.client_chain_pem, &pki.client_key_pem, &pki.ca_pem).unwrap();

        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = socket.local_addr().unwrap();
        let store = Arc::new(
            StaticClients::builder()
                .add(
                    IpCidr::host(Ipv4Addr::LOCALHOST.into()),
                    Arc::new(Client::new(DTLS_SECRET)),
                )
                .build(),
        );
        let handler = Arc::new(CountingAccept {
            calls: AtomicUsize::new(0),
        });
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn(serve_dtls(
            socket,
            server_ctx,
            store,
            handler,
            Arc::new(DedupCache::new(Duration::from_secs(30))),
            Arc::new(ConnectionRegistry::new(
                crate::obs::metrics::DTLS_ACTIVE_SESSIONS,
            )),
            ListenerRole::Auth,
            Arc::new(StatusServerPolicy::Enabled),
            DtlsServerConfig::default(),
            shutdown_rx,
        ));

        let mut conn = connect_peer(server_addr, &client_ctx).await;
        let reused_local = conn.local_addr().unwrap();
        // Send a packet signed with the wrong secret -> server tears down
        // the DTLS session with close_notify (RFC 7360 section 5.1.1).
        let (_, bad_req) = build_access_request(3, b"wrong-secret");
        conn.write_record(&bad_req).await.unwrap();
        assert!(timeout(Duration::from_secs(1), conn.read_record())
            .await
            .unwrap()
            .unwrap()
            .is_none());
        drop(conn);

        // Immediately reconnect from the exact same local port (same 4-tuple).
        let sock2 = UdpSocket::bind(reused_local).await.unwrap();
        sock2.connect(server_addr).await.unwrap();
        let mut conn2 = AsyncDtls::new(
            sock2,
            DtlsConnection::connect(&client_ctx, "radsec.test").unwrap(),
        );
        conn2
            .handshake_with_timeout(Duration::from_secs(2))
            .await
            .unwrap();
        let misrouted =
            PacketBuffer::new(Code::ACCOUNTING_REQUEST, 8).seal_as_zeroed_request(DTLS_SECRET);
        conn2.write_record(misrouted.as_bytes()).await.unwrap();
        let (_, ok_req) = build_access_request(4, DTLS_SECRET);
        conn2.write_record(&ok_req).await.unwrap();
        let reply = timeout(Duration::from_secs(1), conn2.read_record())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(&reply[..2], &[Code::ACCESS_ACCEPT.0, 4]);

        let _ = shutdown_tx.send(true);
        server.await.unwrap().unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn revocation_and_idle_timeout_close_sessions_and_status_reports_dtls() {
        struct StalledHandler(tokio::sync::Notify);
        impl Handler for StalledHandler {
            fn handle(
                &self,
                _request: Request<'_>,
            ) -> impl std::future::Future<Output = HandlerResult> + Send {
                self.0.notify_one();
                std::future::pending()
            }
        }

        struct AssertDtlsTransport;
        impl StatusResponder for AssertDtlsTransport {
            fn respond(&self, ctx: StatusContext<'_>, _reply: &mut crate::Reply) -> StatusAction {
                assert_eq!(ctx.transport, StatusTransport::Dtls);
                StatusAction::Send
            }
        }

        let pki = build_pki();
        let server_ctx =
            DtlsContext::server(&pki.server_chain_pem, &pki.server_key_pem, &pki.ca_pem).unwrap();
        let client_ctx =
            DtlsContext::client(&pki.client_chain_pem, &pki.client_key_pem, &pki.ca_pem).unwrap();

        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = socket.local_addr().unwrap();
        let client_rec = Arc::new(Client::new(DTLS_SECRET));
        let client_id = client_rec.id();
        let store = Arc::new(
            StaticClients::builder()
                .add(IpCidr::host(Ipv4Addr::LOCALHOST.into()), client_rec)
                .build(),
        );
        let handler = Arc::new(StalledHandler(tokio::sync::Notify::new()));
        let registry = Arc::new(ConnectionRegistry::new(
            crate::obs::metrics::DTLS_ACTIVE_SESSIONS,
        ));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn(serve_dtls(
            socket,
            server_ctx,
            store,
            Arc::clone(&handler),
            Arc::new(DedupCache::new(Duration::from_secs(30))),
            Arc::clone(&registry),
            ListenerRole::Auth,
            Arc::new(StatusServerPolicy::Custom(Arc::new(AssertDtlsTransport))),
            DtlsServerConfig {
                max_sessions: 1,
                idle_timeout: Duration::from_millis(80),
                ..DtlsServerConfig::default()
            },
            shutdown_rx,
        ));

        // 1. Status-Server surfaces `StatusTransport::Dtls`, then revocation closes session.
        let mut conn1 = connect_peer(server_addr, &client_ctx).await;
        let (_, probe) = build_status_server(5, DTLS_SECRET);
        conn1.write_record(&probe).await.unwrap();
        let sreply = conn1.read_record().await.unwrap().unwrap();
        assert_eq!(sreply[0], Code::ACCESS_ACCEPT.0);
        let (_, request) = build_access_request(6, DTLS_SECRET);
        conn1.write_record(&request).await.unwrap();
        timeout(Duration::from_secs(1), handler.0.notified())
            .await
            .unwrap();
        assert_eq!(registry.close_for(client_id), 1);
        assert!(timeout(Duration::from_secs(1), conn1.read_record())
            .await
            .unwrap()
            .unwrap()
            .is_none());

        // 2. Idle timeout closes an inactive session cleanly.
        let mut conn2 = connect_peer(server_addr, &client_ctx).await;
        assert!(timeout(Duration::from_secs(1), conn2.read_record())
            .await
            .unwrap()
            .unwrap()
            .is_none());

        let _ = shutdown_tx.send(true);
        server.await.unwrap().unwrap();
    }
}
