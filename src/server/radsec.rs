//! RadSec / RADIUS-over-TLS (RFC 6614) transport.
//!
//! # Pipeline
//!
//! ```text
//!   accept(TCP) -> admit_radsec(src):bool -> spawn -> TLS handshake
//!                       | false: drop                    | fail: drop
//!                       v                                v
//!                  no spawn, no TLS                  no further work
//!                                                        |
//!                                                        v
//!                                          lookup_radsec_by_cert(src, peer)
//!                                                | None: shutdown + drop
//!                                                v
//!                                            frame loop
//! ```
//!
//! Each accepted connection is gated on the accept loop's task
//! (no spawn for denied peers). Once admitted, a per-connection
//! task:
//!
//! 1. Runs a server-side mTLS handshake using the listener-wide
//!    [`TlsContext`]. libssl performs chain validation; a failure
//!    closes the connection.
//! 2. Maps the peer's leaf certificate to a registered [`Client`]
//!    via [`ClientStore::lookup_radsec_by_cert`]. The store may
//!    consult either the cert (Subject / SAN / SPKI) or the source
//!    address, or both - `radsecproxy`'s `verifyconfcert` policy.
//! 3. Loops reading whole RADIUS frames out of the TLS stream and
//!    dispatching them through the same authenticator-validation +
//!    dedup + handler pipeline as UDP. The reply is sealed and
//!    written back over the same TLS session.
//!
//! [`ClientStore::admit_radsec`] is awaited inline on the accept
//! loop so that a denied peer costs no more than the `accept()`
//! plus the store lookup - no spawn, no `TcpStream` handed off,
//! no per-task buffer. Implementations are expected to keep the
//! check cheap (CIDR match, in-memory rate limiter). `CachedStore`
//! caches UDP lookups only. Put database-backed authorization in
//! the post-handshake certificate lookup.
//!
//! [`ClientStore::admit_radsec`]:
//!     super::store::ClientStore::admit_radsec
//! [`ClientStore::lookup_radsec_by_cert`]:
//!     super::store::ClientStore::lookup_radsec_by_cert
//!
//! # Framing
//!
//! RFC 6614 section 2.6.4: "The RADIUS over TLS connection MUST carry
//! RADIUS messages serialized as defined in [RFC 2865]". There is
//! no extra framing - the standard 20-byte header's `length` field
//! carries the total wire length, so the reader peeks the first
//! 4 bytes, decodes the length, and consumes exactly that many.
//!
//! # Concurrency
//!
//! One task owns TLS and validates frames in wire order. Up to a
//! configured number of handlers run concurrently on each connection.
//! Responses are written in completion order. At capacity the driver
//! stops reading, leaving TCP to apply backpressure.

#![allow(clippy::doc_markdown, clippy::too_many_lines)]

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[cfg(test)]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch};
use tokio::task::JoinSet;

use crate::codec::header::Header;
#[cfg(feature = "metrics")]
use crate::obs::metrics;
#[cfg(test)]
use crate::tls::HandshakeState;
use crate::tls::{TlsConnection, TlsContext};
use crate::transport::tls::{tls_to_io, AsyncTls, FrameReader};

use super::client::{Client, ClientId};
use super::dedup::DedupCache;
use super::handler::Handler;
use super::pipeline::{self, Dispatched, Validated};
use super::role::ListenerRole;
use super::store::ClientStore;

pub(crate) const DEFAULT_MAX_IN_FLIGHT_RADSEC: usize = 8;

/// How often the connection driver requests a TLS 1.3 traffic-key
/// update on a long-running session (RFC 8446 section 4.6.3). Matches
/// `radsecproxy`'s `RSP_TLS_REKEY_INTERVAL`. No-op below TLS 1.3.
const TLS_KEY_UPDATE_INTERVAL: Duration = Duration::from_secs(3600);

/// TCP keepalive parameters applied to every accepted RadSec
/// socket. Mirrors `radsecproxy`'s `enable_keepalive` (`util.c`):
/// after [`KEEPALIVE_IDLE`] of silence the kernel emits probes,
/// repeating every [`KEEPALIVE_INTERVAL`] up to [`KEEPALIVE_RETRIES`]
/// times before declaring the connection dead. Without this the
/// server happily holds a half-open TCP socket forever when a NAS
/// or NAT box drops the path silently - `read_exact_or_eof`'s
/// idle timer only fires while *new* data is expected.
const KEEPALIVE_IDLE: Duration = Duration::from_secs(10);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
const KEEPALIVE_RETRIES: u32 = 3;

/// Apply [`KEEPALIVE_IDLE`] / [`KEEPALIVE_INTERVAL`] /
/// [`KEEPALIVE_RETRIES`] to `stream`. Errors are logged but not
/// propagated: keepalive is a hardening / liveness aid, not a
/// correctness requirement, and a kernel that refuses an option is
/// no reason to drop the connection.
fn apply_keepalive(stream: &TcpStream) {
    use socket2::{SockRef, TcpKeepalive};
    // `with_retries` is gated to platforms that expose `TCP_KEEPCNT`
    // (Linux, the BSDs, macOS, ...); skip it on the rare platform
    // that doesn't and let the kernel use its default probe count.
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "fuchsia",
    ))]
    let ka = TcpKeepalive::new()
        .with_time(KEEPALIVE_IDLE)
        .with_interval(KEEPALIVE_INTERVAL)
        .with_retries(KEEPALIVE_RETRIES);
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "fuchsia",
    )))]
    let ka = TcpKeepalive::new()
        .with_time(KEEPALIVE_IDLE)
        .with_interval(KEEPALIVE_INTERVAL);
    if let Err(_e) = SockRef::from(stream).set_tcp_keepalive(&ka) {
        #[allow(clippy::used_underscore_binding)]
        {
            debug!(event = "radsec_keepalive_failed", error = ?_e);
        }
    }
}

/// Tracks every active RadSec connection so the server can close
/// them (e.g. on client revocation) without waiting for the peer to
/// disconnect.
///
/// Linear-scan over an in-process `HashMap` is fine: NAS counts are
/// bounded by deployment fan-in, and the map is only mutated on
/// connection accept / drop / revocation. Lookups are not on the
/// hot path.
#[derive(Default)]
pub(crate) struct ConnectionRegistry {
    inner: Mutex<HashMap<u64, ConnEntry>>,
    next: AtomicU64,
}

impl std::fmt::Debug for ConnectionRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let active = self
            .inner
            .lock()
            .expect("ConnectionRegistry mutex poisoned")
            .len();
        f.debug_struct("ConnectionRegistry")
            .field("active", &active)
            .finish_non_exhaustive()
    }
}

struct ConnEntry {
    client_id: ClientId,
    closer: oneshot::Sender<()>,
}

/// RAII guard returned by [`ConnectionRegistry::register`]. Removes
/// the connection's entry on drop so a normally-exiting task does
/// not leak its slot in the registry.
struct ConnGuard {
    registry: Arc<ConnectionRegistry>,
    conn_id: u64,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let mut map = self
            .registry
            .inner
            .lock()
            .expect("ConnectionRegistry mutex poisoned");
        map.remove(&self.conn_id);
        #[cfg(feature = "metrics")]
        {
            #[allow(clippy::cast_precision_loss)]
            let len = map.len() as f64;
            gauge!(metrics::RADSEC_ACTIVE_CONNECTIONS, len);
        }
    }
}

impl ConnectionRegistry {
    /// Register a freshly-authorized connection. The returned
    /// receiver fires when [`Self::close_for`] targets this
    /// connection's client_id.
    fn register(self: &Arc<Self>, client_id: ClientId) -> (ConnGuard, oneshot::Receiver<()>) {
        let conn_id = self.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        {
            let mut map = self
                .inner
                .lock()
                .expect("ConnectionRegistry mutex poisoned");
            map.insert(
                conn_id,
                ConnEntry {
                    client_id,
                    closer: tx,
                },
            );
            #[cfg(feature = "metrics")]
            {
                #[allow(clippy::cast_precision_loss)]
                let len = map.len() as f64;
                gauge!(metrics::RADSEC_ACTIVE_CONNECTIONS, len);
            }
        }
        (
            ConnGuard {
                registry: Arc::clone(self),
                conn_id,
            },
            rx,
        )
    }

    /// Signal every active connection bound to `client_id` to drain
    /// and exit. Returns the number of connections matched.
    pub(crate) fn close_for(&self, client_id: ClientId) -> usize {
        let taken: Vec<ConnEntry> = {
            let mut guard = self
                .inner
                .lock()
                .expect("ConnectionRegistry mutex poisoned");
            let mut keep = HashMap::new();
            let mut taken = Vec::new();
            for (cid, entry) in guard.drain() {
                if entry.client_id == client_id {
                    taken.push(entry);
                } else {
                    keep.insert(cid, entry);
                }
            }
            *guard = keep;
            #[cfg(feature = "metrics")]
            {
                #[allow(clippy::cast_precision_loss)]
                let len = guard.len() as f64;
                gauge!(metrics::RADSEC_ACTIVE_CONNECTIONS, len);
            }
            taken
        };
        let n = taken.len();
        for entry in taken {
            // Receiver may have already been dropped if the task
            // exited concurrently; ignore the error.
            let _ = entry.closer.send(());
        }
        n
    }
}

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

/// Run the TCP accept loop on `listener` until `shutdown` flips to
/// `true`. Owned by [`Server::run`](super::Server::run).
#[allow(clippy::too_many_arguments, clippy::used_underscore_binding)]
pub(crate) async fn serve_radsec<S, H>(
    listener: TcpListener,
    tls_ctx: TlsContext,
    store: Arc<S>,
    handler: Arc<H>,
    cache: Arc<DedupCache>,
    registry: Arc<ConnectionRegistry>,
    role: ListenerRole,
    status_policy: Arc<super::status::StatusServerPolicy>,
    max_in_flight: usize,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()>
where
    S: ClientStore,
    H: Handler,
{
    let mut connections = JoinSet::new();
    let result = loop {
        tokio::select! {
            biased;
            () = wait_for_shutdown(&mut shutdown) => {
                break Ok(());
            }
            _ = connections.join_next(), if !connections.is_empty() => {}
            res = listener.accept() => {
                let (stream, peer) = match res {
                    Ok(accepted) => accepted,
                    Err(error) => break Err(error),
                };
                // Pre-handshake DoS gate. Run *before* we touch
                // the socket further or spawn a task: a denied
                // peer must cost no more than the accept() and
                // a `ClientStore` lookup. Pushing this past the
                // spawn would let a SYN-flood balloon Tokio's
                // task table even for an explicit-deny policy.
                //
                // The await briefly serializes the accept loop;
                // implementations are expected to keep `admit_radsec`
                // cheap (CIDR check, in-memory rate limiter).
                // Select on shutdown so a stalled
                // admission check never blocks graceful server teardown.
                let admitted = tokio::select! {
                    biased;
                    () = wait_for_shutdown(&mut shutdown) => {
                        drop(stream);
                        break Ok(());
                    }
                    admitted = store.admit_radsec(peer) => admitted,
                };
                if !admitted {
                    debug!(event = "radsec_admit_reject", %peer);
                    count!(metrics::RADSEC_ADMIT_REJECTS);
                    drop(stream);
                    continue;
                }
                // Disable Nagle to avoid delaying small RADIUS replies.
                let _ = stream.set_nodelay(true);
                // Enable TCP keepalive so half-open connections
                // (NAT timeout, NAS power-cycle, ...) get reaped
                // by the kernel instead of squatting forever.
                apply_keepalive(&stream);
                let store = Arc::clone(&store);
                let handler = Arc::clone(&handler);
                let cache = Arc::clone(&cache);
                let registry = Arc::clone(&registry);
                let tls_ctx = tls_ctx.clone();
                let status_policy = Arc::clone(&status_policy);
                let conn_shutdown = shutdown.clone();
                connections.spawn(async move {
                    if let Err(_e) = handle_connection(
                        stream, peer, tls_ctx, store, handler, cache, registry,
                        role, status_policy, max_in_flight, conn_shutdown,
                    ).await {
                        debug!(event = "radsec_connection_error", %peer, error = ?_e);
                    }
                });
            }
        }
    };
    if result.is_err() {
        // On a terminal accept error, `Server::run` has not flipped
        // `shutdown` yet, so abort active connection tasks rather
        // than blocking indefinitely before reporting the error.
        connections.abort_all();
    }
    while connections.join_next().await.is_some() {}
    result
}

/// Per-connection driver: handshake -> frame loop. Admission has
/// already been gated by [`serve_radsec`] before this task is
/// spawned.
#[allow(clippy::too_many_arguments, clippy::used_underscore_binding)]
async fn handle_connection<S, H>(
    stream: TcpStream,
    peer: SocketAddr,
    tls_ctx: TlsContext,
    store: Arc<S>,
    handler: Arc<H>,
    cache: Arc<DedupCache>,
    registry: Arc<ConnectionRegistry>,
    role: ListenerRole,
    status_policy: Arc<super::status::StatusServerPolicy>,
    max_in_flight: usize,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()>
where
    S: ClientStore,
    H: Handler,
{
    // Step 2: server-side mTLS handshake against the listener-wide
    // trust store from `TlsContext::server`.
    // Capture the local address before the TLS wrapper takes
    // ownership of the `TcpStream`. Falls back to the unspecified
    // address if the kernel can't tell us (shouldn't happen on a
    // freshly-accepted connection, but a fallback keeps the
    // pipeline infallible).
    let local = stream.local_addr().unwrap_or_else(|_| match peer {
        SocketAddr::V4(_) => SocketAddr::from(([0u8; 4], 0)),
        SocketAddr::V6(_) => SocketAddr::from(([0u16; 8], 0)),
    });
    let tls = TlsConnection::accept(&tls_ctx).map_err(tls_to_io)?;
    let mut conn = AsyncTls::new(stream, tls);
    let handshake = tokio::select! {
        biased;
        () = wait_for_shutdown(&mut shutdown) => return Ok(()),
        res = conn.handshake() => res,
    };
    if let Err(_e) = handshake {
        debug!(event = "radsec_handshake_failed", %peer, error = ?_e);
        count!(metrics::RADSEC_HANDSHAKE_FAILURES);
        return Ok(());
    }

    // Step 3: post-handshake authorization. Map the peer's leaf
    // cert (and source IP) to a registered client. An unknown
    // chain (one that libssl accepted but the consumer's store
    // doesn't recognize) tears the connection down before any
    // RADIUS frames are exchanged.
    let Some(peer_cert) = conn.peer_certificate() else {
        // mTLS is mandatory in TlsContext::server; absence here
        // would mean libssl let a no-cert client through, which
        // it shouldn't. Defensive close.
        debug!(event = "radsec_cert_missing", %peer);
        count!(metrics::RADSEC_CERT_LOOKUP_FAILURES, "reason" => "missing");
        let _ = conn.shutdown_clean().await;
        return Ok(());
    };
    let Some(client) = (tokio::select! {
        biased;
        () = wait_for_shutdown(&mut shutdown) => {
            let _ = conn.shutdown_clean().await;
            return Ok(());
        }
        client = store.lookup_radsec_by_cert(peer, &peer_cert) => client,
    }) else {
        debug!(
            event = "radsec_cert_lookup_reject",
            %peer,
            subject = %peer_cert.subject_display(),
        );
        count!(
            metrics::RADSEC_CERT_LOOKUP_FAILURES,
            "reason" => "unknown_cert",
        );
        let _ = conn.shutdown_clean().await;
        return Ok(());
    };

    debug!(event = "radsec_connected", %peer, client = ?client.id());
    count!(metrics::RADSEC_CONNECTIONS);

    // Register with the connection registry so a revocation can
    // tear the connection down. The guard removes the entry on
    // task exit.
    let (guard, close_rx) = registry.register(client.id());

    // Step 4: per-frame loop. Routed through a helper so every
    // exit path lands at the graceful-shutdown block below.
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
    let loop_result = run_frame_loop(
        &mut conn,
        session,
        &mut requests,
        max_in_flight,
        close_rx,
        shutdown,
    )
    .await;
    drop(guard);

    // Step 5: best-effort graceful close. Send `close_notify` and
    // flush any produced ciphertext so the peer logs a clean
    // shutdown rather than a truncation. We deliberately don't
    // wait for the peer's reciprocal close_notify - the upper
    // layer is already done and a misbehaving peer must not be
    // allowed to delay teardown.
    let _ = conn.shutdown_clean().await;
    drop(conn);
    while requests.join_next().await.is_some() {}
    loop_result
}

struct Session<H> {
    peer: SocketAddr,
    local: SocketAddr,
    client: Arc<Client>,
    handler: Arc<H>,
    cache: Arc<DedupCache>,
    role: ListenerRole,
    status_policy: Arc<super::status::StatusServerPolicy>,
}

/// Per-frame read/dispatch/write loop. Returns when the peer
/// closes, the connection is revoked, the server shuts down, the
/// idle timer fires, or a dispatch decision (bad authenticator,
/// malformed framing) demands a teardown.
#[allow(clippy::used_underscore_binding, clippy::too_many_arguments)]
async fn run_frame_loop<H: Handler>(
    conn: &mut AsyncTls,
    session: Arc<Session<H>>,
    requests: &mut JoinSet<Dispatched>,
    max_in_flight: usize,
    mut close_rx: oneshot::Receiver<()>,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    let peer = session.peer;
    let client = &session.client;
    let mut frames = FrameReader::new();
    let mut last_key_update = std::time::Instant::now();
    let mut draining = false;
    while !draining || !requests.is_empty() {
        // Long-running TLS 1.3 sessions get a periodic traffic-key
        // update (RFC 8446 section 4.6.3). No-op below TLS 1.3 and when
        // an update is already in flight, so the check is cheap
        // even for short-lived connections.
        if last_key_update.elapsed() >= TLS_KEY_UPDATE_INTERVAL {
            match conn.tls.request_key_update() {
                Ok(true) => {
                    debug!(
                        event = "radsec_key_update",
                        %peer,
                        client = ?client.id(),
                    );
                    count!(metrics::RADSEC_KEY_UPDATES);
                }
                Ok(false) => {}
                Err(_e) => {
                    debug!(
                        event = "radsec_key_update_failed",
                        %peer,
                        error = ?_e,
                    );
                }
            }
            last_key_update = std::time::Instant::now();
        }

        tokio::select! {
            biased;
            _ = &mut close_rx => {
                debug!(event = "radsec_revoked", %peer, client = ?client.id());
                count!(metrics::RADSEC_REVOCATIONS_APPLIED);
                return Ok(());
            }
            () = wait_for_shutdown(&mut shutdown), if !draining => {
                debug!(event = "radsec_shutdown", %peer, client = ?client.id());
                draining = true;
            }
            Some(result) = requests.join_next(), if !requests.is_empty() => {
                write_outcome(conn, peer, client, result.map_err(io::Error::other)?).await?;
            }
            res = frames.read(conn), if !draining && requests.len() < max_in_flight => {
                let frame = match res {
                    Ok(Some(frame)) => frame,
                    Ok(None) => {
                        debug!(event = "radsec_closed", %peer);
                        return Ok(());
                    }
                    Err(_e) => {
                        debug!(event = "radsec_read_error", %peer, error = ?_e);
                        return Ok(());
                    }
                };
                let (header, attrs) = validate_frame(frame, peer, client, session.role)?;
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
                            transport: super::status::StatusTransport::Radsec,
                            policy: &session.status_policy,
                        }),
                    ).await
                });
            }
        }
    }
    Ok(())
}

#[allow(clippy::used_underscore_binding)]
#[cfg_attr(not(feature = "tracing"), allow(unused_variables))]
fn validate_frame<'a>(
    datagram: &'a [u8],
    peer: SocketAddr,
    client: &Client,
    role: ListenerRole,
) -> io::Result<(Header, &'a [u8])> {
    // Steps 1-3: transport-agnostic header + authenticator
    // validation. Inside an authenticated TLS session, any
    // validation failure is a teardown condition rather than a
    // drop-and-continue: matches `radsecproxy`'s `tlsserverrd`
    // policy. (UDP, by contrast, legitimately drops the offending
    // datagram.)
    let (header, attrs) = match pipeline::validate(datagram, client) {
        Validated::Ok { header, attrs } => {
            // Per-listener role admission filter. Inside an
            // authenticated TLS session a mismatched code is a
            // protocol violation by an authenticated peer, so we
            // tear the connection down rather than silently drop
            // (matches the policy applied to every other validation
            // failure on RadSec).
            if !role.accepts(header.code) {
                debug!(
                    event = "radsec_drop",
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
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "code not allowed on listener role",
                ));
            }
            (header, attrs)
        }
        Validated::MalformedHeader(_e) => {
            debug!(
                event = "radsec_drop",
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
                event = "radsec_drop",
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
                event = "radsec_drop",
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
                event = "radsec_drop",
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
        event = "radsec_request",
        %peer,
        client = ?client.id(),
        code = header.code.0,
        id = header.identifier,
        len = datagram.len(),
    );
    count!(metrics::REQUESTS_DISPATCHED, "code" => header.code.0.to_string());
    Ok((header, attrs))
}

#[allow(clippy::used_underscore_binding)]
#[cfg_attr(not(feature = "tracing"), allow(unused_variables))]
async fn write_outcome(
    conn: &mut AsyncTls,
    peer: SocketAddr,
    client: &Client,
    outcome: Dispatched,
) -> io::Result<()> {
    match outcome {
        Dispatched::DedupCapacity => {
            debug!(
                event = "radsec_drop",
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
            debug!(
                event = "radsec_dedup_hit",
                %peer,
                client = ?client.id(),
                id = _identifier,
                reply_len = bytes.len(),
            );
            count!(metrics::DEDUP_HITS);
            conn.write_all(&bytes).await?;
            Ok(())
        }
        Dispatched::Reply {
            sealed,
            code: _code,
            identifier: _identifier,
        } => {
            let bytes = sealed.as_bytes();
            let _reply_code = bytes.first().copied().unwrap_or(0);
            match conn.write_all(bytes).await {
                Ok(()) => {
                    debug!(
                        event = "radsec_reply_sent",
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
                        event = "radsec_reply_send_error",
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
            debug!(event = "handler_drop", code = _code.0, id = _identifier,);
            count!(metrics::PACKETS_DROPPED, "reason" => "handler_drop");
            Ok(())
        }
        Dispatched::StatusServerReply {
            sealed,
            identifier: _identifier,
            role: _role,
        } => {
            let bytes = sealed.as_bytes();
            match conn.write_all(bytes).await {
                Ok(()) => {
                    debug!(
                        event = "radsec_status_server_reply",
                        %peer,
                        client = ?client.id(),
                        id = _identifier,
                        len = bytes.len(),
                    );
                    count!(
                        metrics::STATUS_SERVER_REPLIES,
                        "transport" => "radsec",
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
                        event = "radsec_status_server_reply_send_error",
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
                event = "radsec_drop",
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
                event = "radsec_drop",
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
                event = "radsec_drop",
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

// ============================================================================
// End-to-end integration tests
// ============================================================================
//
// Spins up a real `Server` with a `listen_radsec` bind, opens a TCP
// connection from a client, drives an mTLS handshake to completion
// using the in-tree test client (memory BIOs pumped over the wire),
// then exchanges an Access-Request / Access-Accept frame.
//
// These tests live inline (rather than in `tests/`) because the
// shared `crate::crypto::tls::test_client` is `pub(crate)` and only
// reachable from in-crate `cfg(test)` code.

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::header::Code;
    use crate::codec::message_authenticator;
    use crate::codec::PacketBuffer;
    use crate::crypto::tls::test_client::{build_pki, client_side};
    use crate::server::client::Client;
    use crate::server::handler::{HandlerResult, Request};
    use crate::server::store::{IpCidr, StaticClients};
    use crate::server::Server;
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::time::Duration as StdDuration;

    /// Trivial handler: any Access-Request -> Access-Accept.
    struct AcceptAll;
    impl Handler for AcceptAll {
        fn handle(
            &self,
            request: Request<'_>,
        ) -> impl std::future::Future<Output = HandlerResult> + Send {
            std::future::ready(HandlerResult::Reply(request.reply(Code::ACCESS_ACCEPT)))
        }
    }

    fn build_access_request(identifier: u8, secret: &[u8]) -> ([u8; 16], Vec<u8>) {
        let req_auth = crate::codec::authenticator::random_request_authenticator();
        let mut pkt = vec![Code::ACCESS_REQUEST.0, identifier, 0, 0];
        pkt.extend_from_slice(&req_auth);
        // User-Name = "alice"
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

    /// Drive handshake + send/recv on a TCP-attached client SSL.
    /// Pumps ciphertext between the test client's memory BIOs and
    /// the live tokio TCP stream until either:
    /// * the requested operation finishes, or
    /// * the budget runs out (test failure).
    struct ClientPump {
        stream: tokio::net::TcpStream,
        ssl: client_side::ClientSsl,
        buf: Vec<u8>,
    }

    impl ClientPump {
        fn new(stream: tokio::net::TcpStream, ssl: client_side::ClientSsl) -> Self {
            Self {
                stream,
                ssl,
                buf: vec![0u8; 16 * 1024],
            }
        }

        async fn flush_out(&mut self) -> io::Result<()> {
            loop {
                let n = self
                    .ssl
                    .take_output(&mut self.buf)
                    .map_err(super::tls_to_io)?;
                if n == 0 {
                    return Ok(());
                }
                self.stream.write_all(&self.buf[..n]).await?;
            }
        }

        async fn pump_in(&mut self) -> io::Result<()> {
            let n = self.stream.read(&mut self.buf).await?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "peer closed"));
            }
            self.ssl
                .feed_input(&self.buf[..n])
                .map_err(super::tls_to_io)?;
            Ok(())
        }

        async fn handshake(&mut self) -> io::Result<()> {
            for _ in 0..32 {
                let s = self.ssl.process().map_err(super::tls_to_io)?;
                self.flush_out().await?;
                if matches!(s, super::HandshakeState::Established) {
                    return Ok(());
                }
                self.pump_in().await?;
            }
            Err(io::Error::other("client handshake budget exceeded"))
        }

        async fn write_all(&mut self, mut bytes: &[u8]) -> io::Result<()> {
            while !bytes.is_empty() {
                let n = self.ssl.write(bytes).map_err(super::tls_to_io)?;
                if n == 0 {
                    self.flush_out().await?;
                    self.pump_in().await?;
                    continue;
                }
                bytes = &bytes[n..];
                self.flush_out().await?;
            }
            Ok(())
        }

        async fn read_exact(&mut self, out: &mut [u8]) -> io::Result<()> {
            let mut filled = 0;
            while filled < out.len() {
                let n = self
                    .ssl
                    .read(&mut out[filled..])
                    .map_err(super::tls_to_io)?;
                if n == 0 {
                    self.pump_in().await?;
                    continue;
                }
                filled += n;
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn bounded_pipelining_completes_out_of_order_and_drains() {
        use std::sync::atomic::AtomicUsize;
        use tokio::sync::Semaphore;
        use tokio::time::timeout;

        struct Gated {
            active: AtomicUsize,
            entered: Semaphore,
            first: Semaphore,
            rest: Semaphore,
        }
        impl Handler for Gated {
            async fn handle(&self, request: Request<'_>) -> HandlerResult {
                assert!(self.active.fetch_add(1, Ordering::SeqCst) < 3);
                self.entered.add_permits(1);
                let gate = if request.identifier() == 0 {
                    &self.first
                } else {
                    &self.rest
                };
                gate.acquire().await.unwrap().forget();
                self.active.fetch_sub(1, Ordering::SeqCst);
                HandlerResult::Reply(request.reply(Code::ACCESS_ACCEPT))
            }
        }

        async fn read_id(pump: &mut ClientPump) -> u8 {
            let mut header = [0; 4];
            pump.read_exact(&mut header).await.unwrap();
            assert_eq!(header[0], Code::ACCESS_ACCEPT.0);
            let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
            pump.read_exact(&mut vec![0; length - 4]).await.unwrap();
            header[1]
        }

        let handler = Arc::new(Gated {
            active: AtomicUsize::new(0),
            entered: Semaphore::new(0),
            first: Semaphore::new(0),
            rest: Semaphore::new(0),
        });
        let pki = build_pki();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let store = StaticClients::builder()
            .add(
                IpCidr::host(Ipv4Addr::LOCALHOST.into()),
                Arc::new(Client::new(b"radsec".as_slice())),
            )
            .build();
        let (shutdown, rx) = watch::channel(false);
        let server = tokio::spawn(serve_radsec(
            listener,
            TlsContext::server(&pki.server_chain_pem, &pki.server_key_pem, &pki.ca_pem).unwrap(),
            Arc::new(store),
            Arc::clone(&handler),
            Arc::new(DedupCache::new(Duration::from_secs(30))),
            Arc::new(ConnectionRegistry::default()),
            ListenerRole::Any,
            Arc::new(crate::server::StatusServerPolicy::Enabled),
            3,
            rx,
        ));
        let ssl = client_side::builder(&pki.ca_pem)
            .unwrap()
            .with_client_cert(&pki.client_chain_pem, &pki.client_key_pem)
            .unwrap()
            .build()
            .unwrap();
        let mut pump = ClientPump::new(TcpStream::connect(addr).await.unwrap(), ssl);
        timeout(Duration::from_secs(3), async {
            pump.handshake().await.unwrap();
            let frames: Vec<_> = (0..8)
                .flat_map(|id| build_access_request(id, b"radsec").1)
                .collect();
            pump.write_all(&frames).await.unwrap();
            handler.entered.acquire_many(3).await.unwrap().forget();
            handler.rest.add_permits(7);
            let mut replies = Vec::new();
            for _ in 1..8 {
                replies.push(read_id(&mut pump).await);
            }
            replies.sort_unstable();
            assert_eq!(replies, [1, 2, 3, 4, 5, 6, 7]);
            shutdown.send(true).unwrap();
            tokio::task::yield_now().await;
            handler.first.add_permits(1);
            assert_eq!(read_id(&mut pump).await, 0);
            server.await.unwrap().unwrap();
        })
        .await
        .expect("pipelined request or drain stalled");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn radsec_end_to_end_access_accept() {
        let pki = build_pki();
        let secret = b"shared-secret".to_vec();
        let client_record = Arc::new(Client::new(secret.as_slice()));

        // Reserve a free port by briefly binding, then dropping
        // before the server claims it. There is a tiny race window
        // here but it's accepted for an in-process test (the
        // alternative is wiring a oneshot for "bound address" out
        // of `Server::run`, which is a public-API expansion best
        // landed separately).
        let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);

        let server_ctx =
            TlsContext::server(&pki.server_chain_pem, &pki.server_key_pem, &pki.ca_pem).unwrap();
        let store = StaticClients::builder()
            .add(
                IpCidr::host(Ipv4Addr::LOCALHOST.into()),
                Arc::clone(&client_record),
            )
            .build();
        let server = Server::builder()
            .clients(store)
            .handler(AcceptAll)
            .listen_radsec(addr, server_ctx)
            .build()
            .unwrap();
        let shutdown = server.shutdown_handle();
        let server_task = tokio::spawn(server.run());

        // Give the listener a moment to bind.
        tokio::time::sleep(StdDuration::from_millis(50)).await;

        // Connect.
        let stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let _ = stream.set_nodelay(true);
        let ssl = client_side::builder(&pki.ca_pem)
            .unwrap()
            .with_client_cert(&pki.client_chain_pem, &pki.client_key_pem)
            .unwrap()
            .build()
            .unwrap();
        let mut pump = ClientPump::new(stream, ssl);
        pump.handshake().await.expect("client handshake");

        // Send Access-Request.
        let (_req_auth, frame) = build_access_request(7, &secret);
        pump.write_all(&frame).await.expect("write request");

        // Read reply: header first, then body.
        let mut hdr = [0u8; 4];
        pump.read_exact(&mut hdr).await.expect("read header");
        assert_eq!(hdr[0], Code::ACCESS_ACCEPT.0, "expected Access-Accept");
        assert_eq!(hdr[1], 7, "identifier echo");
        let len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
        assert!((20..=4096).contains(&len));
        let mut body = vec![0u8; len - 4];
        pump.read_exact(&mut body).await.expect("read body");

        shutdown.shutdown();
        let _ = tokio::time::timeout(StdDuration::from_secs(2), server_task).await;
    }

    // -----------------------------------------------------------
    // Cert-keyed mode: post-handshake authorization via a custom
    // ClientStore that maps the leaf cert's identifier to a Client.
    // -----------------------------------------------------------

    /// Cert-keyed `ClientStore` for tests: a flat list of
    /// `(hostname -> Client)` pairs. Returns `None` from
    /// `lookup_udp`, admits every `RadSec` peer, and runs a
    /// proper RFC 6125 hostname match (SAN dNSName preferred,
    /// CN fallback allowed) via [`PeerCertificate::matches_hostname`].
    struct CertKeyedStore {
        entries: Vec<(String, Arc<Client>)>,
    }

    impl crate::server::store::ClientStore for CertKeyedStore {
        #[allow(clippy::manual_async_fn)]
        fn lookup_udp(
            &self,
            _src: SocketAddr,
        ) -> impl std::future::Future<Output = Option<Arc<Client>>> + Send {
            async { None }
        }

        // The library's default `admit_radsec` denies every peer
        // (deliberately conservative deny forces consumers to think
        // about DoS exposure). The test deals with a loopback
        // mTLS handshake against an ephemeral CA, so admitting
        // every source is fine.
        fn admit_radsec(&self, _src: SocketAddr) -> impl std::future::Future<Output = bool> + Send {
            std::future::ready(true)
        }

        fn lookup_radsec_by_cert(
            &self,
            _src: SocketAddr,
            peer: &crate::tls::PeerCertificate,
        ) -> impl std::future::Future<Output = Option<Arc<Client>>> + Send {
            // RFC 6125 section 6.4.4: prefer SAN, fall back to CN only
            // when no SAN of the matching type exists. Our test
            // PKI's client leaves carry both CN=nas-1 and
            // SAN dNSName=nas-1, so SAN always wins; we still pass
            // `allow_common_name = true` to mirror radsecproxy's
            // `certcncheck` legacy posture.
            let hit = self
                .entries
                .iter()
                .find(|(needle, _)| peer.matches_hostname(needle, true))
                .map(|(_, c)| Arc::clone(c));
            async move { hit }
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn radsec_cert_keyed_happy_path() {
        let pki = build_pki();
        let secret = b"shared-secret".to_vec();
        let client_record = Arc::new(Client::new(secret.as_slice()));
        let store = CertKeyedStore {
            entries: vec![("nas-1".to_string(), Arc::clone(&client_record))],
        };

        let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);

        let server_ctx =
            TlsContext::server(&pki.server_chain_pem, &pki.server_key_pem, &pki.ca_pem).unwrap();
        let server = Server::builder()
            .clients(store)
            .handler(AcceptAll)
            .listen_radsec(addr, server_ctx)
            .build()
            .unwrap();
        let shutdown = server.shutdown_handle();
        let server_task = tokio::spawn(server.run());
        tokio::time::sleep(StdDuration::from_millis(50)).await;

        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let _ = stream.set_nodelay(true);
        let ssl = client_side::builder(&pki.ca_pem)
            .unwrap()
            .with_client_cert(&pki.client_chain_pem, &pki.client_key_pem)
            .unwrap()
            .build()
            .unwrap();
        let mut pump = ClientPump::new(stream, ssl);
        pump.handshake().await.expect("client handshake");

        let (_req_auth, frame) = build_access_request(13, &secret);
        pump.write_all(&frame).await.expect("write request");
        let mut hdr = [0u8; 4];
        pump.read_exact(&mut hdr).await.expect("read header");
        assert_eq!(hdr[0], Code::ACCESS_ACCEPT.0);
        assert_eq!(hdr[1], 13);
        let len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
        let mut body = vec![0u8; len - 4];
        pump.read_exact(&mut body).await.expect("read body");

        shutdown.shutdown();
        let _ = tokio::time::timeout(StdDuration::from_secs(2), server_task).await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn radsec_cert_keyed_rejects_unknown_cert() {
        // PKI-A's clients are valid (chain to the CA the server
        // trusts), but the store only knows the subject "nas-known".
        // A peer with subject "nas-1" presents a chain libssl will
        // happily validate, but `lookup_radsec_by_cert` returns
        // None - the connection must be torn down before any
        // RADIUS frame is processed.
        let pki = build_pki();
        let unrelated = Arc::new(Client::new(b"shared-secret".as_slice()));
        let store = CertKeyedStore {
            entries: vec![("nas-known".to_string(), Arc::clone(&unrelated))],
        };

        let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);

        let server_ctx =
            TlsContext::server(&pki.server_chain_pem, &pki.server_key_pem, &pki.ca_pem).unwrap();
        let server = Server::builder()
            .clients(store)
            .handler(AcceptAll)
            .listen_radsec(addr, server_ctx)
            .build()
            .unwrap();
        let shutdown = server.shutdown_handle();
        let server_task = tokio::spawn(server.run());
        tokio::time::sleep(StdDuration::from_millis(50)).await;

        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let _ = stream.set_nodelay(true);
        let ssl = client_side::builder(&pki.ca_pem)
            .unwrap()
            .with_client_cert(&pki.client_chain_pem, &pki.client_key_pem)
            .unwrap()
            .build()
            .unwrap();
        let mut pump = ClientPump::new(stream, ssl);
        // Handshake itself completes (libssl is happy with the
        // chain); the rejection happens at the application layer.
        let _ = pump.handshake().await;
        let (_req_auth, frame) = build_access_request(15, b"shared-secret");
        let _ = pump.write_all(&frame).await;
        let mut hdr = [0u8; 4];
        let read_res =
            tokio::time::timeout(StdDuration::from_secs(2), pump.read_exact(&mut hdr)).await;
        assert!(
            matches!(read_res, Ok(Err(_)) | Err(_)),
            "unknown-cert peer unexpectedly received a reply",
        );

        shutdown.shutdown();
        let _ = tokio::time::timeout(StdDuration::from_secs(2), server_task).await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn radsec_close_connections_for_revokes() {
        // Establish a cert-keyed connection, exchange one frame to
        // confirm it's healthy, then call `close_connections_for`
        // and verify the next read EOFs (the server tore the TLS
        // session down).
        let pki = build_pki();
        let secret = b"shared-secret".to_vec();
        let client_record = Arc::new(Client::new(secret.as_slice()));
        let target_id = client_record.id();
        let store = CertKeyedStore {
            entries: vec![("nas-1".to_string(), Arc::clone(&client_record))],
        };

        let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);

        let server_ctx =
            TlsContext::server(&pki.server_chain_pem, &pki.server_key_pem, &pki.ca_pem).unwrap();
        let server = Server::builder()
            .clients(store)
            .handler(AcceptAll)
            .listen_radsec(addr, server_ctx)
            .build()
            .unwrap();
        let shutdown = server.shutdown_handle();
        let revoker = server.radsec_revoker();
        let server_task = tokio::spawn(server.run());
        tokio::time::sleep(StdDuration::from_millis(50)).await;

        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let _ = stream.set_nodelay(true);
        let ssl = client_side::builder(&pki.ca_pem)
            .unwrap()
            .with_client_cert(&pki.client_chain_pem, &pki.client_key_pem)
            .unwrap()
            .build()
            .unwrap();
        let mut pump = ClientPump::new(stream, ssl);
        pump.handshake().await.expect("handshake");
        let (_req_auth, frame) = build_access_request(17, &secret);
        pump.write_all(&frame).await.expect("write");
        let mut hdr = [0u8; 4];
        pump.read_exact(&mut hdr).await.expect("read header");
        assert_eq!(hdr[0], Code::ACCESS_ACCEPT.0);
        let len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
        let mut body = vec![0u8; len - 4];
        pump.read_exact(&mut body).await.expect("read body");

        // Revoke. The connection's read loop should bail and the
        // server should drop the TLS session.
        let n = revoker.revoke(target_id);
        assert_eq!(n, 1, "expected exactly one matching connection");

        // Next read must fail (EOF or error).
        let mut hdr2 = [0u8; 4];
        let res = tokio::time::timeout(StdDuration::from_secs(2), pump.read_exact(&mut hdr2)).await;
        assert!(
            matches!(res, Ok(Err(_)) | Err(_)),
            "expected the revoked connection to close",
        );

        shutdown.shutdown();
        let _ = tokio::time::timeout(StdDuration::from_secs(2), server_task).await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn radsec_shutdown_drains_and_closes_active_connections() {
        let pki = build_pki();
        let secret = b"shared-secret".to_vec();
        let client_record = Arc::new(Client::new(secret.as_slice()));
        let store = StaticClients::builder()
            .add(
                IpCidr::host(Ipv4Addr::LOCALHOST.into()),
                Arc::clone(&client_record),
            )
            .build();

        let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);

        let server_ctx =
            TlsContext::server(&pki.server_chain_pem, &pki.server_key_pem, &pki.ca_pem).unwrap();
        let server = Server::builder()
            .clients(store)
            .handler(AcceptAll)
            .listen_radsec(addr, server_ctx)
            .build()
            .unwrap();
        let shutdown = server.shutdown_handle();
        let server_task = tokio::spawn(server.run());
        tokio::time::sleep(StdDuration::from_millis(50)).await;

        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let _ = stream.set_nodelay(true);
        let ssl = client_side::builder(&pki.ca_pem)
            .unwrap()
            .with_client_cert(&pki.client_chain_pem, &pki.client_key_pem)
            .unwrap()
            .build()
            .unwrap();
        let mut pump = ClientPump::new(stream, ssl);
        pump.handshake().await.expect("handshake");

        // Confirm the connection is live before shutdown.
        let (_req_auth, frame) = build_access_request(21, &secret);
        pump.write_all(&frame).await.expect("write");
        let mut hdr = [0u8; 4];
        pump.read_exact(&mut hdr).await.expect("read header");
        assert_eq!(hdr[0], Code::ACCESS_ACCEPT.0);
        let len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
        let mut body = vec![0u8; len - 4];
        pump.read_exact(&mut body).await.expect("read body");

        // Shut the server down and wait for `Server::run()` to return.
        shutdown.shutdown();
        tokio::time::timeout(StdDuration::from_secs(2), server_task)
            .await
            .expect("Server::run did not exit within timeout")
            .expect("server task panicked")
            .expect("Server::run returned error");

        // After `Server::run()` returns, the previously open RadSec
        // connection must be closed and cannot serve new requests.
        let (_req_auth2, frame2) = build_access_request(22, &secret);
        let _ = pump.write_all(&frame2).await;
        let mut hdr2 = [0u8; 4];
        let res = tokio::time::timeout(StdDuration::from_secs(2), pump.read_exact(&mut hdr2)).await;
        assert!(
            matches!(res, Ok(Err(_))),
            "expected EOF/error on RadSec connection after shutdown, got {res:?}",
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn radsec_shutdown_does_not_hang_on_pre_handshake_connection() {
        let pki = build_pki();
        let secret = b"shared-secret".to_vec();
        let client_record = Arc::new(Client::new(secret.as_slice()));
        let store = StaticClients::builder()
            .add(
                IpCidr::host(Ipv4Addr::LOCALHOST.into()),
                Arc::clone(&client_record),
            )
            .build();

        let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);

        let server_ctx =
            TlsContext::server(&pki.server_chain_pem, &pki.server_key_pem, &pki.ca_pem).unwrap();
        let server = Server::builder()
            .clients(store)
            .handler(AcceptAll)
            .listen_radsec(addr, server_ctx)
            .build()
            .unwrap();
        let shutdown = server.shutdown_handle();
        let server_task = tokio::spawn(server.run());
        tokio::time::sleep(StdDuration::from_millis(50)).await;

        // Open a raw TCP socket and send nothing (stalled pre-handshake).
        let _stalled = tokio::net::TcpStream::connect(addr).await.unwrap();
        tokio::time::sleep(StdDuration::from_millis(50)).await;

        shutdown.shutdown();
        tokio::time::timeout(StdDuration::from_secs(2), server_task)
            .await
            .expect("Server::run hung waiting for pre-handshake RadSec peer")
            .expect("server task panicked")
            .expect("Server::run returned error");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn radsec_shutdown_cancels_pending_admit_radsec() {
        use tokio::sync::Semaphore;

        struct BlockingAdmitStore {
            entered: Arc<Semaphore>,
        }

        impl crate::server::store::ClientStore for BlockingAdmitStore {
            fn lookup_udp(
                &self,
                _src: SocketAddr,
            ) -> impl std::future::Future<Output = Option<Arc<Client>>> + Send {
                std::future::ready(None)
            }

            fn admit_radsec(
                &self,
                _src: SocketAddr,
            ) -> impl std::future::Future<Output = bool> + Send {
                let entered = Arc::clone(&self.entered);
                async move {
                    entered.add_permits(1);
                    std::future::pending::<bool>().await
                }
            }
        }

        let pki = build_pki();
        let entered = Arc::new(Semaphore::new(0));
        let store = BlockingAdmitStore {
            entered: Arc::clone(&entered),
        };

        let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);

        let server_ctx =
            TlsContext::server(&pki.server_chain_pem, &pki.server_key_pem, &pki.ca_pem).unwrap();
        let server = Server::builder()
            .clients(store)
            .handler(AcceptAll)
            .listen_radsec(addr, server_ctx)
            .build()
            .unwrap();
        let shutdown = server.shutdown_handle();
        let server_task = tokio::spawn(server.run());
        tokio::time::sleep(StdDuration::from_millis(50)).await;

        let _stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        tokio::time::timeout(StdDuration::from_secs(1), entered.acquire())
            .await
            .expect("admit_radsec was not entered")
            .unwrap()
            .forget();

        shutdown.shutdown();
        tokio::time::timeout(StdDuration::from_secs(2), server_task)
            .await
            .expect("Server::run hung waiting for pending admit_radsec")
            .expect("server task panicked")
            .expect("Server::run returned error");
    }
}
