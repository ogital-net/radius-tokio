//! [`Server`] driver: owns the UDP, `RadSec`, and `RADIUS/DTLS`
//! listener tasks and the shutdown channel.
//!
//! Built via [`Server::builder`]: register a [`ClientStore`] and a
//! [`Handler`], list the addresses to bind, then call [`Server::run`]
//! to drive the accept loops to completion. A separate
//! [`ShutdownHandle`] (cloneable, `Send + Sync`) lets external code
//! signal a graceful drain.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tokio::task::JoinSet;

#[cfg(feature = "radsec")]
use tokio::net::TcpListener;

use super::dedup::{DedupCache, DEFAULT_DEDUP_BYTES, MAX_REPLY_COST};
#[cfg(feature = "dtls")]
use super::dtls::{serve_dtls, DtlsServerConfig};
use super::handler::Handler;
#[cfg(feature = "radsec")]
use super::radsec::{serve_radsec, DEFAULT_MAX_IN_FLIGHT_RADSEC};
#[cfg(any(feature = "radsec", feature = "dtls"))]
use super::registry::ConnectionRegistry;
use super::role::ListenerRole;
use super::status::StatusServerPolicy;
use super::store::ClientStore;
use super::udp::{
    serve_udp, DEFAULT_DEDUP_TTL, DEFAULT_MAX_IN_FLIGHT, DEFAULT_MAX_PENDING_LOOKUPS,
};
use crate::transport::udp::bind_udp_socket;

#[cfg(feature = "dtls")]
use crate::tls::DtlsContext;
#[cfg(feature = "radsec")]
use crate::tls::TlsContext;

/// Cloneable handle to request a graceful shutdown of a running
/// [`Server`].
///
/// Dropping every clone does *not* trigger shutdown - the server is
/// owned by whoever called [`Server::run`]; callers who want
/// drop-to-shutdown semantics can wrap it in their own RAII type.
#[derive(Debug, Clone)]
pub struct ShutdownHandle {
    tx: watch::Sender<bool>,
}

impl ShutdownHandle {
    /// Signals every listener task to drain and exit. Idempotent.
    pub fn shutdown(&self) {
        // Ignored error means there are no receivers left, which
        // implies the server has already returned.
        let _ = self.tx.send(true);
    }
}

/// Cloneable handle for tearing down `RadSec` connections bound to
/// a specific client. Created via [`Server::radsec_revoker`].
#[cfg(feature = "radsec")]
#[derive(Clone)]
pub struct RadSecRevoker {
    connections: Arc<ConnectionRegistry>,
}

#[cfg(feature = "radsec")]
impl std::fmt::Debug for RadSecRevoker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RadSecRevoker").finish_non_exhaustive()
    }
}

#[cfg(feature = "radsec")]
impl RadSecRevoker {
    /// Tears down every active `RadSec` connection bound to `client_id` and
    /// returns the number of connections signaled.
    #[must_use]
    pub fn revoke(&self, client_id: super::client::ClientId) -> usize {
        self.connections.close_for(client_id)
    }
}

/// Cloneable handle for tearing down `RADIUS/DTLS` sessions bound to a
/// specific client. Created via [`Server::dtls_revoker`].
#[cfg(feature = "dtls")]
#[derive(Clone)]
pub struct DtlsRevoker {
    sessions: Arc<ConnectionRegistry>,
}

#[cfg(feature = "dtls")]
impl std::fmt::Debug for DtlsRevoker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DtlsRevoker").finish_non_exhaustive()
    }
}

#[cfg(feature = "dtls")]
impl DtlsRevoker {
    /// Tears down every active `RADIUS/DTLS` session bound to `client_id`
    /// and returns the number of sessions signaled.
    #[must_use]
    pub fn revoke(&self, client_id: super::client::ClientId) -> usize {
        self.sessions.close_for(client_id)
    }
}

/// Active RADIUS server. Construct via [`Server::builder`].
#[derive(Debug)]
pub struct Server<S, H> {
    store: Arc<S>,
    handler: Arc<H>,
    udp_binds: Vec<(SocketAddr, ListenerRole)>,
    #[cfg(feature = "radsec")]
    radsec_binds: Vec<(SocketAddr, TlsContext, ListenerRole)>,
    #[cfg(feature = "dtls")]
    dtls_binds: Vec<(SocketAddr, DtlsContext, ListenerRole)>,
    #[cfg(feature = "radsec")]
    connections: Arc<ConnectionRegistry>,
    #[cfg(feature = "dtls")]
    dtls_sessions: Arc<ConnectionRegistry>,
    dedup_ttl: Duration,
    dedup_cache_bytes: usize,
    max_in_flight_udp: usize,
    max_pending_udp_lookups: usize,
    #[cfg(feature = "radsec")]
    max_in_flight_radsec_per_connection: usize,
    #[cfg(feature = "dtls")]
    dtls_config: DtlsServerConfig,
    status_policy: Arc<StatusServerPolicy>,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
}

impl<S: ClientStore, H: Handler> Server<S, H> {
    /// Creates a new [`ServerBuilder`].
    #[must_use]
    pub fn builder() -> ServerBuilder<S, H> {
        ServerBuilder::default()
    }

    /// Returns a cloneable [`ShutdownHandle`] for requesting graceful
    /// shutdown from outside the task driving [`run`](Self::run).
    #[must_use]
    pub fn shutdown_handle(&self) -> ShutdownHandle {
        ShutdownHandle {
            tx: self.shutdown_tx.clone(),
        }
    }

    /// Tears down every active `RadSec` connection and `RADIUS/DTLS`
    /// session bound to `client_id` and returns the total count signaled.
    ///
    /// Plain UDP traffic is unaffected. Call this when revoking a client
    /// at runtime so established TLS and DTLS sessions do not continue
    /// authenticating under the old record. Idempotent.
    #[cfg(any(feature = "radsec", feature = "dtls"))]
    #[must_use]
    pub fn close_connections_for(&self, client_id: super::client::ClientId) -> usize {
        let mut closed = 0;
        #[cfg(feature = "radsec")]
        {
            closed += self.connections.close_for(client_id);
        }
        #[cfg(feature = "dtls")]
        {
            closed += self.dtls_sessions.close_for(client_id);
        }
        closed
    }

    /// Returns a cloneable [`RadSecRevoker`] for revoking active `RadSec`
    /// connections from outside the task driving [`run`](Self::run).
    #[cfg(feature = "radsec")]
    #[must_use]
    pub fn radsec_revoker(&self) -> RadSecRevoker {
        RadSecRevoker {
            connections: Arc::clone(&self.connections),
        }
    }

    /// Returns a cloneable [`DtlsRevoker`] for revoking active
    /// `RADIUS/DTLS` sessions from outside the task driving
    /// [`run`](Self::run).
    #[cfg(feature = "dtls")]
    #[must_use]
    pub fn dtls_revoker(&self) -> DtlsRevoker {
        DtlsRevoker {
            sessions: Arc::clone(&self.dtls_sessions),
        }
    }

    /// Binds every configured address and drives the accept loops until an
    /// unrecoverable I/O error occurs or [`ShutdownHandle::shutdown`] is
    /// called.
    ///
    /// # Errors
    ///
    /// Returns the first I/O error encountered while binding any listener,
    /// or any error propagated from a listener task. Returns `Ok(())` on
    /// graceful shutdown.
    pub async fn run(self) -> io::Result<()> {
        #[cfg(feature = "radsec")]
        let has_radsec = !self.radsec_binds.is_empty();
        #[cfg(not(feature = "radsec"))]
        let has_radsec = false;
        #[cfg(feature = "dtls")]
        let has_dtls = !self.dtls_binds.is_empty();
        #[cfg(not(feature = "dtls"))]
        let has_dtls = false;
        if self.udp_binds.is_empty() && !has_radsec && !has_dtls {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Server::run called with no listeners configured",
            ));
        }

        let mut tasks = JoinSet::new();
        let mut caches = Vec::new();
        for (addr, role) in &self.udp_binds {
            let socket = bind_udp_socket(*addr)?;
            let cache = Arc::new(DedupCache::with_budget(
                self.dedup_ttl,
                self.dedup_cache_bytes,
            ));
            caches.push(Arc::clone(&cache));
            debug!(event = "udp_bind", %addr, role = ?role);
            tasks.spawn(serve_udp(
                socket,
                Arc::clone(&self.store),
                Arc::clone(&self.handler),
                Arc::clone(&cache),
                *role,
                Arc::clone(&self.status_policy),
                self.max_in_flight_udp,
                self.max_pending_udp_lookups,
                self.shutdown_rx.clone(),
            ));
        }

        #[cfg(feature = "radsec")]
        for (addr, ctx, role) in &self.radsec_binds {
            let listener = TcpListener::bind(addr).await?;
            let cache = Arc::new(DedupCache::with_budget(
                self.dedup_ttl,
                self.dedup_cache_bytes,
            ));
            caches.push(Arc::clone(&cache));
            debug!(event = "radsec_bind", %addr, role = ?role);
            tasks.spawn(serve_radsec(
                listener,
                ctx.clone(),
                Arc::clone(&self.store),
                Arc::clone(&self.handler),
                Arc::clone(&cache),
                Arc::clone(&self.connections),
                *role,
                Arc::clone(&self.status_policy),
                self.max_in_flight_radsec_per_connection,
                self.shutdown_rx.clone(),
            ));
        }

        #[cfg(feature = "dtls")]
        for (addr, ctx, role) in &self.dtls_binds {
            let socket = bind_udp_socket(*addr)?;
            let cache = Arc::new(DedupCache::with_budget(
                self.dedup_ttl,
                self.dedup_cache_bytes,
            ));
            caches.push(Arc::clone(&cache));
            debug!(event = "dtls_bind", %addr, role = ?role);
            tasks.spawn(serve_dtls(
                socket,
                ctx.clone(),
                Arc::clone(&self.store),
                Arc::clone(&self.handler),
                Arc::clone(&cache),
                Arc::clone(&self.dtls_sessions),
                *role,
                Arc::clone(&self.status_policy),
                self.dtls_config,
                self.shutdown_rx.clone(),
            ));
        }

        // Drop our own copy of the receiver so a future-proof
        // `Sender::closed` would actually fire if every task exited.
        drop(self.shutdown_rx);

        drive_listener_tasks(tasks, caches, &self.shutdown_tx).await
    }
}

async fn drive_listener_tasks(
    mut tasks: JoinSet<io::Result<()>>,
    caches: Vec<Arc<DedupCache>>,
    shutdown_tx: &watch::Sender<bool>,
) -> io::Result<()> {
    let mut first_err: Option<io::Error> = None;
    let mut cleanup = tokio::time::interval(Duration::from_secs(1));
    cleanup.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    while !tasks.is_empty() {
        let joined = tokio::select! {
            Some(joined) = tasks.join_next() => joined,
            _ = cleanup.tick() => {
                for cache in &caches {
                    cache.sweep_expired().await;
                }
                continue;
            }
        };
        match joined {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
                let _ = shutdown_tx.send(true);
            }
            Err(join) => {
                if first_err.is_none() {
                    first_err = Some(io::Error::other(join.to_string()));
                }
                let _ = shutdown_tx.send(true);
            }
        }
    }

    if let Some(e) = first_err {
        warn!(event = "server_exit", error = %e);
        Err(e)
    } else {
        debug!(event = "server_exit");
        Ok(())
    }
}

/// Fluent builder for [`Server`].
#[derive(Debug)]
pub struct ServerBuilder<S, H> {
    store: Option<Arc<S>>,
    handler: Option<Arc<H>>,
    udp_binds: Vec<(SocketAddr, ListenerRole)>,
    #[cfg(feature = "radsec")]
    radsec_binds: Vec<(SocketAddr, TlsContext, ListenerRole)>,
    #[cfg(feature = "dtls")]
    dtls_binds: Vec<(SocketAddr, DtlsContext, ListenerRole)>,
    dedup_ttl: Duration,
    dedup_cache_bytes: usize,
    max_in_flight_udp: usize,
    max_pending_udp_lookups: usize,
    #[cfg(feature = "radsec")]
    max_in_flight_radsec_per_connection: usize,
    #[cfg(feature = "dtls")]
    dtls_config: DtlsServerConfig,
    status_policy: StatusServerPolicy,
}

impl<S, H> Default for ServerBuilder<S, H> {
    fn default() -> Self {
        Self {
            store: None,
            handler: None,
            udp_binds: Vec::new(),
            #[cfg(feature = "radsec")]
            radsec_binds: Vec::new(),
            #[cfg(feature = "dtls")]
            dtls_binds: Vec::new(),
            dedup_ttl: DEFAULT_DEDUP_TTL,
            dedup_cache_bytes: DEFAULT_DEDUP_BYTES,
            max_in_flight_udp: DEFAULT_MAX_IN_FLIGHT,
            max_pending_udp_lookups: DEFAULT_MAX_PENDING_LOOKUPS,
            #[cfg(feature = "radsec")]
            max_in_flight_radsec_per_connection: DEFAULT_MAX_IN_FLIGHT_RADSEC,
            #[cfg(feature = "dtls")]
            dtls_config: DtlsServerConfig::default(),
            status_policy: StatusServerPolicy::default(),
        }
    }
}

impl<S: ClientStore, H: Handler> ServerBuilder<S, H> {
    /// Sets the client store (required).
    #[must_use]
    pub fn clients(mut self, store: S) -> Self {
        self.store = Some(Arc::new(store));
        self
    }

    /// Sets the request handler (required).
    #[must_use]
    pub fn handler(mut self, handler: H) -> Self {
        self.handler = Some(Arc::new(handler));
        self
    }

    /// Adds a UDP listen address with [`ListenerRole::Auth`].
    ///
    /// May be called multiple times. Use [`Self::listen_udp_with`] to specify
    /// a different role (for example [`ListenerRole::Acct`]).
    #[must_use]
    pub fn listen_udp(mut self, addr: SocketAddr) -> Self {
        self.udp_binds.push((addr, ListenerRole::Auth));
        self
    }

    /// Adds a UDP listen address with an explicit [`ListenerRole`].
    ///
    /// The role filters accepted request codes and determines the reply code
    /// emitted by the built-in `Status-Server` (RFC 5997) responder.
    #[must_use]
    pub fn listen_udp_with(mut self, addr: SocketAddr, role: ListenerRole) -> Self {
        self.udp_binds.push((addr, role));
        self
    }

    /// Adds a `RadSec` (RFC 6614) TCP listen address with [`ListenerRole::Any`]
    /// and the per-listener [`TlsContext`] used to terminate mTLS.
    ///
    /// For each accepted connection:
    ///
    /// 1. [`ClientStore::admit_radsec`] performs pre-handshake admission
    ///    (defaults to `false`; override or use [`StaticClients`]).
    /// 2. The mTLS handshake runs against the trust store in `tls`.
    /// 3. [`ClientStore::lookup_radsec_by_cert`] performs post-handshake
    ///    authorization. Returning `None` closes the connection.
    ///
    /// Only available with the `radsec` Cargo feature.
    ///
    /// [`ClientStore::admit_radsec`]:
    ///     super::store::ClientStore::admit_radsec
    /// [`ClientStore::lookup_radsec_by_cert`]:
    ///     super::store::ClientStore::lookup_radsec_by_cert
    /// [`StaticClients`]: super::store::StaticClients
    #[cfg(feature = "radsec")]
    #[must_use]
    pub fn listen_radsec(mut self, addr: SocketAddr, tls: TlsContext) -> Self {
        self.radsec_binds.push((addr, tls, ListenerRole::Any));
        self
    }

    /// Adds a `RadSec` TCP listen address with an explicit [`ListenerRole`].
    ///
    /// See [`Self::listen_radsec`] for connection-handling details.
    #[cfg(feature = "radsec")]
    #[must_use]
    pub fn listen_radsec_with(
        mut self,
        addr: SocketAddr,
        tls: TlsContext,
        role: ListenerRole,
    ) -> Self {
        self.radsec_binds.push((addr, tls, role));
        self
    }

    /// Adds a `RADIUS/DTLS` (RFC 7360) UDP listen address with
    /// [`ListenerRole::Any`]. Create the listener context with
    /// [`DtlsContext::server`] for mutual DTLS 1.2.
    ///
    /// For each new DTLS `ClientHello`:
    ///
    /// 1. [`ClientStore::admit_dtls`] performs pre-handshake admission
    ///    (defaults to `false`; override or use [`StaticClients`]).
    /// 2. The mTLS handshake runs against the trust store in `dtls`.
    /// 3. [`ClientStore::lookup_dtls_by_cert`] performs post-handshake
    ///    authorization. Returning `None` sends `close_notify` and drops
    ///    the session.
    ///
    /// Only available with the `dtls` Cargo feature.
    ///
    /// [`ClientStore::admit_dtls`]: super::store::ClientStore::admit_dtls
    /// [`ClientStore::lookup_dtls_by_cert`]:
    ///     super::store::ClientStore::lookup_dtls_by_cert
    /// [`StaticClients`]: super::store::StaticClients
    #[cfg(feature = "dtls")]
    #[must_use]
    pub fn listen_dtls(mut self, addr: SocketAddr, dtls: DtlsContext) -> Self {
        self.dtls_binds.push((addr, dtls, ListenerRole::Any));
        self
    }

    /// Adds a `RADIUS/DTLS` UDP listen address with an explicit
    /// [`ListenerRole`].
    ///
    /// See [`Self::listen_dtls`] for session-handling details.
    #[cfg(feature = "dtls")]
    #[must_use]
    pub fn listen_dtls_with(
        mut self,
        addr: SocketAddr,
        dtls: DtlsContext,
        role: ListenerRole,
    ) -> Self {
        self.dtls_binds.push((addr, dtls, role));
        self
    }

    /// Sets the server-wide `Status-Server` (RFC 5997) policy.
    ///
    /// Defaults to [`StatusServerPolicy::Enabled`].
    #[must_use]
    pub fn status_server_policy(mut self, policy: StatusServerPolicy) -> Self {
        self.status_policy = policy;
        self
    }

    /// Sets the deduplication and retransmit cache TTL (default `30s`).
    #[must_use]
    pub fn dedup_ttl(mut self, ttl: Duration) -> Self {
        self.dedup_ttl = ttl;
        self
    }

    /// Sets the per-listener byte budget for cached replies and in-flight
    /// reservations (default `64 MiB`).
    ///
    /// Each new request reserves 4096 bytes plus a 320-byte metadata
    /// allowance before dispatch, then retains only the sealed length plus
    /// metadata. When full, new requests are dropped while cached replies
    /// continue to replay.
    #[must_use]
    pub fn dedup_cache_bytes(mut self, bytes: usize) -> Self {
        self.dedup_cache_bytes = bytes;
        self
    }

    /// Sets the limit on concurrent unresolved UDP client lookups per
    /// listener (default `32`).
    ///
    /// Excess misses are dropped; immediate answers from
    /// [`ClientStore::lookup_udp_now`] bypass the cap. Pending lookups are
    /// cancelled on shutdown.
    #[must_use]
    pub fn max_pending_udp_lookups(mut self, limit: usize) -> Self {
        self.max_pending_udp_lookups = limit;
        self
    }

    /// Sets the cap on concurrent admitted UDP packet tasks per listener
    /// (default `1024`).
    ///
    /// Excess admitted datagrams are dropped without spawning a handler.
    #[must_use]
    pub fn max_in_flight_udp(mut self, max_in_flight: usize) -> Self {
        self.max_in_flight_udp = max_in_flight;
        self
    }

    /// Sets the cap on concurrent in-flight frames per `RadSec` connection,
    /// from `1` to `256` (default `8`).
    ///
    /// Reads pause when full. Replies may arrive out of order; pass `1` for
    /// strictly sequential handler execution.
    #[cfg(feature = "radsec")]
    #[must_use]
    pub fn max_in_flight_radsec_per_connection(mut self, limit: usize) -> Self {
        self.max_in_flight_radsec_per_connection = limit;
        self
    }

    /// Sets the maximum number of concurrent `RADIUS/DTLS` sessions tracked
    /// per DTLS listener (default `4096`).
    ///
    /// Once full, additional `ClientHello` datagrams are dropped without
    /// evicting active unexpired sessions.
    #[cfg(feature = "dtls")]
    #[must_use]
    pub fn max_dtls_sessions(mut self, limit: usize) -> Self {
        self.dtls_config.max_sessions = limit;
        self
    }

    /// Sets the cap on concurrent half-open `RADIUS/DTLS` handshakes per
    /// DTLS listener (default `256`).
    ///
    /// Bounds memory consumed by pending `SSL` state and handshake fragment
    /// reassembly buffers (RFC 7360 section 5.1.1 / section 10.3).
    #[cfg(feature = "dtls")]
    #[must_use]
    pub fn max_pending_dtls_handshakes(mut self, limit: usize) -> Self {
        self.dtls_config.max_pending_handshakes = limit;
        self
    }

    /// Sets the deadline for completing a `RADIUS/DTLS` handshake before
    /// partial state and buffered fragments are discarded (default `30s`).
    #[cfg(feature = "dtls")]
    #[must_use]
    pub fn dtls_handshake_timeout(mut self, timeout: Duration) -> Self {
        self.dtls_config.handshake_timeout = timeout;
        self
    }

    /// Sets the `RADIUS/DTLS` session idle timeout (default `300s`; RFC 7360
    /// section 5.1.1 recommends `60s` to `600s`).
    ///
    /// Updated only when a valid DTLS record is decrypted.
    #[cfg(feature = "dtls")]
    #[must_use]
    pub fn dtls_idle_timeout(mut self, timeout: Duration) -> Self {
        self.dtls_config.idle_timeout = timeout;
        self
    }

    /// Sets the cap on concurrent in-flight RADIUS packets per established
    /// `RADIUS/DTLS` session, from `1` to `256` (default `8`).
    ///
    /// Excess packets on that session are dropped without closing the DTLS
    /// session.
    #[cfg(feature = "dtls")]
    #[must_use]
    pub fn max_in_flight_dtls_per_session(mut self, limit: usize) -> Self {
        self.dtls_config.max_in_flight_per_session = limit;
        self
    }

    /// Builds the [`Server`].
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] if the client store or handler
    /// was not set, a limit or timeout is invalid, a DTLS listener has a
    /// client context, or the enabled reply cache cannot accommodate one
    /// maximum-sized reply.
    pub fn build(self) -> io::Result<Server<S, H>> {
        let store = self
            .store
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing client store"))?;
        let handler = self
            .handler
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing handler"))?;
        if self.max_in_flight_udp == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "max_in_flight_udp must be at least 1",
            ));
        }
        if self.max_pending_udp_lookups == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "max_pending_udp_lookups must be at least 1",
            ));
        }
        #[cfg(feature = "radsec")]
        if !(1..=256).contains(&self.max_in_flight_radsec_per_connection) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "max_in_flight_radsec_per_connection must be between 1 and 256",
            ));
        }
        #[cfg(feature = "dtls")]
        {
            if self
                .dtls_binds
                .iter()
                .any(|(_, context, _)| !context.requires_client_certificate())
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "DTLS listeners require a server context",
                ));
            }
            self.dtls_config.validate()?;
        }
        if !self.dedup_ttl.is_zero() && self.dedup_cache_bytes < MAX_REPLY_COST {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "dedup_cache_bytes must allow at least one full reply and its metadata",
            ));
        }
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        Ok(Server {
            store,
            handler,
            udp_binds: self.udp_binds,
            #[cfg(feature = "radsec")]
            radsec_binds: self.radsec_binds,
            #[cfg(feature = "dtls")]
            dtls_binds: self.dtls_binds,
            #[cfg(feature = "radsec")]
            connections: Arc::new(ConnectionRegistry::new(
                crate::obs::metrics::RADSEC_ACTIVE_CONNECTIONS,
            )),
            #[cfg(feature = "dtls")]
            dtls_sessions: Arc::new(ConnectionRegistry::new(
                crate::obs::metrics::DTLS_ACTIVE_SESSIONS,
            )),
            dedup_ttl: self.dedup_ttl,
            dedup_cache_bytes: self.dedup_cache_bytes,
            max_in_flight_udp: self.max_in_flight_udp,
            max_pending_udp_lookups: self.max_pending_udp_lookups,
            #[cfg(feature = "radsec")]
            max_in_flight_radsec_per_connection: self.max_in_flight_radsec_per_connection,
            #[cfg(feature = "dtls")]
            dtls_config: self.dtls_config,
            status_policy: Arc::new(self.status_policy),
            shutdown_tx,
            shutdown_rx,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::header::Code;
    use crate::server::client::Client;
    use crate::server::handler::{HandlerResult, Request};
    use crate::server::store::{IpCidr, StaticClients};
    use std::net::Ipv4Addr;

    struct AcceptAll;

    impl Handler for AcceptAll {
        fn handle(
            &self,
            request: Request<'_>,
        ) -> impl std::future::Future<Output = HandlerResult> + Send {
            std::future::ready(HandlerResult::Reply(request.reply(Code::ACCESS_ACCEPT)))
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn build_run_shutdown() {
        let client = Arc::new(Client::new(b"x".as_slice()));
        let store = StaticClients::builder()
            .add(IpCidr::host(Ipv4Addr::LOCALHOST.into()), client)
            .build();

        let server = Server::builder()
            .clients(store)
            .handler(AcceptAll)
            .listen_udp("127.0.0.1:0".parse().unwrap())
            .build()
            .unwrap();
        let shutdown = server.shutdown_handle();

        let task = tokio::spawn(server.run());
        // Yield once so the bind completes before we ask for shutdown.
        tokio::task::yield_now().await;
        shutdown.shutdown();
        task.await.unwrap().unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn build_requires_store_and_handler() {
        let res = Server::<StaticClients, AcceptAll>::builder().build();
        assert!(res.is_err());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn build_rejects_zero_max_in_flight_udp() {
        let store = StaticClients::builder().build();
        let res = Server::builder()
            .clients(store)
            .handler(AcceptAll)
            .max_in_flight_udp(0)
            .build();
        assert!(res.is_err());
    }

    #[test]
    fn build_validates_lookup_and_cache_limits() {
        let builder = || {
            Server::builder()
                .clients(StaticClients::builder().build())
                .handler(AcceptAll)
        };
        assert!(builder().max_pending_udp_lookups(0).build().is_err());
        assert!(builder()
            .dedup_cache_bytes(MAX_REPLY_COST - 1)
            .build()
            .is_err());
        assert!(builder().dedup_cache_bytes(MAX_REPLY_COST).build().is_ok());
        assert!(builder()
            .dedup_ttl(Duration::ZERO)
            .dedup_cache_bytes(0)
            .build()
            .is_ok());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn run_without_any_listener_errors() {
        let client = Arc::new(Client::new(b"x".as_slice()));
        let store = StaticClients::builder()
            .add(IpCidr::host(Ipv4Addr::LOCALHOST.into()), client)
            .build();
        let server = Server::builder()
            .clients(store)
            .handler(AcceptAll)
            // No listen_udp / listen_radsec calls.
            .build()
            .unwrap();
        let err = server.run().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn builder_dedup_ttl_overrides_default() {
        // dedup_ttl is a chained setter; smoke-test the chain
        // (verifies the method body actually returns Self).
        let client = Arc::new(Client::new(b"x".as_slice()));
        let store = StaticClients::builder()
            .add(IpCidr::host(Ipv4Addr::LOCALHOST.into()), client)
            .build();
        let server = Server::builder()
            .clients(store)
            .handler(AcceptAll)
            .dedup_ttl(Duration::from_millis(250))
            .listen_udp("127.0.0.1:0".parse().unwrap())
            .build()
            .unwrap();
        let shutdown = server.shutdown_handle();
        let task = tokio::spawn(server.run());
        tokio::task::yield_now().await;
        shutdown.shutdown();
        task.await.unwrap().unwrap();
    }

    #[cfg(feature = "dtls")]
    #[test]
    fn build_rejects_dtls_client_context() {
        let pki = crate::crypto::tls::test_client::build_pki();
        let context =
            DtlsContext::client(&pki.client_chain_pem, &pki.client_key_pem, &pki.ca_pem).unwrap();
        let result = Server::builder()
            .clients(StaticClients::builder().build())
            .handler(AcceptAll)
            .listen_dtls("127.0.0.1:0".parse().unwrap(), context)
            .build();
        assert!(matches!(result, Err(err) if err.kind() == io::ErrorKind::InvalidInput));
    }

    #[cfg(feature = "dtls")]
    #[test]
    fn build_validates_dtls_limits() {
        let builder = || {
            Server::builder()
                .clients(StaticClients::builder().build())
                .handler(AcceptAll)
        };
        assert!(builder().max_dtls_sessions(0).build().is_err());
        assert!(builder().max_pending_dtls_handshakes(0).build().is_err());
        assert!(builder()
            .dtls_handshake_timeout(Duration::ZERO)
            .build()
            .is_err());
        assert!(builder().dtls_idle_timeout(Duration::ZERO).build().is_err());
        assert!(builder().max_in_flight_dtls_per_session(0).build().is_err());
        assert!(builder()
            .max_in_flight_dtls_per_session(257)
            .build()
            .is_err());
        assert!(builder()
            .max_dtls_sessions(64)
            .max_pending_dtls_handshakes(16)
            .dtls_handshake_timeout(Duration::from_secs(10))
            .dtls_idle_timeout(Duration::from_secs(120))
            .max_in_flight_dtls_per_session(16)
            .build()
            .is_ok());
    }

    #[cfg(all(feature = "dtls", feature = "client"))]
    #[tokio::test(flavor = "current_thread")]
    async fn server_listen_dtls_and_dtls_client_roundtrip_and_revocation() {
        use crate::client::{ClientConfig, ClientError, DtlsClient, Request as ClientRequest};
        use crate::crypto::tls::test_client::build_pki;

        let pki = build_pki();
        let server_ctx =
            DtlsContext::server(&pki.server_chain_pem, &pki.server_key_pem, &pki.ca_pem).unwrap();
        let client_ctx =
            DtlsContext::client(&pki.client_chain_pem, &pki.client_key_pem, &pki.ca_pem).unwrap();

        let probe = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = probe.local_addr().unwrap();
        drop(probe);

        let nas = Arc::new(Client::new(b"radius/dtls".as_slice()));
        let nas_id = nas.id();
        let store = StaticClients::builder()
            .add(IpCidr::host(Ipv4Addr::LOCALHOST.into()), nas)
            .build();

        let server = Server::builder()
            .clients(store)
            .handler(AcceptAll)
            .listen_dtls(listen_addr, server_ctx)
            .build()
            .unwrap();
        let shutdown = server.shutdown_handle();
        let revoker = server.dtls_revoker();
        let server_task = tokio::spawn(server.run());
        tokio::task::yield_now().await;

        let client = DtlsClient::connect(
            listen_addr,
            &client_ctx,
            "radsec.test",
            ClientConfig {
                initial_timeout: Duration::from_secs(1),
                connect_timeout: Duration::from_secs(2),
                ..ClientConfig::default()
            },
        )
        .await
        .unwrap();

        let mut req = ClientRequest::access();
        req.add_attribute(1, b"alice").unwrap();
        req.user_password(b"s3cr3t").unwrap();
        let resp = client.send(req).await.unwrap();
        assert_eq!(resp.code(), Code::ACCESS_ACCEPT);

        // Revoking the client tears down the active DTLS session.
        assert_eq!(revoker.revoke(nas_id), 1);
        tokio::task::yield_now().await;
        assert!(matches!(
            client.send(ClientRequest::access()).await,
            Err(ClientError::Closed | ClientError::Timeout)
        ));

        shutdown.shutdown();
        server_task.await.unwrap().unwrap();
    }
}
