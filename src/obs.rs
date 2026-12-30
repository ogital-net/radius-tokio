//! Internal observability shim.
//!
//! Provides a tiny set of macros that expand to [`tracing`] events
//! when the `tracing` Cargo feature is enabled and to nothing when it
//! is not. Centralizing the conditional compile keeps the call sites
//! free of `#[cfg(feature = "tracing")]` clutter and guarantees that
//! the *off* configuration costs literally zero - every macro becomes
//! an empty token sequence at parse time.
//!
//! # Why not call `tracing::event!` directly?
//!
//! Two reasons:
//!
//! 1. We want truly zero overhead when the feature is off, including
//!    no formatter argument evaluation. The `tracing` crate's own
//!    macros are already cheap when no subscriber is installed (an
//!    atomic load + branch), but they always evaluate format args.
//!    Wrapping in `cfg!` would help; wrapping in `#[cfg]` is better.
//!
//! 2. We want the *shape* of our diagnostics to be a deliberate API
//!    rather than a scatter of one-off `tracing::debug!` calls. The
//!    field set used here (`event = "name", code = ?, ...`) is the
//!    contract the tracing-subscriber tests pin against.
//!
//! All events are scoped to the [`TARGET`] string so consumers can
//! filter the crate's noise independently from their own
//! (`RUST_LOG=radius_tokio=debug`).

#![allow(unused_macros)]

/// `tracing` target string applied to every event and span this
/// crate emits. Exposed as a `pub(crate)` constant so the value is
/// defined in one place; downstream filter strings (`RUST_LOG=...`)
/// must match it byte-for-byte.
pub(crate) const TARGET: &str = "radius_tokio";

/// `tracing::Level` re-export so call sites can name levels without
/// adding the dependency themselves.
#[cfg(feature = "tracing")]
#[allow(unused_imports)]
pub(crate) use tracing::Level;

/// Stand-in for [`tracing::Level`] when the `tracing` feature is off.
/// Carries the same associated constants so `obs::Level::DEBUG`
/// type-checks in either configuration.
#[cfg(not(feature = "tracing"))]
#[allow(dead_code)]
pub(crate) struct Level;

#[cfg(not(feature = "tracing"))]
#[allow(dead_code)]
impl Level {
    pub(crate) const ERROR: Level = Level;
    pub(crate) const WARN: Level = Level;
    pub(crate) const INFO: Level = Level;
    pub(crate) const DEBUG: Level = Level;
    pub(crate) const TRACE: Level = Level;
}

/// Emit an `INFO`-level event. Reserved for conditions the
/// operator wants in the log even at default verbosity. As a
/// library we intentionally emit **no** events at this level on
/// the steady-state path: the embedding application is the one
/// best placed to decide what is notable enough to surface and
/// should emit its own INFO records ("radius server listening on
/// ...", "shutting down", etc.).
#[cfg(feature = "tracing")]
#[allow(unused_macros)]
macro_rules! info {
    ($($tt:tt)*) => { ::tracing::event!(target: $crate::obs::TARGET, ::tracing::Level::INFO, $($tt)*) };
}

#[cfg(not(feature = "tracing"))]
macro_rules! info {
    ($($tt:tt)*) => {
        ()
    };
}

/// Emit a `DEBUG`-level event. The default home for everything
/// this crate emits: per-connection / per-packet lifecycle on the
/// happy path (bind, accept, request accepted, reply sent) **and**
/// per-packet diagnostic drops driven by peer input (bad
/// authenticator, malformed header, unknown client, peer
/// disconnect, retransmit, timeout). Off at default verbosity;
/// enable with `RUST_LOG=radius_tokio=debug`.
#[cfg(feature = "tracing")]
macro_rules! debug {
    ($($tt:tt)*) => { ::tracing::event!(target: $crate::obs::TARGET, ::tracing::Level::DEBUG, $($tt)*) };
}

#[cfg(not(feature = "tracing"))]
macro_rules! debug {
    ($($tt:tt)*) => {
        ()
    };
}

/// Emit a `WARN`-level event. Reserved for unexpected conditions
/// the library cannot route back to a caller - e.g. a listener
/// task exiting with an error before the operator asked for
/// shutdown. Per-packet drops driven by peer input are
/// intentionally **not** WARN: on an open port they are routine,
/// and emitting them at WARN trains operators to ignore the
/// level. Use DEBUG for those.
#[cfg(feature = "tracing")]
macro_rules! warn {
    ($($tt:tt)*) => { ::tracing::event!(target: $crate::obs::TARGET, ::tracing::Level::WARN, $($tt)*) };
}

#[cfg(not(feature = "tracing"))]
macro_rules! warn {
    ($($tt:tt)*) => {
        ()
    };
}

/// Emit a `TRACE`-level event. Used for the noisiest details (per-
/// attribute decisions, dedup key composition). Almost certainly off
/// in production.
#[cfg(feature = "tracing")]
#[allow(unused_macros)]
macro_rules! trace {
    ($($tt:tt)*) => { ::tracing::event!(target: $crate::obs::TARGET, ::tracing::Level::TRACE, $($tt)*) };
}

#[cfg(not(feature = "tracing"))]
#[allow(unused_macros)]
macro_rules! trace {
    ($($tt:tt)*) => {
        ()
    };
}

/// Open a span. Returns a `tracing::Span` when the feature is on, or
/// `()` when off. Call sites use it as
/// `let _enter = obs::span!(...).entered();` - the `.entered()`
/// shim below preserves the same call shape in both configurations.
#[cfg(feature = "tracing")]
#[allow(unused_macros)]
macro_rules! span {
    ($lvl:expr, $name:expr, $($tt:tt)*) => {
        ::tracing::span!(target: $crate::obs::TARGET, $lvl, $name, $($tt)*)
    };
    ($lvl:expr, $name:expr) => {
        ::tracing::span!(target: $crate::obs::TARGET, $lvl, $name)
    };
}

#[cfg(not(feature = "tracing"))]
#[allow(unused_macros)]
macro_rules! span {
    ($lvl:expr, $name:expr, $($tt:tt)*) => {
        $crate::obs::NoopSpan
    };
    ($lvl:expr, $name:expr) => {
        $crate::obs::NoopSpan
    };
}

/// Stand-in for [`tracing::Span`] when the feature is off. Implements
/// the subset of the API our call sites use (`entered()`).
#[cfg(not(feature = "tracing"))]
#[derive(Clone, Copy)]
pub(crate) struct NoopSpan;

#[cfg(not(feature = "tracing"))]
impl NoopSpan {
    /// No-op stand-in for [`tracing::Span::entered`]. Returns a guard
    /// that does nothing on drop.
    #[inline]
    #[must_use]
    #[allow(clippy::unused_self)] // mirrors tracing::Span::entered() signature intentionally
    pub(crate) const fn entered(self) -> NoopGuard {
        NoopGuard
    }
}

/// Guard returned by `NoopSpan::entered`. Zero-sized; dropping it is
/// a no-op.
#[cfg(not(feature = "tracing"))]
pub(crate) struct NoopGuard;

/// Increment a named counter by 1. Usage:
///
/// ```ignore
/// count!("radius_tokio.packets_dropped", "reason" => "unknown_client");
/// ```
///
/// Expands to [`metrics::counter!`] when the `metrics` feature is enabled
/// and to nothing when it is not.
#[cfg(feature = "metrics")]
macro_rules! count {
    ($name:expr $(,)?) => {
        ::metrics::counter!($name).increment(1)
    };
    ($name:expr, $($key:literal => $val:expr),+ $(,)?) => {
        ::metrics::counter!($name, $($key => $val),+).increment(1)
    };
}

#[cfg(not(feature = "metrics"))]
#[allow(unused_macros)]
macro_rules! count {
    ($($tt:tt)*) => {
        ()
    };
}

/// Record an [`f64`] observation into a histogram. Usage:
///
/// ```ignore
/// observe!("radius_tokio.handler_duration_seconds", elapsed.as_secs_f64());
/// ```
///
/// Expands to [`metrics::histogram!`] when the `metrics` feature is enabled
/// and to nothing when it is not.
#[cfg(feature = "metrics")]
macro_rules! observe {
    ($name:expr, $value:expr $(,)?) => {
        ::metrics::histogram!($name).record($value)
    };
}

#[cfg(not(feature = "metrics"))]
#[allow(unused_macros)]
macro_rules! observe {
    ($($tt:tt)*) => {
        ()
    };
}

/// Set a named gauge to an absolute value. Usage:
///
/// ```ignore
/// gauge!("radius_tokio.radsec_active_connections", count as f64);
/// gauge!("radius_tokio.client_cache_size", size as f64, "role" => "udp");
/// ```
///
/// Expands to [`metrics::gauge!`] when the `metrics` feature is
/// enabled and to nothing when it is not.
#[cfg(feature = "metrics")]
#[allow(unused_macros)]
macro_rules! gauge {
    ($name:expr, $value:expr $(,)?) => {
        ::metrics::gauge!($name).set($value)
    };
    ($name:expr, $value:expr, $($key:literal => $val:expr),+ $(,)?) => {
        ::metrics::gauge!($name, $($key => $val),+).set($value)
    };
}

#[cfg(not(feature = "metrics"))]
#[allow(unused_macros)]
macro_rules! gauge {
    ($($tt:tt)*) => {
        ()
    };
}

/// Stable metric names emitted by the crate.
///
/// Every `count!` / `observe!` call site in the runtime uses one of
/// these constants instead of a string literal, so a typo is caught
/// at compile time and operators have a single place to consult when
/// wiring up a dashboard. The string values are part of the
/// observability contract - renaming any of them is a breaking change
/// for downstream metric scrapes.
///
/// All names share the `radius_tokio.` prefix; tags / labels are
/// applied per-call-site at the emit point.
#[allow(dead_code)] // Some constants only used when specific features are enabled.
pub(crate) mod metrics {
    /// Counter: packets the receive pipeline discarded before
    /// dispatch. Tag `reason` distinguishes `unknown_client`,
    /// `malformed_header`, `bad_request_authenticator`,
    /// `missing_message_authenticator`, `bad_message_authenticator`,
    /// `handler_drop`, `dispatch_error`, `unsupported_code`.
    pub(crate) const PACKETS_DROPPED: &str = "radius_tokio.packets_dropped";

    /// Counter: requests handed to the consumer handler. Tag `code`
    /// carries the decimal RADIUS code byte.
    pub(crate) const REQUESTS_DISPATCHED: &str = "radius_tokio.requests_dispatched";

    /// Counter: dedup-cache hits where a cached reply was
    /// retransmitted in place of running the handler again.
    pub(crate) const DEDUP_HITS: &str = "radius_tokio.dedup_hits";

    /// Counter: replies successfully written to the wire. Tag `code`
    /// carries the decimal RADIUS reply code byte.
    pub(crate) const REPLIES_SENT: &str = "radius_tokio.replies_sent";

    /// Counter: send-side I/O errors from the transport socket.
    pub(crate) const SEND_ERRORS: &str = "radius_tokio.send_errors";

    /// Counter: built-in Status-Server replies emitted (RFC 5997).
    /// Tag `transport` is `udp`, `radsec`, or `dtls`.
    pub(crate) const STATUS_SERVER_REPLIES: &str = "radius_tokio.status_server_replies";

    /// Counter: `RadSec` connections rejected by the pre-handshake
    /// admission gate ([`ClientStore::admit_radsec`]).
    ///
    /// [`ClientStore::admit_radsec`]: crate::server::ClientStore::admit_radsec
    pub(crate) const RADSEC_ADMIT_REJECTS: &str = "radius_tokio.radsec_admit_rejects";

    /// Counter: `RadSec` mTLS handshakes that failed.
    pub(crate) const RADSEC_HANDSHAKE_FAILURES: &str = "radius_tokio.radsec_handshake_failures";

    /// Counter: post-handshake cert-to-client lookups that failed.
    /// Tag `reason` is `missing` or `denied`.
    pub(crate) const RADSEC_CERT_LOOKUP_FAILURES: &str = "radius_tokio.radsec_cert_lookup_failures";

    /// Counter: `RadSec` connections that completed the handshake
    /// and entered the per-connection serve loop.
    pub(crate) const RADSEC_CONNECTIONS: &str = "radius_tokio.radsec_connections";

    /// Counter: peer-initiated TLS key updates handled mid-connection.
    pub(crate) const RADSEC_KEY_UPDATES: &str = "radius_tokio.radsec_key_updates";

    /// Counter: live `RadSec` connections torn down by
    /// [`Server::close_connections_for`](crate::server::Server::close_connections_for).
    pub(crate) const RADSEC_REVOCATIONS_APPLIED: &str = "radius_tokio.radsec_revocations_applied";

    /// Counter: `RADIUS/DTLS` sessions rejected by the pre-handshake
    /// admission gate ([`ClientStore::admit_dtls`]).
    ///
    /// [`ClientStore::admit_dtls`]: crate::server::ClientStore::admit_dtls
    pub(crate) const DTLS_ADMIT_REJECTS: &str = "radius_tokio.dtls_admit_rejects";

    /// Counter: `RADIUS/DTLS` mTLS handshakes that failed or timed out.
    pub(crate) const DTLS_HANDSHAKE_FAILURES: &str = "radius_tokio.dtls_handshake_failures";

    /// Counter: post-handshake `RADIUS/DTLS` cert-to-client lookups that
    /// failed. Tag `reason` is `missing` or `unknown_cert`.
    pub(crate) const DTLS_CERT_LOOKUP_FAILURES: &str = "radius_tokio.dtls_cert_lookup_failures";

    /// Counter: `RADIUS/DTLS` sessions that completed the handshake and
    /// entered the record loop.
    pub(crate) const DTLS_SESSIONS: &str = "radius_tokio.dtls_sessions";

    /// Counter: live `RADIUS/DTLS` sessions torn down by revocation.
    pub(crate) const DTLS_REVOCATIONS_APPLIED: &str = "radius_tokio.dtls_revocations_applied";

    /// Histogram: wall-clock seconds spent inside the consumer
    /// handler, sampled per dispatched request.
    pub(crate) const HANDLER_DURATION_SECONDS: &str = "radius_tokio.handler_duration_seconds";

    // ---- CoA originator (RFC 5176) ----------------------------------

    /// Counter: requests the [`CoaOriginator`](crate::server::coa::CoaOriginator)
    /// emitted on the wire. Tag `code` carries the decimal RADIUS
    /// code byte (40 = Disconnect-Request, 43 = CoA-Request).
    pub(crate) const COA_REQUESTS_SENT: &str = "radius_tokio.coa_requests_sent";

    /// Counter: CoA / Disconnect retransmissions (excluding the
    /// initial send). Untagged - the retry path does not know the
    /// originating code at the point it ticks.
    pub(crate) const COA_RETRANSMITS: &str = "radius_tokio.coa_retransmits";

    /// Counter: terminal outcome for each originated CoA /
    /// Disconnect. Tag `outcome` is `ack`, `nak`, `timeout`, or
    /// `error`.
    pub(crate) const COA_OUTCOMES: &str = "radius_tokio.coa_outcomes";

    // ---- Gauges (lifecycle / cache occupancy) -----------------------

    /// Gauge: number of `RadSec` connections currently held in the
    /// per-server [`ConnectionRegistry`](crate::server::registry).
    /// Updated on every connection accept and drop. A monotonically
    /// rising value is a leak; a sustained ceiling indicates a NAS
    /// holding connections open without traffic.
    pub(crate) const RADSEC_ACTIVE_CONNECTIONS: &str = "radius_tokio.radsec_active_connections";

    /// Gauge: number of established `RADIUS/DTLS` sessions currently
    /// held in the per-server [`ConnectionRegistry`](crate::server::registry).
    pub(crate) const DTLS_ACTIVE_SESSIONS: &str = "radius_tokio.dtls_active_sessions";

    /// Gauge: entries in a dedup / retransmit cache shard, updated
    /// after inserts and expiry batches, including idle sweeps.
    pub(crate) const DEDUP_CACHE_SIZE: &str = "radius_tokio.dedup_cache_size";

    /// Gauge: entries currently held in the
    /// [`CachedStore`](crate::server::CachedStore) client cache.
    /// Sum of resolved positive, resolved negative, and in-flight
    /// (`Pending`) slots.
    pub(crate) const CLIENT_CACHE_SIZE: &str = "radius_tokio.client_cache_size";

    /// Counter: client-cache lookups that returned a fresh hit
    /// without consulting the backend.
    pub(crate) const CLIENT_CACHE_HITS: &str = "radius_tokio.client_cache_hits";

    /// Counter: client-cache lookups that missed and triggered a
    /// backend call. Tag `result` is `positive` or `negative`
    /// depending on what the backend returned.
    pub(crate) const CLIENT_CACHE_MISSES: &str = "radius_tokio.client_cache_misses";
}
