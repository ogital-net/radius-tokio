//! Per-session container + storage trait the handler adapter uses to
//! stitch multi-round EAP exchanges together across independent
//! RADIUS requests.
//!
//! EAP authentications span many `Access-Request` / `Access-Challenge`
//! round trips, but RADIUS itself is stateless: each request lands
//! on whatever worker the server dispatches it to. The standard
//! glue is the `State` attribute (RFC 2865 §5.24) — the server mints
//! an opaque token, sticks it on the challenge, and the NAS echoes
//! it on the follow-up request. The handler keys per-session state
//! off that token.
//!
//! This module provides:
//!
//! * [`SessionId`] — a 16-byte opaque token, randomly minted, that
//!   doubles as the `State` attribute value on the wire.
//! * [`Session`] — the in-memory record: the method state machine,
//!   the next EAP identifier, the peer's claimed identity, and
//!   whatever the handler needs to remember.
//! * [`SessionStore`] — async storage trait. The default
//!   [`InMemorySessionStore`] is a tokio `Mutex<HashMap>` that's
//!   adequate for single-process deployments; replace with a Redis
//!   / DynamoDB-backed impl for HA.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::Mutex;

use crate::method::EapMethod;

/// Opaque 16-byte per-session token. Doubles as the `State`
/// attribute value the handler emits on `Access-Challenge` and
/// expects to see echoed back on the next `Access-Request`.
///
/// 16 bytes (128 bits) is enough that a CSPRNG-minted token is
/// effectively unguessable, and it fits comfortably inside the
/// 253-byte RADIUS attribute value cap with room to spare for any
/// envelope a consumer might want to layer on top.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SessionId(pub [u8; 16]);

impl SessionId {
    /// Length of [`SessionId`] in bytes.
    pub const LEN: usize = 16;

    /// Try to interpret a raw `State` attribute value as a session
    /// id. Returns `None` if the slice is the wrong length.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        <[u8; Self::LEN]>::try_from(bytes).ok().map(Self)
    }

    /// Borrow the underlying bytes for direct use as a `State`
    /// attribute value.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}

/// Per-session record. Owned by the [`SessionStore`].
///
/// `M` is the concrete [`EapMethod`] implementation the
/// authenticator selected for this session — pinned at session
/// creation time and not changed thereafter (EAP method
/// renegotiation via `Nak` is handled by the handler adapter
/// before the session is committed to the store).
pub struct Session<M: EapMethod> {
    /// Method state machine driving this exchange.
    pub method: M,
    /// EAP `Identifier` byte to use on the *next* server-issued
    /// `EAP-Request`. The handler adapter increments this after
    /// every emit; per RFC 3748 §4.1 the value must change between
    /// consecutive requests so the peer can pair its response with
    /// the right outstanding request.
    pub next_eap_id: u8,
    /// EAP `Identifier` byte of the currently outstanding
    /// server-issued `EAP-Request`, if any. Per RFC 3748 §4.1, an
    /// inbound `EAP-Response` whose Identifier does not match this
    /// value is silently discarded without advancing or retiring
    /// the session.
    pub expected_eap_id: Option<u8>,
    /// Identity the peer asserted in `EAP-Response/Identity`, if
    /// the handler captured it. Surfaced verbatim — the handler
    /// doesn't try to normalize it.
    pub peer_identity: Option<Vec<u8>>,
    /// EAP `Type` bytes of methods already offered to this peer on
    /// this session. Populated by [`crate::MultiEapHandler`] so a
    /// peer cannot loop forever by `EAP-Nak`'ing every method the
    /// server pivots to. The single-method [`crate::EapHandler`]
    /// never touches it.
    pub tried_types: Vec<radius_tokio::eap::Type>,
}

impl<M: EapMethod> Session<M> {
    /// Build a new record around a freshly-created method state
    /// machine. The first server-issued EAP packet should use
    /// identifier `1` (chosen by [`Session::new`]).
    pub fn new(method: M) -> Self {
        Self {
            method,
            next_eap_id: 1,
            expected_eap_id: None,
            peer_identity: None,
            tried_types: Vec::new(),
        }
    }

    /// Allocate the next EAP identifier and advance the counter
    /// (wrapping at 256). The returned byte is what the handler
    /// stamps on the outbound `EAP-Request`.
    pub fn allocate_eap_id(&mut self) -> u8 {
        let id = self.next_eap_id;
        self.next_eap_id = self.next_eap_id.wrapping_add(1);
        id
    }
}

/// Storage trait the handler adapter uses to look up, persist, and
/// retire per-session state.
///
/// The trait is **async** so a future Redis/DynamoDB-backed impl
/// can do I/O inside its methods without resorting to
/// `tokio::task::block_in_place`. The bundled
/// [`InMemorySessionStore`] only needs a `tokio::sync::Mutex`, so
/// its futures resolve immediately.
///
/// All three methods take `&self` because the handler is shared
/// across worker tasks behind an `Arc`.
pub trait SessionStore: Send + Sync + 'static {
    /// Method state-machine type stored in this store.
    type Method: EapMethod;

    /// Insert a fresh session keyed by `id`. Replaces any existing
    /// entry with the same id (which would only happen if the
    /// caller's [`SessionId`] minter returned a collision — vanishingly
    /// unlikely at 128 bits).
    fn insert(
        &self,
        id: SessionId,
        session: Session<Self::Method>,
    ) -> impl std::future::Future<Output = ()> + Send;

    /// Remove and return the session for `id`, if present. The
    /// handler adapter takes the session out for the duration of a
    /// request and re-inserts it on completion (or drops it on
    /// terminal Success/Failure).
    fn take(
        &self,
        id: SessionId,
    ) -> impl std::future::Future<Output = Option<Session<Self::Method>>> + Send;
}

/// Process-local [`SessionStore`] backed by a `tokio::sync::Mutex<HashMap>`.
///
/// Adequate for single-process deployments where the same RADIUS
/// listener handles every request in a session. For HA / multi-process
/// deployments use an out-of-process store (Redis, `DynamoDB`, …) so
/// any worker can serve any session.
///
/// Sessions expire after two idle minutes by default, with at most
/// 4096 stored sessions. Expired entries are indexed by deadline and
/// removed lazily in bounded batches; at
/// capacity the earliest-expiring entry is evicted. Override these
/// limits with [`Self::with_limits`].
pub struct InMemorySessionStore<M: EapMethod> {
    inner: Arc<Mutex<SessionTable<M>>>,
    idle_timeout: Duration,
    capacity: usize,
}

struct StoredSession<M: EapMethod> {
    session: Session<M>,
    expires_at: Instant,
}

struct SessionTable<M: EapMethod> {
    entries: HashMap<SessionId, StoredSession<M>>,
    expirations: BTreeSet<(Instant, SessionId)>,
}

impl<M: EapMethod> SessionTable<M> {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            expirations: BTreeSet::new(),
        }
    }

    fn remove(&mut self, id: SessionId) -> Option<StoredSession<M>> {
        let entry = self.entries.remove(&id)?;
        self.expirations.remove(&(entry.expires_at, id));
        Some(entry)
    }

    fn evict_first(&mut self) {
        if let Some((_, id)) = self.expirations.pop_first() {
            self.entries.remove(&id);
        }
    }

    fn evict_expired(&mut self, now: Instant) {
        for _ in 0..64 {
            if self
                .expirations
                .first()
                .is_none_or(|(deadline, _)| *deadline > now)
            {
                break;
            }
            self.evict_first();
        }
    }
}

impl<M: EapMethod> Default for InMemorySessionStore<M> {
    fn default() -> Self {
        Self::new()
    }
}

impl<M: EapMethod> InMemorySessionStore<M> {
    /// Build an empty in-memory store.
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(Duration::from_secs(120), 4096)
    }

    /// Build a store with an idle timeout and a hard session limit.
    /// Reinserting a session after a round refreshes its idle timeout.
    ///
    /// # Panics
    ///
    /// Panics if `capacity` is zero.
    #[must_use]
    pub fn with_limits(idle_timeout: Duration, capacity: usize) -> Self {
        assert!(capacity > 0, "session capacity must be positive");
        Self {
            inner: Arc::new(Mutex::new(SessionTable::new())),
            idle_timeout,
            capacity,
        }
    }
}

impl<M: EapMethod + 'static> SessionStore for InMemorySessionStore<M> {
    type Method = M;

    async fn insert(&self, id: SessionId, session: Session<Self::Method>) {
        let mut entries = self.inner.lock().await;
        let now = Instant::now();
        entries.evict_expired(now);
        if entries.entries.len() >= self.capacity && !entries.entries.contains_key(&id) {
            entries.evict_first();
        }
        let expires_at = now + self.idle_timeout;
        if let Some(previous) = entries.entries.insert(
            id,
            StoredSession {
                session,
                expires_at,
            },
        ) {
            entries.expirations.remove(&(previous.expires_at, id));
        }
        entries.expirations.insert((expires_at, id));
    }

    async fn take(&self, id: SessionId) -> Option<Session<Self::Method>> {
        self.inner
            .lock()
            .await
            .remove(id)
            .filter(|entry| entry.expires_at > Instant::now())
            .map(|entry| entry.session)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::method::MethodOutcome;

    struct Dummy;
    impl EapMethod for Dummy {
        fn typ(&self) -> radius_tokio::eap::Type {
            radius_tokio::eap::Type::TLS
        }
        fn start<'a>(&'a mut self, _outer: &'a [u8]) -> crate::method::MethodFuture<'a> {
            Box::pin(async move { Ok(MethodOutcome::Continue(vec![])) })
        }
        fn step<'a>(
            &'a mut self,
            _: &'a [u8],
            _outer: &'a [u8],
        ) -> crate::method::MethodFuture<'a> {
            Box::pin(async move { Ok(MethodOutcome::Failure) })
        }
    }

    #[test]
    fn session_id_round_trips_through_bytes() {
        let raw = [0xAB; SessionId::LEN];
        let id = SessionId::from_bytes(&raw).unwrap();
        assert_eq!(id.as_bytes(), &raw);
        assert!(SessionId::from_bytes(&[0u8; 15]).is_none());
        assert!(SessionId::from_bytes(&[0u8; 17]).is_none());
    }

    #[test]
    fn session_allocates_monotonic_then_wraps() {
        let mut s = Session::new(Dummy);
        assert_eq!(s.allocate_eap_id(), 1);
        assert_eq!(s.allocate_eap_id(), 2);
        s.next_eap_id = 255;
        assert_eq!(s.allocate_eap_id(), 255);
        assert_eq!(s.allocate_eap_id(), 0);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn in_memory_store_round_trip() {
        let store: InMemorySessionStore<Dummy> = InMemorySessionStore::new();
        let id = SessionId([1; 16]);
        store.insert(id, Session::new(Dummy)).await;
        assert!(store.take(id).await.is_some());
        assert!(store.take(id).await.is_none());
    }

    #[tokio::test]
    async fn expired_state_cannot_resume_a_session() {
        let store = InMemorySessionStore::with_limits(Duration::ZERO, 2);
        let id = SessionId([1; 16]);
        store.insert(id, Session::new(Dummy)).await;
        assert!(store.take(id).await.is_none());
        assert!(store.inner.lock().await.entries.is_empty());
        assert!(store.inner.lock().await.expirations.is_empty());
    }

    #[tokio::test]
    async fn insert_removes_abandoned_expired_sessions() {
        let store = InMemorySessionStore::with_limits(Duration::ZERO, 2);
        for value in 0..10 {
            store
                .insert(SessionId([value; 16]), Session::new(Dummy))
                .await;
            assert_eq!(store.inner.lock().await.entries.len(), 1);
        }
    }

    #[tokio::test]
    async fn capacity_evicts_earliest_expiring_session() {
        let store = InMemorySessionStore::with_limits(Duration::from_secs(120), 2);
        let first = SessionId([1; 16]);
        let second = SessionId([2; 16]);
        let third = SessionId([3; 16]);
        store.insert(first, Session::new(Dummy)).await;
        store.insert(second, Session::new(Dummy)).await;
        store.insert(third, Session::new(Dummy)).await;
        assert_eq!(store.inner.lock().await.entries.len(), 2);
        assert!(store.take(first).await.is_none());
        assert!(store.take(second).await.is_some());
        assert!(store.take(third).await.is_some());
    }

    #[tokio::test]
    async fn repeated_rounds_keep_one_expiration_per_session() {
        let store = InMemorySessionStore::new();
        let id = SessionId([1; 16]);
        for _ in 0..1000 {
            store.insert(id, Session::new(Dummy)).await;
            let table = store.inner.lock().await;
            assert_eq!(table.entries.len(), 1);
            assert_eq!(table.expirations.len(), 1);
        }
        for _ in 0..1000 {
            let session = store.take(id).await.unwrap();
            assert!(store.inner.lock().await.expirations.is_empty());
            store.insert(id, session).await;
        }
        assert_eq!(store.inner.lock().await.expirations.len(), 1);
    }

    #[test]
    fn expiration_work_is_bounded_and_preserves_live_sessions() {
        let mut table = SessionTable::new();
        let now = Instant::now();
        for counter in 0..129 {
            let id = SessionId([counter; 16]);
            let expires_at = if counter == 128 {
                now + Duration::from_secs(30)
            } else {
                now
            };
            table.entries.insert(
                id,
                StoredSession {
                    session: Session::new(Dummy),
                    expires_at,
                },
            );
            table.expirations.insert((expires_at, id));
        }
        table.evict_expired(now);
        assert_eq!(table.entries.len(), 65);
        assert_eq!(table.expirations.len(), 65);
        table.evict_expired(now);
        assert_eq!(table.entries.len(), 1);
        assert!(table.entries.contains_key(&SessionId([128; 16])));
        assert_eq!(table.expirations.len(), 1);
    }
}
