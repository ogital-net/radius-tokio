//! Per-source request deduplication and reply retransmit cache.
//!
//! RFC 5080 section 2.2.2 requires a RADIUS server to detect duplicate
//! requests (same NAS retransmitting because it didn't see our reply
//! in time) and resend the cached reply rather than re-running the
//! handler. The cache key is the four-tuple `(src, code, identifier,
//! request-authenticator)`; the value is the previously-sent reply
//! bytes plus an expiry deadline.
//!
//! # Sharding
//!
//! A single `Mutex<HashMap>` would serialize the entire receive loop
//! on its critical section. We split the table into a fixed number of
//! shards (power-of-two for cheap masking) keyed by the bottom bits
//! of the four-tuple's hash, so concurrent traffic from many sources
//! contends only inside its own shard.
//!
//! # Sweep
//!
//! One TTL per listener makes insertion order also expiry order. The
//! periodic sweep and lookup path share bounded FIFO cleanup. Reserve
//! space before calling a handler: a committed database change must not
//! lose its replay record to a later request under memory pressure.

use std::collections::{hash_map::Entry as MapEntry, HashMap, VecDeque};
use std::hash::{BuildHasher, BuildHasherDefault, Hasher};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use tokio::time::Instant;

use crate::codec::header::MAX_PACKET_LEN;
#[allow(unused_imports)] // unused when the `metrics` feature is off
use crate::obs::metrics;

pub(crate) const DEFAULT_DEDUP_BYTES: usize = 64 * 1024 * 1024;
/// Allow for the shared key, expiry queue, hash table slack and Arc headers.
const ENTRY_COST: usize = 320;
pub(crate) const MAX_REPLY_COST: usize = ENTRY_COST + MAX_PACKET_LEN;

/// The four-tuple a RADIUS dedup cache keys on (RFC 5080 section 2.2.2).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Key {
    pub src: SocketAddr,
    pub code: u8,
    pub identifier: u8,
    pub request_authenticator: [u8; 16],
}

#[derive(Debug)]
struct Entry {
    reply: Arc<[u8]>,
    expires_at: Instant,
}

#[derive(Debug, Default)]
struct ReplyShard {
    entries: HashMap<Arc<Key>, Entry>,
    expirations: VecDeque<(Instant, Arc<Key>)>,
}

impl ReplyShard {
    fn evict_expired(&mut self, now: Instant) -> usize {
        let mut released = 0;
        for _ in 0..64 {
            if self
                .expirations
                .front()
                .is_none_or(|(deadline, _)| *deadline > now)
            {
                break;
            }
            if let Some((deadline, key)) = self.expirations.pop_front() {
                released += ENTRY_COST;
                if let MapEntry::Occupied(entry) = self.entries.entry(key) {
                    if entry.get().expires_at == deadline {
                        released += entry.remove().reply.len();
                    }
                }
            }
        }
        released
    }

    #[cfg(feature = "metrics")]
    #[allow(clippy::cast_precision_loss)]
    fn report_size(&self, index: usize) {
        gauge!(metrics::DEDUP_CACHE_SIZE, self.entries.len() as f64, "shard" => index.to_string());
    }
}

/// Number of shards. 16 is plenty for the throughput levels this
/// crate targets and keeps the per-shard map small.
const SHARD_COUNT: usize = 16;
const SHARD_MASK: usize = SHARD_COUNT - 1;

type RequestGate = tokio::sync::Mutex<RequestCleanup>;
type RequestShard = Arc<Mutex<HashMap<Key, Weak<RequestGate>>>>;

#[derive(Debug)]
struct RequestCleanup {
    gate: Weak<RequestGate>,
    shard: RequestShard,
    key: Key,
}

impl Drop for RequestCleanup {
    fn drop(&mut self) {
        let mut shard = self
            .shard
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if shard
            .get(&self.key)
            .is_some_and(|gate| Weak::ptr_eq(gate, &self.gate))
        {
            shard.remove(&self.key);
        }
    }
}

/// Held while processing a request; releases its lock before its gate.
pub(crate) struct RequestReservation {
    _guard: tokio::sync::OwnedMutexGuard<RequestCleanup>,
}

/// Bounded-lifetime, sharded dedup + retransmit cache.
#[derive(Debug)]
pub(crate) struct DedupCache {
    shards: [Mutex<ReplyShard>; SHARD_COUNT],
    in_flight: [RequestShard; SHARD_COUNT],
    ttl: Duration,
    available: AtomicUsize,
}

/// A cancelled or dropped request gives back its entire reservation.
pub(crate) struct ReplyPermit<'a> {
    cache: &'a DedupCache,
    refund: usize,
}

impl Drop for ReplyPermit<'_> {
    fn drop(&mut self) {
        self.cache.release(self.refund);
    }
}

impl ReplyPermit<'_> {
    pub(crate) fn store(mut self, key: Key, reply: &[u8]) {
        if self.refund == 0 {
            return;
        }
        let idx = DedupCache::shard_for(&key);
        let mut shard = self.cache.shards[idx]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        if shard
            .entries
            .get(&key)
            .is_some_and(|entry| entry.expires_at > now)
        {
            return;
        }
        let expires_at = now + self.cache.ttl;
        let key = Arc::new(key);
        let entry = Entry {
            reply: Arc::from(reply),
            expires_at,
        };
        self.refund -= ENTRY_COST + reply.len();
        if let Some(previous) = shard.entries.insert(Arc::clone(&key), entry) {
            self.refund += previous.reply.len();
        }
        shard.expirations.push_back((expires_at, key));
        #[cfg(feature = "metrics")]
        shard.report_size(idx);
    }
}

impl DedupCache {
    #[cfg(test)]
    pub(crate) fn new(ttl: Duration) -> Self {
        Self::with_budget(ttl, DEFAULT_DEDUP_BYTES)
    }

    pub(crate) fn with_budget(ttl: Duration, bytes: usize) -> Self {
        Self {
            shards: std::array::from_fn(|_| Mutex::new(ReplyShard::default())),
            in_flight: std::array::from_fn(|_| Arc::new(Mutex::new(HashMap::new()))),
            ttl,
            available: AtomicUsize::new(bytes),
        }
    }

    pub(crate) fn reserve_reply(&self) -> Option<ReplyPermit<'_>> {
        let refund = if self.ttl.is_zero() {
            0
        } else {
            MAX_REPLY_COST
        };
        if refund != 0 {
            let mut swept = false;
            let mut free = self.available.load(Ordering::Relaxed);
            loop {
                if let Some(next) = free.checked_sub(refund) {
                    match self.available.compare_exchange_weak(
                        free,
                        next,
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    ) {
                        Ok(_) => break,
                        Err(actual) => free = actual,
                    }
                } else {
                    if swept {
                        return None;
                    }
                    self.reclaim_expired_for(refund);
                    swept = true;
                    free = self.available.load(Ordering::Relaxed);
                }
            }
        }
        Some(ReplyPermit {
            cache: self,
            refund,
        })
    }

    fn reclaim_expired_for(&self, needed: usize) {
        let now = Instant::now();
        for idx in 0..SHARD_COUNT {
            if self.available.load(Ordering::Relaxed) >= needed {
                break;
            }
            let mut shard = self.shards[idx]
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if shard.expirations.is_empty() {
                continue;
            }
            let released = shard.evict_expired(now);
            self.release(released);
            #[cfg(feature = "metrics")]
            if released != 0 {
                shard.report_size(idx);
            }
        }
    }

    fn release(&self, bytes: usize) {
        if bytes != 0 {
            self.available.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    fn shard_for(key: &Key) -> usize {
        let mut h = BuildHasherDefault::<std::collections::hash_map::DefaultHasher>::default()
            .build_hasher();
        std::hash::Hash::hash(key, &mut h);
        // SHARD_MASK fits in usize on every supported target; the
        // mask discards the high bits we care nothing about.
        #[allow(clippy::cast_possible_truncation)]
        let bucket = h.finish() as usize;
        bucket & SHARD_MASK
    }

    /// Serialize processing of one request key, releasing on cancellation.
    pub(crate) async fn lock_request(&self, key: &Key) -> RequestReservation {
        let request_shard = &self.in_flight[Self::shard_for(key)];
        let gate = {
            let mut shard = request_shard
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(gate) = shard.get(key).and_then(Weak::upgrade) {
                gate
            } else {
                let gate = Arc::new_cyclic(|gate| {
                    tokio::sync::Mutex::new(RequestCleanup {
                        gate: gate.clone(),
                        shard: Arc::clone(request_shard),
                        key: key.clone(),
                    })
                });
                shard.insert(key.clone(), Arc::downgrade(&gate));
                gate
            }
        };
        RequestReservation {
            _guard: gate.lock_owned().await,
        }
    }

    /// Look up a cached reply. Returns `None` on miss or expiry.
    ///
    /// On a hit the returned handle is a cheap [`Arc`] clone - no
    /// allocation, no copy of the reply bytes.
    pub(crate) fn lookup(&self, key: &Key) -> Option<Arc<[u8]>> {
        if self.ttl.is_zero() {
            return None;
        }
        let idx = Self::shard_for(key);
        // Lock-poison recovery: we own the data, a poisoned lock just
        // means a previous holder panicked. The cache is best-effort
        // anyway - fall back to the inner data.
        let mut shard = self.shards[idx]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        let released = shard.evict_expired(now);
        self.release(released);
        #[cfg(feature = "metrics")]
        if released != 0 {
            shard.report_size(idx);
        }
        shard
            .entries
            .get(key)
            .filter(|entry| entry.expires_at > now)
            .map(|entry| Arc::clone(&entry.reply))
    }

    #[cfg(test)]
    fn insert(&self, key: Key, reply: &[u8]) {
        self.reserve_reply().unwrap().store(key, reply);
    }

    /// Reclaim expired replies even when a burst is followed by silence.
    pub(crate) async fn sweep_expired(&self) {
        let now = Instant::now();
        loop {
            let mut more = false;
            for idx in 0..SHARD_COUNT {
                let mut shard = self.shards[idx]
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if shard.expirations.capacity() == 0 {
                    continue;
                }
                let released = shard.evict_expired(now);
                self.release(released);
                #[cfg(feature = "metrics")]
                if released != 0 {
                    shard.report_size(idx);
                }
                if shard.expirations.is_empty() {
                    *shard = ReplyShard::default();
                } else if shard
                    .expirations
                    .front()
                    .is_some_and(|(deadline, _)| *deadline <= now)
                {
                    more = true;
                } else if shard.expirations.capacity() > 1024
                    && shard.expirations.len() < shard.expirations.capacity() / 8
                {
                    let spare = shard.expirations.len() * 2;
                    shard.expirations.shrink_to(spare);
                    shard.entries.shrink_to(spare);
                }
            }
            if !more {
                return;
            }
            tokio::task::yield_now().await;
        }
    }

    /// Test-only: total live entries across every shard.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| shard.lock().unwrap().entries.len())
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn key(id: u8) -> Key {
        Key {
            src: SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 12345),
            code: 1,
            identifier: id,
            request_authenticator: [id; 16],
        }
    }

    #[test]
    fn miss_then_hit() {
        let cache = DedupCache::new(Duration::from_secs(30));
        assert!(cache.lookup(&key(1)).is_none());
        cache.insert(key(1), b"reply-bytes");
        assert_eq!(&*cache.lookup(&key(1)).unwrap(), b"reply-bytes");
    }

    #[test]
    fn disabled_retention_uses_no_budget() {
        let cache = DedupCache::with_budget(Duration::ZERO, 0);
        cache.insert(key(2), b"x");
        assert!(cache.lookup(&key(2)).is_none());
        assert_eq!(cache.len(), 0);
        assert_eq!(cache.available.load(Ordering::Relaxed), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn superseded_expiry_refunds_only_the_old_record() {
        let ttl = Duration::from_secs(1);
        let cache = DedupCache::new(ttl);
        cache.insert(key(1), b"old");
        tokio::time::advance(ttl).await;
        cache.insert(key(1), b"replacement");
        cache.sweep_expired().await;
        assert_eq!(&*cache.lookup(&key(1)).unwrap(), b"replacement");
        assert_eq!(
            cache.available.load(Ordering::Relaxed),
            DEFAULT_DEDUP_BYTES - ENTRY_COST - b"replacement".len()
        );
        tokio::time::advance(ttl).await;
        assert!(cache.lookup(&key(1)).is_none());
        assert_eq!(cache.available.load(Ordering::Relaxed), DEFAULT_DEDUP_BYTES);
    }

    #[tokio::test(start_paused = true)]
    async fn idle_sweep_releases_expired_replies_and_empty_tables() {
        let cache = DedupCache::new(Duration::from_secs(1));
        cache.insert(key(1), b"reply");
        assert_eq!(cache.len(), 1);
        tokio::time::advance(Duration::from_secs(1)).await;
        cache.sweep_expired().await;
        assert_eq!(cache.len(), 0);
        assert_eq!(cache.available.load(Ordering::Relaxed), DEFAULT_DEDUP_BYTES);
        assert!(cache
            .shards
            .iter()
            .all(|shard| shard.lock().unwrap().entries.capacity() == 0));

        let live = DedupCache::new(Duration::from_secs(30));
        live.insert(key(2), b"live");
        live.sweep_expired().await;
        assert_eq!(&*live.lookup(&key(2)).unwrap(), b"live");
    }

    #[test]
    fn capacity_is_reserved_before_work_and_refunded_on_cancel() {
        let cache = DedupCache::with_budget(Duration::from_secs(30), MAX_REPLY_COST);
        let permit = cache.reserve_reply().unwrap();
        assert!(cache.reserve_reply().is_none());
        drop(permit);
        cache.insert(key(1), b"one");
        assert!(cache.reserve_reply().is_none());
        assert_eq!(&*cache.lookup(&key(1)).unwrap(), b"one");
        assert_eq!(cache.available.load(Ordering::Relaxed), MAX_PACKET_LEN - 3);
    }

    #[tokio::test(start_paused = true)]
    async fn reserve_reply_reclaims_expired_entries_across_shards() {
        let ttl = Duration::from_secs(1);
        let cache = DedupCache::with_budget(ttl, MAX_REPLY_COST);
        let first = key(1);
        let other = (2u8..=u8::MAX)
            .map(key)
            .find(|candidate| DedupCache::shard_for(candidate) != DedupCache::shard_for(&first))
            .unwrap();
        cache.insert(first, b"one");
        assert!(cache.reserve_reply().is_none());

        // Advance past expiry without calling `sweep_expired()`. Looking up a
        // key in a different shard will not sweep `first`'s shard, so
        // `reserve_reply()` must reclaim expired entries across shards itself.
        tokio::time::advance(ttl).await;
        assert!(cache.lookup(&other).is_none());
        let permit = cache
            .reserve_reply()
            .expect("reserve_reply should reclaim expired entry from another shard");
        permit.store(other.clone(), b"two");
        assert_eq!(&*cache.lookup(&other).unwrap(), b"two");
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn distinct_keys_independent() {
        let cache = DedupCache::new(Duration::from_secs(30));
        cache.insert(key(1), b"a");
        cache.insert(key(2), b"b");
        assert_eq!(&*cache.lookup(&key(1)).unwrap(), b"a");
        assert_eq!(&*cache.lookup(&key(2)).unwrap(), b"b");
    }

    #[test]
    fn duplicates_keep_one_expiration_per_reply() {
        let cache = DedupCache::new(Duration::from_secs(30));
        for _ in 0..100 {
            cache.insert(key(1), b"latest reply");
        }
        let shard = cache.shards[DedupCache::shard_for(&key(1))].lock().unwrap();
        assert_eq!(shard.entries.len(), 1);
        assert_eq!(shard.expirations.len(), 1);
        assert_eq!(shard.expirations[0].0, shard.entries[&key(1)].expires_at);
        assert_eq!(*shard.expirations[0].1, key(1));
    }

    #[test]
    fn expiration_cleanup_is_bounded_and_preserves_live_replies() {
        let mut shard = ReplyShard::default();
        let now = Instant::now();
        for identifier in 0..129 {
            let expires_at = if identifier == 128 {
                now + Duration::from_secs(30)
            } else {
                now
            };
            let stored_key = Arc::new(key(identifier));
            shard.entries.insert(
                Arc::clone(&stored_key),
                Entry {
                    reply: Arc::from(b"reply".as_slice()),
                    expires_at,
                },
            );
            shard.expirations.push_back((expires_at, stored_key));
        }
        shard.evict_expired(now);
        assert_eq!(shard.entries.len(), 65);
        assert_eq!(shard.expirations.len(), 65);
        shard.evict_expired(now);
        assert_eq!(shard.entries.len(), 1);
        assert!(shard.entries.contains_key(&key(128)));
        assert_eq!(shard.expirations.len(), 1);
    }

    #[tokio::test]
    async fn cancellation_releases_request_reservation() {
        use std::future::Future;
        use std::task::Poll;

        let cache = DedupCache::new(Duration::from_secs(30));
        let request_key = key(1);
        let owner = cache.lock_request(&request_key).await;
        let mut waiter = Box::pin(cache.lock_request(&request_key));
        assert!(
            std::future::poll_fn(|cx| Poll::Ready(waiter.as_mut().poll(cx)))
                .await
                .is_pending()
        );
        drop(owner);
        let next = tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("reservation must release on cancellation");
        drop(next);
        drop(cache.lock_request(&key(2)).await);
        let retained: usize = cache
            .in_flight
            .iter()
            .map(|shard| shard.lock().unwrap().len())
            .sum();
        assert_eq!(retained, 0);
    }

    #[tokio::test]
    async fn cancelling_waiter_and_owner_removes_reservation_metadata() {
        use std::future::Future;
        use std::task::Poll;

        let cache = DedupCache::new(Duration::from_secs(30));
        let request_key = key(1);
        let owner = cache.lock_request(&request_key).await;
        let mut waiter = Box::pin(cache.lock_request(&request_key));
        assert!(
            std::future::poll_fn(|cx| Poll::Ready(waiter.as_mut().poll(cx)))
                .await
                .is_pending()
        );
        drop(waiter);
        assert_eq!(
            cache.in_flight[DedupCache::shard_for(&request_key)]
                .lock()
                .unwrap()
                .len(),
            1
        );
        drop(owner);
        assert!(cache.in_flight[DedupCache::shard_for(&request_key)]
            .lock()
            .unwrap()
            .is_empty());
    }
}
