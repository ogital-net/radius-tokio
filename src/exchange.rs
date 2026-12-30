use std::collections::{BTreeSet, HashMap};
use std::hash::{BuildHasher, RandomState};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tokio::sync::{oneshot, Semaphore};
use tokio::time::Instant;

use crate::codec::header::{Code, Header};
use crate::codec::response::Response;
use crate::{CodecError, PacketBuffer, SecretBytes};

/// Default lifetime for retaining an idle target's RADIUS Identifier
/// cursor after its last in-flight request completes. Exceeds the
/// standard 30s server deduplication window (RFC 5080 section 2.2.2) so
/// sequential requests to a returning target never collide with cached
/// replies while transient endpoints are reclaimed once expired.
pub(crate) const DEFAULT_IDLE_CURSOR_TTL: Duration = Duration::from_secs(60);

/// Default hard cap on distinct endpoints tracked concurrently across
/// active exchanges and unexpired idle cursors.
pub(crate) const DEFAULT_MAX_TRACKED_PEERS: usize = 16_384;

/// Limits and deadlines for outgoing RADIUS exchanges.
#[derive(Debug, Clone, Copy)]
pub struct ClientConfig {
    /// First UDP or DTLS response timeout, or the total RadSec response
    /// deadline.
    pub initial_timeout: Duration,
    /// UDP and DTLS retransmissions after the initial send. Not used for
    /// RadSec.
    pub max_retries: u8,
    /// UDP and DTLS timeout multiplier, clamped to at least one.
    pub backoff_multiplier: u32,
    /// Concurrent requests per UDP target, DTLS session, or RadSec
    /// connection (at most 256).
    pub max_in_flight_per_target: usize,
    /// TCP/TLS or DTLS connection and handshake deadline.
    pub connect_timeout: Duration,
    /// How long to retain an idle target's exact RADIUS Identifier cursor
    /// after its last in-flight request finishes. Should be at least as
    /// long as the server's deduplication window (typically 30s). Setting
    /// this to `Duration::ZERO` disables idle cursor retention, which
    /// allows returning targets to restart at identifier `0` and may cause
    /// servers to treat identical accounting updates within their
    /// deduplication window as duplicates.
    pub idle_cursor_ttl: Duration,
    /// Maximum number of distinct endpoints tracked concurrently across
    /// active requests and unexpired idle cursors. Unexpired cursors are
    /// never evicted early - contacting a new endpoint while all slots are
    /// occupied by active or unexpired endpoints returns
    /// [`ClientError::PeerLimit`] until an idle cursor expires after
    /// `idle_cursor_ttl`, preventing silent accounting deduplication.
    pub max_tracked_peers: usize,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            initial_timeout: Duration::from_secs(1),
            max_retries: 2,
            backoff_multiplier: 2,
            max_in_flight_per_target: 16,
            connect_timeout: Duration::from_secs(30),
            idle_cursor_ttl: DEFAULT_IDLE_CURSOR_TTL,
            max_tracked_peers: DEFAULT_MAX_TRACKED_PEERS,
        }
    }
}

/// Failure to send or complete an outgoing exchange.
///
/// Invalid UDP replies are discarded until the deadline. Access-Reject and
/// CoA-NAK are verified responses, not errors.
#[derive(Debug)]
pub enum ClientError {
    /// Network or TLS failure. A request may have reached the peer.
    Io(io::Error),
    /// Request construction failed before transmission.
    Codec(CodecError),
    /// No valid response arrived before the deadline.
    Timeout,
    /// Configured per-peer concurrency limit reached.
    InFlightLimit,
    /// Configured tracked-endpoint cursor limit reached while all retained
    /// endpoints are active or still within `idle_cursor_ttl`.
    PeerLimit,
    /// All 256 identifiers are occupied.
    IdentifierExhausted,
    /// The transport is closed.
    Closed,
}

impl std::fmt::Display for ClientError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "i/o: {error}"),
            Self::Codec(error) => write!(formatter, "codec: {error}"),
            Self::Timeout => formatter.write_str("no valid response within the request deadline"),
            Self::InFlightLimit => formatter.write_str("per-peer in-flight limit reached"),
            Self::PeerLimit => formatter.write_str("tracked endpoint limit reached"),
            Self::IdentifierExhausted => {
                formatter.write_str("all RADIUS identifiers are in flight")
            }
            Self::Closed => formatter.write_str("transport closed"),
        }
    }
}

impl std::error::Error for ClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Codec(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for ClientError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<CodecError> for ClientError {
    fn from(error: CodecError) -> Self {
        Self::Codec(error)
    }
}

struct Pending {
    sender: Option<oneshot::Sender<Result<Response, ClientError>>>,
    code: Code,
    authenticator: [u8; 16],
    secret: SecretBytes,
}

#[derive(Default)]
struct Peer {
    next_identifier: u8,
    pending: HashMap<u8, Pending>,
}

struct IdlePeer {
    next_identifier: u8,
    expires_at: Instant,
    seq: u64,
}

#[derive(Default)]
struct State {
    active: HashMap<SocketAddr, Peer>,
    idle: HashMap<SocketAddr, IdlePeer>,
    idle_expirations: BTreeSet<(Instant, u64, SocketAddr)>,
    next_seq: u64,
}

impl State {
    fn remove_idle(&mut self, peer: &SocketAddr) -> Option<IdlePeer> {
        let entry = self.idle.remove(peer)?;
        self.idle_expirations
            .remove(&(entry.expires_at, entry.seq, *peer));
        Some(entry)
    }

    fn evict_expired(&mut self, now: Instant, slots: &Semaphore) {
        let before = self.idle.len();
        for _ in 0..64 {
            if self
                .idle_expirations
                .first()
                .is_none_or(|(deadline, _, _)| *deadline > now)
            {
                break;
            }
            if let Some((_, _, oldest)) = self.idle_expirations.pop_first() {
                self.idle.remove(&oldest);
            }
        }
        if before != self.idle.len() {
            slots.add_permits(before - self.idle.len());
        }
    }
}

pub(crate) struct Registry {
    shards: Box<[Mutex<State>]>,
    hash: RandomState,
    slots: Semaphore,
    idle_cursor_ttl: Duration,
    closed: AtomicBool,
}

impl Default for Registry {
    fn default() -> Self {
        Self::new(DEFAULT_IDLE_CURSOR_TTL, DEFAULT_MAX_TRACKED_PEERS)
    }
}

pub(crate) struct Registration {
    pub(crate) lease: Arc<Lease>,
    pub(crate) receiver: oneshot::Receiver<Result<Response, ClientError>>,
    pub(crate) packet: PacketBuffer,
}

pub(crate) struct Lease {
    registry: Arc<Registry>,
    peer: SocketAddr,
    identifier: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeliverOutcome {
    Delivered,
    Unmatched,
    Malformed,
    InvalidResponse,
}

impl Registry {
    pub(crate) fn new(idle_cursor_ttl: Duration, max_tracked_peers: usize) -> Self {
        Self {
            shards: (0..max_tracked_peers.clamp(1, 16))
                .map(|_| Mutex::default())
                .collect(),
            hash: RandomState::new(),
            slots: Semaphore::new(max_tracked_peers.min(Semaphore::MAX_PERMITS)),
            idle_cursor_ttl,
            closed: AtomicBool::new(false),
        }
    }

    fn shard(&self, peer: SocketAddr) -> usize {
        if self.shards.len() == 1 {
            return 0;
        }
        usize::from(self.hash.hash_one(peer).to_le_bytes()[0]) % self.shards.len()
    }

    fn lock(&self, peer: SocketAddr) -> MutexGuard<'_, State> {
        self.shards[self.shard(peer)]
            .lock()
            .expect("exchange registry poisoned")
    }

    fn reclaim_expired(&self) {
        let now = Instant::now();
        for shard in &self.shards {
            shard
                .lock()
                .expect("exchange registry poisoned")
                .evict_expired(now, &self.slots);
        }
    }

    pub(crate) fn register<F>(
        self: &Arc<Self>,
        peer: SocketAddr,
        secret: &[u8],
        limit: usize,
        build: F,
    ) -> Result<Registration, ClientError>
    where
        F: FnOnce(u8) -> Result<PacketBuffer, CodecError>,
    {
        let mut swept = false;
        let (mut state, identifier, new_slot) = loop {
            let mut state = self.lock(peer);
            if self.closed.load(Ordering::Acquire) {
                return Err(ClientError::Closed);
            }
            if limit == 0 {
                return Err(ClientError::InFlightLimit);
            }
            let now = Instant::now();
            state.evict_expired(now, &self.slots);
            if let Some(target) = state.active.get(&peer) {
                if target.pending.len() >= limit {
                    return Err(ClientError::InFlightLimit);
                }
                let identifier = (0..=u8::MAX)
                    .map(|offset| target.next_identifier.wrapping_add(offset))
                    .find(|identifier| !target.pending.contains_key(identifier))
                    .ok_or(ClientError::IdentifierExhausted)?;
                break (state, identifier, None);
            }
            if let Some(idle) = state.idle.get(&peer) {
                let identifier = if idle.expires_at > now {
                    idle.next_identifier
                } else {
                    0
                };
                break (state, identifier, None);
            }
            if let Ok(permit) = self.slots.try_acquire() {
                break (state, 0, Some(permit));
            }
            if swept {
                return Err(ClientError::PeerLimit);
            }
            drop(state);
            self.reclaim_expired();
            swept = true;
        };
        let packet = build(identifier)?;
        if let Some(permit) = new_slot {
            permit.forget();
        }
        let header = packet.header();
        state.remove_idle(&peer);
        let target = state.active.entry(peer).or_default();
        target.next_identifier = identifier.wrapping_add(1);
        let (sender, receiver) = oneshot::channel();
        target.pending.insert(
            identifier,
            Pending {
                sender: Some(sender),
                code: header.code,
                authenticator: header.authenticator,
                secret: secret.into(),
            },
        );
        Ok(Registration {
            lease: Arc::new(Lease {
                registry: Arc::clone(self),
                peer,
                identifier,
            }),
            receiver,
            packet,
        })
    }

    pub(crate) fn deliver(&self, peer: SocketAddr, packet: &[u8]) -> bool {
        self.deliver_checked(peer, packet) == DeliverOutcome::Delivered
    }

    pub(crate) fn deliver_checked(&self, peer: SocketAddr, packet: &[u8]) -> DeliverOutcome {
        let Ok((header, _)) = Header::parse(packet) else {
            return DeliverOutcome::Malformed;
        };
        let mut state = self.lock(peer);
        let Some(pending) = state
            .active
            .get_mut(&peer)
            .and_then(|target| target.pending.get_mut(&header.identifier))
            .filter(|pending| {
                pending
                    .sender
                    .as_ref()
                    .is_some_and(|sender| !sender.is_closed())
            })
        else {
            drop(state);
            let packet = &packet[..usize::from(header.length)];
            return match crate::message_authenticator::checked_value_offset(packet) {
                Ok(_) => DeliverOutcome::Unmatched,
                Err(()) => DeliverOutcome::Malformed,
            };
        };
        let Some(response) = Response::verify(
            packet,
            pending.code,
            header.identifier,
            &pending.authenticator,
            pending.secret.as_bytes(),
        ) else {
            return DeliverOutcome::InvalidResponse;
        };
        if let Some(sender) = pending.sender.take() {
            drop(state);
            let _ = sender.send(Ok(response));
        }
        DeliverOutcome::Delivered
    }

    pub(crate) fn close(&self) {
        self.closed.store(true, Ordering::Release);
        for shard in &self.shards {
            let state = std::mem::take(&mut *shard.lock().expect("exchange registry poisoned"));
            for target in state.active.into_values() {
                for pending in target.pending.into_values() {
                    if let Some(sender) = pending.sender {
                        let _ = sender.send(Err(ClientError::Closed));
                    }
                }
            }
        }
    }
}

impl Lease {
    pub(crate) fn is_active(&self) -> bool {
        let state = self.registry.lock(self.peer);
        if self.registry.closed.load(Ordering::Acquire) {
            return false;
        }
        state
            .active
            .get(&self.peer)
            .and_then(|peer| peer.pending.get(&self.identifier))
            .and_then(|pending| pending.sender.as_ref())
            .is_some_and(|sender| !sender.is_closed())
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let mut state = self.registry.lock(self.peer);
        let idle_next_id = if let Some(peer) = state.active.get_mut(&self.peer) {
            peer.pending.remove(&self.identifier);
            if peer.pending.is_empty() {
                state.active.remove(&self.peer).map(|p| p.next_identifier)
            } else {
                None
            }
        } else {
            None
        };
        if let Some(next_identifier) = idle_next_id {
            let now = Instant::now();
            state.evict_expired(now, &self.registry.slots);
            let ttl = self.registry.idle_cursor_ttl;
            let Some(expires_at) = now.checked_add(ttl).filter(|_| !ttl.is_zero()) else {
                self.registry.slots.add_permits(1);
                return;
            };
            state.remove_idle(&self.peer);
            let seq = state.next_seq;
            state.next_seq = state.next_seq.wrapping_add(1);
            state.idle.insert(
                self.peer,
                IdlePeer {
                    next_identifier,
                    expires_at,
                    seq,
                },
            );
            state.idle_expirations.insert((expires_at, seq, self.peer));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::request::Request;

    #[test]
    fn unmatched_replies_ignore_padding_but_reject_duplicate_authenticators() {
        let registry = Registry::default();
        let peer = "127.0.0.1:2083".parse().unwrap();
        let reply = crate::Reply::new(Code::ACCESS_ACCEPT, 7).seal_for(&[3; 16], b"secret");
        let mut padded = reply.as_bytes().to_vec();
        padded.extend_from_slice(&[0xaa; 8]);
        assert_eq!(
            registry.deliver_checked(peer, &padded),
            DeliverOutcome::Unmatched
        );

        let mut duplicate =
            crate::Reply::new(Code::ACCESS_ACCEPT, 7).without_message_authenticator();
        for _ in 0..2 {
            duplicate.add_attribute(80, &[0; 16]).unwrap();
        }
        let malformed = duplicate.seal_for(&[3; 16], b"secret");
        assert_eq!(
            registry.deliver_checked(peer, malformed.as_bytes()),
            DeliverOutcome::Malformed
        );
    }

    #[test]
    fn queued_write_retains_identifier_after_caller_cancels() {
        let registry = Arc::new(Registry::default());
        let peer = "127.0.0.1:2083".parse().unwrap();
        let pending = registry
            .register(peer, b"secret", 1, |identifier| {
                Request::access().seal(identifier, b"secret")
            })
            .unwrap();
        let queued = Arc::clone(&pending.lease);
        drop(pending);
        assert!(!queued.is_active());
        assert!(matches!(
            registry.register(peer, b"secret", 1, |identifier| Request::access()
                .seal(identifier, b"secret")),
            Err(ClientError::InFlightLimit)
        ));
        drop(queued);
        assert!(registry
            .register(peer, b"secret", 1, |identifier| Request::access()
                .seal(identifier, b"secret"))
            .is_ok());
    }

    #[test]
    fn identifier_exhaustion_cancellation_and_close() {
        let registry = Arc::new(Registry::default());
        let peer = "127.0.0.1:1812".parse().unwrap();
        let mut pending = Vec::new();
        for _ in 0..256 {
            pending.push(
                registry
                    .register(peer, b"secret", 300, |identifier| {
                        Request::access().seal(identifier, b"secret")
                    })
                    .unwrap(),
            );
        }
        assert!(matches!(
            registry.register(peer, b"secret", 300, |identifier| Request::access()
                .seal(identifier, b"secret")),
            Err(ClientError::IdentifierExhausted)
        ));
        pending.pop();
        assert!(registry
            .register(peer, b"secret", 300, |identifier| Request::access()
                .seal(identifier, b"secret"))
            .is_ok());
        registry.close();
        assert!(matches!(
            pending[0].receiver.try_recv(),
            Ok(Err(ClientError::Closed))
        ));
        assert!(matches!(
            registry.register(peer, b"secret", 300, |identifier| Request::access()
                .seal(identifier, b"secret")),
            Err(ClientError::Closed)
        ));
    }

    #[test]
    fn enforces_tracked_peer_limit_without_evicting_unexpired_cursors() {
        let registry = Arc::new(Registry::new(DEFAULT_IDLE_CURSOR_TTL, 2));
        let active_peer: SocketAddr = "127.0.0.1:1800".parse().unwrap();
        let peer_a: SocketAddr = "127.0.0.1:1801".parse().unwrap();
        let peer_b: SocketAddr = "127.0.0.1:1802".parse().unwrap();

        // Keep one peer active and one peer idle (2/2 tracked slots occupied).
        let _active_reg = registry
            .register(active_peer, b"secret", 4, |id| {
                Request::access().seal(id, b"secret")
            })
            .unwrap();
        let reg_a = registry
            .register(peer_a, b"secret", 4, |id| {
                Request::accounting().seal(id, b"secret")
            })
            .unwrap();
        assert_eq!(reg_a.packet.header().identifier, 0);
        drop(reg_a);

        // A third new endpoint must fail with PeerLimit rather than evicting
        // peer_a's unexpired cursor.
        let err = registry.register(peer_b, b"secret", 4, |id| {
            Request::accounting().seal(id, b"secret")
        });
        assert!(matches!(err, Err(ClientError::PeerLimit)));

        // Both retained peers continue operating without interruption;
        // peer_a advances cleanly to identifier 1.
        let reg_a2 = registry
            .register(peer_a, b"secret", 4, |id| {
                Request::accounting().seal(id, b"secret")
            })
            .unwrap();
        assert_eq!(reg_a2.packet.header().identifier, 1);
        drop(reg_a2);

        assert!(registry.lock(active_peer).active.contains_key(&active_peer));
        assert!(registry.lock(peer_a).idle.contains_key(&peer_a));
        assert!(!registry.lock(peer_b).idle.contains_key(&peer_b));
        assert_eq!(registry.slots.available_permits(), 0);
    }

    #[test]
    fn zero_idle_ttl_disables_idle_cursor_retention() {
        let registry = Arc::new(Registry::new(Duration::ZERO, 1));
        let peer_a: SocketAddr = "127.0.0.1:1801".parse().unwrap();
        let peer_b: SocketAddr = "127.0.0.1:1802".parse().unwrap();

        let reg_a = registry
            .register(peer_a, b"secret", 4, |id| {
                Request::access().seal(id, b"secret")
            })
            .unwrap();
        drop(reg_a);

        // With idle_cursor_ttl == 0, completed peers are not retained in `idle`.
        assert!(registry.lock(peer_a).idle.is_empty());
        let reg_b = registry
            .register(peer_b, b"secret", 4, |id| {
                Request::access().seal(id, b"secret")
            })
            .unwrap();
        assert_eq!(reg_b.packet.header().identifier, 0);
    }

    #[test]
    fn exact_cursors_are_isolated_across_endpoints_within_dedup_window() {
        let registry = Arc::new(Registry::default());
        let peer_a: SocketAddr = "127.0.0.1:1813".parse().unwrap();
        let peer_b: SocketAddr = "127.0.0.2:1813".parse().unwrap();

        // Peer A sends one request (id 0 -> next 1).
        let first_a = registry
            .register(peer_a, b"secret", 4, |id| {
                Request::accounting().seal(id, b"secret")
            })
            .unwrap();
        assert_eq!(first_a.packet.header().identifier, 0);
        drop(first_a);

        // Peer B advances through 256 requests (wrapping next_identifier back to 0).
        for expected in 0..=u8::MAX {
            let reg = registry
                .register(peer_b, b"secret", 4, |id| {
                    Request::accounting().seal(id, b"secret")
                })
                .unwrap();
            assert_eq!(reg.packet.header().identifier, expected);
            drop(reg);
        }

        // Churn through 1,024 additional distinct endpoints within the dedup window.
        for idx in 0..1024u16 {
            let other = SocketAddr::from(([127, 0, 0, 3], 20000 + idx));
            let reg = registry
                .register(other, b"secret", 4, |id| {
                    Request::accounting().seal(id, b"secret")
                })
                .unwrap();
            drop(reg);
        }

        // Peer A's cursor is completely unaffected by Peer B or the other 1,024 peers.
        let second_a = registry
            .register(peer_a, b"secret", 4, |id| {
                Request::accounting().seal(id, b"secret")
            })
            .unwrap();
        assert_eq!(second_a.packet.header().identifier, 1);
        drop(second_a);

        // Peer B's cursor wrapped cleanly to 0 on its 257th request.
        let wrap_b = registry
            .register(peer_b, b"secret", 4, |id| {
                Request::accounting().seal(id, b"secret")
            })
            .unwrap();
        assert_eq!(wrap_b.packet.header().identifier, 0);
    }

    #[test]
    fn concurrent_endpoints_share_one_tracking_limit() {
        let registry = Arc::new(Registry::new(DEFAULT_IDLE_CURSOR_TTL, 3));
        let gate = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            let attempts: Vec<_> = (0..8)
                .map(|index| {
                    let gate = &gate;
                    let registry = &registry;
                    scope.spawn(move || {
                        let peer = SocketAddr::from(([127, 0, 0, 1], 1812 + index));
                        gate.wait();
                        registry.register(peer, b"secret", 1, |id| {
                            Request::accounting().seal(id, b"secret")
                        })
                    })
                })
                .collect();
            let mut accepted = 0;
            for attempt in attempts {
                match attempt.join().unwrap() {
                    Ok(_) => accepted += 1,
                    Err(ClientError::PeerLimit) => {}
                    Err(other) => panic!("unexpected registration failure: {other}"),
                }
            }
            assert_eq!(accepted, 3);
        });
    }

    #[tokio::test(start_paused = true)]
    async fn expired_idle_cursors_are_reclaimed_after_ttl() {
        let registry = Arc::new(Registry::new(Duration::from_millis(20), 2));
        let peer_a: SocketAddr = "127.0.0.1:1813".parse().unwrap();
        let peer_b = (1813..=u16::MAX)
            .map(|port| SocketAddr::from(([127, 0, 0, 2], port)))
            .find(|peer| registry.shard(*peer) != registry.shard(peer_a))
            .unwrap();
        let keep_active = SocketAddr::from(([127, 0, 0, 3], 1813));
        let active = registry
            .register(keep_active, b"secret", 4, |id| {
                Request::accounting().seal(id, b"secret")
            })
            .unwrap();

        let r0 = registry
            .register(peer_a, b"secret", 4, |id| {
                Request::accounting().seal(id, b"secret")
            })
            .unwrap();
        assert_eq!(r0.packet.header().identifier, 0);
        drop(r0);

        // Still retained within TTL.
        assert!(registry.lock(peer_a).idle.contains_key(&peer_a));

        tokio::time::advance(Duration::from_millis(20)).await;

        // A full registry must reclaim an expired slot even in another shard.
        let rb = registry
            .register(peer_b, b"secret", 4, |id| {
                Request::accounting().seal(id, b"secret")
            })
            .unwrap();
        assert!(!registry.lock(peer_a).idle.contains_key(&peer_a));
        drop(active);
        drop(rb);
        tokio::time::advance(Duration::from_millis(20)).await;

        // After TTL expiry, peer_a starts fresh at 0.
        let r_fresh = registry
            .register(peer_a, b"secret", 4, |id| {
                Request::accounting().seal(id, b"secret")
            })
            .unwrap();
        assert_eq!(r_fresh.packet.header().identifier, 0);
    }

    #[test]
    fn failed_build_does_not_leak_peer_entry() {
        let registry = Arc::new(Registry::default());
        let peer: SocketAddr = "127.0.0.1:1899".parse().unwrap();
        let err = registry.register(peer, b"secret", 4, |_| Err(CodecError::WrongPacketType));
        assert!(matches!(err, Err(ClientError::Codec(_))));
        assert_eq!(
            registry.slots.available_permits(),
            DEFAULT_MAX_TRACKED_PEERS
        );
        let state = registry.lock(peer);
        assert!(!state.active.contains_key(&peer));
        assert!(!state.idle.contains_key(&peer));
    }
}
