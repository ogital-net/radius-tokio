use std::collections::{BTreeSet, HashMap};
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::oneshot;

use crate::codec::header::{Code, Header};
use crate::codec::response::Response;
use crate::{CodecError, PacketBuffer, SecretBytes};

/// Default lifetime for retaining an idle target's RADIUS Identifier
/// cursor after its last in-flight request completes. Exceeds the
/// standard 30s server deduplication window (RFC 5080 §2.2.2) so
/// sequential requests to a returning target never collide with cached
/// replies while transient endpoints are reclaimed once expired.
pub(crate) const DEFAULT_IDLE_CURSOR_TTL: Duration = Duration::from_secs(60);

/// Default hard cap on distinct endpoints tracked concurrently across
/// active exchanges and unexpired idle cursors.
pub(crate) const DEFAULT_MAX_TRACKED_PEERS: usize = 16_384;

/// Limits and deadlines for outgoing RADIUS exchanges.
#[derive(Debug, Clone, Copy)]
pub struct ClientConfig {
    /// First UDP response timeout, or the total RadSec response deadline.
    pub initial_timeout: Duration,
    /// UDP retransmissions after the initial send. Not used for RadSec.
    pub max_retries: u8,
    /// UDP timeout multiplier, clamped to at least one.
    pub backoff_multiplier: u32,
    /// Concurrent requests per UDP target or RadSec connection (at most 256).
    pub max_in_flight_per_target: usize,
    /// TCP connection and TLS handshake deadline.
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
    /// never evicted early — contacting a new endpoint while all slots are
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

struct State {
    active: HashMap<SocketAddr, Peer>,
    idle: HashMap<SocketAddr, IdlePeer>,
    idle_expirations: BTreeSet<(Instant, u64, SocketAddr)>,
    next_seq: u64,
    idle_cursor_ttl: Duration,
    max_tracked_peers: usize,
    closed: bool,
}

impl Default for State {
    fn default() -> Self {
        Self::new(DEFAULT_IDLE_CURSOR_TTL, DEFAULT_MAX_TRACKED_PEERS)
    }
}

impl State {
    fn new(idle_cursor_ttl: Duration, max_tracked_peers: usize) -> Self {
        Self {
            active: HashMap::new(),
            idle: HashMap::new(),
            idle_expirations: BTreeSet::new(),
            next_seq: 0,
            idle_cursor_ttl,
            max_tracked_peers,
            closed: false,
        }
    }

    fn remove_idle(&mut self, peer: &SocketAddr) -> Option<IdlePeer> {
        let entry = self.idle.remove(peer)?;
        self.idle_expirations
            .remove(&(entry.expires_at, entry.seq, *peer));
        Some(entry)
    }

    fn evict_expired(&mut self, now: Instant) {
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
    }
}

#[derive(Default)]
pub(crate) struct Registry(Mutex<State>);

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

impl Registry {
    pub(crate) fn new(idle_cursor_ttl: Duration, max_tracked_peers: usize) -> Self {
        Self(Mutex::new(State::new(idle_cursor_ttl, max_tracked_peers)))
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
        let mut state = self.0.lock().expect("exchange registry poisoned");
        if state.closed {
            return Err(ClientError::Closed);
        }
        let now = Instant::now();
        state.evict_expired(now);

        let identifier = if let Some(target) = state.active.get(&peer) {
            if target.pending.len() >= limit {
                return Err(ClientError::InFlightLimit);
            }
            (0..=u8::MAX)
                .map(|offset| target.next_identifier.wrapping_add(offset))
                .find(|identifier| !target.pending.contains_key(identifier))
                .ok_or(ClientError::IdentifierExhausted)?
        } else {
            if limit == 0 {
                return Err(ClientError::InFlightLimit);
            }
            match state.idle.get(&peer) {
                Some(idle_peer) if idle_peer.expires_at > now => idle_peer.next_identifier,
                Some(_) => {
                    state.remove_idle(&peer);
                    if state.active.len() + state.idle.len() >= state.max_tracked_peers {
                        return Err(ClientError::PeerLimit);
                    }
                    0
                }
                None => {
                    if state.active.len() + state.idle.len() >= state.max_tracked_peers {
                        return Err(ClientError::PeerLimit);
                    }
                    0
                }
            }
        };
        let packet = build(identifier)?;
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
        let Ok((header, _)) = Header::parse(packet) else {
            return false;
        };
        let mut state = self.0.lock().expect("exchange registry poisoned");
        let Some(pending) = state
            .active
            .get_mut(&peer)
            .and_then(|target| target.pending.get_mut(&header.identifier))
        else {
            return false;
        };
        if pending.sender.is_none() {
            return false;
        }
        let Some(response) = Response::verify(
            packet,
            pending.code,
            header.identifier,
            &pending.authenticator,
            pending.secret.as_bytes(),
        ) else {
            return false;
        };
        if let Some(sender) = pending.sender.take() {
            let _ = sender.send(Ok(response));
        }
        true
    }

    pub(crate) fn close(&self) {
        let mut state = self.0.lock().expect("exchange registry poisoned");
        state.closed = true;
        for target in state.active.values_mut() {
            for pending in target.pending.values_mut() {
                if let Some(sender) = pending.sender.take() {
                    let _ = sender.send(Err(ClientError::Closed));
                }
            }
        }
    }
}

impl Lease {
    pub(crate) fn is_active(&self) -> bool {
        let state = self.registry.0.lock().expect("exchange registry poisoned");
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
        let mut state = self.registry.0.lock().expect("exchange registry poisoned");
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
            state.evict_expired(now);
            if state.max_tracked_peers == 0 || state.idle_cursor_ttl.is_zero() {
                return;
            }
            let Some(expires_at) = now.checked_add(state.idle_cursor_ttl) else {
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

        let state = registry.0.lock().unwrap();
        assert!(state.active.contains_key(&active_peer));
        assert!(state.idle.contains_key(&peer_a));
        assert!(!state.idle.contains_key(&peer_b));
        assert_eq!(state.active.len() + state.idle.len(), 2);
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
        assert!(registry.0.lock().unwrap().idle.is_empty());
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
    fn expired_idle_cursors_are_reclaimed_after_ttl() {
        let registry = Arc::new(Registry::new(Duration::from_millis(20), 16));
        let peer_a: SocketAddr = "127.0.0.1:1813".parse().unwrap();
        let peer_b: SocketAddr = "127.0.0.2:1813".parse().unwrap();

        let r0 = registry
            .register(peer_a, b"secret", 4, |id| {
                Request::accounting().seal(id, b"secret")
            })
            .unwrap();
        assert_eq!(r0.packet.header().identifier, 0);
        drop(r0);

        // Still retained within TTL.
        assert!(registry.0.lock().unwrap().idle.contains_key(&peer_a));

        std::thread::sleep(Duration::from_millis(35));

        // Activity on another peer lazily sweeps the expired entry.
        let rb = registry
            .register(peer_b, b"secret", 4, |id| {
                Request::accounting().seal(id, b"secret")
            })
            .unwrap();
        drop(rb);
        assert!(!registry.0.lock().unwrap().idle.contains_key(&peer_a));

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
        let state = registry.0.lock().unwrap();
        assert!(!state.active.contains_key(&peer));
        assert!(!state.idle.contains_key(&peer));
    }
}
