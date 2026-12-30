//! [`ClientStore`] trait and the bundled [`StaticClients`] implementation.
//!
//! The store is the seam between the library's accept loop and the
//! consumer's notion of "who is allowed to talk to me?". The library
//! never assumes a fixed table - every inbound packet drives a fresh
//! lookup, so adding, updating, or revoking a client is a property of
//! the store implementation rather than a server reload.
//!
//! `lookup_udp` is intentionally async: a database-backed store can
//! await its query, and an in-memory store can return immediately
//! (`async { ... }` compiles to a no-op state machine).
//!
//! # Terminology
//!
//! * **Peer** - the unresolved inbound entity, identified by what
//!   the transport hands us:
//!   * for UDP, the source [`SocketAddr`];
//!   * for `RadSec`, the source [`SocketAddr`] **and** the
//!     validated leaf `tls::PeerCertificate` (with the `radsec` feature).
//! * **Client** - the resolved record (shared secret, policy
//!   flags, ...) the store maps a peer to. Every value of [`Client`]
//!   in this crate refers to an authorized configuration entry -
//!   never to a raw wire address.

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::task::Poll;

use super::client::Client;

/// Identifies the inbound peer of a packet and resolves it to the
/// matching [`Client`] record.
///
/// Implementations must be `Send + Sync + 'static`: the server holds
/// the store inside an `Arc` and shares it across all worker tasks.
pub trait ClientStore: Send + Sync + 'static {
    /// Performs an optional nonblocking admission check on the UDP receive
    /// loop.
    ///
    /// `Ready(None)` is a definitive denial. `Pending` defers to
    /// [`Self::lookup_udp`] on a bounded worker. Do not start I/O or
    /// register a waker here. Async stores need not implement this.
    fn lookup_udp_now(&self, _src: SocketAddr) -> Poll<Option<Arc<Client>>> {
        Poll::Pending
    }

    /// Resolves a UDP packet's source address to a [`Client`].
    ///
    /// Returning `None` causes the packet to be silently dropped per
    /// RFC 2865 section 3. Lookups may run concurrently for different datagrams.
    fn lookup_udp(&self, src: SocketAddr) -> impl Future<Output = Option<Arc<Client>>> + Send;

    /// Performs pre-handshake admission for a `RadSec` (RFC 6614) connection.
    ///
    /// Called immediately after `accept()` on the TCP listener before any
    /// TLS bytes are read. Returning `false` closes the connection without
    /// allocating TLS state; returning `true` lets the mTLS handshake
    /// proceed, with final authorization in
    /// [`Self::lookup_radsec_by_cert`].
    ///
    /// The default implementation returns `false` (denies every peer).
    /// Override this method (for example with a CIDR allow-list or rate
    /// limit) before accepting RadSec connections. [`StaticClients`] admits
    /// any source IP matching a configured CIDR entry.
    #[cfg(feature = "radsec")]
    fn admit_radsec(&self, src: SocketAddr) -> impl Future<Output = bool> + Send {
        let _ = src;
        async { false }
    }

    /// Authorizes a `RadSec` connection after a successful mTLS handshake.
    ///
    /// Called with the peer's source address and presented leaf certificate.
    /// Returning `None` tears down the connection before any RADIUS frames
    /// are exchanged. The default implementation rejects every peer.
    /// [`StaticClients`] provides an IP-only override that ignores the
    /// certificate content.
    #[cfg(feature = "radsec")]
    fn lookup_radsec_by_cert(
        &self,
        src: SocketAddr,
        peer: &crate::tls::PeerCertificate,
    ) -> impl Future<Output = Option<Arc<Client>>> + Send {
        let _ = (src, peer);
        async { None }
    }

    /// Performs pre-handshake admission for a `RADIUS/DTLS` (RFC 7360)
    /// session.
    ///
    /// Called on the listener's receive loop when an initial DTLS
    /// `ClientHello` arrives from an unknown 4-tuple, before allocating
    /// `SSL` state or spawning a session task. Returning `false` drops the
    /// datagram without allocating; returning `true` allows the mTLS
    /// handshake to proceed, with final authorization in
    /// [`Self::lookup_dtls_by_cert`].
    ///
    /// The default implementation returns `false` (denies every peer).
    /// [`StaticClients`] admits any source IP matching a configured CIDR
    /// entry.
    #[cfg(feature = "dtls")]
    fn admit_dtls(&self, src: SocketAddr) -> impl Future<Output = bool> + Send {
        let _ = src;
        async { false }
    }

    /// Authorizes a `RADIUS/DTLS` session after a successful mTLS
    /// handshake.
    ///
    /// Called with the peer's source address and validated leaf
    /// certificate. Returning `None` sends `close_notify` and deletes the
    /// session before any RADIUS packets are processed. Configure the
    /// returned [`Client`] with the RFC 7360 section 2.1 fixed secret
    /// `b"radius/dtls"` unless interoperating with a peer that overrides
    /// it. The default implementation rejects every peer.
    /// [`StaticClients`] resolves by source IP.
    #[cfg(feature = "dtls")]
    fn lookup_dtls_by_cert(
        &self,
        src: SocketAddr,
        peer: &crate::tls::PeerCertificate,
    ) -> impl Future<Output = Option<Arc<Client>>> + Send {
        let _ = (src, peer);
        async { None }
    }
}

/// IPv4-or-IPv6 CIDR prefix used by [`StaticClients`].
///
/// The host bits below the prefix length are masked off at construction
/// time, so the `address` carried by the matcher is the canonical
/// network address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpCidr {
    network: IpAddr,
    prefix_len: u8,
}

/// Errors that can arise when constructing an [`IpCidr`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CidrError {
    /// The prefix length exceeds the address width
    /// (32 for IPv4, 128 for IPv6).
    PrefixOutOfRange {
        /// Width of the address in bits (32 or 128).
        max: u8,
        /// The supplied, invalid prefix length.
        actual: u8,
    },
}

impl std::fmt::Display for CidrError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CidrError::PrefixOutOfRange { max, actual } => {
                write!(f, "prefix length {actual} exceeds maximum {max}")
            }
        }
    }
}

impl std::error::Error for CidrError {}

impl IpCidr {
    /// Creates a new CIDR prefix with host bits masked off.
    ///
    /// # Errors
    ///
    /// Returns [`CidrError::PrefixOutOfRange`] if `prefix_len` exceeds
    /// the address width (32 for IPv4, 128 for IPv6).
    pub fn new(address: IpAddr, prefix_len: u8) -> Result<Self, CidrError> {
        let max = match address {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix_len > max {
            return Err(CidrError::PrefixOutOfRange {
                max,
                actual: prefix_len,
            });
        }
        let network = match address {
            IpAddr::V4(v4) => IpAddr::V4(mask_v4(v4, prefix_len)),
            IpAddr::V6(v6) => IpAddr::V6(mask_v6(v6, prefix_len)),
        };
        Ok(Self {
            network,
            prefix_len,
        })
    }

    /// Creates a `/32` IPv4 or `/128` IPv6 entry matching a single host.
    #[must_use]
    #[allow(clippy::missing_panics_doc)] // full prefix length is always within address width
    pub fn host(address: IpAddr) -> Self {
        let prefix_len = match address {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        // Host bits are already absent at full prefix; cannot fail.
        Self::new(address, prefix_len).expect("full-prefix CIDR is always valid")
    }

    /// Returns `true` if `addr` falls within this prefix.
    ///
    /// Mixing IPv4 and IPv6 always returns `false`.
    #[must_use]
    pub fn contains(&self, addr: IpAddr) -> bool {
        match (self.network, addr) {
            (IpAddr::V4(net), IpAddr::V4(candidate)) => mask_v4(candidate, self.prefix_len) == net,
            (IpAddr::V6(net), IpAddr::V6(candidate)) => mask_v6(candidate, self.prefix_len) == net,
            _ => false,
        }
    }

    /// Returns the prefix length in bits.
    #[must_use]
    pub fn prefix_len(&self) -> u8 {
        self.prefix_len
    }
}

fn mask_v4(addr: Ipv4Addr, prefix_len: u8) -> Ipv4Addr {
    if prefix_len == 0 {
        return Ipv4Addr::UNSPECIFIED;
    }
    let bits = u32::from(addr);
    let mask = u32::MAX << (32 - prefix_len);
    Ipv4Addr::from(bits & mask)
}

fn mask_v6(addr: Ipv6Addr, prefix_len: u8) -> Ipv6Addr {
    if prefix_len == 0 {
        return Ipv6Addr::UNSPECIFIED;
    }
    let bits = u128::from(addr);
    let mask = u128::MAX << (128 - prefix_len);
    Ipv6Addr::from(bits & mask)
}

/// Immutable, CIDR-keyed [`ClientStore`].
///
/// Built up front via [`StaticClients::builder`]. Large host-only tables
/// use an address index. Small tables and networks are scanned in order.
///
/// Entries are searched in insertion order; the first matching CIDR
/// wins, so callers should add more-specific prefixes before broader
/// ones.
#[derive(Debug)]
pub struct StaticClients {
    entries: StaticEntries,
}

#[derive(Debug)]
enum StaticEntries {
    Ordered(Vec<(IpCidr, Arc<Client>)>),
    Hosts(HashMap<IpAddr, Arc<Client>>),
}

impl StaticClients {
    /// Creates a new [`StaticClientsBuilder`].
    #[must_use]
    pub fn builder() -> StaticClientsBuilder {
        StaticClientsBuilder {
            entries: Vec::new(),
        }
    }

    fn find(&self, ip: IpAddr) -> Option<&Arc<Client>> {
        match &self.entries {
            StaticEntries::Hosts(hosts) => hosts.get(&ip),
            StaticEntries::Ordered(entries) => entries
                .iter()
                .find(|(cidr, _)| cidr.contains(ip))
                .map(|(_, client)| client),
        }
    }
}

impl ClientStore for StaticClients {
    fn lookup_udp_now(&self, src: SocketAddr) -> Poll<Option<Arc<Client>>> {
        Poll::Ready(self.find(src.ip()).cloned())
    }

    fn lookup_udp(&self, src: SocketAddr) -> impl Future<Output = Option<Arc<Client>>> + Send {
        std::future::ready(self.find(src.ip()).cloned())
    }

    /// Admits a `RadSec` peer if its source IP matches a configured CIDR
    /// entry.
    #[cfg(feature = "radsec")]
    fn admit_radsec(&self, src: SocketAddr) -> impl Future<Output = bool> + Send {
        std::future::ready(self.find(src.ip()).is_some())
    }

    /// Resolves the post-handshake client by source IP, ignoring certificate
    /// content beyond TLS chain validation.
    #[cfg(feature = "radsec")]
    fn lookup_radsec_by_cert(
        &self,
        src: SocketAddr,
        _peer: &crate::tls::PeerCertificate,
    ) -> impl Future<Output = Option<Arc<Client>>> + Send {
        // Same key as the UDP path.
        self.lookup_udp(src)
    }

    /// Admits a `RADIUS/DTLS` peer if its source IP matches a configured
    /// CIDR entry.
    #[cfg(feature = "dtls")]
    fn admit_dtls(&self, src: SocketAddr) -> impl Future<Output = bool> + Send {
        std::future::ready(self.find(src.ip()).is_some())
    }

    /// Resolves the post-handshake DTLS client by source IP, ignoring
    /// certificate content beyond DTLS chain validation.
    #[cfg(feature = "dtls")]
    fn lookup_dtls_by_cert(
        &self,
        src: SocketAddr,
        _peer: &crate::tls::PeerCertificate,
    ) -> impl Future<Output = Option<Arc<Client>>> + Send {
        self.lookup_udp(src)
    }
}

/// Fluent builder for [`StaticClients`].
#[derive(Debug)]
pub struct StaticClientsBuilder {
    entries: Vec<(IpCidr, Arc<Client>)>,
}

impl StaticClientsBuilder {
    /// Appends a `(cidr, client)` entry.
    #[must_use]
    pub fn add(mut self, cidr: IpCidr, client: Arc<Client>) -> Self {
        self.entries.push((cidr, client));
        self
    }

    /// Builds the [`StaticClients`] table.
    #[must_use]
    pub fn build(self) -> StaticClients {
        let entries = if self.entries.len() >= 64
            && self.entries.iter().all(|(cidr, _)| {
                matches!(
                    (cidr.network, cidr.prefix_len),
                    (IpAddr::V4(_), 32) | (IpAddr::V6(_), 128)
                )
            }) {
            let mut hosts = HashMap::with_capacity(self.entries.len());
            for (cidr, client) in self.entries {
                hosts.entry(cidr.network).or_insert(client);
            }
            StaticEntries::Hosts(hosts)
        } else {
            StaticEntries::Ordered(self.entries)
        };
        StaticClients { entries }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    fn v4(s: &str) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from_str(s).unwrap())
    }

    fn v6(s: &str) -> IpAddr {
        IpAddr::V6(Ipv6Addr::from_str(s).unwrap())
    }

    #[test]
    fn indexed_hosts_and_mixed_networks_preserve_first_match() {
        let first = Arc::new(Client::new(b"first".as_slice()));
        let second = Arc::new(Client::new(b"second".as_slice()));
        let peer = SocketAddr::from(([10, 0, 0, 1], 1812));
        for prefix in [8, 32] {
            let mut builder = StaticClients::builder()
                .add(IpCidr::new(peer.ip(), prefix).unwrap(), Arc::clone(&first));
            for host in 1..=100 {
                builder = builder.add(
                    IpCidr::host(Ipv4Addr::new(10, 0, 0, host).into()),
                    Arc::clone(&second),
                );
            }
            let store = builder.build();
            assert!(
                matches!(store.lookup_udp_now(peer), Poll::Ready(Some(client)) if Arc::ptr_eq(&client, &first))
            );
            assert!(matches!(
                store.lookup_udp_now(SocketAddr::from(([11, 0, 0, 1], 1812))),
                Poll::Ready(None)
            ));
        }
    }

    #[test]
    fn cidr_contains_ipv4() {
        let c = IpCidr::new(v4("10.0.0.0"), 24).unwrap();
        assert!(c.contains(v4("10.0.0.1")));
        assert!(c.contains(v4("10.0.0.255")));
        assert!(!c.contains(v4("10.0.1.0")));
    }

    #[test]
    fn cidr_masks_host_bits() {
        // 10.0.0.7/24 should normalize to 10.0.0.0/24.
        let c = IpCidr::new(v4("10.0.0.7"), 24).unwrap();
        assert_eq!(c.network, v4("10.0.0.0"));
    }

    #[test]
    fn cidr_zero_prefix_matches_everything() {
        let c = IpCidr::new(v4("1.2.3.4"), 0).unwrap();
        assert!(c.contains(v4("8.8.8.8")));
        assert!(c.contains(v4("0.0.0.0")));
    }

    #[test]
    fn cidr_rejects_oversized_prefix() {
        assert!(matches!(
            IpCidr::new(v4("1.2.3.4"), 33),
            Err(CidrError::PrefixOutOfRange {
                max: 32,
                actual: 33
            }),
        ));
    }

    #[test]
    fn cidr_address_family_mismatch() {
        let c = IpCidr::new(v4("10.0.0.0"), 24).unwrap();
        assert!(!c.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    }

    #[test]
    fn static_clients_lookup() {
        let alpha = Arc::new(Client::new(b"alpha".as_slice()));
        let beta = Arc::new(Client::new(b"beta".as_slice()));
        let store = StaticClients::builder()
            .add(IpCidr::new(v4("10.0.0.0"), 24).unwrap(), Arc::clone(&alpha))
            .add(IpCidr::new(v4("10.0.0.0"), 8).unwrap(), Arc::clone(&beta))
            .build();

        // The future from a StaticClients lookup is immediately ready;
        // we poll it once with a no-op waker rather than pull in a
        // runtime just for this test.
        let hit = poll_now(store.lookup_udp(SocketAddr::new(v4("10.0.0.5"), 0))).expect("hit");
        // First match wins - should be alpha (the /24).
        assert_eq!(hit.id(), alpha.id());

        let hit = poll_now(store.lookup_udp(SocketAddr::new(v4("10.5.0.5"), 0))).expect("hit");
        assert_eq!(hit.id(), beta.id());

        assert!(poll_now(store.lookup_udp(SocketAddr::new(v4("192.168.1.1"), 0))).is_none());
    }

    fn poll_now<F: Future>(fut: F) -> F::Output {
        use std::pin::pin;
        use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

        const VTABLE: RawWakerVTable = RawWakerVTable::new(|_| RAW, |_| {}, |_| {}, |_| {});
        const RAW: RawWaker = RawWaker::new(std::ptr::null(), &VTABLE);
        // SAFETY: the vtable functions are no-ops that ignore the data
        // pointer; satisfying the Waker contract trivially.
        let waker = unsafe { Waker::from_raw(RAW) };
        let mut cx = Context::from_waker(&waker);
        match pin!(fut).poll(&mut cx) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("expected an immediately ready future"),
        }
    }

    #[test]
    fn cidr_contains_ipv6() {
        let c = IpCidr::new(v6("2001:db8::"), 32).unwrap();
        assert!(c.contains(v6("2001:db8::1")));
        assert!(c.contains(v6("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff")));
        assert!(!c.contains(v6("2001:db9::1")));
        assert!(!c.contains(v6("::1")));
    }

    #[test]
    fn cidr_masks_host_bits_ipv6() {
        // 2001:db8::dead:beef/32 should normalize to 2001:db8::/32.
        let c = IpCidr::new(v6("2001:db8::dead:beef"), 32).unwrap();
        assert_eq!(c.network, v6("2001:db8::"));
    }

    #[test]
    fn cidr_masks_host_bits_ipv6_non_byte_aligned() {
        // /35 keeps the high 3 bits of the third 16-bit group.
        // 2001:db8:ffff::/35 normalizes to 2001:db8:e000::/35.
        let c = IpCidr::new(v6("2001:db8:ffff::1"), 35).unwrap();
        assert_eq!(c.network, v6("2001:db8:e000::"));
        assert!(c.contains(v6("2001:db8:e000::")));
        assert!(c.contains(v6("2001:db8:ffff:ffff::1")));
        assert!(!c.contains(v6("2001:db8:dfff::1")));
    }

    #[test]
    fn cidr_zero_prefix_matches_everything_ipv6() {
        let c = IpCidr::new(v6("2001:db8::1"), 0).unwrap();
        assert!(c.contains(v6("::")));
        assert!(c.contains(v6("::1")));
        assert!(c.contains(v6("ffff::1")));
    }

    #[test]
    fn cidr_full_prefix_ipv6_is_host_route() {
        let c = IpCidr::new(v6("2001:db8::1"), 128).unwrap();
        assert!(c.contains(v6("2001:db8::1")));
        assert!(!c.contains(v6("2001:db8::2")));
    }

    #[test]
    fn cidr_rejects_oversized_prefix_ipv6() {
        assert!(matches!(
            IpCidr::new(v6("2001:db8::"), 129),
            Err(CidrError::PrefixOutOfRange {
                max: 128,
                actual: 129,
            }),
        ));
    }

    #[test]
    fn cidr_address_family_mismatch_ipv6_to_ipv4() {
        // Even ::/0 must not swallow IPv4 addresses.
        let c = IpCidr::new(v6("::"), 0).unwrap();
        assert!(!c.contains(v4("10.0.0.1")));
        assert!(!c.contains(v4("0.0.0.0")));
    }

    #[test]
    fn cidr_host_ipv6() {
        let c = IpCidr::host(v6("2001:db8::1"));
        assert_eq!(c.prefix_len(), 128);
        assert!(c.contains(v6("2001:db8::1")));
        assert!(!c.contains(v6("2001:db8::2")));
    }

    #[test]
    fn static_clients_lookup_ipv6() {
        let alpha = Arc::new(Client::new(b"alpha".as_slice()));
        let beta = Arc::new(Client::new(b"beta".as_slice()));
        let store = StaticClients::builder()
            .add(
                IpCidr::new(v6("2001:db8:1::"), 48).unwrap(),
                Arc::clone(&alpha),
            )
            .add(
                IpCidr::new(v6("2001:db8::"), 32).unwrap(),
                Arc::clone(&beta),
            )
            .build();

        // More-specific /48 added first wins inside its range.
        let hit = poll_now(store.lookup_udp(SocketAddr::new(v6("2001:db8:1::5"), 0))).expect("hit");
        assert_eq!(hit.id(), alpha.id());

        // Outside the /48 but inside the /32 falls through to beta.
        let hit = poll_now(store.lookup_udp(SocketAddr::new(v6("2001:db8:2::5"), 0))).expect("hit");
        assert_eq!(hit.id(), beta.id());

        // Outside both prefixes: miss.
        assert!(poll_now(store.lookup_udp(SocketAddr::new(v6("2001:db9::1"), 0))).is_none());

        // IPv4 source must not match an IPv6-only table.
        assert!(poll_now(store.lookup_udp(SocketAddr::new(v4("10.0.0.1"), 0))).is_none());
    }
}
