//! Client records: the per-NAS metadata the server needs to validate
//! and respond to a request.
//!
//! A [`Client`] is what a [`crate::server::ClientStore`] returns when
//! it identifies the source of an inbound packet. The library treats
//! the record as an opaque, immutable value: shared between many
//! in-flight requests via `Arc`, never mutated after construction.

use std::fmt;
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicU64, Ordering};

pub use crate::SecretBytes;

/// Opaque, process-unique identifier for a [`Client`].
///
/// Used by server-level hooks (revocation, metrics tagging,
/// `Server::close_connections_for`) to refer to a client without
/// holding the `Arc`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClientId(NonZeroU64);

impl ClientId {
    /// Allocates a fresh, process-unique identifier.
    ///
    /// # Panics
    ///
    /// Panics if the process-wide counter wraps past `u64::MAX`.
    #[must_use]
    pub fn new() -> Self {
        // Start at 1 so NonZeroU64 invariant always holds.
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let raw = NEXT.fetch_add(1, Ordering::Relaxed);
        // Wrap-around at u64::MAX would yield 0; vanishingly unlikely
        // in any realistic process lifetime.
        let nz = NonZeroU64::new(raw).expect("ClientId allocator wrapped to zero");
        Self(nz)
    }
}

impl Default for ClientId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for ClientId {
    /// Renders the underlying counter as a plain decimal number.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0.get())
    }
}

/// Per-client metadata returned by a [`crate::server::ClientStore`].
///
/// Records are immutable after construction; runtime mutation happens
/// at the store level by publishing a new `Arc<Client>`.
///
/// The library deliberately keeps this record minimal: shared secret,
/// process-unique id, Message-Authenticator enforcement, and
/// Status-Server policy. Any *application*-level policy - NAS-Identifier
/// allow-lists, time-of-day windows, per-NAS attribute filters,
/// quota / rate limits - belongs in the [`Handler`] where it can be
/// expressed against the live request and produce a meaningful
/// rejection (Access-Reject + Reply-Message). Carrying such fields
/// here would make them silent admission gates that drop packets
/// without trace.
///
/// [`Handler`]: crate::server::Handler
#[derive(Debug)]
pub struct Client {
    id: ClientId,
    secret: SecretBytes,
    require_message_authenticator: bool,
    status_server_enabled: bool,
}

impl Client {
    /// Creates a client with the given shared secret.
    ///
    /// Defaults to requiring `Message-Authenticator` (RFC 3579 section 3.2)
    /// on inbound `Access-Request` packets (`BlastRADIUS` / CVE-2024-3596
    /// mitigation). Call [`Self::allow_missing_message_authenticator`] to
    /// opt out for legacy NAS firmware that cannot emit the attribute.
    #[must_use]
    pub fn new(secret: impl Into<SecretBytes>) -> Self {
        Self {
            id: ClientId::new(),
            secret: secret.into(),
            require_message_authenticator: true,
            status_server_enabled: true,
        }
    }

    /// Returns the process-unique identifier for this client.
    #[must_use]
    pub fn id(&self) -> ClientId {
        self.id
    }

    /// Returns the shared secret used to verify authenticators and seal
    /// replies.
    #[must_use]
    pub fn secret(&self) -> &[u8] {
        self.secret.as_bytes()
    }

    /// Returns `true` if inbound `Access-Request` packets without
    /// `Message-Authenticator` (RFC 3579 section 3.2) are dropped.
    ///
    /// Defaults to `true`. Governs only the absent case; a present but
    /// invalid `Message-Authenticator` is always rejected, and packets
    /// carrying `EAP-Message` always require `Message-Authenticator`.
    /// `Accounting-Request` packets are unaffected.
    #[must_use]
    pub fn require_message_authenticator(&self) -> bool {
        self.require_message_authenticator
    }

    /// Permits `Access-Request` packets from this client that omit
    /// `Message-Authenticator`.
    ///
    /// **Insecure.** Without `Message-Authenticator`, an `Access-Request`
    /// has no packet integrity protection and is vulnerable to `BlastRADIUS`
    /// (CVE-2024-3596). Enable only for legacy devices that cannot emit the
    /// attribute. This opt-out never applies to requests carrying
    /// `EAP-Message`.
    #[must_use]
    pub fn allow_missing_message_authenticator(mut self) -> Self {
        self.require_message_authenticator = false;
        self
    }

    /// Returns `true` if the listener answers `Status-Server` (RFC 5997)
    /// probes from this client. Defaults to `true`.
    ///
    /// When `false`, validated `Status-Server` packets from this client are
    /// silently dropped.
    #[must_use]
    pub fn status_server_enabled(&self) -> bool {
        self.status_server_enabled
    }

    /// Disables `Status-Server` (RFC 5997) responses for this client.
    #[must_use]
    pub fn disable_status_server(mut self) -> Self {
        self.status_server_enabled = false;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_unique() {
        let a = ClientId::new();
        let b = ClientId::new();
        assert_ne!(a, b);
    }

    #[test]
    fn secret_bytes_round_trip() {
        let s = SecretBytes::from(b"shh".as_slice());
        assert_eq!(s.as_bytes(), b"shh");
        assert!(format!("{s:?}").contains("3 bytes"));
    }

    #[test]
    fn client_id_default_allocates_unique() {
        let a = ClientId::default();
        let b = ClientId::default();
        assert_ne!(a, b);
    }

    #[test]
    fn secret_bytes_from_array_ref_round_trip() {
        let s = SecretBytes::from(b"abcd");
        assert_eq!(s.as_bytes(), b"abcd");
        let s2: SecretBytes = (&[1u8, 2, 3, 4, 5]).into();
        assert_eq!(s2.as_bytes(), &[1, 2, 3, 4, 5]);
    }

    #[test]
    fn require_message_authenticator_defaults_true() {
        let c = Client::new(b"secret".as_slice());
        assert!(c.require_message_authenticator());
    }

    #[test]
    fn allow_missing_message_authenticator_clears_flag() {
        let c = Client::new(b"secret".as_slice()).allow_missing_message_authenticator();
        assert!(!c.require_message_authenticator());
    }
}
