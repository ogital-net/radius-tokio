//! Trait surface for **inner** EAP methods carried inside a TLS
//! tunnel (PEAP today; EAP-TTLS in the future).
//!
//! The split exists because the PEAP outer driver is
//! responsible for TLS framing, fragmentation, MSK derivation, and
//! the eventual `EAP-Success` / `EAP-Failure` on the *outer* EAP
//! conversation. The inner method only sees plaintext EAP packets:
//!
//! ```text
//!   peer -+                                +- server
//!         |   outer TLS-EAP fragments      |
//!         +--------------------------------+
//!         |                                |
//!         |   plaintext inner EAP          |
//!         |   +--------------+             |
//!         +-->| InnerEap     |<------------+
//!             | (this trait) |
//!             +--------------+
//! ```
//!
//! Inner methods are EAP-aware state machines: they consume
//! full EAP packets (Code | Identifier | Length | Type | Data) and
//! produce full EAP packets in reply. The outer driver decrypts
//! TLS records into inner EAP packets before calling
//! [`crate::inner::InnerEap::step`] and re-encrypts each emitted packet before
//! shipping it.
//!
//! Inner methods do **not** observe TLS framing, identifier
//! allocation for the outer EAP conversation, RADIUS `State`, or
//! MS-MPPE key emission. The outer driver owns all of that.

use std::future::Future;

use crate::Error;

/// Server-side inner EAP state machine.
///
/// Implementors are owned per-PEAP-session and dropped when the
/// session terminates. They are `Send` so that the outer handler
/// can move them across `.await` points; they need not be `Sync`.
pub trait InnerEap: Send {
    /// Returns the verified username to expose after the inner method
    /// succeeds.
    fn authenticated_identity(&self) -> Option<&[u8]> {
        None
    }

    /// Builds the first inner EAP packet sent immediately after the TLS
    /// handshake completes.
    ///
    /// `outer_attributes` is the raw attribute region of the current
    /// `Access-Request`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Eap`] if packet construction fails or [`Error::Tls`]
    /// for lower-layer failures.
    fn start<'a>(
        &'a mut self,
        outer_attributes: &'a [u8],
    ) -> impl Future<Output = Result<Vec<u8>, Error>> + Send + 'a;

    /// Processes one decrypted inner `EAP-Response` packet and returns the
    /// next [`InnerOutcome`].
    ///
    /// `peer_packet` is a full EAP packet (`Code | Id | Length | Type | Data`)
    /// decrypted from the TLS tunnel; `outer_attributes` carries the outer
    /// `Access-Request` attribute region.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Eap`] on malformed inner packets or method-specific
    /// errors.
    fn step<'a>(
        &'a mut self,
        peer_packet: &'a [u8],
        outer_attributes: &'a [u8],
    ) -> impl Future<Output = Result<InnerOutcome, Error>> + Send + 'a;
}

/// Outcome of one inner [`InnerEap::step`] (or [`InnerEap::start`]
/// when treated uniformly).
#[derive(Debug)]
pub enum InnerOutcome {
    /// Inner conversation still running - send this full EAP
    /// packet to the peer (wrapped in a TLS application-data
    /// record by the outer driver).
    Continue(Vec<u8>),
    /// Inner method authenticated the peer. The outer driver
    /// MUST send an inner `EAP-Success` over the TLS tunnel, wait
    /// for the peer's acknowledging empty PEAP fragment, then
    /// emit an outer `EAP-Success` plus MS-MPPE keys derived
    /// from the TLS exporter.
    Success,
    /// Inner method rejected the peer. The outer driver MUST
    /// send an inner `EAP-Failure` over the TLS tunnel, wait
    /// for the peer's acknowledging empty PEAP fragment, then
    /// emit an outer `EAP-Failure`.
    Failure,
}

/// Factory producing a fresh [`InnerEap`] per PEAP session.
///
/// Mirrors [`crate::method::MethodFactory`] for the outer EAP
/// state machine.
pub trait InnerFactory: Send + Sync + 'static {
    /// Concrete inner method type produced by this factory.
    type Inner: InnerEap;
    /// Creates a fresh inner state machine for a new PEAP session.
    ///
    /// # Errors
    ///
    /// Returns any error surfaced during construction.
    fn create(&self) -> Result<Self::Inner, Error>;
}
