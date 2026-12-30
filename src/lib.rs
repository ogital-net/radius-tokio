#![doc = include_str!("../README.md")]
#![warn(missing_docs)]

#[macro_use]
mod obs;

pub mod auth;
#[cfg(feature = "client")]
pub mod client;
mod codec;
mod crypto;
#[cfg(any(feature = "server", feature = "client"))]
mod exchange;
mod secret;
#[cfg(any(feature = "server", feature = "client"))]
mod transport;

pub use secret::SecretBytes;

/// Constant-time byte-slice equality, backed by `CRYPTO_memcmp`.
///
/// Use this in handlers or EAP inner methods when comparing a
/// peer-supplied secret (password, MAC, or response hash) against an
/// expected value.
pub use crypto::ct_eq;
/// Owning byte buffer that scrubs its contents on drop via
/// `OPENSSL_cleanse`.
pub use crypto::ZeroizingBytes;
/// FreeRADIUS dictionary types and compile-time generated attribute tables.
///
/// Re-exports the `radius-tokio-dict` crate so callers can use paths
/// such as `radius_tokio::dict::rfc::attrs::USER_NAME`.
pub use radius_tokio_dict as dict;
#[cfg(feature = "server")]
pub mod server;

/// Memory-BIO TLS and packet-BIO DTLS wrappers backed by `aws-lc-sys`.
///
/// Available with the `tls` feature (also enabled by `radsec` and `dtls`).
#[cfg(feature = "tls")]
pub use crypto::tls;

/// PKI helpers (private CA and leaf certificate issuance) for RadSec and
/// RADIUS/DTLS deployments.
///
/// Available with the `tls` feature (also enabled by `radsec` and `dtls`).
#[cfg(feature = "tls")]
pub use crypto::pki;

/// Cryptographically secure random byte generation backed by `RAND_bytes`.
pub use crypto::rand;

/// `MS-MPPE-Send-Key` and `MS-MPPE-Recv-Key` decryption for `Access-Accept`
/// replies.
pub use crypto::mppe;

// Re-export the consumer-visible codec surface. The receive- and
// reply-handling types are needed by anyone implementing a `Handler`.
pub use codec::attributes::AttributesView;
pub use codec::encode::Reply;
pub use codec::header::Code;
pub use codec::typed;
pub use codec::{
    attributes, authenticator, dissect, eap, header, message_authenticator, CodecError,
    PacketBuffer, TlvWriter,
};
