//! RADIUS client requests and verified responses.
//!
//! Enable `client` for outgoing exchanges, `radsec` for TLS transport, and
//! `dtls` for DTLS transport.

pub use crate::codec::request::Request;
pub use crate::codec::response::Response;
pub use crate::exchange::{ClientConfig, ClientError};
pub use crate::transport::udp::UdpClient;

#[cfg(feature = "dtls")]
mod dtls;
#[cfg(feature = "dtls")]
pub use dtls::DtlsClient;

#[cfg(feature = "radsec")]
mod radsec;
#[cfg(feature = "radsec")]
pub use radsec::RadsecClient;
