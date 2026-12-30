//! Transport-agnostic packet pipeline.
//!
//! Both the UDP ([`super::udp`]) and RadSec ([`super::radsec`])
//! transports share the same per-packet validation + dispatch flow
//! once a peer has been resolved to a [`Client`]:
//!
//! 1. Parse the fixed 20-byte header.
//! 2. Verify the code-appropriate Request Authenticator
//!    (Accounting / CoA / Disconnect zeroed-request scheme;
//!    Access-Request is implicitly checked by the
//!    Message-Authenticator and the response auth on the reply).
//! 3. Verify the Message-Authenticator (RFC 3579 section 3.2), honoring
//!    the per-client strict / legacy policy.
//! 4. Consult the dedup / retransmit cache. On a hit, replay the
//!    cached reply byte-for-byte.
//! 5. On a miss, build a [`Request`], invoke the handler, seal the
//!    reply, insert into the cache, and hand the bytes back to the
//!    transport.
//!
//! This module owns steps 1-5 as two pure functions:
//!
//! * [`validate`] performs steps 1-3 and returns a [`Validated`]
//!   verdict. It does **no** I/O, **no** tracing, and **no**
//!   allocation beyond what the codec internally needs.
//! * [`dispatch_validated`] performs steps 4-5 and returns a
//!   [`Dispatched`] action describing what the transport should
//!   send back.
//!
//! Each transport remains responsible for its own tracing strings
//! (UDP uses `event = "drop"` / `"dedup_hit"` / ..., RadSec prefixes
//! the same names with `radsec_`) and for its own drop-vs-teardown
//! policy. UDP silently drops on every error verdict; RadSec
//! converts an authentication failure into a connection teardown
//! because a misbehaving peer that already passed mTLS must not be
//! allowed to keep streaming frames.

use std::net::SocketAddr;
use std::sync::Arc;

use crate::codec::attributes;
use crate::codec::constants::PROXY_STATE;
use crate::codec::encode::Reply;
use crate::codec::header::{Code, Header, HeaderError};
use crate::codec::message_authenticator::Verification;
use crate::codec::{authenticator, message_authenticator, PacketBuffer};

use super::client::Client;
use super::dedup::{DedupCache, Key as DedupKey};
use super::handler::{Handler, HandlerResult, Request};
use super::role::ListenerRole;
use super::status::{self, StatusServerPolicy, StatusTransport};

/// Verdict produced by [`validate`].
///
/// The error variants carry only the minimum context needed to
/// emit a meaningful drop event - the caller adds transport-specific
/// fields (source address, client id, ...).
pub(crate) enum Validated<'a> {
    /// Header parsed and every authenticator check passed.
    Ok { header: Header, attrs: &'a [u8] },
    /// `Header::parse` rejected the packet.
    MalformedHeader(HeaderError),
    /// Code-appropriate Request Authenticator did not verify.
    BadRequestAuthenticator { code: Code, identifier: u8 },
    /// Strict policy in effect and the (Access-Request) packet did
    /// not carry a Message-Authenticator attribute.
    MissingMessageAuthenticator { code: Code, identifier: u8 },
    /// A Message-Authenticator was present but did not verify.
    BadMessageAuthenticator { code: Code, identifier: u8 },
}

/// Parse `packet` and run every authenticator check that does not
/// depend on the transport. Pure; safe to call on any thread.
pub(crate) fn validate<'a>(packet: &'a [u8], client: &Client) -> Validated<'a> {
    let (header, attrs) = match Header::parse(packet) {
        Ok(parsed) => parsed,
        Err(e) => return Validated::MalformedHeader(e),
    };
    let packet = &packet[..usize::from(header.length)];

    if !verify_request_authenticator(header.code, packet, client.secret()) {
        return Validated::BadRequestAuthenticator {
            code: header.code,
            identifier: header.identifier,
        };
    }

    let substitute = ma_substitute(header.code, &header.authenticator);
    match message_authenticator::verify(packet, &substitute, client.secret()) {
        Verification::Valid => {}
        Verification::Absent => {
            // RFC 5080 section 2.2.2 / RFC 3579 section 3.2: Access-Request packets
            // must carry Message-Authenticator under the strict policy
            // (default - see [`Client::require_message_authenticator`]).
            // RFC 5997 section 6: Status-Server packets MUST carry it,
            // unconditionally - the per-client legacy opt-out does
            // not apply.
            // Accounting-Request / CoA-Request / Disconnect-Request
            // are exempt: they authenticate via the Request
            // Authenticator over the packet body and have never been
            // required to carry M-A; forcing it would break the
            // installed base for no security gain.
            let strict_required = match header.code {
                Code::STATUS_SERVER => true,
                Code::ACCESS_REQUEST => {
                    client.require_message_authenticator()
                        || crate::codec::attributes::iter(attrs).any(|attribute| {
                            attribute.is_ok_and(|attr| attr.attribute_type() == 79)
                        })
                }
                _ => false,
            };
            if strict_required {
                return Validated::MissingMessageAuthenticator {
                    code: header.code,
                    identifier: header.identifier,
                };
            }
        }
        Verification::Invalid => {
            return Validated::BadMessageAuthenticator {
                code: header.code,
                identifier: header.identifier,
            };
        }
    }

    Validated::Ok { header, attrs }
}

/// Returns `true` if the packet's Authenticator field is acceptable
/// for its code. Access-Request authenticators are random and cannot
/// be checked on their own; for everything else we recompute
/// `MD5(packet-with-zeros || secret)` and compare.
pub(crate) fn verify_request_authenticator(code: Code, packet: &[u8], secret: &[u8]) -> bool {
    match code {
        // Accounting-Request (RFC 2866 section 3), CoA-Request /
        // Disconnect-Request (RFC 5176): authenticator is
        // MD5(packet-with-zeros || secret) - verify in place.
        Code::ACCOUNTING_REQUEST | Code::COA_REQUEST | Code::DISCONNECT_REQUEST => {
            authenticator::verify_zeroed_request(packet, secret)
        }
        // Access-Request (RFC 2865 section 3) carries a random authenticator;
        // its integrity is bound by the Message-Authenticator (when
        // present) and by the response auth on the reply.
        // Status-Server / Status-Client follow the same shape; defer
        // to the M-A check (which the pipeline runs unconditionally)
        // for integrity.
        _ => true,
    }
}

/// The 16-byte value substituted into the Authenticator field when
/// recomputing the Message-Authenticator over a request.
///
/// * Access-Request carries a random Request Authenticator; that
///   value IS what the NAS used when computing the M-A, so we
///   substitute the wire bytes back in.
/// * Accounting-Request / CoA-Request / Disconnect-Request derive
///   the Authenticator from the rest of the packet, so the NAS
///   computed M-A *before* the Authenticator existed - with the
///   field treated as 16 zero octets. The verifier must do the same.
pub(crate) fn ma_substitute(code: Code, header_auth: &[u8; 16]) -> [u8; 16] {
    match code {
        Code::ACCOUNTING_REQUEST | Code::COA_REQUEST | Code::DISCONNECT_REQUEST => [0u8; 16],
        _ => *header_auth,
    }
}

/// Listener context for the built-in Status-Server (RFC 5997)
/// responder. The transport supplies one of these to
/// [`dispatch_validated`] so the pipeline can short-circuit
/// Status-Server probes without dispatching to the consumer's
/// [`Handler`].
pub(crate) struct StatusServerContext<'a> {
    /// Role of the listener that received the probe - determines
    /// the reply code per RFC 5997 section 6.
    pub role: ListenerRole,
    /// Transport the probe arrived on - surfaced to a custom
    /// [`StatusResponder`](super::status::StatusResponder).
    pub transport: StatusTransport,
    /// Server-wide Status-Server policy.
    pub policy: &'a StatusServerPolicy,
}

/// Action returned by [`dispatch_validated`]. The transport reads
/// off this enum to decide what (if anything) to put on the wire.
pub(crate) enum Dispatched {
    /// Dedup-cache hit - write these bytes back unchanged. Already
    /// in the cache; no re-insert needed.
    Replay {
        bytes: Arc<[u8]>,
        code: Code,
        identifier: u8,
    },
    /// Fresh handler reply. Already inserted into the dedup cache;
    /// the transport just needs to write the bytes.
    Reply {
        sealed: PacketBuffer,
        code: Code,
        identifier: u8,
    },
    /// Handler returned [`HandlerResult::Drop`]; produce no reply.
    HandlerDrop {
        code: Code,
        identifier: u8,
    },
    DedupCapacity,
    /// Built-in Status-Server reply produced by the listener's
    /// configured policy. Already inserted into the dedup cache.
    StatusServerReply {
        sealed: PacketBuffer,
        identifier: u8,
        role: ListenerRole,
    },
    /// Status-Server probe rejected because the resolved client
    /// has [`Client::status_server_enabled`] set to `false`.
    StatusServerDisabledPerClient {
        identifier: u8,
    },
    /// Status-Server probe dropped because the active
    /// [`StatusServerPolicy`] (or a custom
    /// [`StatusResponder`](super::status::StatusResponder))
    /// declined to produce a reply.
    StatusServerDisabled {
        identifier: u8,
    },
    /// Preserving inbound `Proxy-State` attributes (RFC 2865 section 5.33)
    /// failed (either because the request attributes were malformed
    /// or appending them exceeded the 4096-byte packet limit).
    ProxyStateError {
        code: Code,
        identifier: u8,
    },
}

impl Dispatched {
    /// Borrow the bytes to send, if any.
    pub(crate) fn bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Replay { bytes, .. } => Some(bytes),
            Self::Reply { sealed, .. } | Self::StatusServerReply { sealed, .. } => {
                Some(sealed.as_bytes())
            }
            Self::HandlerDrop { .. }
            | Self::DedupCapacity
            | Self::StatusServerDisabledPerClient { .. }
            | Self::StatusServerDisabled { .. }
            | Self::ProxyStateError { .. } => None,
        }
    }
}

/// Echo every inbound `Proxy-State` attribute (RFC 2865 section 2.3 / section 5.33,
/// RFC 5997 section 4.2) onto `reply` unmodified and in the original order.
fn preserve_proxy_state(attrs: &[u8], reply: &mut Reply) -> bool {
    for attr in attributes::iter(attrs) {
        let Ok(attr) = attr else {
            return false;
        };
        if attr.attribute_type() == PROXY_STATE
            && reply.add_attribute(PROXY_STATE, attr.value()).is_err()
        {
            return false;
        }
    }
    true
}

/// Look up the dedup cache; on a miss either (a) short-circuit
/// Status-Server probes through the built-in responder when
/// `status` is `Some`, or (b) invoke `handler`. In either case the
/// sealed reply is inserted into the cache before return.
///
/// Assumes the caller has already validated the packet via
/// [`validate`]; in particular `header` and `attrs` must refer to
/// the same packet bytes.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn dispatch_validated<H: Handler>(
    header: Header,
    attrs: &[u8],
    peer: SocketAddr,
    local: SocketAddr,
    client: &Arc<Client>,
    handler: &H,
    cache: &DedupCache,
    status: Option<StatusServerContext<'_>>,
) -> Dispatched {
    let dedup_key = DedupKey {
        src: peer,
        code: header.code.0,
        identifier: header.identifier,
        request_authenticator: header.authenticator,
    };
    let from_cache = |bytes| Dispatched::Replay {
        bytes,
        code: header.code,
        identifier: header.identifier,
    };
    if let Some(cached) = cache.lookup(&dedup_key) {
        return from_cache(cached);
    }
    let _reservation = cache.lock_request(&dedup_key).await;
    if let Some(cached) = cache.lookup(&dedup_key) {
        return from_cache(cached);
    }

    let Some(permit) = cache.reserve_reply() else {
        return Dispatched::DedupCapacity;
    };

    // Status-Server short-circuit (RFC 5997). Built-in responder
    // runs inline - no handler dispatch - so a keepalive flood can
    // never queue behind application logic. The reply is cached
    // for retransmit just like any other reply.
    if header.code == Code::STATUS_SERVER {
        if let Some(ctx) = status {
            if !client.status_server_enabled() {
                return Dispatched::StatusServerDisabledPerClient {
                    identifier: header.identifier,
                };
            }
            if !matches!(ctx.policy, StatusServerPolicy::ForwardToHandler) {
                let Some(mut reply) = status::build_status_reply(
                    ctx.policy,
                    ctx.role,
                    ctx.transport,
                    header.identifier,
                    client,
                    peer,
                ) else {
                    return Dispatched::StatusServerDisabled {
                        identifier: header.identifier,
                    };
                };
                if !preserve_proxy_state(attrs, &mut reply) {
                    return Dispatched::ProxyStateError {
                        code: header.code,
                        identifier: header.identifier,
                    };
                }
                let sealed = reply.seal_for(&header.authenticator, client.secret());
                permit.store(dedup_key, sealed.as_bytes());
                return Dispatched::StatusServerReply {
                    sealed,
                    identifier: header.identifier,
                    role: ctx.role,
                };
            }
        }
        // `StatusServerPolicy::ForwardToHandler` (or no status
        // context) - fall through to handler dispatch so the
        // consumer can handle Status-Server probes directly.
    }

    let request = Request::new(
        header.code,
        header.identifier,
        header.authenticator,
        attrs,
        client,
        peer,
        local,
    );

    #[cfg(feature = "metrics")]
    let handler_t0 = std::time::Instant::now();
    let result = handler.handle(request).await;
    #[cfg(feature = "metrics")]
    observe!(
        crate::obs::metrics::HANDLER_DURATION_SECONDS,
        handler_t0.elapsed().as_secs_f64()
    );

    let mut reply = match result {
        HandlerResult::Reply(reply) => reply,
        HandlerResult::Drop => {
            return Dispatched::HandlerDrop {
                code: header.code,
                identifier: header.identifier,
            };
        }
    };

    if !preserve_proxy_state(attrs, &mut reply) {
        return Dispatched::ProxyStateError {
            code: header.code,
            identifier: header.identifier,
        };
    }

    let sealed = reply.seal_for(&header.authenticator, client.secret());
    permit.store(dedup_key, sealed.as_bytes());
    Dispatched::Reply {
        sealed,
        code: header.code,
        identifier: header.identifier,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::header::Code;

    #[test]
    fn ma_substitute_uses_zeros_for_accounting_family() {
        let auth = [0xAAu8; 16];
        assert_eq!(ma_substitute(Code::ACCOUNTING_REQUEST, &auth), [0u8; 16]);
        assert_eq!(ma_substitute(Code::COA_REQUEST, &auth), [0u8; 16]);
        assert_eq!(ma_substitute(Code::DISCONNECT_REQUEST, &auth), [0u8; 16]);
    }

    #[test]
    fn ma_substitute_uses_header_for_access_request() {
        let auth = [0xAAu8; 16];
        assert_eq!(ma_substitute(Code::ACCESS_REQUEST, &auth), auth);
        assert_eq!(ma_substitute(Code::STATUS_SERVER, &auth), auth);
    }

    #[test]
    fn validate_reports_malformed_header_for_short_packet() {
        let client = Client::new(b"shared".as_slice());
        // 3 bytes - well below the 20-byte header floor.
        match validate(&[1u8, 2, 3], &client) {
            Validated::MalformedHeader(_) => {}
            _ => panic!("expected MalformedHeader verdict"),
        }
    }

    #[test]
    fn legacy_clients_still_require_message_authenticator_for_eap() {
        let client = Client::new(b"secret".as_slice()).allow_missing_message_authenticator();
        let mut packet = PacketBuffer::new(Code::ACCESS_REQUEST, 7);
        packet.add_attribute(1, b"alice").unwrap();
        packet.patch_length();
        assert!(matches!(
            validate(packet.as_bytes(), &client),
            Validated::Ok { .. }
        ));

        for eap in [b"".as_slice(), &[2, 1, 0, 5, 1]] {
            let mut packet = PacketBuffer::new(Code::ACCESS_REQUEST, 7);
            packet.add_attribute(1, b"alice").unwrap();
            packet.add_attribute(79, eap).unwrap();
            packet.patch_length();
            assert!(matches!(
                validate(packet.as_bytes(), &client),
                Validated::MissingMessageAuthenticator { .. }
            ));

            let offset = message_authenticator::append_zeroed_slot(&mut packet).unwrap();
            packet.patch_length();
            let tag = message_authenticator::compute(packet.as_bytes(), &[0; 16], client.secret());
            message_authenticator::patch(&mut packet, offset, &tag);
            assert!(matches!(
                validate(packet.as_bytes(), &client),
                Validated::Ok { .. }
            ));
        }
    }

    #[test]
    fn validate_ignores_padding_for_all_request_authenticators() {
        let secret = b"shared";
        let client = Client::new(secret.as_slice());
        for code in [
            Code::ACCESS_REQUEST,
            Code::STATUS_SERVER,
            Code::ACCOUNTING_REQUEST,
            Code::COA_REQUEST,
            Code::DISCONNECT_REQUEST,
        ] {
            let request_auth = [0x42; 16];
            let substitute = ma_substitute(code, &request_auth);
            let mut buffer = PacketBuffer::new(code, 7);
            let offset = message_authenticator::append_zeroed_slot(&mut buffer).unwrap();
            buffer.patch_length();
            let tag = message_authenticator::compute(buffer.as_bytes(), &substitute, secret);
            message_authenticator::patch(&mut buffer, offset, &tag);
            let mut packet = buffer.as_bytes().to_vec();
            let auth = if substitute == [0; 16] {
                authenticator::compute_zeroed_request(&packet, secret)
            } else {
                request_auth
            };
            packet[4..20].copy_from_slice(&auth);
            assert!(matches!(validate(&packet, &client), Validated::Ok { .. }));
            let mut padded = packet.clone();
            padded.extend_from_slice(&[80, 18]);
            padded.extend_from_slice(&[0; 16]);
            let Validated::Ok { header, attrs } = validate(&padded, &client) else {
                panic!("legal padding must not invalidate {code}");
            };
            assert_eq!(usize::from(header.length), packet.len());
            assert_eq!(attrs.len(), 18);
            padded[22] ^= 1;
            assert!(
                !matches!(validate(&padded, &client), Validated::Ok { .. }),
                "tampering inside the declared packet must still be rejected"
            );
        }
    }

    #[test]
    #[allow(clippy::similar_names)]
    fn dispatched_bytes_reflects_variant() {
        let buf_a = PacketBuffer::new(Code::ACCESS_ACCEPT, 7);
        let buf_b = PacketBuffer::new(Code::ACCESS_ACCEPT, 7);
        let buf_a_bytes = buf_a.as_bytes().to_vec();
        let buf_b_bytes = buf_b.as_bytes().to_vec();
        let bytes_arc: Arc<[u8]> = Arc::from(vec![0xaa, 0xbb].into_boxed_slice());
        let replay = Dispatched::Replay {
            bytes: Arc::clone(&bytes_arc),
            code: Code::ACCESS_ACCEPT,
            identifier: 7,
        };
        assert_eq!(replay.bytes(), Some(&bytes_arc[..]));

        let reply = Dispatched::Reply {
            sealed: buf_a,
            code: Code::ACCESS_ACCEPT,
            identifier: 7,
        };
        assert_eq!(reply.bytes(), Some(buf_a_bytes.as_slice()));

        let status_reply = Dispatched::StatusServerReply {
            sealed: buf_b,
            identifier: 7,
            role: ListenerRole::Auth,
        };
        assert_eq!(status_reply.bytes(), Some(buf_b_bytes.as_slice()));

        // The three drop variants all yield None.
        assert!(Dispatched::HandlerDrop {
            code: Code::ACCESS_REQUEST,
            identifier: 7,
        }
        .bytes()
        .is_none());
        assert!(Dispatched::StatusServerDisabledPerClient { identifier: 7 }
            .bytes()
            .is_none());
        assert!(Dispatched::StatusServerDisabled { identifier: 7 }
            .bytes()
            .is_none());
        assert!(Dispatched::ProxyStateError {
            code: Code::ACCESS_REQUEST,
            identifier: 7,
        }
        .bytes()
        .is_none());
    }

    #[test]
    fn verify_request_authenticator_is_noop_for_access_request() {
        // Access-Request has a random auth that can't be checked
        // in isolation; the helper must return `true` regardless of
        // the bytes.
        assert!(verify_request_authenticator(
            Code::ACCESS_REQUEST,
            &[0u8; 32],
            b"secret",
        ));
    }

    struct StaticReplyHandler {
        fill_near_max: bool,
    }

    impl Handler for StaticReplyHandler {
        fn handle(
            &self,
            request: Request<'_>,
        ) -> impl std::future::Future<Output = HandlerResult> + Send {
            let mut reply = request.reply(Code::ACCESS_ACCEPT);
            if self.fill_near_max {
                // Fill the reply so there is no room left for another
                // Proxy-State attribute.
                while reply.add_attribute(18, &[b'x'; 253]).is_ok() {}
                while reply.add_attribute(18, &[b'y'; 16]).is_ok() {}
            } else {
                reply.add_attribute(18, b"ok").unwrap();
            }
            std::future::ready(HandlerResult::Reply(reply))
        }
    }

    fn build_signed_request(code: Code, id: u8, secret: &[u8], proxy_states: &[&[u8]]) -> Vec<u8> {
        let mut buf = PacketBuffer::new(code, id);
        buf.set_authenticator([0x11; 16]);
        for ps in proxy_states {
            buf.add_attribute(PROXY_STATE, ps).unwrap();
        }
        let offset = message_authenticator::append_zeroed_slot(&mut buf).unwrap();
        buf.patch_length();
        let tag = message_authenticator::compute(buf.as_bytes(), &[0x11; 16], secret);
        message_authenticator::patch(&mut buf, offset, &tag);
        buf.as_bytes().to_vec()
    }

    fn extract_proxy_states(packet: &[u8]) -> Vec<Vec<u8>> {
        let (_hdr, attrs) = Header::parse(packet).unwrap();
        attributes::iter(attrs)
            .filter_map(Result::ok)
            .filter(|a| a.attribute_type() == PROXY_STATE)
            .map(|a| a.value().to_vec())
            .collect()
    }

    #[tokio::test]
    async fn handler_reply_preserves_proxy_state_in_order() {
        let secret = b"shared-secret";
        let client = Arc::new(Client::new(secret.as_slice()));
        let req = build_signed_request(
            Code::ACCESS_REQUEST,
            9,
            secret,
            &[b"hop-1", b"hop-2-binary-\x00\xff"],
        );
        let Validated::Ok { header, attrs } = validate(&req, &client) else {
            panic!("request must validate");
        };
        let req_auth = header.authenticator;
        let cache = DedupCache::new(std::time::Duration::from_secs(30));
        let peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let local: SocketAddr = "127.0.0.1:1812".parse().unwrap();
        let handler = StaticReplyHandler {
            fill_near_max: false,
        };

        let dispatched =
            dispatch_validated(header, attrs, peer, local, &client, &handler, &cache, None).await;
        let Dispatched::Reply { sealed, .. } = dispatched else {
            panic!("expected Reply");
        };
        let reply_bytes = sealed.as_bytes();
        assert!(authenticator::verify_response(
            reply_bytes,
            &req_auth,
            secret
        ));
        assert_eq!(
            message_authenticator::verify(reply_bytes, &req_auth, secret),
            Verification::Valid
        );
        assert_eq!(
            extract_proxy_states(reply_bytes),
            vec![b"hop-1".to_vec(), b"hop-2-binary-\x00\xff".to_vec()],
        );
    }

    #[tokio::test]
    async fn status_server_reply_preserves_proxy_state_in_order() {
        let secret = b"shared-secret";
        let client = Arc::new(Client::new(secret.as_slice()));
        let req = build_signed_request(Code::STATUS_SERVER, 12, secret, &[b"p1", b"p2"]);
        let Validated::Ok { header, attrs } = validate(&req, &client) else {
            panic!("status request must validate");
        };
        let req_auth = header.authenticator;
        let cache = DedupCache::new(std::time::Duration::from_secs(30));
        let peer: SocketAddr = "127.0.0.1:40001".parse().unwrap();
        let local: SocketAddr = "127.0.0.1:1812".parse().unwrap();
        let handler = StaticReplyHandler {
            fill_near_max: false,
        };
        let policy = StatusServerPolicy::Enabled;

        let dispatched = dispatch_validated(
            header,
            attrs,
            peer,
            local,
            &client,
            &handler,
            &cache,
            Some(StatusServerContext {
                role: ListenerRole::Auth,
                transport: StatusTransport::Udp,
                policy: &policy,
            }),
        )
        .await;
        let Dispatched::StatusServerReply { sealed, .. } = dispatched else {
            panic!("expected StatusServerReply");
        };
        let reply_bytes = sealed.as_bytes();
        assert!(authenticator::verify_response(
            reply_bytes,
            &req_auth,
            secret
        ));
        assert_eq!(
            message_authenticator::verify(reply_bytes, &req_auth, secret),
            Verification::Valid
        );
        assert_eq!(
            extract_proxy_states(reply_bytes),
            vec![b"p1".to_vec(), b"p2".to_vec()],
        );
    }

    #[tokio::test]
    async fn proxy_state_overflow_drops_instead_of_panicking() {
        let secret = b"shared-secret";
        let client = Arc::new(Client::new(secret.as_slice()));
        let req = build_signed_request(Code::ACCESS_REQUEST, 13, secret, &[&[0xAA; 200]]);
        let Validated::Ok { header, attrs } = validate(&req, &client) else {
            panic!("request must validate");
        };
        let cache = DedupCache::new(std::time::Duration::from_secs(30));
        let peer: SocketAddr = "127.0.0.1:40002".parse().unwrap();
        let local: SocketAddr = "127.0.0.1:1812".parse().unwrap();
        let handler = StaticReplyHandler {
            fill_near_max: true,
        };

        let dispatched =
            dispatch_validated(header, attrs, peer, local, &client, &handler, &cache, None).await;
        assert!(matches!(dispatched, Dispatched::ProxyStateError { .. }));
    }

    #[tokio::test(start_paused = true)]
    async fn full_cache_replays_without_starting_another_write() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct Write(AtomicUsize);
        impl Handler for Write {
            fn handle(
                &self,
                request: Request<'_>,
            ) -> impl std::future::Future<Output = HandlerResult> + Send {
                self.0.fetch_add(1, Ordering::SeqCst);
                std::future::ready(HandlerResult::Reply(
                    request.reply(Code::ACCOUNTING_RESPONSE),
                ))
            }
        }

        let handler = Write(AtomicUsize::new(0));
        let cache = DedupCache::with_budget(
            std::time::Duration::from_secs(30),
            crate::server::dedup::MAX_REPLY_COST,
        );
        let client = Arc::new(Client::new(b"secret".as_slice()));
        let peer = "127.0.0.1:12345".parse().unwrap();
        let local = "127.0.0.1:1813".parse().unwrap();
        let dispatch = |identifier| {
            let header = Header {
                code: Code::ACCOUNTING_REQUEST,
                identifier,
                authenticator: [identifier; 16],
                length: 20,
            };
            dispatch_validated(header, &[], peer, local, &client, &handler, &cache, None)
        };
        let first = dispatch(1).await;
        assert!(matches!(first, Dispatched::Reply { .. }));
        assert!(matches!(dispatch(2).await, Dispatched::DedupCapacity));
        let replay = dispatch(1).await;
        assert!(matches!(replay, Dispatched::Replay { .. }));
        assert_eq!(first.bytes(), replay.bytes());
        assert_eq!(handler.0.load(Ordering::SeqCst), 1);
        tokio::time::advance(std::time::Duration::from_secs(30)).await;
        cache.sweep_expired().await;
        assert!(matches!(dispatch(2).await, Dispatched::Reply { .. }));
        assert_eq!(handler.0.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn concurrent_retransmit_replays_one_handler_result() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::sync::Semaphore;

        struct SlowHandler {
            calls: AtomicUsize,
            entered: Semaphore,
            release: Semaphore,
        }

        impl Handler for SlowHandler {
            async fn handle(&self, request: Request<'_>) -> HandlerResult {
                self.calls.fetch_add(1, Ordering::SeqCst);
                self.entered.add_permits(1);
                self.release.acquire().await.unwrap().forget();
                HandlerResult::Reply(request.reply(Code::ACCESS_ACCEPT))
            }
        }

        let handler = SlowHandler {
            calls: AtomicUsize::new(0),
            entered: Semaphore::new(0),
            release: Semaphore::new(0),
        };
        let cache = DedupCache::new(std::time::Duration::from_secs(30));
        let client = Arc::new(Client::new(b"secret".as_slice()));
        let peer = "127.0.0.1:12345".parse().unwrap();
        let local = "127.0.0.1:1812".parse().unwrap();
        let header = Header {
            code: Code::ACCESS_REQUEST,
            identifier: 7,
            authenticator: [0x42; 16],
            length: 20,
        };
        let first = dispatch_validated(
            header.clone(),
            &[],
            peer,
            local,
            &client,
            &handler,
            &cache,
            None,
        );
        let second = dispatch_validated(
            header.clone(),
            &[],
            peer,
            local,
            &client,
            &handler,
            &cache,
            None,
        );
        let release = async {
            handler.entered.acquire().await.unwrap().forget();
            handler.release.add_permits(2);
        };
        let (first, second, ()) = tokio::join!(biased; first, second, release);
        assert_eq!(handler.calls.load(Ordering::SeqCst), 1);
        assert_eq!(first.bytes(), second.bytes());
        assert!(matches!(first, Dispatched::Reply { .. }));
        assert!(matches!(second, Dispatched::Replay { .. }));
        let request_key = DedupKey {
            src: peer,
            code: header.code.0,
            identifier: header.identifier,
            request_authenticator: header.authenticator,
        };
        let _held = cache.lock_request(&request_key).await;
        let cached = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            dispatch_validated(header, &[], peer, local, &client, &handler, &cache, None),
        )
        .await
        .expect("cached replies must bypass the reservation");
        assert!(matches!(cached, Dispatched::Replay { .. }));
        assert_eq!(handler.calls.load(Ordering::SeqCst), 1);
    }
}
