//! [`EapHandler`] — adapter wrapping any [`EapMethod`] (built by a
//! [`MethodFactory`]) into a [`radius_tokio::server::Handler`].
//!
//! The adapter owns the per-session lifecycle: it parses the
//! incoming `EAP-Message`, looks the session up by the request's
//! `State` attribute, drives the method one round, and emits an
//! `Access-Challenge` (carrying the next EAP-Request and a fresh
//! `State`), `Access-Accept` (carrying `EAP-Success` and the
//! MS-MPPE keys), or `Access-Reject` (carrying `EAP-Failure`).
//!
//! Session id allocation: the adapter mints a fresh 16-byte
//! [`SessionId`] from the CSPRNG re-exported by
//! [`radius_tokio::rand::fill_secure`]. 128 bits of unpredictable
//! state per session is enough that even a long-lived listener
//! won't see collisions or guessable `State` cookies.
//!
//! # Identity exchange
//!
//! The adapter does **not** issue `EAP-Request/Identity` on its
//! own — virtually every NAS pre-sends `EAP-Response/Identity` on
//! the first Access-Request. When the first request the adapter
//! sees is a Response/Identity, it records the identity on the
//! session and immediately drives the method's `start()`.
//!
//! # Method-type negotiation (`EAP-Nak`)
//!
//! Per RFC 3748 §5.3, if the peer doesn't want the offered method
//! it responds with `EAP-Response/Nak` listing methods it does
//! support. The current adapter treats any wrong-type response as
//! a hard failure (`EAP-Failure` / `Access-Reject`) rather than
//! trying to negotiate down — consumers that want graceful
//! fallback can layer a per-method dispatch in front of this.

use std::sync::Arc;

use radius_tokio::eap::{self, Code as EapCode, Packet as EapPacket, Type as EapType};
use radius_tokio::server::{Handler, HandlerResult, Request};
use radius_tokio::{AttributesView, Code as RadiusCode, CodecError, Reply};

use crate::method::{EapMethod, MethodFactory, MethodOutcome};
use crate::session::{InMemorySessionStore, Session, SessionId, SessionStore};

/// Context handed to an [`AcceptDecorator`] when [`EapHandler`] is
/// about to emit an `Access-Accept`.
///
/// All borrowed slices live only for the duration of the
/// `decorate` call; copy out anything you need to keep.
#[non_exhaustive]
pub struct AcceptContext<'a> {
    /// Identity the EAP method authenticated. For PEAP / EAP-TTLS
    /// this is the **inner** identity (e.g. the `MSCHAPv2` or PAP
    /// username) — not the outer `anonymous_identity` the
    /// supplicant sent in cleartext `User-Name`.
    /// `None` for methods that do not provide a verified username,
    /// including certificate-only EAP-TLS.
    pub peer_identity: Option<&'a [u8]>,
    /// Unverified outer `User-Name` attribute as the NAS sent it.
    /// This may differ from `peer_identity` and must not be used
    /// as an authenticated identity for authorization.
    pub user_name: Option<&'a [u8]>,
    /// EAP `Type` byte the session ultimately authenticated
    /// against. For [`MultiEapHandler`](crate::MultiEapHandler)
    /// this reflects whichever method the peer agreed on after any
    /// `EAP-Response/Nak` negotiation, not necessarily the
    /// preferred type the router offered first.
    pub eap_type: radius_tokio::eap::Type,
    raw_attributes: &'a [u8],
}

impl<'a> AttributesView<'a> for AcceptContext<'a> {
    /// Inbound Access-Request attribute region, for pulling out
    /// NAS-side metadata such as `Called-Station-Id` (the AP MAC
    /// plus SSID for 802.1X), `NAS-IP-Address`, `NAS-Identifier`,
    /// or any vendor-specific attributes the NAS attached. Walk
    /// via [`AttributesView::attributes_iter`].
    #[inline]
    fn raw_attributes(&self) -> &'a [u8] {
        self.raw_attributes
    }
}

/// Hook called by [`EapHandler`] right before each `Access-Accept`
/// is finalised — after `EAP-Success` and `MS-MPPE-{Send,Recv}-Key`
/// have been stamped, before the reply leaves the handler.
///
/// This is where authorisation attributes go:
///
/// * Dynamic VLAN assignment: `Tunnel-Type` (13 = VLAN),
///   `Tunnel-Medium-Type` (6 = IEEE-802),
///   `Tunnel-Private-Group-Id` (the VLAN id as ASCII).
/// * `Filter-Id` for ACL profile selection.
/// * `Session-Timeout` / `Idle-Timeout` / `Termination-Action`.
/// * `Class` for accounting correlation.
/// * Arbitrary vendor-specific attributes.
///
/// Returning [`CodecError`] turns the request into a silent drop.
/// Any blanket [`Fn`] impl with the right signature satisfies the
/// trait, so closures work directly:
///
/// ```ignore
/// let handler = EapHandler::new(factory).with_accept_decorator(
///     |ctx: &AcceptContext<'_>, reply: &mut Reply| {
///         if ctx.peer_identity == Some(b"alice".as_slice()) {
///             reply.add_attribute(64, &[0, 0, 0, 13])?;  // Tunnel-Type = VLAN
///             reply.add_attribute(65, &[0, 0, 0, 6])?;   // Tunnel-Medium = 802
///             reply.add_attribute(81, b"42")?;           // Tunnel-Private-Group-Id
///         }
///         Ok(())
///     },
/// );
/// ```
pub trait AcceptDecorator: Send + Sync + 'static {
    /// Stamp authorisation attributes on `reply` for the user
    /// described by `ctx`.
    ///
    /// The returned future is `Send` so the EAP handler can
    /// `.await` it across runtime boundaries (e.g. while talking
    /// to a policy backend).
    ///
    /// # Errors
    ///
    /// Any [`CodecError`] (e.g. an attribute value too long for
    /// its 253-byte slot) causes the handler to drop the request.
    fn decorate<'a>(
        &'a self,
        ctx: &'a AcceptContext<'a>,
        reply: &'a mut Reply,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), CodecError>> + Send + 'a>>;
}

impl<F> AcceptDecorator for F
where
    F: Fn(&AcceptContext<'_>, &mut Reply) -> Result<(), CodecError> + Send + Sync + 'static,
{
    fn decorate<'a>(
        &'a self,
        ctx: &'a AcceptContext<'a>,
        reply: &'a mut Reply,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), CodecError>> + Send + 'a>>
    {
        let result = (self)(ctx, reply);
        Box::pin(async move { result })
    }
}

/// Adapter wrapping a [`MethodFactory`] + [`SessionStore`] into a
/// [`Handler`].
///
/// Built via [`EapHandler::new`]. The handler is `Send + Sync +
/// 'static` (provided `F` and `S` are), suitable for
/// `Arc::new(handler)` and `serve_udp` / `serve_radsec`.
pub struct EapHandler<F, S>
where
    F: MethodFactory,
    S: SessionStore<Method = F::Method>,
{
    factory: F,
    store: S,
    accept_decorator: Option<Box<dyn AcceptDecorator>>,
}

impl<F> EapHandler<F, InMemorySessionStore<F::Method>>
where
    F: MethodFactory,
    F::Method: 'static,
{
    /// Build a handler backed by the bundled
    /// [`InMemorySessionStore`].
    #[must_use]
    pub fn new(factory: F) -> Self {
        Self {
            factory,
            store: InMemorySessionStore::<F::Method>::new(),
            accept_decorator: None,
        }
    }
}

impl<F, S> EapHandler<F, S>
where
    F: MethodFactory,
    S: SessionStore<Method = F::Method>,
{
    /// Build a handler against a custom session store.
    pub fn with_store(factory: F, store: S) -> Self {
        Self {
            factory,
            store,
            accept_decorator: None,
        }
    }

    /// Install an [`AcceptDecorator`] that stamps additional
    /// RADIUS attributes (VLAN assignment, ACL profiles, session
    /// timeouts, …) onto each emitted `Access-Accept`.
    ///
    /// Closures with the right signature satisfy the trait
    /// directly — see [`AcceptDecorator`].
    #[must_use]
    pub fn with_accept_decorator<D: AcceptDecorator>(mut self, decorator: D) -> Self {
        self.accept_decorator = Some(Box::new(decorator));
        self
    }
}

pub(crate) fn fresh_session_id() -> SessionId {
    let mut bytes = [0u8; SessionId::LEN];
    radius_tokio::rand::fill_secure(&mut bytes);
    SessionId(bytes)
}

/// Resolve the identity to record on a new session: prefer the
/// `EAP-Response/Identity` type-data, fall back to the outer
/// `User-Name` attribute. Shared by [`EapHandler`] and
/// [`crate::MultiEapHandler`] so both record identity identically.
pub(crate) fn resolve_peer_identity(
    eap_identity_type_data: &[u8],
    user_name: Option<Vec<u8>>,
) -> Option<Vec<u8>> {
    if eap_identity_type_data.is_empty() {
        user_name
    } else {
        Some(eap_identity_type_data.to_vec())
    }
}

/// Turn a method-produced [`MethodOutcome`] into a [`Dispatch`],
/// persisting the session for `Continue` and dropping it on the
/// terminal `Success` / `Failure` arms. Generic over the concrete
/// method type so [`EapHandler`] (typed) and
/// [`crate::MultiEapHandler`] (type-erased) share one
/// implementation.
pub(crate) async fn commit_outcome<M, S>(
    store: &S,
    outcome: MethodOutcome,
    mut session: Session<M>,
    peer_eap_id: u8,
    method_typ: EapType,
) -> Result<Dispatch, crate::Error>
where
    M: EapMethod,
    S: SessionStore<Method = M>,
{
    match outcome {
        MethodOutcome::Continue(payload) => {
            // Server-issued EAP id MUST differ from the peer's
            // last (RFC 3748 §4.1). Allocate from the per-session
            // counter; if we collide with `peer_eap_id`, bump again.
            let mut eap_id = session.allocate_eap_id();
            if eap_id == peer_eap_id {
                eap_id = session.allocate_eap_id();
            }
            session.expected_eap_id = Some(eap_id);
            // Inform the method of the id we just stamped on its
            // outbound Request so methods like EAP-MD5 (whose
            // response is `MD5(eap_id || password || challenge)`)
            // can remember it. Default impl is a no-op.
            session.method.notify_request_id(eap_id);
            let id = fresh_session_id();
            store.insert(id, session).await;
            Ok(Dispatch::Challenge {
                eap_payload: payload,
                eap_identifier: eap_id,
                eap_typ: method_typ,
                state: id,
            })
        }
        MethodOutcome::Success { msk, emsk: _ } => Ok(Dispatch::Accept {
            eap_identifier: peer_eap_id,
            msk,
            peer_identity: session.method.authenticated_identity().map(<[u8]>::to_vec),
            eap_type: method_typ,
        }),
        MethodOutcome::Failure => Ok(Dispatch::Reject {
            eap_identifier: peer_eap_id,
        }),
    }
}

impl<F, S> Handler for EapHandler<F, S>
where
    F: MethodFactory + 'static,
    F::Method: 'static,
    S: SessionStore<Method = F::Method> + 'static,
{
    fn handle(
        &self,
        request: Request<'_>,
    ) -> impl std::future::Future<Output = HandlerResult> + Send {
        // Snapshot everything we need from the borrowed `Request`
        // before the async block: the future must be Send and
        // can't pin the request's lifetime.
        let radius_identifier = request.identifier();
        let req_auth: [u8; 16] = *request.authenticator();
        let secret: Arc<[u8]> = Arc::from(request.client().secret());
        let state = match request.state() {
            None => Ok(None),
            Some(bytes) => SessionId::from_bytes(bytes).map(Some).ok_or(()),
        };
        let mut eap_buf = Vec::with_capacity(256);
        request.eap_message_into(&mut eap_buf);
        let user_name = request.user_name().map(<[u8]>::to_vec);
        // Cheap clone of the inbound attribute region so the
        // accept decorator (if any) can re-walk it after the
        // borrow on `Request` is gone.
        let raw_attributes: Vec<u8> = request.raw_attributes().to_vec();

        async move {
            let Ok(state) = state else {
                return HandlerResult::Drop;
            };
            let outcome = match self
                .dispatch(state, &eap_buf, user_name.clone(), &raw_attributes)
                .await
            {
                Ok(o) => o,
                Err(_e) => Dispatch::Drop,
            };
            render_dispatch(
                outcome,
                radius_identifier,
                &req_auth,
                &secret,
                user_name.as_deref(),
                &raw_attributes,
                self.accept_decorator.as_deref(),
            )
            .await
        }
    }
}

impl<F, S> EapHandler<F, S>
where
    F: MethodFactory + 'static,
    F::Method: 'static,
    S: SessionStore<Method = F::Method> + 'static,
{
    /// Drive the method one round. Pure routing logic; the IO /
    /// reply-encoding is left to the caller (`handle()`).
    async fn dispatch(
        &self,
        existing: Option<SessionId>,
        eap_buf: &[u8],
        user_name: Option<Vec<u8>>,
        outer_attributes: &[u8],
    ) -> Result<Dispatch, crate::Error> {
        let Ok(pkt) = EapPacket::parse(eap_buf) else {
            return Ok(Dispatch::Drop);
        };
        if pkt.code() != EapCode::RESPONSE {
            return Ok(Dispatch::Drop);
        }
        let peer_id = pkt.identifier();

        // Continuing round: correlate against the existing session
        // *before* checking for EAP-Response/Identity so a delayed or
        // stray Identity packet carrying an active (or expired) State
        // cannot bootstrap a second method instance.
        if let Some(id) = existing {
            let Some(mut session) = self.store.take(id).await else {
                return Ok(Dispatch::Drop);
            };
            if let Some(expected_id) = session.expected_eap_id {
                if peer_id != expected_id {
                    // RFC 3748 §4.1: silently discard responses whose
                    // Identifier does not match the outstanding Request,
                    // keeping the live session intact for the real reply.
                    self.store.insert(id, session).await;
                    return Ok(Dispatch::Drop);
                }
            }
            let method_typ = session.method.typ();
            if pkt.typ() != Some(method_typ) {
                // Wrong method type (e.g. EAP-Nak or unexpected Identity).
                // Terminate.
                return Ok(Dispatch::Reject {
                    eap_identifier: peer_id,
                });
            }
            let outcome = session
                .method
                .step(pkt.type_data(), outer_attributes)
                .await?;
            return commit_outcome(&self.store, outcome, session, peer_id, method_typ).await;
        }

        // Initial Identity round (no State attribute): bootstrap a
        // session, capture identity, call method.start().
        if pkt.typ() == Some(EapType::IDENTITY) {
            let mut method = self.factory.create()?;
            // Resolve the identity the handler will record on the
            // session, then notify the method before `start()` so
            // methods that bind credentials to the username
            // (EAP-MD5) can stash it.
            let peer_identity = resolve_peer_identity(pkt.type_data(), user_name);
            if let Some(id) = peer_identity.as_deref() {
                method.notify_peer_identity(id);
            }
            let outcome = method.start(outer_attributes).await?;
            let method_typ = method.typ();
            let mut session = Session::new(method);
            session.peer_identity = peer_identity;
            return commit_outcome(&self.store, outcome, session, peer_id, method_typ).await;
        }

        Ok(Dispatch::Drop)
    }
}

/// Internal: what we decided to do this round, before turning into
/// a [`HandlerResult`].
pub(crate) enum Dispatch {
    Challenge {
        eap_payload: Vec<u8>,
        eap_identifier: u8,
        eap_typ: EapType,
        state: SessionId,
    },
    Accept {
        eap_identifier: u8,
        msk: Vec<u8>,
        peer_identity: Option<Vec<u8>>,
        eap_type: EapType,
    },
    Reject {
        eap_identifier: u8,
    },
    Drop,
}

pub(crate) async fn render_dispatch(
    outcome: Dispatch,
    radius_identifier: u8,
    req_auth: &[u8; 16],
    secret: &[u8],
    user_name: Option<&[u8]>,
    raw_attributes: &[u8],
    decorator: Option<&dyn AcceptDecorator>,
) -> HandlerResult {
    match outcome {
        Dispatch::Challenge {
            eap_payload,
            eap_identifier,
            eap_typ,
            state,
        } => {
            let mut reply = Reply::new(RadiusCode::ACCESS_CHALLENGE, radius_identifier);
            let mut wire = Vec::with_capacity(eap_payload.len() + 5);
            if eap::write_request(&mut wire, eap_identifier, eap_typ, &eap_payload).is_err() {
                return HandlerResult::Drop;
            }
            if reply.add_eap_message(&wire).is_err() || reply.add_state(state.as_bytes()).is_err() {
                return HandlerResult::Drop;
            }
            HandlerResult::Reply(reply)
        }
        Dispatch::Accept {
            eap_identifier,
            msk,
            peer_identity,
            eap_type,
        } => {
            let mut reply = Reply::new(RadiusCode::ACCESS_ACCEPT, radius_identifier);
            if reply.add_eap_success(eap_identifier).is_err() {
                return HandlerResult::Drop;
            }
            // RFC 5216 §2.3: MSK[0..32] = MS-MPPE-Recv-Key,
            // MSK[32..64] = MS-MPPE-Send-Key.
            if msk.len() >= 64 {
                let recv_key = &msk[0..32];
                let send_key = &msk[32..64];
                if reply
                    .add_mppe_keys(send_key, recv_key, req_auth, secret)
                    .is_err()
                {
                    return HandlerResult::Drop;
                }
            }
            if let Some(decorator) = decorator {
                let ctx = AcceptContext {
                    peer_identity: peer_identity.as_deref(),
                    user_name,
                    eap_type,
                    raw_attributes,
                };
                if decorator.decorate(&ctx, &mut reply).await.is_err() {
                    return HandlerResult::Drop;
                }
            }
            HandlerResult::Reply(reply)
        }
        Dispatch::Reject { eap_identifier } => {
            let mut reply = Reply::new(RadiusCode::ACCESS_REJECT, radius_identifier);
            if reply.add_eap_failure(eap_identifier).is_err() {
                return HandlerResult::Drop;
            }
            HandlerResult::Reply(reply)
        }
        Dispatch::Drop => HandlerResult::Drop,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::method::MethodFuture;

    struct IdentityMethod(Option<Vec<u8>>);

    impl EapMethod for IdentityMethod {
        fn typ(&self) -> EapType {
            EapType::PEAP
        }

        fn authenticated_identity(&self) -> Option<&[u8]> {
            self.0.as_deref()
        }

        fn start<'a>(&'a mut self, _: &'a [u8]) -> MethodFuture<'a> {
            Box::pin(async { Ok(MethodOutcome::Failure) })
        }

        fn step<'a>(&'a mut self, _: &'a [u8], _: &'a [u8]) -> MethodFuture<'a> {
            Box::pin(async { Ok(MethodOutcome::Failure) })
        }
    }

    #[tokio::test]
    async fn accept_uses_authenticated_identity_not_outer_identity() {
        for authenticated in [Some(b"alice".to_vec()), None] {
            let method: crate::method::BoxedEapMethod =
                Box::new(IdentityMethod(authenticated.clone()));
            let mut session = Session::new(method);
            session.peer_identity = Some(b"admin".to_vec());
            let store = InMemorySessionStore::new();
            let outcome = commit_outcome(
                &store,
                MethodOutcome::Success {
                    msk: vec![],
                    emsk: vec![],
                },
                session,
                7,
                EapType::PEAP,
            )
            .await
            .unwrap();
            let Dispatch::Accept { peer_identity, .. } = outcome else {
                panic!("expected accept");
            };
            assert_eq!(peer_identity, authenticated);
        }
    }

    struct CountingMethod {
        steps: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl EapMethod for CountingMethod {
        fn typ(&self) -> EapType {
            EapType::MD5_CHALLENGE
        }

        fn start<'a>(&'a mut self, _: &'a [u8]) -> MethodFuture<'a> {
            Box::pin(async { Ok(MethodOutcome::Continue(b"chal".to_vec())) })
        }

        fn step<'a>(&'a mut self, _: &'a [u8], _: &'a [u8]) -> MethodFuture<'a> {
            self.steps.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async {
                Ok(MethodOutcome::Success {
                    msk: vec![],
                    emsk: vec![],
                })
            })
        }
    }

    struct CountingFactory {
        creates: Arc<std::sync::atomic::AtomicUsize>,
        steps: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl MethodFactory for CountingFactory {
        type Method = CountingMethod;

        fn create(&self) -> Result<Self::Method, crate::Error> {
            self.creates
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(CountingMethod {
                steps: Arc::clone(&self.steps),
            })
        }
    }

    #[tokio::test]
    async fn mismatched_response_identifier_is_silently_discarded_without_losing_session() {
        let creates = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let steps = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let handler = EapHandler::new(CountingFactory {
            creates: Arc::clone(&creates),
            steps: Arc::clone(&steps),
        });

        let mut id_resp = Vec::new();
        eap::write_response(&mut id_resp, 10, EapType::IDENTITY, b"alice").unwrap();
        let Dispatch::Challenge {
            eap_identifier,
            state,
            ..
        } = handler
            .dispatch(None, &id_resp, Some(b"alice".to_vec()), &[])
            .await
            .unwrap()
        else {
            panic!("expected challenge");
        };
        assert_eq!(creates.load(std::sync::atomic::Ordering::SeqCst), 1);

        // Wrong EAP identifier must be silently dropped without
        // invoking step() or discarding the stored session.
        let mut wrong_resp = Vec::new();
        eap::write_response(
            &mut wrong_resp,
            eap_identifier.wrapping_add(1),
            EapType::MD5_CHALLENGE,
            b"resp",
        )
        .unwrap();
        let dropped = handler
            .dispatch(Some(state), &wrong_resp, None, &[])
            .await
            .unwrap();
        assert!(matches!(dropped, Dispatch::Drop));
        assert_eq!(steps.load(std::sync::atomic::Ordering::SeqCst), 0);

        // The real response with the matching identifier still succeeds.
        let mut right_resp = Vec::new();
        eap::write_response(
            &mut right_resp,
            eap_identifier,
            EapType::MD5_CHALLENGE,
            b"resp",
        )
        .unwrap();
        let accepted = handler
            .dispatch(Some(state), &right_resp, None, &[])
            .await
            .unwrap();
        assert!(matches!(accepted, Dispatch::Accept { .. }));
        assert_eq!(steps.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn delayed_identity_with_existing_state_does_not_restart_session() {
        let creates = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let steps = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let handler = EapHandler::new(CountingFactory {
            creates: Arc::clone(&creates),
            steps: Arc::clone(&steps),
        });

        let mut id_resp = Vec::new();
        eap::write_response(&mut id_resp, 10, EapType::IDENTITY, b"alice").unwrap();
        let Dispatch::Challenge {
            eap_identifier,
            state,
            ..
        } = handler
            .dispatch(None, &id_resp, Some(b"alice".to_vec()), &[])
            .await
            .unwrap()
        else {
            panic!("expected challenge");
        };
        assert_eq!(creates.load(std::sync::atomic::Ordering::SeqCst), 1);

        // Delayed Identity response carrying the active State and stale
        // identifier must be silently discarded without creating a second
        // method instance or evicting the active session.
        let dropped = handler
            .dispatch(Some(state), &id_resp, Some(b"alice".to_vec()), &[])
            .await
            .unwrap();
        assert!(matches!(dropped, Dispatch::Drop));
        assert_eq!(creates.load(std::sync::atomic::Ordering::SeqCst), 1);

        // Unknown/expired State with Identity must also be dropped.
        let unknown = SessionId([0xEE; SessionId::LEN]);
        let dropped = handler
            .dispatch(Some(unknown), &id_resp, Some(b"alice".to_vec()), &[])
            .await
            .unwrap();
        assert!(matches!(dropped, Dispatch::Drop));
        assert_eq!(creates.load(std::sync::atomic::Ordering::SeqCst), 1);

        // Matching expected identifier still completes the original session.
        let mut right_resp = Vec::new();
        eap::write_response(
            &mut right_resp,
            eap_identifier,
            EapType::MD5_CHALLENGE,
            b"resp",
        )
        .unwrap();
        let accepted = handler
            .dispatch(Some(state), &right_resp, None, &[])
            .await
            .unwrap();
        assert!(matches!(accepted, Dispatch::Accept { .. }));
        assert_eq!(creates.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(steps.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn identity_matching_expected_id_for_existing_state_is_rejected() {
        let creates = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let steps = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let handler = EapHandler::new(CountingFactory {
            creates: Arc::clone(&creates),
            steps: Arc::clone(&steps),
        });

        let mut id_resp = Vec::new();
        eap::write_response(&mut id_resp, 10, EapType::IDENTITY, b"alice").unwrap();
        let Dispatch::Challenge {
            eap_identifier,
            state,
            ..
        } = handler
            .dispatch(None, &id_resp, Some(b"alice".to_vec()), &[])
            .await
            .unwrap()
        else {
            panic!("expected challenge");
        };

        let mut wrong_type_identity = Vec::new();
        eap::write_response(
            &mut wrong_type_identity,
            eap_identifier,
            EapType::IDENTITY,
            b"alice",
        )
        .unwrap();
        let rejected = handler
            .dispatch(Some(state), &wrong_type_identity, None, &[])
            .await
            .unwrap();
        assert!(matches!(rejected, Dispatch::Reject { .. }));
        assert_eq!(creates.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(steps.load(std::sync::atomic::Ordering::SeqCst), 0);
    }
}
