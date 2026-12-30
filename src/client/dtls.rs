use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use tokio::sync::{mpsc, oneshot};
use tokio::time::{timeout, timeout_at, Instant};

use crate::codec::attributes;
use crate::codec::header::Header;
use crate::exchange::{DeliverOutcome, Lease, Registry};
use crate::tls::{DtlsConnection, DtlsContext, PeerCertificate};
use crate::transport::dtls::{tls_to_io, AsyncDtls, DTLS_IDLE_TIMEOUT, DTLS_SECRET};
use crate::transport::udp::bind_udp_socket;
use crate::{authenticator, message_authenticator, Code, PacketBuffer, Reply};

use super::{ClientConfig, ClientError, Request, Response};

enum Command {
    Send {
        packet: Arc<PacketBuffer>,
        lease: Arc<Lease>,
        deadline: Instant,
    },
    Close(oneshot::Sender<()>),
}

/// A persistent, mutually authenticated RADIUS/DTLS client (RFC 7360).
///
/// Share with `Arc` for concurrent exchanges over one DTLS session. Each
/// RADIUS packet rides in a single DTLS application-data record using the
/// RFC 7360 section 2.1 fixed packet secret `radius/dtls`.
///
/// Unlike TCP-backed `RadsecClient`, DTLS runs over unreliable
/// UDP: unacknowledged requests are retransmitted according to
/// [`ClientConfig::initial_timeout`], [`ClientConfig::max_retries`], and
/// [`ClientConfig::backoff_multiplier`]. Each retransmission re-encrypts
/// the identical RADIUS packet bytes in a fresh DTLS record (RFC 7360
/// section 5), except `Status-Server`, which seals a fresh probe per
/// attempt (RFC 5997 section 4.1).
///
/// Incoming `CoA-Request` and `Disconnect-Request` frames receive
/// `CoA-NAK` / `Disconnect-NAK` with `Error-Cause = 406`
/// (`Unsupported-Extension`). Malformed RADIUS packets or invalid
/// authenticators immediately close the DTLS session per RFC 7360
/// section 5.2.
pub struct DtlsClient {
    local: SocketAddr,
    peer: SocketAddr,
    certificate: PeerCertificate,
    config: ClientConfig,
    registry: Arc<Registry>,
    commands: mpsc::Sender<Command>,
    driver: tokio::task::JoinHandle<()>,
}

impl std::fmt::Debug for DtlsClient {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DtlsClient")
            .field("local", &self.local)
            .field("peer", &self.peer)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl DtlsClient {
    /// Binds an ephemeral local UDP port, connects to `peer`, completes a
    /// mutually authenticated DTLS 1.2 handshake, and verifies the server
    /// certificate against `expected_name`.
    ///
    /// `context` must come from [`DtlsContext::client`]. `expected_name`
    /// is matched against the server certificate's DNS or IP SANs
    /// independently of `peer`.
    ///
    /// # Errors
    ///
    /// Returns socket, timeout, certificate, or DTLS configuration errors.
    pub async fn connect(
        peer: SocketAddr,
        context: &DtlsContext,
        expected_name: &str,
        config: ClientConfig,
    ) -> Result<Self, ClientError> {
        let local = match peer {
            SocketAddr::V4(_) => SocketAddr::from(([0u8; 4], 0)),
            SocketAddr::V6(_) => SocketAddr::from(([0u16; 8], 0)),
        };
        Self::connect_from(local, peer, context, expected_name, config).await
    }

    /// Binds `local`, connects the UDP socket to `peer`, and establishes a
    /// mutually authenticated DTLS 1.2 session.
    ///
    /// See [`Self::connect`] for identity verification details.
    ///
    /// # Errors
    ///
    /// Returns socket, timeout, certificate, or DTLS configuration errors.
    pub async fn connect_from(
        local: SocketAddr,
        peer: SocketAddr,
        context: &DtlsContext,
        expected_name: &str,
        config: ClientConfig,
    ) -> Result<Self, ClientError> {
        let mut connection = timeout(config.connect_timeout, async {
            let dtls = DtlsConnection::connect(context, expected_name).map_err(tls_to_io)?;
            let socket = bind_udp_socket(local)?;
            socket.connect(peer).await?;
            let mut connection = AsyncDtls::new(socket, dtls);
            connection
                .handshake_with_timeout(config.connect_timeout)
                .await?;
            Ok::<_, io::Error>(connection)
        })
        .await
        .map_err(|_| ClientError::Timeout)??;

        let local_addr = connection.local_addr()?;
        let certificate = connection
            .peer_certificate()
            .ok_or_else(|| io::Error::other("server certificate missing"))?;
        let registry = Arc::new(Registry::new(
            config.idle_cursor_ttl,
            config.max_tracked_peers.min(1),
        ));
        let (commands, receiver) = mpsc::channel(config.max_in_flight_per_target.clamp(1, 256));
        let driver_registry = Arc::clone(&registry);
        let driver = tokio::spawn(async move {
            let _guard = CloseRegistry(Arc::clone(&driver_registry));
            let _ = run_session(&mut connection, peer, &driver_registry, receiver, config).await;
            driver_registry.close();
            let _ = connection.shutdown_clean().await;
        });
        Ok(Self {
            local: local_addr,
            peer,
            certificate,
            config,
            registry,
            commands,
            driver,
        })
    }

    /// Returns the bound local UDP address.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// Returns the remote UDP endpoint.
    #[must_use]
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer
    }

    /// Returns the authenticated server certificate for additional policy
    /// checks.
    #[must_use]
    pub fn peer_certificate(&self) -> &PeerCertificate {
        &self.certificate
    }

    /// Sends a request over the DTLS session and awaits a verified
    /// response, retransmitting on timeout per [`ClientConfig`].
    ///
    /// # Errors
    ///
    /// Returns encoding, concurrency, timeout, or closed-session errors.
    pub async fn send(&self, request: Request) -> Result<Response, ClientError> {
        if request.code() == Code::STATUS_SERVER {
            return self.send_status_probe(&request).await;
        }
        let mut pending = self.registry.register(
            self.peer,
            DTLS_SECRET,
            self.config.max_in_flight_per_target,
            |identifier| request.seal(identifier, DTLS_SECRET),
        )?;
        let packet = Arc::new(pending.packet);
        let mut wait = self.config.initial_timeout;
        for attempt in 0..=u16::from(self.config.max_retries) {
            let deadline = Instant::now() + wait;
            let command = Command::Send {
                packet: Arc::clone(&packet),
                lease: Arc::clone(&pending.lease),
                deadline,
            };
            match timeout_at(deadline, async {
                self.commands
                    .send(command)
                    .await
                    .map_err(|_| ClientError::Closed)?;
                (&mut pending.receiver)
                    .await
                    .map_err(|_| ClientError::Closed)?
            })
            .await
            {
                Ok(result) => return result,
                Err(_) if attempt < u16::from(self.config.max_retries) => {
                    wait = wait.saturating_mul(self.config.backoff_multiplier.max(1));
                }
                Err(_) => return Err(ClientError::Timeout),
            }
        }
        Err(ClientError::Timeout)
    }

    async fn send_status_probe(&self, request: &Request) -> Result<Response, ClientError> {
        let mut wait = self.config.initial_timeout;
        for attempt in 0..=u16::from(self.config.max_retries) {
            let crate::exchange::Registration {
                lease,
                mut receiver,
                packet,
            } = self.registry.register(
                self.peer,
                DTLS_SECRET,
                self.config.max_in_flight_per_target,
                |identifier| Ok(request.seal_status_probe(identifier, DTLS_SECRET)),
            )?;
            let deadline = Instant::now() + wait;
            let command = Command::Send {
                packet: Arc::new(packet),
                lease: Arc::clone(&lease),
                deadline,
            };
            match timeout_at(deadline, async {
                self.commands
                    .send(command)
                    .await
                    .map_err(|_| ClientError::Closed)?;
                (&mut receiver).await.map_err(|_| ClientError::Closed)?
            })
            .await
            {
                Ok(result) => return result,
                Err(_) if attempt < u16::from(self.config.max_retries) => {
                    drop(lease);
                    wait = wait.saturating_mul(self.config.backoff_multiplier.max(1));
                }
                Err(_) => return Err(ClientError::Timeout),
            }
        }
        Err(ClientError::Timeout)
    }

    /// Closes this DTLS session and sends a best-effort `close_notify`
    /// alert.
    ///
    /// Pending and future requests fail with [`ClientError::Closed`].
    /// Dropping without calling `close` aborts the driver task immediately.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Timeout`] if the session task does not exit
    /// within `config.connect_timeout`.
    pub async fn close(&self) -> Result<(), ClientError> {
        self.registry.close();
        if self.driver.is_finished() {
            return Ok(());
        }
        let (finished, receiver) = oneshot::channel();
        timeout(self.config.connect_timeout, async {
            if self.commands.send(Command::Close(finished)).await.is_ok() {
                let _ = receiver.await;
            }
        })
        .await
        .map_err(|_| ClientError::Timeout)?;
        Ok(())
    }
}

impl Drop for DtlsClient {
    fn drop(&mut self) {
        self.driver.abort();
        self.registry.close();
    }
}

struct CloseRegistry(Arc<Registry>);

impl Drop for CloseRegistry {
    fn drop(&mut self) {
        self.0.close();
    }
}

async fn run_session(
    connection: &mut AsyncDtls,
    peer: SocketAddr,
    registry: &Registry,
    mut commands: mpsc::Receiver<Command>,
    config: ClientConfig,
) -> io::Result<()> {
    let mut idle_deadline = Instant::now() + DTLS_IDLE_TIMEOUT;
    loop {
        tokio::select! {
            () = tokio::time::sleep_until(idle_deadline) => {
                return Ok(());
            }
            command = commands.recv() => match command {
                Some(Command::Send { packet, lease, deadline }) => {
                    if lease.is_active() && Instant::now() < deadline {
                        timeout_at(deadline, connection.write_record(packet.as_bytes()))
                            .await
                            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DTLS write deadline elapsed"))??;
                        idle_deadline = Instant::now() + DTLS_IDLE_TIMEOUT;
                    }
                }
                Some(Command::Close(finished)) => {
                    connection.shutdown_clean().await?;
                    let _ = finished.send(());
                    return Ok(());
                }
                None => return Ok(()),
            },
            record = connection.read_record() => {
                let Some(frame) = record? else {
                    return Ok(());
                };
                idle_deadline = Instant::now() + DTLS_IDLE_TIMEOUT;
                if let Some(reply) = unsupported_dynamic_request(frame)? {
                    timeout(config.initial_timeout, connection.write_record(reply.as_bytes()))
                        .await
                        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DTLS NAK write timed out"))??;
                } else {
                    match registry.deliver_checked(peer, frame) {
                        DeliverOutcome::Delivered | DeliverOutcome::Unmatched => {}
                        DeliverOutcome::Malformed | DeliverOutcome::InvalidResponse => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "invalid RADIUS/DTLS response",
                            ));
                        }
                    }
                }
            }
        }
    }
}

fn unsupported_dynamic_request(packet: &[u8]) -> io::Result<Option<PacketBuffer>> {
    let (header, attrs) =
        Header::parse(packet).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let code = match header.code {
        Code::COA_REQUEST => Code::COA_NAK,
        Code::DISCONNECT_REQUEST => Code::DISCONNECT_NAK,
        _ => return Ok(None),
    };
    let packet = &packet[..usize::from(header.length)];
    if attributes::iter(attrs).any(|attribute| attribute.is_err())
        || !authenticator::verify_zeroed_request(packet, DTLS_SECRET)
        || message_authenticator::verify(packet, &[0; 16], DTLS_SECRET)
            == message_authenticator::Verification::Invalid
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid RADIUS/DTLS dynamic-authorization request",
        ));
    }
    let mut reply = Reply::new(code, header.identifier);
    reply
        .add_attribute(101, &406u32.to_be_bytes())
        .map_err(io::Error::other)?;
    Ok(Some(reply.seal_for(&header.authenticator, DTLS_SECRET)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::tls::test_client::build_pki;
    use crate::typed::{VsaAttr, WBytes};
    use crate::AttributesView;
    use std::time::Duration;
    use tokio::net::UdpSocket;

    fn contexts() -> (DtlsContext, DtlsContext) {
        let pki = build_pki();
        (
            DtlsContext::server(&pki.server_chain_pem, &pki.server_key_pem, &pki.ca_pem).unwrap(),
            DtlsContext::client(&pki.client_chain_pem, &pki.client_key_pem, &pki.ca_pem).unwrap(),
        )
    }

    fn config() -> ClientConfig {
        ClientConfig {
            initial_timeout: Duration::from_secs(2),
            connect_timeout: Duration::from_secs(2),
            ..ClientConfig::default()
        }
    }

    async fn accept_dtls(socket: UdpSocket, context: DtlsContext) -> AsyncDtls {
        let mut buf = vec![0u8; 16_896];
        let (len, peer) = timeout(Duration::from_secs(2), socket.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        socket.connect(peer).await.unwrap();
        let mut dtls = DtlsConnection::accept(&context).unwrap();
        dtls.feed_datagram(&buf[..len]).unwrap();
        let mut conn = AsyncDtls::new(socket, dtls);
        conn.handshake_with_timeout(Duration::from_secs(2))
            .await
            .unwrap();
        conn
    }

    #[tokio::test]
    async fn access_accept_mppe_keys_decrypt_with_radius_dtls_secret() {
        let (server_ctx, client_ctx) = contexts();
        let listener = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let mut conn = accept_dtls(listener, server_ctx).await;
            let packet = conn.read_record().await.unwrap().unwrap();
            let (header, _) = Header::parse(packet).unwrap();
            let mut reply = Reply::new(Code::ACCESS_ACCEPT, header.identifier);
            reply
                .add_mppe_keys(&[0x33; 32], &[0x44; 32], &header.authenticator, DTLS_SECRET)
                .unwrap();
            conn.write_record(
                reply
                    .seal_for(&header.authenticator, DTLS_SECRET)
                    .as_bytes(),
            )
            .await
            .unwrap();
            header.authenticator
        });

        let client = DtlsClient::connect(peer, &client_ctx, "radsec.test", config())
            .await
            .unwrap();
        assert_eq!(client.peer_addr(), peer);
        let reply = client.send(Request::access()).await.unwrap();
        assert_eq!(reply.code(), Code::ACCESS_ACCEPT);
        assert_eq!(reply.request_authenticator(), &server.await.unwrap());
        for (vendor_type, expected) in [(16, [0x33; 32]), (17, [0x44; 32])] {
            let value = attributes::first_vsa(
                reply.attributes().raw_attributes(),
                VsaAttr::<WBytes>::new(311, vendor_type),
            )
            .unwrap();
            let key =
                crate::mppe::mppe_key_decrypt(value, DTLS_SECRET, reply.request_authenticator())
                    .unwrap();
            assert_eq!(key.as_bytes(), expected);
        }
        client.close().await.unwrap();
    }

    #[tokio::test]
    async fn concurrent_dtls_exchanges_complete_out_of_order() {
        let (server_ctx, client_ctx) = contexts();
        let listener = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let mut conn = accept_dtls(listener, server_ctx).await;
            let mut replies = Vec::new();
            for _ in 0..8 {
                let packet = conn.read_record().await.unwrap().unwrap();
                let (header, _) = Header::parse(packet).unwrap();
                assert_eq!(
                    message_authenticator::verify(packet, &header.authenticator, DTLS_SECRET),
                    message_authenticator::Verification::Valid
                );
                let mut reply = Reply::new(Code::ACCESS_CHALLENGE, header.identifier);
                reply.add_state(&[header.identifier]).unwrap();
                replies.push(reply.seal_for(&header.authenticator, DTLS_SECRET));
            }
            for reply in replies.into_iter().rev() {
                conn.write_record(reply.as_bytes()).await.unwrap();
            }
            conn.shutdown_clean().await.unwrap();
        });

        let client = Arc::new(
            DtlsClient::connect(peer, &client_ctx, "radsec.test", config())
                .await
                .unwrap(),
        );
        let mut requests = tokio::task::JoinSet::new();
        for _ in 0..8 {
            let client = Arc::clone(&client);
            requests.spawn(async move {
                let reply = client.send(Request::access()).await.unwrap();
                assert_eq!(reply.code(), Code::ACCESS_CHALLENGE);
                assert_eq!(
                    reply.attributes().state(),
                    Some([reply.identifier()].as_slice())
                );
            });
        }
        while let Some(res) = requests.join_next().await {
            res.unwrap();
        }
        server.await.unwrap();
        client.close().await.unwrap();
    }

    #[tokio::test]
    async fn retransmits_identical_radius_bytes_in_fresh_dtls_records_and_ignores_duplicate_reply()
    {
        let (server_ctx, client_ctx) = contexts();
        let listener = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let mut conn = accept_dtls(listener, server_ctx).await;
            // Drop first attempt, answer second attempt twice to ensure
            // duplicate replies do not tear down the DTLS session.
            let first = conn.read_record().await.unwrap().unwrap().to_vec();
            let second = conn.read_record().await.unwrap().unwrap().to_vec();
            assert_eq!(
                first, second,
                "DTLS retransmission must carry identical RADIUS bytes"
            );
            let (header, _) = Header::parse(&second).unwrap();
            let sealed = Reply::new(Code::ACCESS_ACCEPT, header.identifier)
                .seal_for(&header.authenticator, DTLS_SECRET);
            conn.write_record(sealed.as_bytes()).await.unwrap();
            conn.write_record(sealed.as_bytes()).await.unwrap();

            // Session must remain usable for a follow-up Status-Server exchange.
            let probe1 = conn.read_record().await.unwrap().unwrap().to_vec();
            let probe2 = conn.read_record().await.unwrap().unwrap().to_vec();
            assert_ne!(
                probe1, probe2,
                "Status-Server retries must mint a fresh identifier/authenticator"
            );
            let (sh, _) = Header::parse(&probe2).unwrap();
            let sreply = Reply::new(Code::ACCESS_ACCEPT, sh.identifier)
                .seal_for(&sh.authenticator, DTLS_SECRET);
            conn.write_record(sreply.as_bytes()).await.unwrap();
        });

        let cfg = ClientConfig {
            initial_timeout: Duration::from_millis(60),
            max_retries: 2,
            backoff_multiplier: 1,
            ..config()
        };
        let client = DtlsClient::connect(peer, &client_ctx, "radsec.test", cfg)
            .await
            .unwrap();
        assert_eq!(
            client.send(Request::access()).await.unwrap().code(),
            Code::ACCESS_ACCEPT
        );
        assert_eq!(
            client.send(Request::status_server()).await.unwrap().code(),
            Code::ACCESS_ACCEPT
        );
        server.await.unwrap();
        client.close().await.unwrap();
    }

    #[tokio::test]
    async fn invalid_response_authenticator_closes_dtls_session() {
        let (server_ctx, client_ctx) = contexts();
        let listener = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let mut conn = accept_dtls(listener, server_ctx).await;
            let packet = conn.read_record().await.unwrap().unwrap();
            let (header, _) = Header::parse(packet).unwrap();
            // Seal with the wrong secret -> invalid Response Authenticator.
            let bad = Reply::new(Code::ACCESS_ACCEPT, header.identifier)
                .seal_for(&header.authenticator, b"wrong-secret");
            conn.write_record(bad.as_bytes()).await.unwrap();
        });

        let client = DtlsClient::connect(peer, &client_ctx, "radsec.test", config())
            .await
            .unwrap();
        assert!(matches!(
            client.send(Request::access()).await,
            Err(ClientError::Closed)
        ));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn padded_coa_gets_nak_without_stealing_response_identifiers() {
        let (server_ctx, client_ctx) = contexts();
        let listener = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let mut conn = accept_dtls(listener, server_ctx).await;
            let coa = PacketBuffer::new(Code::COA_REQUEST, 0).seal_as_zeroed_request(DTLS_SECRET);
            let mut padded = coa.as_bytes().to_vec();
            padded.extend_from_slice(&[0xaa; 8]);
            conn.write_record(&padded).await.unwrap();
            let mut saw_nak = false;
            let mut saw_request = false;
            while !saw_nak || !saw_request {
                let frame = conn.read_record().await.unwrap().unwrap();
                let (header, attrs) = Header::parse(frame).unwrap();
                if header.code == Code::COA_NAK {
                    assert!(authenticator::verify_response(
                        frame,
                        &coa.header().authenticator,
                        DTLS_SECRET
                    ));
                    assert!(attributes::iter(attrs)
                        .map(Result::unwrap)
                        .any(|attr| attr.attribute_type() == 101
                            && attr.value() == 406u32.to_be_bytes()));
                    saw_nak = true;
                } else {
                    assert_eq!(header.code, Code::ACCESS_REQUEST);
                    let reply = Reply::new(Code::ACCESS_ACCEPT, header.identifier)
                        .seal_for(&header.authenticator, DTLS_SECRET);
                    conn.write_record(reply.as_bytes()).await.unwrap();
                    saw_request = true;
                }
            }
        });

        let client = DtlsClient::connect(peer, &client_ctx, "radsec.test", config())
            .await
            .unwrap();
        assert_eq!(
            client.send(Request::access()).await.unwrap().code(),
            Code::ACCESS_ACCEPT
        );
        server.await.unwrap();
    }
}
