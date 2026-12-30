//! Shared async DTLS 1.2 datagram driver and wire helpers.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::timeout;

use crate::tls::{DtlsConnection, HandshakeState, PeerCertificate, TlsError};

/// Fixed RADIUS shared secret for RADIUS/DTLS (RFC 7360 section 2.1).
pub(crate) const DTLS_SECRET: &[u8] = b"radius/dtls";

/// Receive buffer size for encrypted DTLS UDP datagrams: accommodates the
/// 16 KiB DTLS record plaintext limit plus record header, explicit IV, and
/// AEAD tag overhead.
pub(crate) const MAX_DTLS_DATAGRAM_LEN: usize = 16 * 1024 + 512;

/// Plaintext read buffer size (`SSL3_RT_MAX_PLAIN_LENGTH`), guaranteeing
/// each `SSL_read` consumes an entire DTLS application-data record.
pub(crate) const MAX_DTLS_PLAIN_LEN: usize = 16 * 1024;

/// Default session idle ceiling (RFC 7360 section 5.1.1 recommends 60s to
/// 600s).
pub(crate) const DTLS_IDLE_TIMEOUT: Duration = Duration::from_secs(600);

const DTLS_RECORD_HANDSHAKE: u8 = 22;
const DTLS_VERSION_MAJOR: u8 = 0xfe;
const DTLS_RECORD_HEADER_LEN: usize = 13;
const DTLS_HM_HEADER_LEN: usize = 12;
const DTLS_MT_CLIENT_HELLO: u8 = 1;

pub(crate) fn tls_to_io(error: TlsError) -> io::Error {
    io::Error::other(error)
}

/// Fast, zero-allocation wire filter returning `true` iff `datagram`
/// begins with an unencrypted (epoch 0) DTLS `ClientHello` handshake
/// record.
///
/// Used by DTLS listeners to reject plain RADIUS/UDP packets
/// (RFC 7360 section 3.2), stray post-teardown alerts or application
/// records, and random UDP scan traffic before consulting `ClientStore`
/// or allocating `SSL` state.
#[must_use]
pub(crate) fn looks_like_dtls_client_hello(datagram: &[u8]) -> bool {
    if datagram.len() < DTLS_RECORD_HEADER_LEN + DTLS_HM_HEADER_LEN {
        return false;
    }
    if datagram[0] != DTLS_RECORD_HANDSHAKE || datagram[1] != DTLS_VERSION_MAJOR {
        return false;
    }
    // Epoch must be 0 for an initial ClientHello.
    if datagram[3] != 0 || datagram[4] != 0 {
        return false;
    }
    let record_len = usize::from(u16::from_be_bytes([datagram[11], datagram[12]]));
    if record_len < DTLS_HM_HEADER_LEN || DTLS_RECORD_HEADER_LEN + record_len > datagram.len() {
        return false;
    }
    datagram[DTLS_RECORD_HEADER_LEN] == DTLS_MT_CLIENT_HELLO
}

/// Connected-UDP async driver around [`DtlsConnection`].
pub(crate) struct AsyncDtls {
    socket: UdpSocket,
    pub(crate) dtls: DtlsConnection,
    recv_buf: Vec<u8>,
    plain_buf: Vec<u8>,
}

impl AsyncDtls {
    pub(crate) fn new(socket: UdpSocket, dtls: DtlsConnection) -> Self {
        Self {
            socket,
            dtls,
            recv_buf: vec![0u8; MAX_DTLS_DATAGRAM_LEN],
            plain_buf: vec![0u8; MAX_DTLS_PLAIN_LEN],
        }
    }

    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub(crate) fn peer_certificate(&self) -> Option<PeerCertificate> {
        self.dtls.peer_certificate()
    }

    pub(crate) async fn handshake_with_timeout(&mut self, deadline: Duration) -> io::Result<()> {
        timeout(deadline, async {
            loop {
                let state = match self.dtls.process() {
                    Ok(state) => state,
                    Err(err) => {
                        let _ = self.flush_dtls_output().await;
                        return Err(tls_to_io(err));
                    }
                };
                self.flush_dtls_output().await?;
                if state == HandshakeState::Established {
                    return Ok(());
                }
                let retry_after = self.dtls.timeout();
                tokio::select! {
                    res = self.socket.recv(&mut self.recv_buf) => {
                        let len = res?;
                        self.dtls
                            .feed_datagram(&self.recv_buf[..len])
                            .map_err(tls_to_io)?;
                    }
                    () = sleep_optional(retry_after) => {
                        if self.dtls.handle_timeout().map_err(tls_to_io)? {
                            self.flush_dtls_output().await?;
                        }
                    }
                }
            }
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DTLS handshake timed out"))?
    }

    pub(crate) async fn read_record(&mut self) -> io::Result<Option<&[u8]>> {
        loop {
            self.flush_dtls_output().await?;
            match self.dtls.read(&mut self.plain_buf) {
                Ok(len) if len > 0 => {
                    self.flush_dtls_output().await?;
                    return Ok(Some(&self.plain_buf[..len]));
                }
                Ok(_) => {
                    self.flush_dtls_output().await?;
                    if self.dtls.received_close_notify() {
                        return Ok(None);
                    }
                }
                Err(err) => {
                    let _ = self.flush_dtls_output().await;
                    return Err(tls_to_io(err));
                }
            }
            if !self.dtls.has_pending() {
                let len = self.socket.recv(&mut self.recv_buf).await?;
                self.dtls
                    .feed_datagram(&self.recv_buf[..len])
                    .map_err(tls_to_io)?;
            }
        }
    }

    pub(crate) async fn write_record(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.flush_dtls_output().await?;
        let written = self.dtls.write(bytes).map_err(tls_to_io)?;
        if written != bytes.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "DTLS write did not accept full RADIUS packet",
            ));
        }
        self.flush_dtls_output().await
    }

    pub(crate) async fn flush_dtls_output(&mut self) -> io::Result<()> {
        while let Some(datagram) = self.dtls.peek_datagram() {
            self.socket.send(datagram).await?;
            self.dtls.consume_datagram();
        }
        Ok(())
    }

    pub(crate) async fn shutdown_clean(&mut self) -> io::Result<()> {
        let _ = self.dtls.shutdown();
        let _ = timeout(Duration::from_secs(1), self.flush_dtls_output()).await;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) async fn send_raw(&self, bytes: &[u8]) -> io::Result<usize> {
        self.socket.send(bytes).await
    }
}

pub(crate) async fn sleep_optional(duration: Option<Duration>) {
    match duration {
        Some(d) => tokio::time::sleep(d).await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::tls::test_client::build_pki;
    use crate::tls::DtlsContext;
    use crate::{Code, PacketBuffer};

    #[test]
    fn client_hello_filter_accepts_client_hello_and_rejects_plain_radius() {
        let pki = build_pki();
        let client_ctx =
            DtlsContext::client(&pki.client_chain_pem, &pki.client_key_pem, &pki.ca_pem).unwrap();
        let mut client = DtlsConnection::connect(&client_ctx, "radsec.test").unwrap();
        let _ = client.process().unwrap();
        let ch = client.pop_datagram().unwrap();
        assert!(looks_like_dtls_client_hello(&ch));

        // Plain RADIUS Access-Request and Status-Server must be rejected
        // per RFC 7360 section 3.2.
        let access = PacketBuffer::new(Code::ACCESS_REQUEST, 1);
        assert!(!looks_like_dtls_client_hello(access.as_bytes()));
        let status = PacketBuffer::new(Code::STATUS_SERVER, 2);
        assert!(!looks_like_dtls_client_hello(status.as_bytes()));

        // Short / truncated / non-zero-epoch records are rejected.
        assert!(!looks_like_dtls_client_hello(&ch[..10]));
        let mut epoch1 = ch.clone();
        epoch1[4] = 1;
        assert!(!looks_like_dtls_client_hello(&epoch1));
    }

    #[tokio::test]
    async fn async_dtls_connected_pair_roundtrip_and_clean_close() {
        let pki = build_pki();
        let server_ctx =
            DtlsContext::server(&pki.server_chain_pem, &pki.server_key_pem, &pki.ca_pem).unwrap();
        let client_ctx =
            DtlsContext::client(&pki.client_chain_pem, &pki.client_key_pem, &pki.ca_pem).unwrap();

        let s_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let c_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let s_addr = s_sock.local_addr().unwrap();
        let c_addr = c_sock.local_addr().unwrap();
        s_sock.connect(c_addr).await.unwrap();
        c_sock.connect(s_addr).await.unwrap();

        let mut server = AsyncDtls::new(s_sock, DtlsConnection::accept(&server_ctx).unwrap());
        let mut client = AsyncDtls::new(
            c_sock,
            DtlsConnection::connect(&client_ctx, "radsec.test").unwrap(),
        );

        let (sr, cr) = tokio::join!(
            server.handshake_with_timeout(Duration::from_secs(2)),
            client.handshake_with_timeout(Duration::from_secs(2)),
        );
        sr.unwrap();
        cr.unwrap();

        let packet = PacketBuffer::new(Code::ACCESS_REQUEST, 7);
        client.write_record(packet.as_bytes()).await.unwrap();
        assert_eq!(
            server.read_record().await.unwrap().unwrap(),
            packet.as_bytes()
        );

        client.shutdown_clean().await.unwrap();
        assert!(timeout(Duration::from_secs(1), server.read_record())
            .await
            .unwrap()
            .unwrap()
            .is_none());
    }
}
