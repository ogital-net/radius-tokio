use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use tokio::net::UdpSocket;

use crate::codec::header::{Code, MAX_PACKET_LEN};
use crate::codec::request::Request;
use crate::codec::response::Response;
use crate::exchange::{ClientConfig, ClientError, Registry};
use crate::{CodecError, PacketBuffer};

/// Multiplexed RADIUS/UDP client owning one socket and reader task.
///
/// Share with `Arc`. Cancellation releases the pending identifier. UDP
/// retries resend identical bytes (except `Status-Server`, which sends
/// a fresh probe with a new Identifier and Request Authenticator per
/// RFC 5997 section 4.1); invalid replies never complete a request.
pub struct UdpClient {
    socket: Arc<UdpSocket>,
    registry: Arc<Registry>,
    config: ClientConfig,
    reader: tokio::task::JoinHandle<()>,
}

impl std::fmt::Debug for UdpClient {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("UdpClient")
            .field("local_addr", &self.socket.local_addr().ok())
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl UdpClient {
    /// Binds a UDP socket and starts its response reader task.
    ///
    /// # Errors
    ///
    /// Returns any socket binding error.
    pub async fn bind(local: SocketAddr, config: ClientConfig) -> io::Result<Self> {
        let socket = Arc::new(UdpSocket::bind(local).await?);
        let registry = Arc::new(Registry::new(
            config.idle_cursor_ttl,
            config.max_tracked_peers,
        ));
        let reader = tokio::spawn(read_replies(Arc::clone(&socket), Arc::clone(&registry)));
        Ok(Self {
            socket,
            registry,
            config,
            reader,
        })
    }

    /// Returns the bound local socket address.
    ///
    /// # Errors
    ///
    /// Forwards any error from `UdpSocket::local_addr`.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Sends a request and awaits a verified response.
    ///
    /// The shared secret is copied into scrubbed exchange-owned storage.
    /// Use a fresh request after `Access-Challenge`, echoing its `State`
    /// attribute.
    ///
    /// # Errors
    ///
    /// Returns encoding, concurrency, socket, deadline, or closure errors.
    pub async fn send(
        &self,
        target: SocketAddr,
        secret: &[u8],
        request: Request,
    ) -> Result<Response, ClientError> {
        if request.code() == Code::STATUS_SERVER {
            return self.send_status_probe(target, secret, &request).await;
        }
        self.send_with(
            target,
            secret,
            |identifier| request.seal(identifier, secret),
            |_, _| {},
        )
        .await
    }

    async fn send_status_probe(
        &self,
        target: SocketAddr,
        secret: &[u8],
        request: &Request,
    ) -> Result<Response, ClientError> {
        let mut wait = self.config.initial_timeout;
        for attempt in 0..=u16::from(self.config.max_retries) {
            let mut pending = self.registry.register(
                target,
                secret,
                self.config.max_in_flight_per_target,
                |identifier| Ok(request.seal_status_probe(identifier, secret)),
            )?;
            self.socket
                .send_to(pending.packet.as_bytes(), target)
                .await?;
            match tokio::time::timeout(wait, &mut pending.receiver).await {
                Ok(Ok(response)) => return response,
                Ok(Err(_)) => return Err(ClientError::Closed),
                Err(_) if attempt < u16::from(self.config.max_retries) => {
                    drop(pending);
                    wait = wait.saturating_mul(self.config.backoff_multiplier.max(1));
                }
                Err(_) => return Err(ClientError::Timeout),
            }
        }
        Err(ClientError::Timeout)
    }

    pub(crate) async fn send_with<F, S>(
        &self,
        target: SocketAddr,
        secret: &[u8],
        build: F,
        mut on_send: S,
    ) -> Result<Response, ClientError>
    where
        F: FnOnce(u8) -> Result<PacketBuffer, CodecError>,
        S: FnMut(u16, &PacketBuffer),
    {
        let mut pending =
            self.registry
                .register(target, secret, self.config.max_in_flight_per_target, build)?;
        let mut wait = self.config.initial_timeout;
        for attempt in 0..=u16::from(self.config.max_retries) {
            self.socket
                .send_to(pending.packet.as_bytes(), target)
                .await?;
            on_send(attempt, &pending.packet);
            match tokio::time::timeout(wait, &mut pending.receiver).await {
                Ok(Ok(response)) => return response,
                Ok(Err(_)) => return Err(ClientError::Closed),
                Err(_) if attempt < u16::from(self.config.max_retries) => {
                    wait = wait.saturating_mul(self.config.backoff_multiplier.max(1));
                }
                Err(_) => return Err(ClientError::Timeout),
            }
        }
        Err(ClientError::Timeout)
    }
}

impl Drop for UdpClient {
    fn drop(&mut self) {
        self.reader.abort();
        self.registry.close();
    }
}

pub(crate) fn is_recoverable_recv_error(error: &io::Error) -> bool {
    // Windows surfaces an ICMP port-unreachable response as a connection
    // reset on the next recv_from, even for an unconnected UDP socket.
    error.kind() == io::ErrorKind::ConnectionReset
}

/// Bind a UDP socket with `IPV6_V6ONLY` on IPv6 and Path MTU Discovery
/// disabled (`DF = 0`) on IPv4 so 4096-octet RADIUS frames (and their
/// DTLS record encapsulation) can IP-fragment across narrower links.
pub(crate) fn bind_udp_socket(addr: SocketAddr) -> io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};

    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_nonblocking(true)?;

    if matches!(addr, SocketAddr::V6(_)) {
        sock.set_only_v6(true)?;
    }
    if matches!(addr, SocketAddr::V4(_)) {
        set_v4_dontfrag(&sock);
    }

    sock.bind(&addr.into())?;
    UdpSocket::from_std(sock.into())
}

#[cfg(unix)]
#[allow(unused_variables)]
fn set_v4_dontfrag(sock: &socket2::Socket) {
    use std::os::fd::AsRawFd;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        #[allow(clippy::cast_possible_truncation)]
        const OPTLEN: libc::socklen_t = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let val: libc::c_int = libc::IP_PMTUDISC_DONT;
        // SAFETY: `sock` is a valid open IPv4 UDP socket and `val` is a
        // 4-byte readable integer matching `OPTLEN`.
        let rc = unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_MTU_DISCOVER,
                std::ptr::addr_of!(val).cast(),
                OPTLEN,
            )
        };
        if rc != 0 {
            debug!(
                event = "udp_bind_pmtud_failed",
                errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
            );
        }
    }

    #[cfg(any(
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly",
        target_os = "macos",
        target_os = "ios",
    ))]
    {
        const IP_DONTFRAG: libc::c_int = 67;
        #[allow(clippy::cast_possible_truncation)]
        const OPTLEN: libc::socklen_t = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let val: libc::c_int = 0;
        // SAFETY: `sock` is a valid open IPv4 UDP socket and `val` is a
        // 4-byte readable integer matching `OPTLEN`.
        let rc = unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::IPPROTO_IP,
                IP_DONTFRAG,
                std::ptr::addr_of!(val).cast(),
                OPTLEN,
            )
        };
        if rc != 0 {
            debug!(
                event = "udp_bind_pmtud_failed",
                errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
            );
        }
    }
}

#[cfg(not(unix))]
fn set_v4_dontfrag(_sock: &socket2::Socket) {}

async fn read_replies(socket: Arc<UdpSocket>, registry: Arc<Registry>) {
    let mut buffer = vec![0; MAX_PACKET_LEN + 1];
    loop {
        match socket.recv_from(&mut buffer).await {
            Ok((length, peer)) => {
                registry.deliver(peer, &buffer[..length]);
            }
            Err(error) if is_recoverable_recv_error(&error) => {}
            Err(_) => {
                registry.close();
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn connection_reset_is_recoverable_but_other_errors_are_terminal() {
        assert!(is_recoverable_recv_error(&io::Error::from(
            io::ErrorKind::ConnectionReset
        )));
        assert!(!is_recoverable_recv_error(&io::Error::from(
            io::ErrorKind::BrokenPipe
        )));
    }

    #[tokio::test]
    async fn observer_reports_initial_send_and_identical_retries() {
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpClient::bind(
            "127.0.0.1:0".parse().unwrap(),
            ClientConfig {
                initial_timeout: Duration::from_millis(5),
                max_retries: 2,
                backoff_multiplier: 1,
                ..ClientConfig::default()
            },
        )
        .await
        .unwrap();
        let mut sends = Vec::new();
        let result = client
            .send_with(
                target.local_addr().unwrap(),
                b"secret",
                |identifier| Request::coa().seal(identifier, b"secret"),
                |attempt, packet| sends.push((attempt, packet.as_bytes().to_vec())),
            )
            .await;
        assert!(matches!(result, Err(ClientError::Timeout)));
        assert_eq!(sends.len(), 3);
        for (index, (attempt, packet)) in sends.iter().enumerate() {
            assert_eq!(usize::from(*attempt), index);
            assert_eq!(packet, &sends[0].1);
        }
    }
}
