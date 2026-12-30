//! Datagram TLS (DTLS 1.2, RFC 6347) context and connection wrappers
//! for RADIUS/DTLS (RFC 7360).
//!
//! # Packet-preserving memory BIOs
//!
//! Stream TLS ([`super::TlsConnection`]) feeds libssl through
//! `BIO_s_mem()`, which coalesces consecutive writes into one byte
//! buffer. That breaks DTLS in two ways:
//!
//! * Outbound handshake flights split across multiple MTU-sized
//!   packets (`send_flight` calling `BIO_write` once per UDP datagram)
//!   would be merged into a single oversized datagram.
//! * Inbound UDP datagrams queued back-to-back would be read as one
//!   packet by `dtls_read_buffer_next_packet`, causing a corrupt first
//!   datagram to discard the valid datagram behind it.
//!
//! [`DtlsConnection`] attaches custom packet-queued memory BIOs built
//! with `BIO_meth_new` so each `BIO_write` enqueues one discrete
//! datagram and each `BIO_read` dequeues one discrete datagram.

use std::collections::VecDeque;
use std::ffi::{c_char, c_int, c_long, c_uint, c_void, CString};
use std::mem::MaybeUninit;
use std::net::IpAddr;
use std::ptr::NonNull;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use aws_lc_sys::{
    BIO_clear_retry_flags, BIO_get_data, BIO_meth_new, BIO_meth_set_create, BIO_meth_set_ctrl,
    BIO_meth_set_destroy, BIO_meth_set_read, BIO_meth_set_write, BIO_new, BIO_set_data,
    BIO_set_init, BIO_set_retry_read, DTLS_client_method, DTLS_server_method, DTLSv1_get_timeout,
    DTLSv1_handle_timeout, DTLSv1_set_initial_timeout_duration, SSL_accept, SSL_connect,
    SSL_export_keying_material, SSL_get_error, SSL_get_peer_certificate, SSL_get_shutdown,
    SSL_has_pending, SSL_new, SSL_pending, SSL_read, SSL_set_bio, SSL_set_mtu,
    SSL_set_tlsext_host_name, SSL_shutdown, SSL_write, BIO, BIO_CTRL_EOF, BIO_CTRL_FLUSH,
    BIO_CTRL_PENDING, BIO_CTRL_RESET, BIO_CTRL_WPENDING, BIO_METHOD, BIO_TYPE_DGRAM,
    DTLS1_2_VERSION, SSL_ERROR_NONE, SSL_ERROR_WANT_READ, SSL_ERROR_WANT_WRITE,
    SSL_ERROR_ZERO_RETURN, SSL_OP_NO_QUERY_MTU, SSL_RECEIVED_SHUTDOWN,
};

use super::{
    build_ssl_ctx, pop_err, BioOwned, HandshakeState, PeerCertificate, SslCtx, SslHandle, TlsError,
};

/// Default DTLS handshake path MTU (in bytes, excluding IP/UDP headers).
///
/// Sized at 1,200 bytes so multi-record handshake flights (certificates,
/// key exchange) fit inside the 1,280-byte IPv6 minimum link MTU as well
/// as common VPN / PPPoE tunnels without IP-layer fragmentation.
/// Post-handshake application records are not constrained by this limit
/// and support full 4,096-octet RADIUS packets per RFC 7360 section 2.1.
pub const DEFAULT_HANDSHAKE_MTU: u16 = 1200;

// ============================================================================
// Packet-preserving memory BIO
// ============================================================================

#[derive(Default)]
struct PacketQueue {
    packets: VecDeque<Vec<u8>>,
}

struct DgramBioMethod(NonNull<BIO_METHOD>);

// SAFETY: Once constructed inside `dgram_bio_method`, the `BIO_METHOD`
// table is immutable and read-only across all threads, matching libssl's
// built-in static `BIO_METHOD` tables.
unsafe impl Send for DgramBioMethod {}
// SAFETY: see above.
unsafe impl Sync for DgramBioMethod {}

fn dgram_bio_method() -> Result<*const BIO_METHOD, TlsError> {
    static METHOD: OnceLock<DgramBioMethod> = OnceLock::new();
    if let Some(m) = METHOD.get() {
        return Ok(m.0.as_ptr().cast_const());
    }

    // SAFETY: `BIO_meth_new` allocates a fresh method table; the static
    // C string literal is NUL-terminated and lives for `'static`.
    let raw = unsafe { BIO_meth_new(BIO_TYPE_DGRAM, c"radius_dgram_mem".as_ptr()) };
    let Some(nn) = NonNull::new(raw) else {
        return Err(TlsError::Init("BIO_meth_new"));
    };

    // SAFETY: `nn` is exclusively owned here prior to publication in
    // `METHOD`. All five callbacks uphold the `extern "C"` ABI and never
    // unwind.
    let ok = unsafe {
        BIO_meth_set_create(nn.as_ptr(), Some(dgram_bio_create)) == 1
            && BIO_meth_set_destroy(nn.as_ptr(), Some(dgram_bio_destroy)) == 1
            && BIO_meth_set_read(nn.as_ptr(), Some(dgram_bio_read)) == 1
            && BIO_meth_set_write(nn.as_ptr(), Some(dgram_bio_write)) == 1
            && BIO_meth_set_ctrl(nn.as_ptr(), Some(dgram_bio_ctrl)) == 1
    };
    if !ok {
        // SAFETY: `nn` was allocated by `BIO_meth_new` above and has not
        // been shared.
        unsafe { aws_lc_sys::BIO_meth_free(nn.as_ptr()) };
        return Err(TlsError::Init("BIO_meth_set_*"));
    }

    // If two threads raced first-time init, free the loser cleanly.
    if METHOD.set(DgramBioMethod(nn)).is_err() {
        // SAFETY: `METHOD` kept the winning pointer; `nn` is unused.
        unsafe { aws_lc_sys::BIO_meth_free(nn.as_ptr()) };
    }
    Ok(METHOD
        .get()
        .expect("initialized above")
        .0
        .as_ptr()
        .cast_const())
}

fn new_dgram_bio() -> Result<BioOwned, TlsError> {
    let method = dgram_bio_method()?;
    // SAFETY: `method` is a valid `BIO_METHOD*` with `'static` lifetime.
    let raw = unsafe { BIO_new(method) };
    NonNull::new(raw)
        .map(BioOwned)
        .ok_or(TlsError::Init("BIO_new(dgram)"))
}

/// Borrow the [`PacketQueue`] attached to `bio` when no libssl call is
/// active on the owning [`DtlsConnection`].
///
/// # Safety
///
/// `bio` must have been created by [`new_dgram_bio`], must remain live
/// for `'a`, and no concurrent access to `bio`'s data pointer may occur
/// for `'a`.
unsafe fn queue_ref<'a>(bio: NonNull<BIO>) -> &'a PacketQueue {
    // SAFETY: `bio` was initialized by `dgram_bio_create` with a valid
    // `Box<PacketQueue>` pointer and has not been destroyed.
    let ptr = unsafe { BIO_get_data(bio.as_ptr()) }.cast::<PacketQueue>();
    debug_assert!(!ptr.is_null());
    // SAFETY: caller guarantees shared borrow exclusivity for `'a`.
    unsafe { &*ptr }
}

/// Mutably borrow the [`PacketQueue`] attached to `bio` when no libssl
/// call is active on the owning [`DtlsConnection`].
///
/// # Safety
///
/// `bio` must have been created by [`new_dgram_bio`], must remain live
/// for `'a`, and caller must hold exclusive access to the owning
/// [`DtlsConnection`].
unsafe fn queue_mut<'a>(bio: NonNull<BIO>) -> &'a mut PacketQueue {
    // SAFETY: `bio` was initialized by `dgram_bio_create` with a valid
    // `Box<PacketQueue>` pointer and has not been destroyed.
    let ptr = unsafe { BIO_get_data(bio.as_ptr()) }.cast::<PacketQueue>();
    debug_assert!(!ptr.is_null());
    // SAFETY: caller guarantees exclusive access for `'a`.
    unsafe { &mut *ptr }
}

unsafe extern "C" fn dgram_bio_create(bio: *mut BIO) -> c_int {
    if bio.is_null() {
        return 0;
    }
    let queue = Box::into_raw(Box::new(PacketQueue::default()));
    // SAFETY: `bio` is non-null and under construction by `BIO_new`.
    unsafe {
        BIO_set_data(bio, queue.cast::<c_void>());
        BIO_set_init(bio, 1);
    }
    1
}

unsafe extern "C" fn dgram_bio_destroy(bio: *mut BIO) -> c_int {
    if bio.is_null() {
        return 0;
    }
    // SAFETY: `bio` is non-null and being torn down by `BIO_free`.
    let ptr = unsafe { BIO_get_data(bio) }.cast::<PacketQueue>();
    // SAFETY: clear pointers before dropping the allocation.
    unsafe {
        BIO_set_data(bio, std::ptr::null_mut());
        BIO_set_init(bio, 0);
    }
    if !ptr.is_null() {
        // SAFETY: `ptr` was allocated via `Box::into_raw` in
        // `dgram_bio_create` and is freed exactly once here.
        unsafe { drop(Box::from_raw(ptr)) };
    }
    1
}

unsafe extern "C" fn dgram_bio_read(bio: *mut BIO, out: *mut c_char, out_len: c_int) -> c_int {
    if bio.is_null() {
        return -1;
    }
    // SAFETY: `bio` is valid for the duration of the callback.
    unsafe { BIO_clear_retry_flags(bio) };
    if out.is_null() || out_len <= 0 {
        return 0;
    }
    // SAFETY: `bio` is valid; libssl holds exclusive access during `SSL_*`.
    let ptr = unsafe { BIO_get_data(bio) }.cast::<PacketQueue>();
    if ptr.is_null() {
        return -1;
    }
    // SAFETY: `ptr` points to the BIO's owned `PacketQueue`.
    let queue = unsafe { &mut *ptr };
    let Some(pkt) = queue.packets.pop_front() else {
        // SAFETY: `bio` is valid; marks EAGAIN / WANT_READ for `SSL_get_error`.
        unsafe { BIO_set_retry_read(bio) };
        return -1;
    };
    let max_len = usize::try_from(out_len).unwrap_or(0);
    let copy_len = pkt.len().min(max_len);
    // SAFETY: `out` is writable for `out_len` bytes (`copy_len <= max_len`),
    // `pkt` is a separate heap buffer so regions do not overlap.
    unsafe {
        std::ptr::copy_nonoverlapping(pkt.as_ptr(), out.cast::<u8>(), copy_len);
    }
    c_int::try_from(copy_len).unwrap_or(c_int::MAX)
}

unsafe extern "C" fn dgram_bio_write(bio: *mut BIO, data: *const c_char, len: c_int) -> c_int {
    if bio.is_null() {
        return -1;
    }
    // SAFETY: `bio` is valid for the duration of the callback.
    unsafe { BIO_clear_retry_flags(bio) };
    if len < 0 || (len > 0 && data.is_null()) {
        return -1;
    }
    let Ok(len_usize) = usize::try_from(len) else {
        return -1;
    };
    // SAFETY: `bio` is valid; libssl holds exclusive access during `SSL_*`.
    let ptr = unsafe { BIO_get_data(bio) }.cast::<PacketQueue>();
    if ptr.is_null() {
        return -1;
    }
    let mut pkt = Vec::new();
    if pkt.try_reserve_exact(len_usize).is_err() {
        return -1;
    }
    if len_usize > 0 {
        // SAFETY: `data` is non-null and readable for `len_usize` bytes.
        let slice = unsafe { std::slice::from_raw_parts(data.cast::<u8>(), len_usize) };
        pkt.extend_from_slice(slice);
    }
    // SAFETY: `ptr` points to the BIO's owned `PacketQueue`.
    let queue = unsafe { &mut *ptr };
    if queue.packets.try_reserve(1).is_err() {
        return -1;
    }
    queue.packets.push_back(pkt);
    len
}

unsafe extern "C" fn dgram_bio_ctrl(
    bio: *mut BIO,
    cmd: c_int,
    _num: c_long,
    _ptr: *mut c_void,
) -> c_long {
    if bio.is_null() {
        return 0;
    }
    // SAFETY: `bio` is valid.
    let ptr = unsafe { BIO_get_data(bio) }.cast::<PacketQueue>();
    if ptr.is_null() {
        return 0;
    }
    // SAFETY: `ptr` points to the BIO's owned `PacketQueue`.
    let queue = unsafe { &mut *ptr };
    match cmd {
        BIO_CTRL_FLUSH => 1,
        BIO_CTRL_RESET => {
            queue.packets.clear();
            1
        }
        BIO_CTRL_PENDING | BIO_CTRL_WPENDING => queue
            .packets
            .front()
            .and_then(|p| c_long::try_from(p.len()).ok())
            .unwrap_or(0),
        BIO_CTRL_EOF => 0,
        _ => 0,
    }
}

// ============================================================================
// DtlsContext
// ============================================================================

/// Shared DTLS 1.2 configuration for RADIUS/DTLS (RFC 7360) listeners
/// and clients.
///
/// Mirrors [`super::TlsContext`] but binds libssl's `DTLS_method` with a
/// DTLS 1.2 protocol floor (RFC 8996 / RFC 9325) and mandatory mutual
/// certificate verification (`SSL_VERIFY_PEER |
/// SSL_VERIFY_FAIL_IF_NO_PEER_CERT`). Cloning is cheap (`Arc` bump).
#[derive(Clone)]
pub struct DtlsContext {
    inner: Arc<SslCtx>,
    is_client: bool,
}

impl std::fmt::Debug for DtlsContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DtlsContext").finish_non_exhaustive()
    }
}

impl DtlsContext {
    /// Returns `true` if this is a server context requiring a trusted
    /// client certificate.
    ///
    /// Always `true` for server contexts and `false` for client contexts
    /// (RFC 7360 section 3.2 mandates mutual authentication on DTLS
    /// listeners).
    #[must_use]
    pub fn requires_client_certificate(&self) -> bool {
        !self.is_client
    }

    /// Creates a server-side DTLS 1.2 context with mandatory mutual TLS
    /// from PEM materials.
    ///
    /// * `cert_chain_pem` - server certificate (leaf first, followed by
    ///   any intermediates).
    /// * `key_pem` - matching private key.
    /// * `client_ca_pem` - concatenated PEM of root CAs trusted to issue
    ///   client certificates. There is no system-CA fallback.
    ///
    /// # Errors
    ///
    /// Returns [`TlsError`] on initialization, PEM parse, or key-mismatch
    /// failure, or [`TlsError::Pem`] if `client_ca_pem` contains no
    /// certificates.
    pub fn server(
        cert_chain_pem: &[u8],
        key_pem: &[u8],
        client_ca_pem: &[u8],
    ) -> Result<Self, TlsError> {
        Self::build(cert_chain_pem, key_pem, client_ca_pem, false)
    }

    /// Creates a mutually authenticated DTLS 1.2 client context with
    /// explicit server trust anchors.
    ///
    /// Supplies the client certificate chain (leaf first), its private
    /// key, and a PEM bundle of trusted server CAs. Expected server DNS
    /// or IP identity is checked on [`DtlsConnection::connect`].
    ///
    /// # Errors
    ///
    /// Returns [`TlsError`] on initialization, certificate, key, or
    /// trust-store errors.
    pub fn client(
        cert_chain_pem: &[u8],
        key_pem: &[u8],
        server_ca_pem: &[u8],
    ) -> Result<Self, TlsError> {
        Self::build(cert_chain_pem, key_pem, server_ca_pem, true)
    }

    fn build(
        cert_chain_pem: &[u8],
        key_pem: &[u8],
        peer_ca_pem: &[u8],
        is_client: bool,
    ) -> Result<Self, TlsError> {
        // SAFETY: DTLS_client_method / DTLS_server_method return a static
        // SSL_METHOD pointer, never NULL.
        let method = unsafe {
            if is_client {
                DTLS_client_method()
            } else {
                DTLS_server_method()
            }
        };
        // Pin DTLS 1.2 (0xfefd): DTLS 1.0 is deprecated by RFC 8996.
        // Disable BIO MTU auto-querying so `DtlsConnection` controls path
        // MTU explicitly via `SSL_set_mtu`.
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let min_version = DTLS1_2_VERSION as u16;
        #[allow(clippy::cast_sign_loss)]
        let extra_opts = SSL_OP_NO_QUERY_MTU as u32;
        let ctx = build_ssl_ctx(
            method,
            min_version,
            extra_opts,
            cert_chain_pem,
            key_pem,
            Some(peer_ca_pem),
        )?;
        Ok(Self {
            inner: Arc::new(ctx),
            is_client,
        })
    }
}

// ============================================================================
// DtlsConnection
// ============================================================================

/// Per-session DTLS 1.2 state machine backed by packet-preserving memory
/// BIOs.
///
/// Drive the handshake by:
///
/// 1. Pushing inbound UDP datagrams via [`feed_datagram`](Self::feed_datagram).
/// 2. Calling [`process`](Self::process) to advance the handshake.
/// 3. Sending every queued outbound datagram via
///    [`peek_datagram`](Self::peek_datagram) +
///    [`consume_datagram`](Self::consume_datagram) (or
///    [`pop_datagram`](Self::pop_datagram)).
/// 4. Scheduling a timer for [`timeout`](Self::timeout) while handshaking
///    and calling [`handle_timeout`](Self::handle_timeout) on expiry to
///    retransmit lost flights.
///
/// Once established, [`read`](Self::read) decrypts one DTLS record at a
/// time and [`write`](Self::write) seals one plaintext RADIUS packet into
/// one DTLS application-data record.
pub struct DtlsConnection {
    ssl: SslHandle,
    rbio: NonNull<BIO>,
    wbio: NonNull<BIO>,
    handshake_done: bool,
    expected_server_name: Option<String>,
    context: DtlsContext,
}

// SAFETY: `SSL` objects may move across threads provided no two threads
// access the same connection concurrently (`DtlsConnection` is `!Sync`).
unsafe impl Send for DtlsConnection {}

impl DtlsConnection {
    /// Creates a server-side DTLS session from `ctx`.
    ///
    /// Initializes the handshake MTU to [`DEFAULT_HANDSHAKE_MTU`].
    ///
    /// # Errors
    ///
    /// Returns [`TlsError::Init`] if `ctx` is a client context or if
    /// `SSL_new` or BIO allocation fails.
    pub fn accept(ctx: &DtlsContext) -> Result<Self, TlsError> {
        if ctx.is_client {
            return Err(TlsError::Init("server DTLS context required"));
        }
        Self::new(ctx)
    }

    /// Creates a client-side DTLS session that verifies `expected_name`
    /// against the server certificate's DNS or IP SANs.
    ///
    /// DNS names are sent in the SNI extension; IP literals are verified
    /// against `iPAddress` SANs without SNI. Common-Name fallback is
    /// disabled. Client sessions transparently handle server
    /// `HelloVerifyRequest` cookie challenges (RFC 6347 section 4.2.1).
    ///
    /// # Errors
    ///
    /// Returns [`TlsError::Init`] for server contexts, empty or
    /// NUL-containing names, or libssl allocation failures.
    pub fn connect(ctx: &DtlsContext, expected_name: &str) -> Result<Self, TlsError> {
        if !ctx.is_client {
            return Err(TlsError::Init("client DTLS context required"));
        }
        if expected_name.is_empty() {
            return Err(TlsError::Init("server identity required"));
        }
        let name =
            CString::new(expected_name).map_err(|_| TlsError::Init("invalid server identity"))?;
        let mut conn = Self::new(ctx)?;
        if expected_name.parse::<IpAddr>().is_err() {
            // SAFETY: `ssl` is valid; libssl copies the NUL-terminated host.
            if unsafe { SSL_set_tlsext_host_name(conn.ssl.0.as_ptr(), name.as_ptr()) } != 1 {
                return Err(TlsError::Ssl(pop_err("SSL_set_tlsext_host_name")));
            }
        }
        conn.expected_server_name = Some(expected_name.to_owned());
        Ok(conn)
    }

    fn new(ctx: &DtlsContext) -> Result<Self, TlsError> {
        // SAFETY: `ctx` holds a valid `SSL_CTX*`.
        let raw_ssl = unsafe { SSL_new(ctx.inner.0.as_ptr()) };
        let ssl = SslHandle(NonNull::new(raw_ssl).ok_or(TlsError::Init("SSL_new"))?);

        let rbio = new_dgram_bio()?;
        let wbio = new_dgram_bio()?;
        let rbio_ptr = rbio.forget_into_ssl();
        let wbio_ptr = wbio.forget_into_ssl();
        // SAFETY: `ssl`, `rbio_ptr`, and `wbio_ptr` are valid; `SSL_set_bio`
        // transfers ownership of both BIOs to `ssl`.
        unsafe { SSL_set_bio(ssl.0.as_ptr(), rbio_ptr, wbio_ptr) };

        let mut conn = Self {
            ssl,
            rbio: NonNull::new(rbio_ptr).expect("non-null above"),
            wbio: NonNull::new(wbio_ptr).expect("non-null above"),
            handshake_done: false,
            expected_server_name: None,
            context: ctx.clone(),
        };
        conn.set_mtu(DEFAULT_HANDSHAKE_MTU)?;
        Ok(conn)
    }

    /// Sets the DTLS handshake path MTU (in bytes, excluding IP/UDP
    /// headers) used to fragment outgoing handshake flights.
    ///
    /// Must be at least 228 bytes (`aws-lc`'s minimum DTLS MTU).
    ///
    /// # Errors
    ///
    /// Returns [`TlsError::Ssl`] if `mtu` is below libssl's minimum.
    pub fn set_mtu(&mut self, mtu: u16) -> Result<(), TlsError> {
        // SAFETY: `ssl` is valid. `SSL_set_mtu` returns 1 on success.
        let r = unsafe { SSL_set_mtu(self.ssl.0.as_ptr(), c_uint::from(mtu)) };
        if r != 1 {
            return Err(TlsError::Ssl(pop_err("SSL_set_mtu")));
        }
        Ok(())
    }

    /// Overrides the initial DTLS handshake retransmission timeout
    /// (RFC 6347 section 4.2.4.1 defaults to `1s`).
    ///
    /// Clamped to at least `1ms`.
    pub fn set_initial_timeout(&mut self, duration: Duration) {
        let ms = duration.as_millis().clamp(1, u128::from(c_uint::MAX));
        let ms = c_uint::try_from(ms).unwrap_or(c_uint::MAX);
        // SAFETY: `ssl` is valid.
        unsafe { DTLSv1_set_initial_timeout_duration(self.ssl.0.as_ptr(), ms) };
    }

    /// Enqueues a single inbound UDP datagram for DTLS processing.
    ///
    /// Empty slices are ignored.
    ///
    /// # Errors
    ///
    /// Returns [`TlsError::Io`] on allocation failure.
    pub fn feed_datagram(&mut self, datagram: &[u8]) -> Result<(), TlsError> {
        if datagram.is_empty() {
            return Ok(());
        }
        let mut pkt = Vec::new();
        pkt.try_reserve_exact(datagram.len())
            .map_err(|_| TlsError::Io("DTLS input datagram allocation failed".into()))?;
        pkt.extend_from_slice(datagram);
        // SAFETY: `self.rbio` is live and exclusively owned via `&mut self`.
        let queue = unsafe { queue_mut(self.rbio) };
        queue
            .packets
            .try_reserve(1)
            .map_err(|_| TlsError::Io("DTLS input queue allocation failed".into()))?;
        queue.packets.push_back(pkt);
        Ok(())
    }

    /// Borrows the next outbound UDP datagram queued by libssl without
    /// removing it.
    ///
    /// Pair with [`consume_datagram`](Self::consume_datagram) after
    /// sending the slice on the socket so a cancelled async send never
    /// drops an unsent datagram.
    #[must_use]
    pub fn peek_datagram(&self) -> Option<&[u8]> {
        // SAFETY: `self.wbio` is live and no libssl call is active while
        // `&self` is borrowed.
        let queue = unsafe { queue_ref(self.wbio) };
        queue.packets.front().map(Vec::as_slice)
    }

    /// Discards the front outbound datagram previously inspected via
    /// [`peek_datagram`](Self::peek_datagram).
    pub fn consume_datagram(&mut self) {
        // SAFETY: `self.wbio` is live and exclusively owned via `&mut self`.
        let queue = unsafe { queue_mut(self.wbio) };
        let _ = queue.packets.pop_front();
    }

    /// Pops and returns the next outbound UDP datagram queued by libssl.
    #[must_use]
    pub fn pop_datagram(&mut self) -> Option<Vec<u8>> {
        // SAFETY: `self.wbio` is live and exclusively owned via `&mut self`.
        let queue = unsafe { queue_mut(self.wbio) };
        queue.packets.pop_front()
    }

    /// Copies the next outbound UDP datagram into `out` and removes it
    /// from the queue.
    ///
    /// Returns `Ok(0)` when no outbound datagram is queued.
    ///
    /// # Errors
    ///
    /// Returns [`TlsError::Io`] without dropping the queued datagram if
    /// `out` is smaller than the datagram.
    pub fn take_datagram(&mut self, out: &mut [u8]) -> Result<usize, TlsError> {
        // SAFETY: `self.wbio` is live and exclusively owned via `&mut self`.
        let queue = unsafe { queue_mut(self.wbio) };
        let Some(front) = queue.packets.front() else {
            return Ok(0);
        };
        if out.len() < front.len() {
            return Err(TlsError::Io(
                "output buffer smaller than DTLS datagram".into(),
            ));
        }
        let pkt = queue.packets.pop_front().expect("checked front above");
        out[..pkt.len()].copy_from_slice(&pkt);
        Ok(pkt.len())
    }

    /// Advances the DTLS handshake state machine as far as possible
    /// without waiting for more network input.
    ///
    /// Drain any produced flight datagrams via [`peek_datagram`](Self::peek_datagram)
    /// or [`pop_datagram`](Self::pop_datagram) after each call, including
    /// when `Err` is returned (so fatal alerts reach the peer).
    ///
    /// # Errors
    ///
    /// Returns [`TlsError::Handshake`] on protocol, certificate chain, or
    /// server-identity verification failure.
    pub fn process(&mut self) -> Result<HandshakeState, TlsError> {
        if self.handshake_done {
            return Ok(HandshakeState::Established);
        }
        // SAFETY: `ssl` is valid and owned exclusively by `self`.
        let r = unsafe {
            if self.context.is_client {
                SSL_connect(self.ssl.0.as_ptr())
            } else {
                SSL_accept(self.ssl.0.as_ptr())
            }
        };
        if r == 1 {
            self.handshake_done = true;
            if let Some(expected) = &self.expected_server_name {
                if !self
                    .peer_certificate()
                    .is_some_and(|peer| peer.matches_hostname(expected, false))
                {
                    self.handshake_done = false;
                    return Err(TlsError::Handshake(
                        "server certificate identity mismatch".into(),
                    ));
                }
            }
            return Ok(HandshakeState::Established);
        }
        // SAFETY: `ssl` is valid.
        let err = unsafe { SSL_get_error(self.ssl.0.as_ptr(), r) };
        match err {
            SSL_ERROR_WANT_READ => Ok(HandshakeState::NeedsRead),
            SSL_ERROR_WANT_WRITE => Ok(HandshakeState::NeedsWrite),
            _ => Err(TlsError::Handshake(pop_err("DTLS handshake"))),
        }
    }

    /// Returns `true` if the DTLS handshake has not yet completed.
    #[must_use]
    pub fn is_handshaking(&self) -> bool {
        !self.handshake_done
    }

    /// Returns the remaining duration until the next DTLS handshake
    /// retransmission timer expires, or `None` if no timer is active.
    ///
    /// A return value of `Some(Duration::ZERO)` indicates the timer has
    /// already expired and [`handle_timeout`](Self::handle_timeout)
    /// should be called immediately. Re-query after every [`process`](Self::process)
    /// or [`handle_timeout`](Self::handle_timeout) call.
    #[must_use]
    pub fn timeout(&self) -> Option<Duration> {
        // Zero-initialize `timeval` across platforms (`tv_sec` / `tv_usec`
        // integer widths vary between Linux, macOS, and Windows MSVC).
        // SAFETY: all-bits-zero is valid for C `struct timeval`.
        let mut tv = unsafe { MaybeUninit::<aws_lc_sys::timeval>::zeroed().assume_init() };
        // SAFETY: `ssl` is valid and `tv` is writable.
        let active = unsafe { DTLSv1_get_timeout(self.ssl.0.as_ptr(), &raw mut tv) };
        if active != 1 {
            return None;
        }
        let secs = u64::try_from(tv.tv_sec).unwrap_or(0);
        let usecs = u32::try_from(tv.tv_usec).unwrap_or(0);
        Some(Duration::new(secs, usecs.saturating_mul(1_000)))
    }

    /// Retransmits the current DTLS handshake flight if the timer has
    /// expired.
    ///
    /// Returns `Ok(true)` if a flight was queued into the output BIO
    /// (flush via [`pop_datagram`](Self::pop_datagram) or
    /// [`peek_datagram`](Self::peek_datagram)), or `Ok(false)` if the
    /// timer had not yet expired.
    ///
    /// # Errors
    ///
    /// Returns [`TlsError::Handshake`] once the retransmission budget
    /// (`DTLS1_MAX_TIMEOUTS`) is exhausted or an unrecoverable error
    /// occurs.
    pub fn handle_timeout(&mut self) -> Result<bool, TlsError> {
        // SAFETY: `ssl` is valid. `DTLSv1_handle_timeout` returns:
        //   1  - previous flight retransmitted
        //   0  - timer had not expired yet
        //  -1  - max timeouts exceeded or write error
        let r = unsafe { DTLSv1_handle_timeout(self.ssl.0.as_ptr()) };
        if r == 1 {
            return Ok(true);
        }
        if r == 0 {
            return Ok(false);
        }
        // SAFETY: `ssl` is valid.
        let err = unsafe { SSL_get_error(self.ssl.0.as_ptr(), r) };
        if err == SSL_ERROR_WANT_WRITE {
            return Ok(false);
        }
        Err(TlsError::Handshake(pop_err("DTLSv1_handle_timeout")))
    }

    /// Decrypts a single DTLS application-data record into `out`.
    ///
    /// Pass a buffer of at least `16_384` bytes (`SSL3_RT_MAX_PLAIN_LENGTH`)
    /// to accept any legal DTLS 1.2 record. Returns `Ok(0)` when more
    /// network input is needed, when an invalid/replayed record was
    /// silently discarded per RFC 6347 section 4.2.1, or on clean
    /// `close_notify` (check [`received_close_notify`](Self::received_close_notify)).
    ///
    /// Callers should still flush any queued outbound datagrams after
    /// `read`: libssl may queue a retransmitted final handshake flight if
    /// the peer retransmitted its `Finished` message, or a fatal alert on
    /// `Err`.
    ///
    /// # Errors
    ///
    /// Returns [`TlsError::Io`] on a fatal record/alert error, or if a
    /// decrypted DTLS record exceeded `out.len()` (in which case the
    /// remainder of that record is discarded so it never bleeds into a
    /// subsequent read).
    pub fn read(&mut self, out: &mut [u8]) -> Result<usize, TlsError> {
        if out.is_empty() || !self.handshake_done {
            return Ok(0);
        }
        // SAFETY: `ssl` is valid and `out` is writable for `out.len()`.
        let n = unsafe {
            SSL_read(
                self.ssl.0.as_ptr(),
                out.as_mut_ptr().cast::<c_void>(),
                c_int::try_from(out.len()).unwrap_or(c_int::MAX),
            )
        };
        if n > 0 {
            // Guard against BoringSSL/aws-lc returning a partial DTLS
            // record when `out` is smaller than the record plaintext:
            // drain the rest of the current record and fail closed rather
            // than letting the tail masquerade as a second RADIUS packet.
            // SAFETY: `ssl` is valid; `SSL_pending` reports unread bytes
            // remaining in the current decrypted record.
            if unsafe { SSL_pending(self.ssl.0.as_ptr()) } > 0 {
                let mut discard = [0u8; 256];
                // SAFETY: `ssl` is valid and `discard` is a 256-byte stack slice.
                while unsafe { SSL_pending(self.ssl.0.as_ptr()) } > 0 {
                    let r = unsafe {
                        SSL_read(
                            self.ssl.0.as_ptr(),
                            discard.as_mut_ptr().cast::<c_void>(),
                            c_int::try_from(discard.len()).unwrap_or(256),
                        )
                    };
                    if r <= 0 {
                        break;
                    }
                }
                return Err(TlsError::Io("DTLS record exceeded caller buffer".into()));
            }
            return Ok(usize::try_from(n).expect("n > 0"));
        }
        // SAFETY: `ssl` is valid.
        let err = unsafe { SSL_get_error(self.ssl.0.as_ptr(), n) };
        match err {
            SSL_ERROR_WANT_READ | SSL_ERROR_WANT_WRITE | SSL_ERROR_ZERO_RETURN | SSL_ERROR_NONE => {
                Ok(0)
            }
            _ => Err(TlsError::Io(pop_err("SSL_read(DTLS)"))),
        }
    }

    /// Seals `bytes` into a single DTLS application-data record and
    /// queues the resulting datagram in the output BIO.
    ///
    /// Unlike stream TLS, DTLS never splits a single `write` across
    /// multiple records (`bytes.len()` must not exceed `16_384`).
    ///
    /// # Errors
    ///
    /// Returns [`TlsError::Io`] on a record-layer failure (including
    /// `bytes.len() > 16_384` or writing after shutdown).
    pub fn write(&mut self, bytes: &[u8]) -> Result<usize, TlsError> {
        if bytes.is_empty() || !self.handshake_done {
            return Ok(0);
        }
        // SAFETY: `ssl` is valid and `bytes` is readable for `bytes.len()`.
        let n = unsafe {
            SSL_write(
                self.ssl.0.as_ptr(),
                bytes.as_ptr().cast::<c_void>(),
                c_int::try_from(bytes.len()).unwrap_or(c_int::MAX),
            )
        };
        if n > 0 {
            return Ok(usize::try_from(n).expect("n > 0"));
        }
        // SAFETY: `ssl` is valid.
        let err = unsafe { SSL_get_error(self.ssl.0.as_ptr(), n) };
        match err {
            SSL_ERROR_WANT_READ | SSL_ERROR_WANT_WRITE => Ok(0),
            _ => Err(TlsError::Io(pop_err("SSL_write(DTLS)"))),
        }
    }

    /// Returns `true` if decrypted bytes or buffered transport records
    /// remain inside libssl or the input queue without reading the socket.
    #[must_use]
    pub fn has_pending(&self) -> bool {
        // SAFETY: `ssl` and `rbio` are valid; no libssl call is active.
        let ssl_pending = unsafe { SSL_has_pending(self.ssl.0.as_ptr()) == 1 };
        let rbio_pending = unsafe { !queue_ref(self.rbio).packets.is_empty() };
        ssl_pending || rbio_pending
    }

    /// Returns `true` if the peer sent a `close_notify` alert.
    #[must_use]
    pub fn received_close_notify(&self) -> bool {
        // SAFETY: `ssl` is valid; inspects connection shutdown flags.
        unsafe { SSL_get_shutdown(self.ssl.0.as_ptr()) & SSL_RECEIVED_SHUTDOWN != 0 }
    }

    /// Returns the peer's validated leaf certificate once the handshake
    /// has completed.
    #[must_use]
    pub fn peer_certificate(&self) -> Option<PeerCertificate> {
        if !self.handshake_done {
            return None;
        }
        // SAFETY: `ssl` is valid; `SSL_get_peer_certificate` returns an
        // owned `X509*` reference transferred to `PeerCertificate`.
        let raw = unsafe { SSL_get_peer_certificate(self.ssl.0.as_ptr()) };
        NonNull::new(raw).map(PeerCertificate::from_owned)
    }

    /// Exports keying material from the completed DTLS 1.2 session
    /// (RFC 5705).
    ///
    /// # Errors
    ///
    /// - [`TlsError::Handshake`] if the handshake has not finished.
    /// - [`TlsError::Ssl`] if `SSL_export_keying_material` fails.
    pub fn export_keying_material(
        &self,
        label: &str,
        context: Option<&[u8]>,
        out: &mut [u8],
    ) -> Result<(), TlsError> {
        if !self.handshake_done {
            return Err(TlsError::Handshake(
                "export_keying_material called before handshake completion".to_owned(),
            ));
        }
        let (ctx_ptr, ctx_len, use_context) = match context {
            Some(c) => (c.as_ptr(), c.len(), 1 as c_int),
            None => (std::ptr::null::<u8>(), 0usize, 0 as c_int),
        };
        // SAFETY: `ssl` is valid; slices are valid for the duration of the call.
        let r = unsafe {
            SSL_export_keying_material(
                self.ssl.0.as_ptr(),
                out.as_mut_ptr(),
                out.len(),
                label.as_ptr().cast::<c_char>(),
                label.len(),
                ctx_ptr,
                ctx_len,
                use_context,
            )
        };
        if r == 1 {
            Ok(())
        } else {
            Err(TlsError::Ssl(pop_err("SSL_export_keying_material")))
        }
    }

    /// Queues a DTLS `close_notify` alert record into the output BIO.
    ///
    /// Drain the produced datagram via [`pop_datagram`](Self::pop_datagram)
    /// or [`peek_datagram`](Self::peek_datagram) and send it before
    /// dropping the socket.
    pub fn shutdown(&mut self) -> bool {
        // SAFETY: `ssl` is valid.
        let r = unsafe { SSL_shutdown(self.ssl.0.as_ptr()) };
        if r >= 0 {
            return true;
        }
        // SAFETY: `ssl` is valid.
        let err = unsafe { SSL_get_error(self.ssl.0.as_ptr(), r) };
        matches!(err, SSL_ERROR_WANT_READ | SSL_ERROR_WANT_WRITE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::pki::{CertificateAuthority, SubjectAltName};
    use crate::crypto::tls::test_client::build_pki;
    use std::net::Ipv4Addr;

    fn contexts() -> (DtlsContext, DtlsContext) {
        let pki = build_pki();
        let server =
            DtlsContext::server(&pki.server_chain_pem, &pki.server_key_pem, &pki.ca_pem).unwrap();
        let client =
            DtlsContext::client(&pki.client_chain_pem, &pki.client_key_pem, &pki.ca_pem).unwrap();
        (server, client)
    }

    fn pump_flight(sender: &mut DtlsConnection, receiver: &mut DtlsConnection) -> usize {
        let mut count = 0;
        while let Some(dgram) = sender.peek_datagram() {
            receiver.feed_datagram(dgram).unwrap();
            sender.consume_datagram();
            count += 1;
        }
        count
    }

    fn complete_handshake(client: &mut DtlsConnection, server: &mut DtlsConnection) {
        for _ in 0..16 {
            let c_state = client.process().unwrap();
            pump_flight(client, server);
            let s_state = server.process().unwrap();
            pump_flight(server, client);
            if c_state == HandshakeState::Established && s_state == HandshakeState::Established {
                return;
            }
        }
        panic!("DTLS handshake did not complete within 16 rounds");
    }

    #[test]
    fn mtls_handshake_and_full_radius_packet_roundtrip() {
        let (server_ctx, client_ctx) = contexts();
        assert!(server_ctx.requires_client_certificate());
        assert!(!client_ctx.requires_client_certificate());

        let mut server = DtlsConnection::accept(&server_ctx).unwrap();
        let mut client = DtlsConnection::connect(&client_ctx, "radsec.test").unwrap();
        assert!(server.is_handshaking());
        assert!(client.is_handshaking());

        complete_handshake(&mut client, &mut server);
        assert!(!server.is_handshaking());
        assert!(!client.is_handshaking());
        assert!(client.timeout().is_none());
        assert!(server.timeout().is_none());

        assert!(server
            .peer_certificate()
            .unwrap()
            .matches_hostname("nas-1", false));
        assert!(client
            .peer_certificate()
            .unwrap()
            .matches_hostname("radsec.test", false));

        // RFC 7360 section 2.1: full 4096-octet RADIUS packet must ride
        // in one DTLS application-data record.
        let mut max_radius = vec![0u8; 4096];
        for (i, byte) in max_radius.iter_mut().enumerate() {
            *byte = u8::try_from(i % 251).unwrap();
        }
        assert_eq!(client.write(&max_radius).unwrap(), 4096);
        let wire = client.pop_datagram().expect("one DTLS datagram");
        assert!(client.pop_datagram().is_none(), "must not split app record");
        assert!(wire.len() > 4096, "DTLS record header + AEAD tag overhead");

        server.feed_datagram(&wire).unwrap();
        let mut out = vec![0u8; 16_384];
        let n = server.read(&mut out).unwrap();
        assert_eq!(&out[..n], max_radius.as_slice());
    }

    #[test]
    fn small_mtu_splits_handshake_flight_into_bounded_datagrams() {
        let (server_ctx, client_ctx) = contexts();
        let mut server = DtlsConnection::accept(&server_ctx).unwrap();
        let mut client = DtlsConnection::connect(&client_ctx, "radsec.test").unwrap();
        server.set_mtu(300).unwrap();
        client.set_mtu(300).unwrap();

        let mut max_seen = 0usize;
        let mut total_datagrams = 0usize;
        for _ in 0..32 {
            let c_state = client.process().unwrap();
            while let Some(pkt) = client.pop_datagram() {
                max_seen = max_seen.max(pkt.len());
                total_datagrams += 1;
                server.feed_datagram(&pkt).unwrap();
            }
            let s_state = server.process().unwrap();
            while let Some(pkt) = server.pop_datagram() {
                max_seen = max_seen.max(pkt.len());
                total_datagrams += 1;
                client.feed_datagram(&pkt).unwrap();
            }
            if c_state == HandshakeState::Established && s_state == HandshakeState::Established {
                assert!(
                    max_seen <= 300,
                    "flight datagram {max_seen} exceeded MTU 300"
                );
                assert!(
                    total_datagrams >= 6,
                    "expected fragmented flights across multiple datagrams, got {total_datagrams}"
                );
                return;
            }
        }
        panic!("fragmented-MTU DTLS handshake did not finish");
    }

    #[test]
    fn handshake_recovers_from_dropped_flights_via_timeout_retransmit() {
        let (server_ctx, client_ctx) = contexts();
        let mut server = DtlsConnection::accept(&server_ctx).unwrap();
        let mut client = DtlsConnection::connect(&client_ctx, "radsec.test").unwrap();
        client.set_initial_timeout(Duration::from_millis(20));
        server.set_initial_timeout(Duration::from_millis(20));

        // Client sends initial ClientHello, which is lost on the wire.
        assert_eq!(client.process().unwrap(), HandshakeState::NeedsRead);
        assert!(client.pop_datagram().is_some());
        assert!(client.timeout().is_some());

        // Advance past the timer so `DTLSv1_handle_timeout` retransmits.
        std::thread::sleep(Duration::from_millis(25));
        assert!(client.handle_timeout().unwrap());
        assert!(pump_flight(&mut client, &mut server) >= 1);

        // Server produces ServerHello..ServerHelloDone, which we ALSO drop!
        assert_eq!(server.process().unwrap(), HandshakeState::NeedsRead);
        while server.pop_datagram().is_some() {}
        assert!(server.timeout().is_some());

        std::thread::sleep(Duration::from_millis(25));
        assert!(server.handle_timeout().unwrap());
        assert!(pump_flight(&mut server, &mut client) >= 1);

        complete_handshake(&mut client, &mut server);
        assert!(!client.is_handshaking());
        assert!(!server.is_handshaking());
    }

    #[test]
    fn corrupt_and_spoofed_datagrams_are_discarded_without_breaking_session() {
        let (server_ctx, client_ctx) = contexts();
        let mut server = DtlsConnection::accept(&server_ctx).unwrap();
        let mut client = DtlsConnection::connect(&client_ctx, "radsec.test").unwrap();
        complete_handshake(&mut client, &mut server);

        // Inject garbage and a forged epoch-0 ClientHello mid-session.
        server.feed_datagram(&[0xff, 0x00, 0x13, 0x37]).unwrap();
        server
            .feed_datagram(&[
                22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 12, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ])
            .unwrap();
        let mut buf = [0u8; 16_384];
        assert_eq!(server.read(&mut buf).unwrap(), 0);

        // Real encrypted traffic still decrypts cleanly afterward.
        client.write(b"valid-radius-frame").unwrap();
        pump_flight(&mut client, &mut server);
        let n = server.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"valid-radius-frame");
    }

    #[test]
    fn coalesced_records_in_single_udp_datagram_drain_via_has_pending() {
        let (server_ctx, client_ctx) = contexts();
        let mut server = DtlsConnection::accept(&server_ctx).unwrap();
        let mut client = DtlsConnection::connect(&client_ctx, "radsec.test").unwrap();
        complete_handshake(&mut client, &mut server);

        client.write(b"first-record").unwrap();
        client.write(b"second-record").unwrap();
        let mut coalesced = client.pop_datagram().unwrap();
        coalesced.extend_from_slice(&client.pop_datagram().unwrap());

        server.feed_datagram(&coalesced).unwrap();
        assert!(server.has_pending());
        let mut out = [0u8; 16_384];
        let n1 = server.read(&mut out).unwrap();
        assert_eq!(&out[..n1], b"first-record");
        assert!(
            server.has_pending(),
            "second undecrypted record must be visible via SSL_has_pending"
        );
        let n2 = server.read(&mut out).unwrap();
        assert_eq!(&out[..n2], b"second-record");
        assert!(!server.has_pending());
    }

    #[test]
    fn undersized_read_buffer_drains_and_rejects_oversized_record() {
        let (server_ctx, client_ctx) = contexts();
        let mut server = DtlsConnection::accept(&server_ctx).unwrap();
        let mut client = DtlsConnection::connect(&client_ctx, "radsec.test").unwrap();
        complete_handshake(&mut client, &mut server);

        client.write(&[0xAB; 100]).unwrap();
        client.write(b"next-clean-record").unwrap();
        pump_flight(&mut client, &mut server);

        let mut tiny = [0u8; 32];
        assert!(matches!(server.read(&mut tiny), Err(TlsError::Io(_))));

        // Subsequent record must NOT receive the leftover 68 bytes of 0xAB.
        let mut full = [0u8; 16_384];
        let n = server.read(&mut full).unwrap();
        assert_eq!(&full[..n], b"next-clean-record");
    }

    #[test]
    fn rejects_server_identity_mismatch() {
        let (server_ctx, client_ctx) = contexts();
        let mut server = DtlsConnection::accept(&server_ctx).unwrap();
        let mut client = DtlsConnection::connect(&client_ctx, "wrong.example").unwrap();

        for _ in 0..16 {
            if let Err(err) = client.process() {
                assert!(matches!(err, TlsError::Handshake(_)));
                return;
            }
            pump_flight(&mut client, &mut server);
            server.process().unwrap();
            pump_flight(&mut server, &mut client);
        }
        panic!("client did not reject the server identity");
    }

    #[test]
    fn rejects_untrusted_client_ca() {
        let pki = build_pki();
        let server_ctx =
            DtlsContext::server(&pki.server_chain_pem, &pki.server_key_pem, &pki.ca_pem).unwrap();
        let rogue_ca = CertificateAuthority::new("rogue-ca").unwrap();
        let rogue_leaf = rogue_ca
            .issue_client("rogue", &[SubjectAltName::Dns("rogue".into())])
            .unwrap();
        let rogue_client_ctx =
            DtlsContext::client(&rogue_leaf.chain_pem, &rogue_leaf.key_pem, &pki.ca_pem).unwrap();
        let mut server = DtlsConnection::accept(&server_ctx).unwrap();
        let mut rogue = DtlsConnection::connect(&rogue_client_ctx, "radsec.test").unwrap();
        for _ in 0..16 {
            rogue.process().unwrap();
            pump_flight(&mut rogue, &mut server);
            if let Err(err) = server.process() {
                assert!(matches!(err, TlsError::Handshake(_)));
                return;
            }
            pump_flight(&mut server, &mut rogue);
        }
        panic!("server did not reject the untrusted client");
    }

    #[test]
    fn ip_san_verification_exporter_and_close_notify() {
        let ca = CertificateAuthority::new("dtls-ip-ca").unwrap();
        let server_cert = ca
            .issue_server(
                "127.0.0.1",
                &[SubjectAltName::Ip(Ipv4Addr::LOCALHOST.into())],
            )
            .unwrap();
        let client_cert = ca
            .issue_client("nas-ip", &[SubjectAltName::Dns("nas-ip".into())])
            .unwrap();
        let ca_pem = ca.cert_pem().unwrap();
        let server_ctx =
            DtlsContext::server(&server_cert.chain_pem, &server_cert.key_pem, &ca_pem).unwrap();
        let client_ctx =
            DtlsContext::client(&client_cert.chain_pem, &client_cert.key_pem, &ca_pem).unwrap();

        assert!(DtlsConnection::accept(&client_ctx).is_err());
        assert!(DtlsConnection::connect(&server_ctx, "127.0.0.1").is_err());
        assert!(DtlsConnection::connect(&client_ctx, "").is_err());
        assert!(DtlsConnection::connect(&client_ctx, "bad\0name").is_err());

        let mut server = DtlsConnection::accept(&server_ctx).unwrap();
        let mut client = DtlsConnection::connect(&client_ctx, "127.0.0.1").unwrap();
        assert!(server
            .export_keying_material("test-label", None, &mut [0u8; 32])
            .is_err());
        complete_handshake(&mut client, &mut server);

        let mut c_key = [0u8; 64];
        let mut s_key = [0u8; 64];
        client
            .export_keying_material("EXPORTER_DTLS_TEST", Some(b"ctx"), &mut c_key)
            .unwrap();
        server
            .export_keying_material("EXPORTER_DTLS_TEST", Some(b"ctx"), &mut s_key)
            .unwrap();
        assert_eq!(c_key, s_key);

        let mut small_out = [0u8; 4];
        assert!(client.shutdown());
        assert!(client.take_datagram(&mut small_out).is_err());
        let mut full_out = [0u8; 256];
        let alert_len = client.take_datagram(&mut full_out).unwrap();
        assert!(alert_len > 0);
        assert_eq!(client.take_datagram(&mut full_out).unwrap(), 0);

        server.feed_datagram(&full_out[..alert_len]).unwrap();
        let mut plain = [0u8; 16_384];
        assert_eq!(server.read(&mut plain).unwrap(), 0);
        assert!(server.received_close_notify());
    }

    fn find_openssl_3() -> Option<String> {
        for candidate in [
            "openssl",
            "/opt/homebrew/bin/openssl",
            "/usr/local/bin/openssl",
        ] {
            let Ok(out) = std::process::Command::new(candidate)
                .env_remove("ASAN_OPTIONS")
                .arg("version")
                .output()
            else {
                continue;
            };
            if out.status.success() && String::from_utf8_lossy(&out.stdout).starts_with("OpenSSL ")
            {
                return Some(candidate.to_owned());
            }
        }
        None
    }

    struct TempPkiFiles {
        dir: std::path::PathBuf,
        ca: std::path::PathBuf,
        server_cert: std::path::PathBuf,
        server_key: std::path::PathBuf,
        client_cert: std::path::PathBuf,
        client_key: std::path::PathBuf,
        pki: crate::crypto::tls::test_client::Pki,
    }

    impl TempPkiFiles {
        fn new(prefix: &str) -> Self {
            use std::sync::atomic::{AtomicU64, Ordering};
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("{prefix}-{}-{n}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let pki = build_pki();
            let ca = dir.join("ca.pem");
            let server_cert = dir.join("server.pem");
            let server_key = dir.join("server.key");
            let client_cert = dir.join("client.pem");
            let client_key = dir.join("client.key");
            std::fs::write(&ca, &pki.ca_pem).unwrap();
            std::fs::write(&server_cert, &pki.server_chain_pem).unwrap();
            std::fs::write(&server_key, &pki.server_key_pem).unwrap();
            std::fs::write(&client_cert, &pki.client_chain_pem).unwrap();
            std::fs::write(&client_key, &pki.client_key_pem).unwrap();
            Self {
                dir,
                ca,
                server_cert,
                server_key,
                client_cert,
                client_key,
                pki,
            }
        }
    }

    impl Drop for TempPkiFiles {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn spawn_openssl(bin: &str, args: &[&str]) -> std::process::Child {
        use std::process::{Command, Stdio};
        Command::new(bin)
            .env_remove("ASAN_OPTIONS")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }

    fn flush_connected_udp(conn: &mut DtlsConnection, sock: &std::net::UdpSocket) {
        while let Some(pkt) = conn.pop_datagram() {
            sock.send(&pkt).unwrap();
        }
    }

    #[test]
    fn interop_client_with_openssl_hello_verify_request() {
        use std::io::{Read, Write};
        use std::net::UdpSocket;

        let Some(openssl) = find_openssl_3() else {
            eprintln!("OpenSSL CLI not found; skipping external DTLS 1.2 client interop test");
            return;
        };

        let files = TempPkiFiles::new("radius-dtls-cli-interop");
        let srv_addr = UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let addr_str = srv_addr.to_string();

        let mut child = spawn_openssl(
            &openssl,
            &[
                "s_server",
                "-dtls1_2",
                "-listen",
                "-quiet",
                "-Verify",
                "2",
                "-verify_return_error",
                "-accept",
                &addr_str,
                "-cert",
                files.server_cert.to_str().unwrap(),
                "-key",
                files.server_key.to_str().unwrap(),
                "-CAfile",
                files.ca.to_str().unwrap(),
            ],
        );
        std::thread::sleep(Duration::from_millis(100));

        let ctx = DtlsContext::client(
            &files.pki.client_chain_pem,
            &files.pki.client_key_pem,
            &files.pki.ca_pem,
        )
        .unwrap();
        let mut client = DtlsConnection::connect(&ctx, "radsec.test").unwrap();
        client.set_initial_timeout(Duration::from_millis(100));

        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.connect(srv_addr).unwrap();
        sock.set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut recv_buf = vec![0u8; 16_896];
        loop {
            assert!(std::time::Instant::now() < deadline, "handshake timed out");
            let state = client.process().unwrap();
            flush_connected_udp(&mut client, &sock);
            if state == HandshakeState::Established {
                break;
            }
            match sock.recv(&mut recv_buf) {
                Ok(n) => client.feed_datagram(&recv_buf[..n]).unwrap(),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::ConnectionRefused
                    ) =>
                {
                    if client.handle_timeout().unwrap() {
                        flush_connected_udp(&mut client, &sock);
                    }
                }
                Err(e) => panic!("udp recv failed: {e}"),
            }
        }

        client.write(b"ping-from-aws-lc\n").unwrap();
        flush_connected_udp(&mut client, &sock);
        let mut line = [0u8; 17];
        child
            .stdout
            .as_mut()
            .unwrap()
            .read_exact(&mut line)
            .unwrap();
        assert_eq!(&line, b"ping-from-aws-lc\n");

        let stdin = child.stdin.as_mut().unwrap();
        stdin.write_all(b"pong-from-openssl").unwrap();
        stdin.flush().unwrap();

        let mut plain = vec![0u8; 16_384];
        let got = loop {
            assert!(std::time::Instant::now() < deadline, "pong timed out");
            if let Ok(n) = sock.recv(&mut recv_buf) {
                client.feed_datagram(&recv_buf[..n]).unwrap();
                let r = client.read(&mut plain).unwrap();
                if r > 0 {
                    break r;
                }
            }
        };
        assert_eq!(&plain[..got], b"pong-from-openssl");
        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn interop_server_with_openssl_client() {
        use std::io::Write;
        use std::net::UdpSocket;

        let Some(openssl) = find_openssl_3() else {
            eprintln!("OpenSSL CLI not found; skipping external DTLS 1.2 server interop test");
            return;
        };

        let files = TempPkiFiles::new("radius-dtls-srv-interop");
        let server_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let listen_addr = server_sock.local_addr().unwrap().to_string();
        server_sock
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();

        let ctx = DtlsContext::server(
            &files.pki.server_chain_pem,
            &files.pki.server_key_pem,
            &files.pki.ca_pem,
        )
        .unwrap();
        let mut server = DtlsConnection::accept(&ctx).unwrap();
        server.set_initial_timeout(Duration::from_millis(100));

        let mut s_client = spawn_openssl(
            &openssl,
            &[
                "s_client",
                "-dtls1_2",
                "-quiet",
                "-verify_return_error",
                "-connect",
                &listen_addr,
                "-cert",
                files.client_cert.to_str().unwrap(),
                "-key",
                files.client_key.to_str().unwrap(),
                "-CAfile",
                files.ca.to_str().unwrap(),
            ],
        );

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut recv_buf = vec![0u8; 16_896];
        let mut peer_addr = None;
        loop {
            assert!(std::time::Instant::now() < deadline, "accept timed out");
            match server_sock.recv_from(&mut recv_buf) {
                Ok((n, src)) => {
                    peer_addr = Some(src);
                    server.feed_datagram(&recv_buf[..n]).unwrap();
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    if let Some(src) = peer_addr {
                        if server.handle_timeout().unwrap() {
                            while let Some(pkt) = server.pop_datagram() {
                                server_sock.send_to(&pkt, src).unwrap();
                            }
                        }
                    }
                    continue;
                }
                Err(e) => panic!("server recv_from failed: {e}"),
            }
            let src = peer_addr.unwrap();
            let state = server.process().unwrap();
            while let Some(pkt) = server.pop_datagram() {
                server_sock.send_to(&pkt, src).unwrap();
            }
            if state == HandshakeState::Established {
                break;
            }
        }
        assert!(server
            .peer_certificate()
            .unwrap()
            .matches_hostname("nas-1", false));

        s_client
            .stdin
            .as_mut()
            .unwrap()
            .write_all(b"hello-dtls-server")
            .unwrap();
        s_client.stdin.as_mut().unwrap().flush().unwrap();

        let mut plain = vec![0u8; 16_384];
        let got = loop {
            assert!(std::time::Instant::now() < deadline, "payload timed out");
            let n = server.read(&mut plain).unwrap();
            if n > 0 {
                break n;
            }
            if let Ok((len, _)) = server_sock.recv_from(&mut recv_buf) {
                server.feed_datagram(&recv_buf[..len]).unwrap();
            }
        };
        assert_eq!(&plain[..got], b"hello-dtls-server");

        let _ = s_client.kill();
        let _ = s_client.wait();
    }
}
