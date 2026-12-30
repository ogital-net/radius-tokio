# Changelog

All notable changes to `radius-tokio` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

### Added

- RADIUS/DTLS (RFC 7360) client (`client::DtlsClient`) and server
	(`ServerBuilder::listen_dtls`, `listen_dtls_with`, `ClientStore::admit_dtls`,
	`ClientStore::lookup_dtls_by_cert`, `Server::dtls_revoker`, and
	`StatusTransport::Dtls`) under the `dtls` Cargo feature.
- Packet-preserving DTLS 1.2 wrappers (`tls::DtlsContext` and
	`tls::DtlsConnection`) backed by custom datagram memory BIOs, explicit
	handshake MTU control, and flight retransmission timers.

## [0.2.0] - 2026-12-30

### Added

- `ServerBuilder::dedup_cache_bytes`, `max_pending_udp_lookups`, and
	`max_in_flight_radsec_per_connection` for bounding server work and reply storage.
- Optional `ClientStore::lookup_udp_now` for immediate UDP admission or denial.
- Public MS-CHAPv2 field extraction for backend verification, including the
	MS-CHAP identifier needed for success replies (with the `server` feature).
- MPPE key decryption with retained request authenticators for verified client
	responses, reusing the existing zeroizing salted-MD5 implementation.
- Independent `server` (default) and `client` roles sharing protocol and crypto.
- Multiplexed UDP and mutually authenticated RadSec clients, outgoing request
	builders, owned verified responses, and PAP password hiding.
- Production TLS client contexts with explicit trust, DNS/IP SAN verification,
	SNI, and certificate-chain emission. TLS is independently enabled by `tls`.
- Client examples and feature-matrix CI coverage.

### Changed

- Reply caches now default to 64 MiB of accounting budget per listener.
	When full, new work is dropped before handler dispatch, preserving replay
	of live replies. Expired entries are reclaimed even on idle listeners.
- UDP lookups can run concurrently (32 pending per listener by default).
	Warm cached clients bypass slow lookups. Large exact-host tables are indexed.
- RadSec servers can complete replies out of order (8 in flight per connection
	by default). Set the per-connection limit to 1 for sequential processing.
- Outgoing exchanges use sharded endpoint state with one shared tracked-peer
	limit. Queued RadSec requests no longer copy the sealed packet.
- CoA originator now uses the same UDP exchange engine as the client;
	existing server imports and configuration remain supported.
- EAP TLS methods enable `tls` rather than RadSec socket support.
- TLS pumping and cancellation-safe stream framing are shared by both roles.
- `SecretBytes` is available at the crate root and its original server paths.

### Fixed

- EAP-TLS requires fragment and final acknowledgments in the correct states,
	rejects peer TLS records or closure at completion, and cannot succeed after failure.
- EAP-TLS 1.3 derives MSK and EMSK with the RFC 9190 EAP-Type exporter
	context, matching conforming peers instead of deriving different session keys.
- `ZeroizingBytes` debug output redacts decrypted passwords and key material.
- Tunnel-Password and MPPE encryption salts are guaranteed unique within
	each reply, retrying random collisions instead of reusing an encryption mask.
- `MsChapSecret` debug output redacts cleartext passwords and NT hashes;
	temporary Tunnel-Password and MPPE encryption plaintext is scrubbed on drop.
- EAP-TLS rejects TLS contexts that do not require and validate client
	certificates, preventing authentication without a client certificate.
- TTLS-PAP rejects duplicate credential AVPs and unsupported mandatory AVPs
	instead of authenticating an ambiguous or incompletely understood request.
- `IssuedCertificate` debug output redacts private key material.
- Access-Requests carrying EAP-Message require Message-Authenticator even
	when the client permits legacy non-EAP requests without it.
- Inbound packets with malformed attributes or incorrectly sized or duplicate
	Message-Authenticator attributes are rejected, including for legacy clients.
- Invalid CoA replies no longer consume pending requests; they are silently
	discarded until a valid reply arrives or the retry budget expires.
- Cancelled exchanges reclaim identifiers, including queued RadSec writes.
- UDP response verification ignores padding beyond the declared packet length.
- Accounting replies with malformed Message-Authenticator values are rejected,
	rather than treated as legacy replies without a tag.
- CoA retransmission events and timeout outcome metrics survive the shared-engine
	migration.
- Temporary PAP plaintext used for password hiding is scrubbed on drop.

## Versioning policy

While the version stays below `1.0`, **breaking changes are allowed
without a deprecation cycle** and may land in any release. Each
release notes which surface broke and why.

`1.0` will mark the point at which the public API is locked under
SemVer guarantees: breaking changes will then require a major bump,
and deprecation precedes removal by at least one minor release.
