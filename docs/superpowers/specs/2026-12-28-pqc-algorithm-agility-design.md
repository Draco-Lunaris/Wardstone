# PQC and algorithm agility — design

Status: APPROVED (brainstormed 2026-12-28; builder-check questions answered; owner approved 2026-12-29). Calls made by the author rather than the project owner are marked [call: mine].

Recorded deviation (plan Task 9): only the lane directory and lane new-order are lane-specific URLs; every later ACME URL (order, finalize, certificate) is already order-bound through the order's profile, so it needs no lane segment.
builder check answered). Calls made by the author rather than the project
owner are marked `[call: mine]`. Spec 1 of 2; the second
spec (abuse resistance) is brainstormed separately.

## Intent and why

Wardstone is a self-hosted private CA aimed at home labs generally, not one
operator's lab. Its operators run unknown mixes of software: 2010-era NAS
firmware and routers next to current browsers and servers. Two pressures meet:

1. **Quantum.** NIST IR 8547 (final, 2026-10-27) deprecates RSA, ECDSA and
   EdDSA at every approved strength after 2030 and disallows them after 2035;
   federal PQ key-establishment and signature deadlines (EO 14412) are
   2030-12-31 and 2031-12-31. Hybrid key establishment stays allowed. Wardstone
   today has zero PQ support: closed key-type enums, a hand-rolled CRL/OCSP
   signature path that handles exactly three algorithms, and a TLS front door
   on the `ring` provider, which has no PQ key exchange.
2. **Compatibility.** A CA that refuses to enroll a device that works today has
   failed at its one job. The product must serve old and new clients *at the
   same time*.

So the design is not "migrate to PQC". It is **make the best and the worst
coexist, make the status of every algorithm visible, and refuse only what is
already broken.**

## Goals

- G1. One registry is the single source of truth for every algorithm Wardstone
  knows: identity, OIDs, strength, capabilities, status, deprecation dates.
- G2. Every supported algorithm is usable side by side. Clients choose a *lane*
  (a profile bound to an issuing CA); there is no instance-wide posture.
- G3. A policy floor refuses only broken algorithms. Everything else carries a
  visible status (recommended / acceptable / deprecated-after-YYYY).
- G4. Hybrid post-quantum key exchange (X25519MLKEM768) on Wardstone's own TLS
  front door, with classical key exchange still accepted.
- G5. PQ certificate issuance (ML-DSA, then composite ML-DSA) available, off by
  default, usable alongside classical lanes.
- G6. New classical options: RSA-4096 (leaf and CA key) and ECDSA P-384 CA keys.
- G7. The TLS crypto provider is chosen in one place so a future pure-Rust PQ
  provider can replace `aws-lc-rs` without touching callers.

## Non-goals

- N1. Backward compatibility with past deployments. Nothing is deployed;
  schema, enum and API changes may be breaking and need no migration path.
- N2. PQ in the ACME protocol itself (only an expired negotiation draft and an
  active individual draft exist at 2026-11-10) and PQ JOSE algorithms.
- N3. ML-KEM certificates, SLH-DSA, FN-DSA, HQC (not final or not needed for a
  v1 CA; the registry must make adding them a row-plus-hook change).
- N4. CNSA 2.0 compliance mode and a FIPS-validated build (the non-FIPS
  `aws-lc-rs` build is used; the dates in secondary sources conflict and the
  NSA primary text was not verified).
- N5. Changing the access-token JWT (Ed25519, 900 s TTL: no harvest-now risk;
  recorded in the registry as a consumer with a status, not migrated).
- N6. Automatic trust-anchor distribution to client devices beyond download.
- N7. RSA-PSS and RSA with SHA-384/512 as signatures Wardstone *produces*
  (registry rows later, not v1). Accepting them on CSRs is unaffected.
- N8. CA deactivation (no status column exists; see "Turning a lane off").

## Anti-goals (failures even if it "works")

- A1. Any default that blocks a device which could enroll before this change.
- A2. An instance-wide mode switch (compatible / modern / strict). Rejected
  during brainstorming: it still forces one choice on everyone.
- A3. Silent algorithm substitution. A request for algorithm X is issued as X
  or refused with a reason; never quietly downgraded or upgraded.
- A4. Any plaintext key at rest (sealed-at-creation stays; see CLAUDE.md).
- A5. PQ material that only works because the verifier is lax.

## Constraints

- Standalone: no reverse proxy or external TLS terminator is acceptable.
- The CLAUDE.md decision "`aws-lc-rs` must never enter the graph" is
  **reversed** by the project owner. The change adds a C/C++ compiler to the
  build image (the non-FIPS build needs nothing else: no CMake, no Go). The
  CLAUDE.md text and the Docker build stage are amended as part of this work.
- Security invariants 1–8 in CLAUDE.md keep holding. In particular invariant 8
  (policy mismatch refused; profiles pin the key type exactly) stays; the
  registry feeds it rather than replacing it.
- The provider seam must keep a pure-Rust PQ provider a drop-in future option.
- `ring` is not assumed removable: sqlx uses `tls-rustls-ring` and the webpki
  signature-verification set is built from `webpki::ring`. Dropping `ring`
  entirely is **not** a goal; the builder inventories its remaining uses.

## Approaches considered

- **A — central algorithm registry plus policy engine (chosen).** One registry
  in `ws-core` replaces `KeyType`, `LeafKeyType`, the `supported_key_alg`
  string match and the hand-rolled `algorithm_identifier` in CRL/OCSP. Trade:
  the most upfront refactoring; adding any algorithm afterwards is a row plus
  a signing hook.
- **B — add variants to the existing enums and a policy-check function.**
  Smallest first step, but algorithm knowledge stays scattered across about
  four files and PQ would multiply the sprawl. Rejected.
- **C — a full backend-abstraction trait over ring and aws-lc-rs.** Duplicates
  what rustls and rcgen already abstract; too heavy. Rejected.

Chosen by the project owner: **A**.

## Design

### 1. Algorithm registry (`ws-core`)

A static table of entries. Each entry carries:

- a stable text id (`rsa-2048`, `ecdsa-p256`, `ml-dsa-65`, …). Existing
  spellings are kept where they exist; the DB columns that hold them
  (`key_type` and its CA counterpart) keep storing the id as TEXT.
- key kind and parameters (RSA bit length, curve, ML-DSA level).
- signature algorithm identifier (OID and whether parameters are NULL/absent)
  and digest.
- strength in classical bits and a PQ flag.
- capabilities: may be a leaf key, a CA key, a CRL/OCSP signing key.
- **status**, one of: `recommended`, `acceptable`, `deprecated { after: Year }`,
  `refused { reason }`.
- the public-key SPKI OID used for CSR/profile matching.

Initial rows:

| id | leaf | CA | status (2026) |
|---|---|---|---|
| rsa-2048 | yes | yes | deprecated after 2030 |
| rsa-3072 | yes | yes | deprecated after 2030 |
| rsa-4096 | yes (new) | yes (new) | deprecated after 2030 |
| ecdsa-p256 | yes | yes | deprecated after 2030 |
| ecdsa-p384 | yes | yes (new) | deprecated after 2030 |
| ed25519 | yes | yes | deprecated after 2030 |
| ml-dsa-44/65/87 | yes (new) | yes (new) | recommended, behind `pq_issuance_enabled` |
| composite ML-DSA | yes (new) | yes (new) | recommended, behind `pq_issuance_enabled`, phase 3 |

Deprecation years are **data in one place**. They come from NIST IR 8547
(final) as read through secondary reporting; the builder verifies them against
the primary NIST text before encoding and records the source in the registry.
Under NIST's own definition a deprecated algorithm may still be used; the
status is a warning label, not a block.

The registry's `refused` set is the floor (see 2). Unknown algorithm OIDs are
`refused`.

### 2. Policy engine

A pure function `evaluate(algorithm, purpose) -> Verdict` where `Verdict` is
`Allowed`, `AllowedWithStatus(status)` or `Refused(reason)`.

**The floor refuses only broken algorithms:** SHA-1 and MD5 signature
algorithms *in anything Wardstone signs or publishes* (certificates, CRLs,
OCSP responses), RSA keys below 2048 bits, and any unregistered algorithm.
Everything else is allowed. The one deliberate carve-out is the signature on
an incoming CSR (see "SHA-1 CSRs"). The OCSP request CertID hash stays SHA-1 because
RFC 6960 requires it; that is an identifier hash, not a signature, and is an
explicit documented exception.

Call sites (all route through the engine, none re-implements the check):

- profile revision create/update: the pinned key type.
- CA creation: the CA key type.
- issuance: the CSR's public-key algorithm and the CSR's own signature
  algorithm (proof-of-possession must be verified for every key type,
  including new ones; a SHA-1-signed CSR is accepted with a warning, see
  "SHA-1 CSRs").
- ACME account JWS `alg` acceptance (ES256/ES384/RS256 today).
- CRL and OCSP signer selection.

Refusals use the existing audit vocabulary family and the existing
`not_permitted_by_profile` style of error.

**CSR signatures vs. what Wardstone signs** [call: marked mine]. The registry's
"unregistered ⇒ refused" rule applies to *key* algorithms and to signatures
Wardstone *produces*. N7 defers only the latter. CSR signatures are
proof-of-possession and never appear in the issued certificate, so strong CSR
signatures that work today (RSA-SHA384/512, RSA-PSS, ECDSA with SHA-384) keep
being accepted. The engine's `purpose` therefore includes
`csr_signature_verification` with its own accept list. SHA-1 CSRs are settled
in the next paragraph.

**SHA-1 CSRs** [decided by the project owner: accept]. A CSR signature only
proves the requester holds the key and never appears in the issued
certificate, so a SHA-1-signed CSR is **accepted with a warning**: the audit
record and the API/ACME-visible issuance result flag `weak_csr_signature`, and
the certificate Wardstone signs is unaffected (SHA-256 or better). This is a
deliberate, narrow exception to the floor and keeps A1 intact for old devices.
It applies to the CSR signature only: the CSR's *key* is still gated (RSA below
2048 refused), and SHA-1 stays refused in everything Wardstone signs. MD5 CSR
signatures are not verifiable by the current parser and stay unsupported
[call: mine; nothing that enrolls today is lost]. The exception is a registry
row (`csr_signature_verification`, status `deprecated`, no end date), so it can
be tightened later in one place.

**Note on the ACME path.** ACME clients rarely send SHA-1 CSRs, but finalize
goes through the same verification and gets the same treatment.

**Turning a lane off** [call: marked mine]. The earlier draft said operators
could "deactivate a profile or a CA"; no such control exists today (`cas` and
`profiles` have no status column; profiles can only be deleted). Phase 1 adds
a profile `active` flag: an inactive profile refuses new orders and issuance,
existing certificates and their CRL/OCSP service are untouched. CA
deactivation is out of scope (N8): stopping a CA's CRL/OCSP signing by
mistake would break revocation of live certificates. The control is per
lane, never global.

### 3. Lanes: profile-to-CA binding and multiple roots

Today `choose_ca` (`crates/ws-api/src/routes/certificates.rs:727`) returns the
tenant's first root (else first CA) for manual issuance and for ACME alike;
setup creates exactly one root and Plan 4 excluded multiple CAs from ACME.
That makes a classical-and-PQ-side-by-side design impossible. Changes:

- A profile revision names its issuing CA (`issuing_ca_id`, tenant-scoped FK
  with the existing composite-consistency pattern). `choose_ca` is removed.
  ACME finalize and manual issuance both take the CA from the profile.
- A tenant may hold several roots. `POST /api/v1/cas`
  (`crates/ws-api/src/routes/cas.rs`) already creates roots and sub-CAs, so
  the missing piece is the profile→CA binding, not CA creation. Setup still
  creates the first root; the builder confirms the UI offers creating further
  roots and a per-root trust-anchor download, adding them if absent.
- A leaf algorithm need not match its CA's algorithm (a P-256 leaf may chain to
  an RSA CA). The UI shows the chain's *weakest link* so a PQ leaf under a
  classical CA is visibly not PQ-protected against forgery.
- Existing checks stay: the profile lifetime must fit within the CA's remaining
  life.
- **Advisory warning, not a block:** a CA whose key is `deprecated` and whose
  `not_after` is after 2035 is flagged. The default 10-year root issued today
  triggers it; the warning explains the trade-off.
- Default install: one classical root (today's default) and today's default
  profiles bound to it. Nothing PQ exists until an operator creates it.

Old devices trust the classical root and ignore the PQ root; new ones can trust
both. No lane is a fallback for another.

**How an ACME client chooses a lane** [decided by the project owner: one
directory per profile]. Stock clients (certbot, acme.sh, and similar) cannot
send the Wardstone `profile` order member, so lanes must be reachable by URL:

- Each active profile exposes its own directory at
  `/acme/{tenant}/{profile}/directory`. All URLs that directory hands out
  (new-nonce, new-account, new-order, order/authz/challenge/finalize/cert) are
  built for that lane, and the order's issuing profile (and therefore CA) is
  fixed by the directory it started from.
- The existing `/acme/{tenant}/directory` stays and means the tenant's default
  profile (today `web-server`), so current clients are unchanged.
- The `profile` order member stays for custom clients. If it is present and
  disagrees with the directory's profile, the order is refused with a
  `problem+json` error; never silently substituted (A3).
- An inactive profile (see "Turning a lane off") has no directory (404) and
  refuses orders already in flight at finalize.
- [call: mine] ACME accounts remain tenant-scoped, not lane-scoped, so one
  account may hold orders in several lanes; each request's JWS `url` must match
  the URL of the lane it was sent to.
- The profile appears in the URL, so the builder confirms profile names are
  URL-safe or adds a stable URL slug, and the UI's ACME client instructions
  print the per-lane directory URL with each profile.
- The builder inventories every place ACME URLs are constructed or checked
  (routing, `WARDSTONE_PUBLIC_URL` joins, JWS `url` verification, nonce scope,
  the `/api/v1/acme` REST surface, UI instructions). This is a real phase-1
  workstream, not a tweak.

### 4. CA signing generalised

Signing for certificates, CRLs and OCSP dispatches through the registry entry
instead of three hard-coded algorithm comparisons. Classical algorithms sign
through the aws-lc-rs/rcgen path. ML-DSA signs through aws-lc-rs
(`PqdsaKeyPair`, `ML_DSA_*_SIGNING`; the API is stable per aws-lc-rs docs),
using RFC 9881 identifiers. Composite ML-DSA follows RFC 10073 (published
2026-11), with the exact set of combinations and the prefix/label/pre-hash
construction taken from that RFC; no crate providing it was verified, so the
combiner is implemented over aws-lc-rs primitives or the phase is deferred
(see Phasing).

`pq_issuance_enabled` is an instance-wide configuration flag (environment
variable alongside the existing config; no new settings store), default false
[call: marked mine; ecosystem support for verifying ML-DSA certs is still thin:
rustls cannot verify them in a handshake in its stable API]. It gates
**creating** PQ roots and PQ profiles only. Existing PQ lanes keep issuing,
renewing and serving CRL/OCSP when it is off, and existing PQ profiles stay
revisable; turning it off is never a global limiter. It does not gate the
compiled capability. Decided at phase 2 planning; recorded here so phase 1
does not paint it into a corner.

### 5. TLS provider seam

- One module in `ws-web` returns the rustls `CryptoProvider`; the single
  construction site `crates/ws-web/src/tls_signer.rs:433` calls it. Default:
  the `aws-lc-rs` provider offering X25519MLKEM768 first, then classical
  groups, so classical clients still connect. Protocol versions stay as today.
- A future pure-Rust PQ provider replaces that one function.
- Every other rustls consumer in the graph (reqwest, hickory, sqlx) is checked
  so no code path depends on an implicit process-default provider that the
  new dependency could change; the builder inventories and pins each.
- `rcgen` moves to its `aws_lc_rs` backend (its ML-DSA support is documented
  for that backend only; whether that is present in the pinned 0.14.10 is
  unverified: see risks).
- Wardstone's own front-door certificate stays classical for now: rustls
  cannot verify ML-DSA certificate chains in its stable API.

### 6. Surfaces

- `GET /api/v1/algorithms`: id, status, deprecation year, capabilities.
- The profile, CA and issuance UI show status chips and the weakest-link chain
  strength; raw ids are never the only thing shown.
- Docs: README gains an algorithm/lane section; CLAUDE.md records the reversed
  `aws-lc-rs` decision, the registry as source of truth, and a new security
  invariant 9: a `refused` algorithm is never signed, issued, accepted in a
  CSR, or accepted as a JWS algorithm.

## Phasing (each phase independently shippable)

1. **Foundation.** Registry, engine, profile→CA binding, profile `active`
   flag, per-profile ACME directories, multi-root, provider
   seam with hybrid TLS front door, `aws-lc-rs` adoption, RSA-4096, P-384 CA
   keys, CRL/OCSP signer dispatch, API/UI status. No PQ certs yet.
2. **ML-DSA issuance** (RFC 9881), including CRL and OCSP signing and the
   `pq_issuance_enabled` gate.
3. **Composite ML-DSA** (RFC 10073).

## Testing and verification

- Table-driven registry tests; a test that every row has a signer, a CSR
  matcher, an SPKI OID and a status.
- Per algorithm: issue, then verify the leaf, CRL and OCSP response with an
  **independent** implementation (OpenSSL for classical; for ML-DSA an
  independent verifier such as OpenSSL 3.5 if available in CI). A round trip
  using only Wardstone's own parser is not accepted as evidence (A5).
- Floor tests: RSA-1024 CSR, unknown OID, and an attempt to sign a certificate,
  CRL or OCSP response with SHA-1, each refused with the specified reason. A
  SHA-1-signed CSR with a good key is accepted, issues a SHA-256+ certificate,
  and records `weak_csr_signature`.
- ACME lanes: a stock-client flow against a non-default profile directory
  issues from that profile's CA; a conflicting `profile` member is refused; an
  inactive profile's directory is 404.
- Invariants 1–8 re-run; invariant 9 added with tests.
- Hybrid TLS: a client negotiating X25519MLKEM768 and one classical-only
  client both connect to the front door.

## Left to the builder

- Exact deprecation dates, verified against the primary NIST IR 8547 text.
- The `ring` usage inventory and whether any of it moves.
- Concrete schema for `issuing_ca_id`, multi-root creation API shape, UI.
- Composite combination set and combiner implementation per RFC 10073.
- Performance guards for server-side RSA-4096 generation (coordinated with the
  abuse-resistance spec's rate limits and blocking-pool caps).

## Risks / unverified

- R1. `x509-parser` 0.18.1 may not parse ML-DSA (RFC 9881) certificates; a
  spike decides between upgrading, patching, or minimal DER handling.
- R2. rcgen 0.14.10 may not include the ML-DSA constants (documented for the
  `aws_lc_rs` backend; version not confirmed); an upgrade may be needed.
- R3. The IR 8547 details here are from a secondary analysis, not the primary
  text. NIST said on 2026-12-03 a more aggressive timeline is coming; dates
  are data so they can move.
- R4. CNSA 2.0 dates are unverified and deliberately not encoded.
- R5. CA/Browser Forum and ML-KEM-certificate status were not checked and do
  not affect a private CA's v1.
