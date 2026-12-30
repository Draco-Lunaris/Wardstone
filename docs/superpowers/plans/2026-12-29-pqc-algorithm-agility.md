# PQC and Algorithm Agility, Phase 1 (Foundation) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** One algorithm registry and policy engine, lanes (profile bound to an issuing CA, per-profile ACME directories), RSA-4096 and P-384 CA keys, and a hybrid post-quantum TLS front door, so old and new clients are served side by side. No PQ certificates yet.

**Architecture:** A static registry in `ws-core` replaces the `KeyType`/`LeafKeyType` enums and the hand-written algorithm tables in CRL/OCSP/CSR gating; a pure `evaluate` function is the only policy decision point. `choose_ca` is replaced by a CA named on each profile revision. The rustls provider is picked in one `ws-web` function (aws-lc-rs, X25519MLKEM768 first).

**Tech Stack:** Rust workspace (rcgen 0.14.10, x509-parser 0.18.1, rustls 0.23.46, sqlx/Postgres), React UI in `ui/`. New dependency edge: `aws-lc-rs` (rustls and rcgen backends).

**Spec:** `docs/superpowers/specs/2026-12-28-pqc-algorithm-agility-design.md`. Phases 2 (ML-DSA) and 3 (composite) get their own plans after the spikes on R1 (x509-parser ML-DSA) and R2 (rcgen ML-DSA constants).

## Global Constraints

- Standalone product: no reverse proxy or external TLS terminator.
- `aws-lc-rs` is ALLOWED now (CLAUDE.md "must never enter the graph" is reversed and amended in Task 4); `ring` is NOT removed (sqlx `tls-rustls-ring`, webpki `ring` statics).
- Security invariants 1-8 in CLAUDE.md keep holding; invariant 9 is added in Task 12.
- The floor refuses only: SHA-1/MD5 in anything Wardstone signs or publishes, RSA below 2048 bits, unregistered algorithms. The one carve-out: a SHA-1 CSR signature is accepted with the `weak_csr_signature` warning. MD5 CSR signatures stay unsupported.
- Registry ids are the existing leaf spellings: `rsa2048`, `rsa3072`, `rsa4096`, `ecdsa-p256`, `ecdsa-p384`, `ed25519`. `as_str()` equals the serde name (CLAUDE.md convention).
- No `unwrap()`/`expect()` outside `#[cfg(test)]`; typed error enums. Conventional-commit subjects, **no AI co-author attribution in commits** (project CLAUDE.md overrides any default trailer).
- Both lint gates clean for every commit: `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets -- -D warnings`.
- DB-gated suites: unique advisory key from the `0x0057_4144_5354_00xx` family, next free is `0021`; sweep rows before and after each test; a new migration bumps `REQUIRED_MIGRATION_COUNT` (12 -> 13) in `crates/ws-core/src/db.rs`.
- A UI source change is built and `ui/dist` committed in the same commit (`npm run build` in `ui/`).
- Deprecation years are data in one place (the registry) and come from NIST IR 8547 (Task 1 verifies them against the primary text).
- Execute in a worktree on a feature branch (`superpowers:using-git-worktrees`); the working tree's CLAUDE.md already carries uncommitted edits, which must be preserved, not overwritten.

## Review Focus

Failure modes the spec implies that no single task's headline tests cover; each has its test in the owning task.

1. A profile name that is not URL-safe, or collides with an ACME route word (`acct`, `orders`, `authz`, `chall`, `directory`), must be refused at creation, never produce an unreachable lane (Task 9).
2. A `cas.key_type` value this build does not know must not panic a list, boot or CRL job: it shows as unregistered and issuance from it is refused with a typed error (Task 3).
3. A profile whose lifetime exceeds its issuing CA's remaining life is refused with a typed error, never silently clamped (invariants 2 and 8; Task 7).
4. An ACME order in flight when its profile is deactivated is refused at finalize, while revocation, CRL and OCSP for already-issued certificates keep working (Tasks 7, 9).
5. Several simultaneous server-side RSA-4096 key generations must be bounded and must not stall unrelated requests (Task 6).

---

### Task 1: Algorithm registry

**Files:**
- Create: `crates/ws-core/src/algorithms.rs`
- Modify: `crates/ws-core/src/lib.rs` (add `pub mod algorithms;`)

**Interfaces:**
- Produces (all `pub` in `ws_core::algorithms`):
  - `enum KeyAlg { Rsa2048, Rsa3072, Rsa4096, EcdsaP256, EcdsaP384, Ed25519 }`: `Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize`, serde names are the ids from Global Constraints. Methods: `const ALL: &'static [KeyAlg]`, `as_str(&self) -> &'static str`, `from_id(&str) -> Option<KeyAlg>`, `entry(&self) -> &'static AlgorithmEntry`.
  - `struct AlgorithmEntry { id: &'static str, kind: KeyKind, classical_bits: u16, pq: bool, leaf: bool, ca: bool, status: Status, sig: SigAlg, spki_name: &'static str }` where `spki_name` is the spelling `ws_ca::issue::alg_name` returns (`"RSA"`, `"ECDSA P-256"`, `"ECDSA P-384"`, `"Ed25519"`).
  - `enum KeyKind { Rsa { bits: u16 }, Ecdsa { curve: Curve }, Ed25519 }`, `enum Curve { P256, P384 }`.
  - `enum Status { Recommended, Acceptable, Deprecated { after: Option<u16> }, Refused { reason: &'static str } }` (`Clone, Copy, PartialEq, Eq, Debug, Serialize`).
  - `enum SigAlg { Ed25519, RsaSha256, EcdsaSha256, EcdsaSha384 }` with `oid(&self) -> &'static str` and `null_params(&self) -> bool` (NULL parameters only for RSA).
  - `struct SignatureEntry { id: &'static str, oid: &'static str, status: Status }` and `signature_by_oid(oid: &str) -> Option<&'static SignatureEntry>`. Rows: `rsa-sha1` (1.2.840.113549.1.1.5), `rsa-md5` (...1.4), `rsa-sha256` (...1.11), `rsa-sha384` (...1.12), `rsa-sha512` (...1.13), `rsa-pss` (...1.10), `ecdsa-sha1` (1.2.840.10045.4.1), `ecdsa-sha256` (1.2.840.10045.4.3.2), `ecdsa-sha384` (...4.3.3), `ed25519` (1.3.101.112).
- Statuses: all six key rows `Deprecated { after: Some(2030) }` pending verification below; `rsa-sha1`, `rsa-md5`, `ecdsa-sha1` are `Refused`; the rest `Acceptable`.

- [ ] **Step 1: Verify the deprecation years against the primary text.** Read NIST IR 8547 (final) with the Read tool's `pages` parameter on `/tmp/claude-1000/s/486768827704/scratchpad/nistdl/ir8547.pdf` (re-download from the NIST publication page if the scratchpad was cleared). Confirm "deprecated after 2030, disallowed after 2035" for RSA, ECDSA and EdDSA at the strengths in the table. If the primary text differs, use the primary text. Record the source and date in the module doc comment.
- [ ] **Step 2: Write failing tests** in `crates/ws-core/src/algorithms.rs` (`#[cfg(test)]`): `ids_round_trip_and_match_serde_names` (for every `KeyAlg::ALL`, `from_id(as_str()) == Some(self)` and `serde_json::to_value(k) == json!(k.as_str())`); `from_id_rejects_near_misses` (`"ecdsa_p256"`, `"RSA2048"`, `"rsa-4096"`, `""` all `None`); `every_row_is_complete` (each entry has a non-empty `spki_name`, a `sig`, `leaf` and `ca` both true for all six in v1, and a status); `rsa_rows_report_their_bits` (`Rsa4096.entry().kind == KeyKind::Rsa { bits: 4096 }`); `signature_floor_rows_are_refused` (`signature_by_oid` of the SHA-1, MD5 and ecdsa-SHA1 OIDs is `Refused`, SHA-256 RSA is `Acceptable`, an unknown OID is `None`).
- [ ] **Step 3: Run** `cargo test -p ws-core algorithms` and confirm the failure is "module not found".
- [ ] **Step 4: Implement** the types above with static tables (`static ENTRIES: [AlgorithmEntry; 6]`, `static SIGNATURES: [SignatureEntry; 10]`); `entry()` indexes by a `const fn` discriminant match, no runtime allocation.
- [ ] **Step 5: Run** `cargo test -p ws-core algorithms`; all pass. Then both lint gates.
- [ ] **Step 6: Commit** `feat(ws-core): algorithm registry`.

### Task 2: Policy engine

**Files:**
- Create: `crates/ws-core/src/policy.rs`
- Modify: `crates/ws-core/src/lib.rs`

**Interfaces:**
- Consumes: Task 1 `KeyAlg`, `Status`, `signature_by_oid`, `SignatureEntry`.
- Produces: `enum Purpose { ProfileKey, CaKey, CsrKey, CsrSignature, SignCertificate, SignCrl, SignOcsp, AcmeJws }`; `enum Algorithm<'a> { Key(&'a str), Signature(&'a str) }` (a registry key id, or a signature OID); `struct Refusal { pub code: &'static str, pub reason: String }`; `enum Verdict { Allowed, AllowedWithStatus(Status), Refused(Refusal) }`; `pub fn evaluate(algorithm: Algorithm<'_>, purpose: Purpose) -> Verdict`; `pub fn rsa_bits_verdict(bits: usize) -> Verdict` (the 2048 floor for a parsed modulus, used where only the size is known).
- Refusal codes (stable strings): `unregistered_algorithm`, `broken_signature_algorithm`, `rsa_below_floor`, `not_a_leaf_key`, `not_a_ca_key`.

- [ ] **Step 1: Write failing tests** in `policy.rs`: `unregistered_key_is_refused` (`evaluate(Key("dilithium"), ProfileKey)` is `Refused` with code `unregistered_algorithm`); `unknown_signature_oid_is_refused` for `SignCertificate`; `sha1_is_refused_when_wardstone_signs` (rsa-sha1 OID with `SignCertificate`, `SignCrl`, `SignOcsp` all `Refused` code `broken_signature_algorithm`); `sha1_csr_signature_is_allowed_with_status` (rsa-sha1 OID with `CsrSignature` is `AllowedWithStatus(Status::Deprecated { after: None })`); `md5_csr_signature_is_refused`; `strong_csr_signatures_are_plainly_allowed` (rsa-sha384, rsa-sha512, rsa-pss, ecdsa-sha384 give `Allowed` for `CsrSignature`); `deprecated_keys_are_allowed_with_status` (each `KeyAlg` for `ProfileKey` and `CaKey` gives `AllowedWithStatus(Deprecated { after: Some(2030) })`); `rsa_floor` (`rsa_bits_verdict(1024)` and `(2040)` are `Refused` code `rsa_below_floor`, `2048` and `4096` are not).
- [ ] **Step 2: Run** `cargo test -p ws-core policy` and confirm failure.
- [ ] **Step 3: Implement** `evaluate`: key ids resolve through `KeyAlg::from_id`, then check the capability flag for `ProfileKey`/`CaKey`; `AcmeJws` and `CsrKey` accept any registered key id. Signature OIDs resolve through `signature_by_oid`; `Refused` rows are refused for `SignCertificate`/`SignCrl`/`SignOcsp`; for `CsrSignature` the row `rsa-sha1` is special-cased to `AllowedWithStatus(Deprecated { after: None })` (the documented carve-out, a comment citing the spec's "SHA-1 CSRs" decision), `rsa-md5` and `ecdsa-sha1` stay refused.
- [ ] **Step 4: Run** the tests; pass. Lint gates.
- [ ] **Step 5: Commit** `feat(ws-core): policy engine with the broken-algorithm floor`.

### Task 3: Registry replaces KeyType and LeafKeyType

**Files:**
- Modify: `crates/ws-core/src/models/ca.rs`, `crates/ws-ca/src/leafkey.rs`, `crates/ws-ca/src/ca.rs`, `crates/ws-ca/src/issue.rs`, `crates/ws-ca/src/lib.rs`, `crates/ws-core/src/repo/ca_repo.rs`, `crates/ws-web/src/tls_signer.rs`, `crates/ws-web/src/setup/{mod,tls}.rs`, `crates/wardstone/src/main.rs`, `crates/ws-worker/src/jobs.rs`, `crates/ws-api/src/routes/{certificates,cas}.rs`, and the tests that name the enums.
- Test: `crates/ws-ca/tests/issue_test.rs`, `crates/ws-ca/tests/ca_creation_test.rs`

**Interfaces:**
- Consumes: Task 1 `KeyAlg`.
- Produces: `KeyType` and `LeafKeyType` no longer exist; every use is `ws_core::algorithms::KeyAlg`. `CaModel.key_type: KeyAlg`; `CaSpec.key_type: KeyAlg`; `LeafSpec.key_type: KeyAlg`; `generate_leaf_key(key_type: KeyAlg) -> Result<(KeyPair, Vec<u8>), CaError>` (same name and shape). `ws_ca::issue::supported_key_alg` is deleted; its callers use `KeyAlg::ALL.iter().any(|k| k.entry().spki_name == alg)` through a new `pub fn spki_name_is_registered(alg: &str) -> bool` in `ws_ca::issue`. `LeafKeyType::csr_constraint` becomes `fn csr_constraint(alg: KeyAlg) -> (&'static str, Option<usize>)` in `leafkey.rs`, derived from `entry()`.
- The CA column spelling `ecdsa_p256` becomes `ecdsa-p256` (migration in Task 7; until then `KeyAlg::from_id` is the only parser and a CA row with the old spelling would not load, so Task 3 and Task 7 land in the same branch and Task 3's DB suites are run after Task 7).

- [ ] **Step 1: Count the call sites.** Run `grep -rlw LeafKeyType crates --include=*.rs | wc -l` (12 files at plan time) and `grep -rlw KeyType crates --include=*.rs | grep -v models/ca.rs | wc -l` (17 files at plan time); record both counts in the commit body. The variant names are identical between the two old enums, so a mechanical rename plus `use` fix-up covers most sites; the exhaustive `match` sites that need new arms are `tls_signer.rs` (`supported_schemes`, `signature_algorithm`, the sign dispatch) and `ca.rs::generate_key_pair`.
- [ ] **Step 2: Write failing tests.** In `issue_test.rs`: `rsa4096_csr_is_refused_by_an_rsa2048_pin_and_by_an_rsa3072_pin` (invariant 8: exact match, error is the typed pin-mismatch error, not a clamp); `rsa4096_csr_is_accepted_by_an_rsa4096_pin` (fixture: `openssl genrsa 4096` CSR checked in under `crates/ws-ca/tests/data/`); update the existing `supported_key_alg` assertions into `spki_name_is_registered` assertions (same inputs and expected values, plus `"RSA-PSS"` and `"DSA"` still false). In `crates/ws-core/src/models/ca.rs` tests: `an_unknown_key_type_text_is_a_typed_error_not_a_panic` (`"dilithium".parse::<KeyAlg>()` style via `from_id` is `None`; `CaRepo` row mapping of an unknown value returns `CoreError`, asserted in `crates/ws-core/tests/repo_test.rs` DB-gated). Review Focus 2.
- [ ] **Step 3: Run** `cargo test -p ws-ca --test issue_test` and confirm the new tests fail to compile (types missing).
- [ ] **Step 4: Implement the rename and the new arms.** `generate_key_pair` and `generate_leaf_key` gain `Rsa4096` (via `generate_rsa(4096)`) and `generate_key_pair` gains `EcdsaP384` (`PKCS_ECDSA_P384_SHA384`). `tls_signer.rs` gains `Rsa4096` wherever `Rsa2048 | Rsa3072` appear. Row mapping for `cas.key_type` returns `CoreError` (existing variant used for corrupt rows) on an unknown value; the CA list API and the CRL job must skip-with-log or surface a typed error, never `unwrap`.
- [ ] **Step 5: Run** `cargo build --workspace --all-targets`, then `cargo test --workspace` (fast, no DB). Lint gates.
- [ ] **Step 6: Commit** `refactor: KeyAlg from the registry replaces KeyType and LeafKeyType`.

### Task 4: Adopt aws-lc-rs

**Files:**
- Modify: `Cargo.toml` (workspace pins), `crates/ws-ca/Cargo.toml`, `crates/ws-web/Cargo.toml`, `CLAUDE.md`, `docker/README.md` (if it states the toolchain), `.github/workflows/docker-image.yml` (only if it needs a step; see Step 4)

**Interfaces:**
- Consumes: nothing from earlier tasks.
- Produces: rcgen on its `aws_lc_rs` backend; rustls and tokio-rustls with the `aws_lc_rs` feature in addition to `ring`; no code API change. `ring` stays.

- [ ] **Step 1: Baseline.** Run `cargo tree -e features -p ws-web | grep -c aws` and save the graph (`cargo tree --workspace -e normal > $SCRATCH/tree-before.txt`) so the diff is reviewable.
- [ ] **Step 2: Switch the features.** In the workspace `Cargo.toml`: rcgen `default-features = false, features = ["crypto", "pem", "aws_lc_rs"]` (confirm the feature names against the pinned 0.14.10 manifest, `cargo metadata`); rustls and tokio-rustls gain `"aws_lc_rs"`/`"aws-lc-rs"` as their manifests name it; update every rationale comment that says aws-lc-rs must stay out so the comment records the 2026-12 reversal. Run `cargo build --workspace` (gcc 12+ is present on echo-dev; the Dockerfile build stage already installs `build-essential`).
- [ ] **Step 3: Prove nothing regressed.** `cargo test --workspace` and `cargo test -p ws-ca` fully green; `cargo tree -e features -p ws-web` shows `aws-lc-rs` and still `ring`. The existing CRL/OCSP OpenSSL interop tests in `crates/ws-ca/tests/` are the regression net for the signing backend swap; they must pass unchanged.
- [ ] **Step 4: Container build.** echo-dev has no container runtime, so the image build is verified by the CI workflow, not locally: state that in the commit body, and confirm `docker/Dockerfile` build stage already has `build-essential` (it does at plan time; no change needed unless the build log in CI says otherwise).
- [ ] **Step 5: Amend CLAUDE.md.** Replace the "`aws-lc-rs` must never enter the graph" convention line with the new rule (the `aws-lc-rs` provider is the TLS provider and rcgen backend, `ring` remains for sqlx/webpki and the custom TLS signers, the provider is chosen in one function; see Task 10). Preserve the file's other uncommitted edits.
- [ ] **Step 6: Commit** `build: adopt aws-lc-rs for rcgen and rustls, keep ring`.

### Task 5: Signer dispatch through the registry

**Files:**
- Create: `crates/ws-ca/src/sigalg.rs`
- Modify: `crates/ws-ca/src/lib.rs`, `crates/ws-ca/src/crl.rs`, `crates/ws-ca/src/ocsp.rs`
- Test: `crates/ws-ca/tests/crl_test.rs`, `crates/ws-ca/tests/ocsp_test.rs`

**Interfaces:**
- Consumes: Task 1 `SigAlg`, Task 2 `evaluate`/`Purpose`.
- Produces: `pub fn sig_alg_for(algorithm: &rcgen::SignatureAlgorithm) -> Result<SigAlg, CaError>` mapping the four rcgen constants (`PKCS_ED25519`, `PKCS_RSA_SHA256`, `PKCS_ECDSA_P256_SHA256`, `PKCS_ECDSA_P384_SHA384`); `pub fn algorithm_identifier(algorithm: &rcgen::SignatureAlgorithm, purpose: Purpose) -> Result<Vec<u8>, CaError>` returning the DER `AlgorithmIdentifier` and calling `evaluate` first (a `Refused` verdict is `CaError::PolicyRefused`, added in Task 8; until then use `CaError::UnsupportedKeyType` and switch in Task 8). The two private `algorithm_identifier` copies in `crl.rs:303` and `ocsp.rs:333` are deleted.

- [ ] **Step 1: Write failing tests.** In `crl_test.rs` and `ocsp_test.rs`: `p384_ca_signs_a_crl_that_openssl_verifies` and `p384_ca_signs_an_ocsp_response_that_openssl_verifies` (create a P-384 root with `create_root`, build the CRL/OCSP, verify with the same `openssl crl -verify` / `openssl ocsp -verify_other` helpers the neighbouring tests use; the algorithm identifier must be ecdsa-with-SHA384, OID 1.2.840.10045.4.3.3, parameters absent); `rsa_ca_crl_identifier_has_null_parameters` (regression pin for the existing behaviour). In `sigalg.rs`: `unknown_rcgen_algorithm_is_a_typed_error`.
- [ ] **Step 2: Run** them; the P-384 tests fail (`CRL signing is not supported for this CA key algorithm`).
- [ ] **Step 3: Implement** `sigalg.rs` and call it from `build_crl` and `build_ocsp_response`. DRY: both builders share `push_tlv`/`tlv` helpers already duplicated; leave those alone (out of scope).
- [ ] **Step 4: Run** `cargo test -p ws-ca`; pass. Lint gates.
- [ ] **Step 5: Commit** `feat(ws-ca): registry-driven CRL/OCSP signature identifiers, P-384 support`.

### Task 6: RSA-4096 and P-384 CA keys, with a keygen guard

**Files:**
- Modify: `crates/ws-api/src/state.rs` (or wherever `AppState` lives; locate with `grep -rn "pub struct AppState" crates/ws-api/src`), `crates/ws-api/src/routes/certificates.rs` (around `spawn_blocking` at line ~498), `crates/ws-api/src/routes/cas.rs` (around line ~149), `crates/ws-api/src/error.rs`
- Test: `crates/ws-ca/tests/ca_creation_test.rs`, `crates/ws-api/tests/` (new `keygen_guard_test.rs`)

**Interfaces:**
- Consumes: Task 3 (`KeyAlg::Rsa4096`, `EcdsaP384` generation).
- Produces: `AppState.keygen: Arc<tokio::sync::Semaphore>` sized by `WARDSTONE_KEYGEN_CONCURRENCY` (default 2, minimum 1); `ApiError` mapping for "no permit" to `503` with code `keygen_busy` and a `Retry-After` header (the builder picks the existing `ApiError` variant that already maps to 503, or adds `KeygenBusy`).

- [ ] **Step 1: Write failing tests.** `ca_creation_test.rs`: `rsa4096_root_chains_and_verifies_with_openssl` and `p384_root_chains_and_verifies_with_openssl` (create root, create a leaf under it, `openssl verify`; both marked `#[ignore = "slow: RSA-4096 prime generation"]` only for the RSA-4096 one; run with `--include-ignored`). `keygen_guard_test.rs`: `a_third_concurrent_keygen_gets_503_keygen_busy_while_health_stays_responsive` (permits=1 via config; hold the permit in the test, fire a generating issuance request, assert 503 `keygen_busy`, assert `GET /api/v1/health` returns 200 within 1s meanwhile).
- [ ] **Step 2: Run** and confirm the failures.
- [ ] **Step 3: Implement** the semaphore: `try_acquire_owned` before entering `spawn_blocking` on both server-side keygen paths (the leaf `generate_leaf_key` path and CA creation); the permit moves into the blocking closure and drops with it. Only RSA keys of 3072 bits and above and nothing else are gated, so existing fast paths (ECDSA, Ed25519, RSA-2048) behave as before [call: mine; keeps A1 for current flows].
- [ ] **Step 4: Run** `cargo test -p ws-ca --test ca_creation_test -- --include-ignored`, `cargo test -p ws-api --test keygen_guard_test`; pass. Lint gates.
- [ ] **Step 5: Commit** `feat: RSA-4096 and P-384 CA keys with a keygen concurrency guard`.

### Task 7: Lanes in the schema: issuing CA, active flag

**Files:**
- Create: `crates/ws-core/migrations/013_lanes.sql`, `crates/ws-core/tests/lane_test.rs` (advisory key `0x0057_4144_5354_0021`)
- Modify: `crates/ws-core/src/db.rs` (`REQUIRED_MIGRATION_COUNT` to 13), `crates/ws-core/src/models/profile.rs`, `crates/ws-core/src/repo/profile_repo.rs`, `crates/ws-api/src/routes/{certificates,profiles}.rs`, `crates/ws-web/src/setup/mod.rs`, `crates/ws-api/src/routes/acme.rs` (only to read the revision's CA; no URL work here)

**Interfaces:**
- Consumes: Task 3 types.
- Produces:
  - Migration 013: `UPDATE cas SET key_type = 'ecdsa-p256' WHERE key_type = 'ecdsa_p256'`; `ALTER TABLE profile_revisions ADD COLUMN tenant_id uuid` (backfilled from `profiles`, then `NOT NULL`), `ADD COLUMN issuing_ca_id uuid`, composite FK `(issuing_ca_id, tenant_id) REFERENCES cas (id, tenant_id) DEFERRABLE INITIALLY DEFERRED` (invariant 7 pattern), `CHECK (is_legacy OR issuing_ca_id IS NOT NULL)`; backfill non-legacy rows with the tenant's first root; `ALTER TABLE profiles ADD COLUMN active boolean NOT NULL DEFAULT true`.
  - `ProfileRevisionModel.issuing_ca_id: Option<Uuid>` (`None` only for legacy rows); `ProfileModel.active: bool`.
  - `ProfileRepo::set_active(&self, conn: &mut PgConnection, tenant_id: Uuid, profile_id: Uuid, active: bool) -> Result<(), CoreError>`; revision inserts take `issuing_ca_id` and derive `tenant_id` from the profile row, never from the caller.
  - `async fn ca_for_revision(conn: &mut PgConnection, revision: &ProfileRevisionModel) -> Result<CaModel, ApiError>` in `certificates.rs`; `choose_ca` is deleted (call sites: `grep -n choose_ca crates/ws-api/src/routes/certificates.rs`, 3 hits at plan time: definition plus two callers).
  - `PUT /api/v1/profiles/{id}/active` with body `{ "active": bool }`, guarded by the capability the existing profile-edit route uses; an inactive profile makes `issue_certificate`, the pull flow and ACME finalize return the typed "profile inactive" refusal.

- [ ] **Step 1: Write failing tests** in `lane_test.rs` (DB-gated, sweep rows per the house convention; delete `profiles` before `cas` per the deferred-FK note): `revision_issuing_ca_must_belong_to_the_profiles_tenant` (inserting a revision whose `issuing_ca_id` is another tenant's CA fails at commit); `non_legacy_revision_requires_an_issuing_ca`; `profile_lifetime_longer_than_the_cas_remaining_life_is_refused` (API-level, typed error, nothing written; Review Focus 3); `inactive_profile_refuses_new_issuance_but_existing_certificates_still_revoke_and_appear_in_the_crl` (Review Focus 4, API level); `old_ecdsa_underscore_cas_rows_are_migrated`. In `profile.rs` unit tests: `default_profiles_still_carry_the_pinned_policy` extended with `issuing_ca_id == None` from the template (the caller fills it).
- [ ] **Step 2: Run** `DATABASE_URL=postgres://wardstone:wardstone@localhost:5432/wardstone_test cargo test -p ws-core --test lane_test -- --include-ignored`; confirm failures.
- [ ] **Step 3: Implement** the migration, models, repo methods and API. Setup (`crates/ws-web/src/setup/mod.rs`) binds the two default profiles to the root it just created. Profile create/revise requires `issuing_ca_id` and checks `profile lifetime <= CA remaining life` against `cas.not_after` (reuse the clamp helper's comparison, but refuse instead of clamping).
- [ ] **Step 4: Run** `lane_test`, then the full DB-gated workspace suite (`DATABASE_URL=... cargo test --workspace -- --include-ignored`) since this touches setup, profiles, issuance and ACME. Lint gates.
- [ ] **Step 5: Commit** `feat: profiles bind to an issuing CA; profiles gain an active flag`.

### Task 8: Policy engine at every call site

**Files:**
- Modify: `crates/ws-ca/src/error.rs` (add `CaError::PolicyRefused { code: &'static str, reason: String }`), `crates/ws-ca/src/issue.rs`, `crates/ws-ca/src/ca.rs`, `crates/ws-ca/src/sigalg.rs`, `crates/ws-api/src/error.rs`, `crates/ws-api/src/routes/{certificates,profiles,cas}.rs`, `crates/ws-acme/src/{jws,account_key}.rs`, the audit vocabulary constant (`grep -rn "cert_issued" crates/ws-core/src crates/ws-api/src | head`)
- Test: `crates/ws-ca/tests/issue_test.rs`, `crates/ws-api/tests/`, `crates/ws-acme/tests/`

**Interfaces:**
- Consumes: Task 2 `evaluate`, Task 5 `algorithm_identifier(.., purpose)`.
- Produces: `IssuedLeaf.warnings: Vec<IssuanceWarning>` with `enum IssuanceWarning { WeakCsrSignature }` (`as_str() == "weak_csr_signature"`); `IssuedCertificateResponse.warnings: Vec<String>` (`skip_serializing_if = "Vec::is_empty"`); the `cert_issued` / `key_generated` audit `details` JSON gains `"warnings": [...]` when non-empty; an `ApiError` mapping of `PolicyRefused` to 400 carrying the refusal `code` and `reason`.

- [ ] **Step 1: Write failing tests.** `issue_test.rs`: `sha1_signed_csr_with_a_good_key_is_issued_with_sha256_and_flagged` (fixture `crates/ws-ca/tests/data/csr_rsa2048_sha1.pem` created once with `openssl req -new -sha1 -key <rsa2048.key> -subj /CN=sha1.test`; assert `IssuedLeaf.warnings == [WeakCsrSignature]`, the certificate's own signature OID is the SHA-256 one, and `openssl verify` passes); `rsa1024_csr_is_refused_with_rsa_below_floor` (existing fixture); `md5_signed_csr_is_refused`; `a_refused_signature_algorithm_is_never_signed` (call `algorithm_identifier` with a SHA-1 purpose of `SignCertificate` and assert `PolicyRefused { code: "broken_signature_algorithm" }`). `certificates` API test: `weak_csr_signature_appears_in_the_response_and_the_audit_details`. `profiles`/`cas` API tests: `unregistered_key_type_is_refused_on_profile_create` and `..._on_ca_create`. `ws-acme` test: `an_rsa_1024_account_jwk_is_refused`.
- [ ] **Step 2: Run** and confirm failures.
- [ ] **Step 3: Implement.** In `sign_leaf_with` replace `gate_supported_key` and the `supported_key_alg` check with `evaluate(Key(...), CsrKey)` plus `rsa_bits_verdict`; after `verify_signature()` succeeds, resolve the CSR signature OID with `signature_by_oid` and `evaluate(Signature(oid), CsrSignature)`; `AllowedWithStatus` pushes the warning. `create_root`/`create_sub_ca` and the profile routes call `evaluate(Key(..), CaKey / ProfileKey)`. `ws-acme` account-key validation calls `evaluate(Key(..), AcmeJws)` on the JWK's registry id and keeps its existing ES256/ES384/RS256 `alg` pin. Add the refusal action to the audit vocabulary and write it on a refused issuance.
- [ ] **Step 4: Run** `cargo test --workspace` and the DB-gated suites touching ws-api and ws-acme. Re-run the invariant tests 1-8 suites (`cargo test -p ws-ca`). Lint gates.
- [ ] **Step 5: Commit** `feat: enforce the algorithm policy at every call site`.

### Task 9: Per-profile ACME directories

**Files:**
- Modify: `crates/ws-api/src/routes/acme.rs` (route tree near line 207, `directory` at 270, `new_order` at 1064), `crates/ws-api/src/routes/profiles.rs` (name validation), `crates/ws-core/src/profile_match.rs` or a new `crates/ws-core/src/profile_name.rs` (name rule)
- Test: `crates/ws-api/tests/acme_test.rs`, `crates/ws-web/tests/acme_e2e_test.rs`

**Interfaces:**
- Consumes: Task 7 (`active` flag, `ca_for_revision`).
- Produces: `GET /acme/{tenant}/{profile}/directory`; `POST /acme/{tenant}/lanes/{profile}/new-order`; `pub fn validate_profile_name(name: &str) -> Result<(), ProfileNameError>` in `ws-core` enforcing `^[a-z0-9][a-z0-9-]{0,62}$` and refusing the reserved words `acct`, `orders`, `authz`, `chall`, `directory`, `lanes`, `new-nonce`, `new-account`, `new-order`, `revoke-cert`, `key-change`.
- Scope call [mine, refining the spec]: only the directory and new-order are lane-specific. Every later URL (order, authz, challenge, finalize, certificate) is already order-bound through `order.profile_name`, so it needs no lane variant. The lane's directory advertises the lane's `newOrder` URL and the shared tenant `newAccount`, `newNonce`, `revokeCert` and `keyChange` URLs; accounts stay tenant-scoped. The existing `/acme/{tenant}/directory` is unchanged and its `newOrder` is the existing default-profile route.

- [ ] **Step 1: Write failing tests.** `acme_test.rs`: `lane_directory_advertises_the_lane_new_order_url` (directory for `web-server-ecdsa` returns `newOrder` ending `/lanes/web-server-ecdsa/new-order`); `an_order_placed_at_a_lane_url_issues_from_that_profile_and_its_ca` (a P-256 profile bound to a second root; the finalized certificate chains to that root, checked with `openssl verify` against that root only); `a_lane_order_with_a_conflicting_profile_member_is_refused_malformed`; `the_default_directory_still_selects_web_server`; `an_inactive_profiles_directory_is_404_and_its_new_order_is_refused`; `an_order_in_flight_when_its_profile_is_deactivated_is_refused_at_finalize` (Review Focus 4); `an_unknown_lane_is_404`; `the_jws_url_must_match_the_lane_new_order_url` (a JWS signed for the tenant `new-order` URL but posted to the lane URL is rejected `unauthorized`/bad URL like any URL mismatch). `profile_name` tests: `reserved_and_unsafe_profile_names_are_refused` (table: `Acct`, `a b`, `x/y`, `orders`, `lanes`, 64-char name, empty; each refused; `web-server`, `web-server-ecdsa`, `legacy` accepted; Review Focus 1). `acme_e2e_test.rs`: a stock-client-style flow (the existing e2e harness's client) against a lane directory with a second root; assert the certificate chains to the second root.
- [ ] **Step 2: Run** the DB-gated ACME suites (`cargo test -p ws-api --test acme_test -- --include-ignored`) and confirm failures.
- [ ] **Step 3: Implement** the routes, and make `new_order` take an optional lane argument: when present it fixes `profile_name`; a `profile`/`profile_name` member that disagrees is `AcmeProblem::malformed`. Confirm the router still resolves `/{tenant}/{profile}/directory` against `/{tenant}/acct/{account}` and the other static routes (axum 0.8 matchit); if matchit reports a conflict at startup, use `/{tenant}/lanes/{profile}/directory` and record the deviation from the spec in the commit body and the spec's lane section. Enforce `validate_profile_name` on profile create (Task 7's route).
- [ ] **Step 4: Run** the ACME suites and `cargo test -p ws-web --test acme_e2e_test -- --include-ignored`; pass. Lint gates.
- [ ] **Step 5: Commit** `feat(acme): per-profile lane directories`.

### Task 10: TLS provider seam with hybrid key exchange

**Files:**
- Create: `crates/ws-web/src/tls_provider.rs`
- Modify: `crates/ws-web/src/lib.rs`, `crates/ws-web/src/tls_signer.rs` (the single construction site at `rustls_server_config`, line ~433), `crates/ws-web/Cargo.toml`
- Test: `crates/ws-web/tests/tls_provider_test.rs`

**Interfaces:**
- Consumes: Task 4 (aws-lc-rs in the graph).
- Produces: `pub fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider>` (the aws-lc-rs provider with `X25519MLKEM768` first, then the classical groups); `rustls_server_config` calls it and nothing else names a provider. The `ring` code in `tls_signer.rs` (custom signing keys) stays, since rustls accepts any `SigningKey`.

- [ ] **Step 1: Inventory implicit provider users.** Run `grep -rn "install_default\|CryptoProvider\|ClientConfig::builder\|ServerConfig::builder" crates --include=*.rs` and check `cargo tree -e features -i rustls` for reqwest, hickory-resolver, sqlx, axum-server; record which pin a provider explicitly and which depend on a process default. Where a consumer would now see two providers compiled in and panic on `CryptoProvider::get_default`, pin it explicitly in that consumer's builder. Write the findings in the commit body.
- [ ] **Step 2: Write failing tests** in `tls_provider_test.rs`: `first_key_exchange_group_is_the_hybrid` (`crypto_provider().kx_groups[0].name() == NamedGroup::X25519MLKEM768`); `classical_groups_are_still_offered` (the list contains `X25519` and `secp256r1`); `a_hybrid_client_and_a_classical_only_client_both_complete_a_handshake` (in-process rustls client and server over a loopback socket, using the same blocking-thread fixture shape as the CLAUDE.md loopback gotcha; server config from `rustls_server_config` with the existing `SwapResolver` fixture; one client built with the aws-lc-rs provider, one with a provider whose `kx_groups` is restricted to `X25519`; assert both handshakes complete and the first reports the hybrid group via `negotiated_key_exchange_group()`).
- [ ] **Step 3: Run** `cargo test -p ws-web --test tls_provider_test` and confirm failure.
- [ ] **Step 4: Implement** `crypto_provider()`; replace the `ring::default_provider()` call; delete the now-wrong doc comment on `rustls_server_config` and write the new one (provider chosen here; replacing it with a pure-Rust PQ provider is a one-function change).
- [ ] **Step 5: Run** `cargo test -p ws-web` and the DB-gated ws-web suites (`session_test`, `setup_test`, `e2e_test`, `ui_rate_limit_test`) one at a time as the CLAUDE.md recipe says; pass. Lint gates.
- [ ] **Step 6: Commit** `feat(ws-web): aws-lc-rs provider seam with X25519MLKEM768 first`.

### Task 11: API and UI surfaces

**Files:**
- Create: `crates/ws-api/src/routes/algorithms.rs`, `ui/src/lib/algorithms.ts`, `ui/src/components/AlgorithmChip.tsx`
- Modify: `crates/ws-api/src/routes/mod.rs`, `ui/src/pages/{Profiles,Cas,Issuance,Acme}.tsx`, their `*.test.tsx`, `ui/dist` (rebuilt)

**Interfaces:**
- Consumes: Tasks 1, 7, 9.
- Produces: `GET /api/v1/algorithms` returning `[{ id, status, deprecated_after, leaf, ca, pq }]` for every `KeyAlg::ALL` (any authenticated actor; no capability needed beyond login); `Ca` and `Profile` API DTOs gain `key_status` (the registry status of the key) and `chain_weakest` (the weakest registry status along the chain, computed server-side); UI `AlgorithmChip({ id })` renders a status chip; the ACME page prints each active profile's lane directory URL; the CA page shows the advisory warning when the CA key is deprecated and `not_after` is later than 2035.

- [ ] **Step 1: Write failing tests.** Rust: `algorithms_endpoint_lists_every_registered_key_with_status` and `algorithms_endpoint_requires_authentication`; `ca_dto_reports_key_status_and_the_2035_advisory`. UI (vitest, using the `stubRoutes` helper per the CLAUDE.md note): `AlgorithmChip renders "deprecated after 2030" for rsa2048`; `Profiles shows the issuing CA and an inactive badge`; `Acme page lists the lane directory URL for each active profile`; `Cas page shows the 2035 advisory for a 10-year root`.
- [ ] **Step 2: Run** `cargo test -p ws-api` and `npm run test` in `ui/` (after a one-time `npm ci`); confirm failures.
- [ ] **Step 3: Implement** the endpoint and DTO fields; the chip and page changes. Never display a raw id without its status chip.
- [ ] **Step 4: Run** the Rust tests, `npm run test`, `npm run build`; commit `ui/dist` with the source. Lint gates.
- [ ] **Step 5: Commit** `feat: algorithm status API and UI chips`.

### Task 12: Docs, invariant 9, whole-branch check

**Files:**
- Modify: `README.md`, `CLAUDE.md`, `docker/README.md` (only if it describes algorithms or ACME URLs), `docs/superpowers/specs/2026-12-28-pqc-algorithm-agility-design.md` (status line: Approved; plus any recorded deviation from Task 9)
- Test: `crates/ws-ca/tests/invariant9_test.rs`

**Interfaces:**
- Consumes: everything above.
- Produces: security invariant 9 in CLAUDE.md ("a `refused` algorithm is never signed, issued, accepted in a CSR, or accepted as a JWS algorithm", with its row in the binding-paths table: certificate/CRL/OCSP builders, CSR path, ACME JWS path); README section "Algorithms and lanes".

- [ ] **Step 1: Write the invariant test** `invariant9_test.rs`: `every_refused_signature_row_fails_at_every_signing_site` (loop over the registry's `Refused` signature rows against `algorithm_identifier` for certificate, CRL and OCSP purposes); `every_refused_key_is_rejected_on_the_csr_path` (RSA-1024 and an unregistered curve fixture). It fails until the earlier tasks are in, so it also proves nothing was missed.
- [ ] **Step 2: Write the docs.** CLAUDE.md: also reword the three statements this plan makes false: the Known Gotchas line "RSA-4096 is not pinnable at all", the same clause in invariant 8 ("the `key_type` enum deliberately narrows the accepted set so RSA-4096 is not pinnable"; the exact-match rule itself is unchanged, an `rsa3072` pin still rejects a 4096-bit CSR), and the Architecture line "TLS front door via `axum-server`/ring". Grep to find them: `grep -n "4096\|axum-server/ring\|ring provider" CLAUDE.md`. Then invariant 9 and its table row; registry as source of truth; the reversed `aws-lc-rs` decision (already amended in Task 4, reconcile wording); the maintenance note that deprecation years live only in the registry; the new DB advisory key `0021` taken. README: lanes, status chips, per-profile ACME directories, hybrid TLS front door, the RSA-4096 and P-384 additions, and the explicit statement that no PQ certificate issuance exists yet.
- [ ] **Step 3: Whole-branch verification.** Run the full battery: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `DATABASE_URL=postgres://wardstone:wardstone@localhost:5432/wardstone_test cargo test --workspace -- --include-ignored`, `npm run test` and `npm run build` in `ui/`. Report the counts exactly; note that the container image build is covered only by CI.
- [ ] **Step 4: Whole-branch composition review** (the CLAUDE.md pattern for branches that change traffic shapes between services): dispatch a fresh reviewer with the Plan 2 pass template, naming the findings carried over from the task reviews; focus on ACME URL shapes versus the ws-web path proxy (`/acme/*` must still forward the new lane routes), the audit vocabulary, and the TLS provider consumers.
- [ ] **Step 5: Commit** `docs: invariant 9, algorithms and lanes`.

---

## Self-review notes (spec coverage)

- Registry (spec 1): Task 1. Policy engine, CSR carve-out, MD5 (spec 2): Tasks 2, 8. Lane off switch (spec 2): Task 7. Profile-to-CA binding and multi-root (spec 3): Task 7; root creation already exists (`POST /api/v1/cas`), UI creation flow is verified in Task 11, add it there if absent. Per-profile ACME (spec 3): Task 9. Signing generalised, classical part (spec 4): Tasks 5, 6; ML-DSA and composite are phases 2 and 3 by design. `pq_issuance_enabled`: phase 2 (decided there). TLS seam (spec 5): Tasks 4, 10. Surfaces (spec 6): Tasks 11, 12. Testing section: OpenSSL interop in Tasks 5, 6, 8, 9; floor tests Tasks 2, 8; hybrid TLS Task 10.
- Spec deviation to confirm: Task 9 makes only the directory and new-order lane-specific (later ACME URLs are already order-bound).
- Not covered by design: R1/R2 spikes (phase 2 plan), CNSA 2.0 (N4), JWT migration (N5).
