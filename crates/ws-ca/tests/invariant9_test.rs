//! Security invariant 9: a `Refused` algorithm is never signed, issued,
//! accepted in a CSR, or accepted as a JWS algorithm. This suite walks the
//! registry rather than naming rows, so a refused row added later is
//! covered without touching it, and a signing site that bypasses the policy
//! engine fails here.

use std::fs;

use ws_ca::ca::{create_root, CaLifetime, CaSpec};
use ws_ca::error::CaError;
use ws_ca::issue::{ExtKeyUsagePurpose, KeyUsagePurpose, LeafSpec, SanEntry};
use ws_ca::keystore::KeyStore;
use ws_ca::sigalg::check_signature_oid;
use ws_core::algorithms::{signatures, KeyAlg, Status};
use ws_core::policy::{evaluate, Algorithm, Purpose, Verdict};

/// A structurally valid CSR minted by OpenSSL with an unsupported key
/// algorithm (ECDSA P-521). Its self-signature verifies (proof of
/// possession, checked at fixture-generation time), so the rejection must
/// come from the supported-algorithm gate and be typed, never a panic.
const P521_CSR_PEM: &str = "\
-----BEGIN CERTIFICATE REQUEST-----
MIIBZDCByAIBADAjMSEwHwYDVQQDDBh1bnN1cHBvcnRlZC1wNTIxLmV4YW1wbGUw
gZswEAYHKoZIzj0CAQYFK4EEACMDgYYABAAdk+fcXzQvU1wCVF7Gb+uiWtQkAmtD
9Q7Q6Fz3ozycwdwYItPjYc4i0Wn8P9dDOj/66kwjeYkzyB+vCVk7iJojewEg+5DP
+Lg28bYZ9TPOoCn5BYJB4nb0YKT9fu97KxgQHjx7UxGr6eEwRfNzpFwQ+kzMRp2w
xJLt842PFRv/ae0YJqAAMAoGCCqGSM49BAMCA4GKADCBhgJAKLJHl1QZi8wlUz5p
NaBcFyZqfkXBydjxZe8kLQMK6wyjrKiArWY5VnI+ENfMIXK11ZIEthouoRAOpKSL
HK2LBAJCAOFkH7MHVDRmd7oeUJl1xHtO31zzXrg6amuvoZ9It5AO4YLGs9FxupOu
/wMg+W6xHiwunPLn3rHqffasoD5B8G3h
-----END CERTIFICATE REQUEST-----
";

/// A structurally valid, self-signature-verifying CSR with an RSA-1024
/// key: inside ring's signature-verification range but below Wardstone's
/// 2048-bit floor, pinning the key-size half of the supported-algorithm
/// gate.
const RSA1024_CSR_PEM: &str = "\
-----BEGIN CERTIFICATE REQUEST-----
MIIBYTCBywIBADAiMSAwHgYDVQQDDBdsZWdhY3ktd2Vhay1yc2EuZXhhbXBsZTCB
nzANBgkqhkiG9w0BAQEFAAOBjQAwgYkCgYEAmpgiEcQYabxc3vphsar2HDQC0bK6
bD93t+pT6OrZvKM+lxkzwL5+ZBhJrGOPsTE9yrnmMvnuBpMhaoChsE3GhI6ihxSa
V+RHSk/Vw8vxqj7AL8hKtMgjpRJb5tjavwYWFTt83FFOr8uM1GGIIF10eE0DWM/m
j7Gv8LIiBfbCRmUCAwEAAaAAMA0GCSqGSIb3DQEBCwUAA4GBACZYK69ndOL/orxe
GHhNR/9GHyI9gtKUJcs13iSkFYYeOS0i9wLxvMvWtC01YHgAdFc3EiIf+Rxs1k/9
mx9YQuA9tqbUtEM4mQbK6HVMOMzoktU8rdoV6xjCBWGluqxXXF9cQmsN3yYtU0f/
qLFrqM4DUvqfouxAvRl7+LRtgr5P
-----END CERTIFICATE REQUEST-----
";

/// A structurally valid, self-signature-verifying CSR with an Ed448 key:
/// an unsupported algorithm whose signature ring cannot verify at all,
/// pinning that the algorithm gate runs before signature verification.
const ED448_CSR_PEM: &str = "\
-----BEGIN CERTIFICATE REQUEST-----
MIHuMHACAQAwJDEiMCAGA1UEAwwZdW5zdXBwb3J0ZWQtZWQ0NDguZXhhbXBsZTBD
MAUGAytlcQM6AEA1VyexP+DKI5Xuu9eTIT72A3pfHzvXRhqOZJ0og6cZGagbwjCZ
fnH7xfb0GoXIjHYI/NW2BmMMgKAAMAUGAytlcQNzAIj5C/OevAkwAGbQZgQYNOIn
+ciSmH0LIIvfCTzF4m0aS3hTVYrKMipxcbdwHh2zfdMWMZUVKJhTADd211wSqAcz
odftVsQ3N4/dNvbwES53+cIGL5Y0KDnfrzMm9OrELpb2HRvwxVbttW/j1nnqnyUJ
AA==
-----END CERTIFICATE REQUEST-----
";

#[test]
fn every_refused_signature_row_fails_at_every_signing_site() {
    let refused: Vec<_> = signatures()
        .iter()
        .filter(|row| matches!(row.status, Status::Refused { .. }))
        .collect();
    assert!(
        refused.len() >= 3,
        "the registry must carry its refused rows (sha1 x2, md5 at least)"
    );
    for row in refused {
        for purpose in [
            Purpose::SignCertificate,
            Purpose::SignCrl,
            Purpose::SignOcsp,
            Purpose::CsrSignature,
            Purpose::AcmeJws,
        ] {
            let verdict = evaluate(Algorithm::Signature(row.oid), purpose);
            // RSA SHA-1 on an incoming CSR is the one carve-out (accepted
            // with a warning, spec section 2); every other pairing refuses.
            if purpose == Purpose::CsrSignature && row.id == "rsa-sha1" {
                assert!(
                    !matches!(verdict, Verdict::Refused(_)),
                    "{} is the documented CSR carve-out",
                    row.id
                );
                continue;
            }
            assert!(
                matches!(verdict, Verdict::Refused(_)),
                "{} must be refused for {purpose:?}",
                row.id
            );
        }
        for purpose in [
            Purpose::SignCertificate,
            Purpose::SignCrl,
            Purpose::SignOcsp,
        ] {
            assert!(
                matches!(
                    check_signature_oid(row.oid, purpose),
                    Err(CaError::PolicyRefused { .. })
                ),
                "{} must be a typed refusal at the signing site for {purpose:?}",
                row.id
            );
        }
    }
}

#[test]
fn every_refused_key_is_rejected_on_the_csr_path() {
    let dir = std::env::temp_dir().join(format!("ws-ca-invariant9-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let mem = ws_secmem::global().expect("the protected pool initializes");
    let mut ks = KeyStore::open_unlocked(
        &dir,
        mem.alloc_copy(&[7u8; 32])
            .expect("the arena holds the test master"),
    )
    .expect("open the unlocked test key store");
    let root = create_root(
        &CaSpec {
            name: "root".to_owned(),
            subject: "Invariant 9 Root".to_owned(),
            key_type: KeyAlg::Ed25519,
            lifetime: CaLifetime::Root,
        },
        &mut ks,
    )
    .expect("create the test root");
    let spec = LeafSpec {
        sans: vec![SanEntry::Dns("ignored.example".to_owned())],
        key_usages: vec![KeyUsagePurpose::DigitalSignature],
        ekus: vec![ExtKeyUsagePurpose::ServerAuth],
        key_type: KeyAlg::EcdsaP256,
        lifetime: chrono::Duration::days(30),
        subject_cn: None,
        serial: 1,
    };
    // RSA-1024 (below the floor), P-521 and Ed448 (unregistered curves).
    for (name, csr) in [
        ("RSA-1024", RSA1024_CSR_PEM),
        ("P-521", P521_CSR_PEM),
        ("Ed448", ED448_CSR_PEM),
    ] {
        let err = ws_ca::issue::sign_leaf_with(&root.cert_pem, &root.private_key_der, csr, &spec)
            .unwrap_err();
        assert!(
            matches!(err, CaError::PolicyRefused { .. }),
            "{name} CSR must be a policy refusal, got {err:?}"
        );
    }
    let _ = fs::remove_dir_all(&dir);
}
