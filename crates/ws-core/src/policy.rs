//! The policy engine: the single decision point for "may Wardstone use,
//! sign, issue or accept this algorithm for this purpose". It consults the
//! registry in [`crate::algorithms`] and nothing else.
//!
//! The floor refuses only broken things: SHA-1/MD5 in anything Wardstone
//! signs or publishes, RSA below 2048 bits, and unregistered algorithms.
//! Deprecated-but-sound algorithms are allowed and reported with their
//! status. One documented carve-out: a SHA-1 signature on an incoming CSR
//! is accepted with a warning (the owner's decision — the CSR signature is
//! only a proof of possession; the issued certificate is signed with a
//! strong algorithm).

use crate::algorithms::{signature_by_oid, KeyAlg, Status};

/// Floor for RSA moduli, in bits.
const RSA_FLOOR_BITS: usize = 2048;

/// What the algorithm is being used for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// A key pinned by a leaf profile.
    ProfileKey,
    /// A key for a CA (root or sub-CA).
    CaKey,
    /// The public key in an incoming CSR.
    CsrKey,
    /// The self-signature on an incoming CSR.
    CsrSignature,
    /// Wardstone signing a certificate.
    SignCertificate,
    /// Wardstone signing a CRL.
    SignCrl,
    /// Wardstone signing an OCSP response.
    SignOcsp,
    /// The key in an ACME account JWS.
    AcmeJws,
}

/// The thing being judged: a registry key id, or a signature OID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm<'a> {
    Key(&'a str),
    Signature(&'a str),
}

/// Why something was refused: a stable machine code plus operator text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub code: &'static str,
    pub reason: String,
}

/// The engine's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Allowed,
    AllowedWithStatus(Status),
    Refused(Refusal),
}

fn refuse(code: &'static str, reason: impl Into<String>) -> Verdict {
    Verdict::Refused(Refusal {
        code,
        reason: reason.into(),
    })
}

fn from_status(status: Status) -> Verdict {
    match status {
        Status::Recommended | Status::Acceptable => Verdict::Allowed,
        Status::Deprecated { .. } => Verdict::AllowedWithStatus(status),
        Status::Refused { reason } => refuse("broken_signature_algorithm", reason),
    }
}

/// Decides whether `algorithm` may be used for `purpose`.
pub fn evaluate(algorithm: Algorithm<'_>, purpose: Purpose) -> Verdict {
    match algorithm {
        Algorithm::Key(id) => evaluate_key(id, purpose),
        Algorithm::Signature(oid) => evaluate_signature(oid, purpose),
    }
}

fn evaluate_key(id: &str, purpose: Purpose) -> Verdict {
    let Some(key) = KeyAlg::from_id(id) else {
        return refuse(
            "unregistered_algorithm",
            format!("key algorithm {id:?} is not in the algorithm registry"),
        );
    };
    let entry = key.entry();
    match purpose {
        Purpose::CsrSignature => {
            return refuse(
                "unregistered_algorithm",
                format!("{id:?} is a key algorithm, not a signature algorithm"),
            )
        }
        Purpose::ProfileKey if !entry.leaf => {
            return refuse(
                "not_a_leaf_key",
                format!("{id} cannot be used for leaf certificates"),
            )
        }
        Purpose::CaKey | Purpose::SignCertificate | Purpose::SignCrl | Purpose::SignOcsp
            if !entry.ca =>
        {
            return refuse("not_a_ca_key", format!("{id} cannot be used for a CA"))
        }
        _ => {}
    }
    from_status(entry.status)
}

fn evaluate_signature(oid: &str, purpose: Purpose) -> Verdict {
    let Some(row) = signature_by_oid(oid) else {
        return refuse(
            "unregistered_algorithm",
            format!("signature algorithm {oid} is not in the algorithm registry"),
        );
    };
    match purpose {
        Purpose::SignCertificate | Purpose::SignCrl | Purpose::SignOcsp => from_status(row.status),
        Purpose::CsrSignature => {
            if row.id == "rsa-sha1" {
                // The documented carve-out: accepted, flagged by the caller.
                Verdict::AllowedWithStatus(Status::Deprecated { after: None })
            } else {
                from_status(row.status)
            }
        }
        Purpose::ProfileKey | Purpose::CaKey | Purpose::CsrKey | Purpose::AcmeJws => refuse(
            "unregistered_algorithm",
            format!("{oid} is a signature algorithm, not a key algorithm"),
        ),
    }
}

/// The RSA floor for a parsed modulus size, for call sites that only know
/// the bit length.
pub fn rsa_bits_verdict(bits: usize) -> Verdict {
    if bits < RSA_FLOOR_BITS {
        refuse(
            "rsa_below_floor",
            format!("RSA keys below {RSA_FLOOR_BITS} bits are refused (got {bits})"),
        )
    } else {
        Verdict::Allowed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::algorithms::{KeyAlg, Status};

    const RSA_SHA1: &str = "1.2.840.113549.1.1.5";
    const RSA_MD5: &str = "1.2.840.113549.1.1.4";
    const ECDSA_SHA1: &str = "1.2.840.10045.4.1";

    fn code(v: &Verdict) -> Option<&'static str> {
        match v {
            Verdict::Refused(r) => Some(r.code),
            _ => None,
        }
    }

    #[test]
    fn unregistered_key_is_refused() {
        let v = evaluate(Algorithm::Key("dilithium"), Purpose::ProfileKey);
        assert_eq!(code(&v), Some("unregistered_algorithm"));
    }

    #[test]
    fn unknown_signature_oid_is_refused() {
        let v = evaluate(Algorithm::Signature("1.2.3.4"), Purpose::SignCertificate);
        assert_eq!(code(&v), Some("unregistered_algorithm"));
    }

    #[test]
    fn sha1_is_refused_when_wardstone_signs() {
        for oid in [RSA_SHA1, ECDSA_SHA1] {
            for p in [
                Purpose::SignCertificate,
                Purpose::SignCrl,
                Purpose::SignOcsp,
            ] {
                let v = evaluate(Algorithm::Signature(oid), p);
                assert_eq!(code(&v), Some("broken_signature_algorithm"), "{oid} {p:?}");
            }
        }
    }

    #[test]
    fn sha1_csr_signature_is_allowed_with_status() {
        let v = evaluate(Algorithm::Signature(RSA_SHA1), Purpose::CsrSignature);
        assert_eq!(
            v,
            Verdict::AllowedWithStatus(Status::Deprecated { after: None })
        );
    }

    #[test]
    fn md5_and_ecdsa_sha1_csr_signatures_are_refused() {
        for oid in [RSA_MD5, ECDSA_SHA1] {
            let v = evaluate(Algorithm::Signature(oid), Purpose::CsrSignature);
            assert_eq!(code(&v), Some("broken_signature_algorithm"), "{oid}");
        }
    }

    #[test]
    fn strong_csr_signatures_are_plainly_allowed() {
        for oid in [
            "1.2.840.113549.1.1.12", // rsa-sha384
            "1.2.840.113549.1.1.13", // rsa-sha512
            "1.2.840.113549.1.1.10", // rsa-pss
            "1.2.840.10045.4.3.3",   // ecdsa-sha384
        ] {
            let v = evaluate(Algorithm::Signature(oid), Purpose::CsrSignature);
            assert_eq!(v, Verdict::Allowed, "{oid}");
        }
    }

    #[test]
    fn deprecated_keys_are_allowed_with_status() {
        for k in KeyAlg::ALL {
            for p in [
                Purpose::ProfileKey,
                Purpose::CaKey,
                Purpose::CsrKey,
                Purpose::AcmeJws,
            ] {
                let v = evaluate(Algorithm::Key(k.as_str()), p);
                assert_eq!(
                    v,
                    Verdict::AllowedWithStatus(Status::Deprecated { after: Some(2030) }),
                    "{} {p:?}",
                    k.as_str()
                );
            }
        }
    }

    #[test]
    fn rsa_floor() {
        assert_eq!(code(&rsa_bits_verdict(1024)), Some("rsa_below_floor"));
        assert_eq!(code(&rsa_bits_verdict(2040)), Some("rsa_below_floor"));
        assert_eq!(code(&rsa_bits_verdict(2048)), None);
        assert_eq!(code(&rsa_bits_verdict(4096)), None);
    }

    #[test]
    fn a_signature_oid_is_not_a_key_and_a_key_id_is_not_a_signature() {
        let v = evaluate(Algorithm::Signature("1.3.101.112"), Purpose::ProfileKey);
        assert_eq!(code(&v), Some("unregistered_algorithm"));
        let v = evaluate(Algorithm::Key("ed25519"), Purpose::CsrSignature);
        assert_eq!(code(&v), Some("unregistered_algorithm"));
    }
}
