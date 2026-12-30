//! Signature-algorithm dispatch shared by the CRL and OCSP builders.
//!
//! One place maps the signing key's rcgen algorithm to the registry's
//! [`SigAlg`] and renders the DER `AlgorithmIdentifier` (RFC 5280 section
//! 4.1.1.2): Ed25519 with absent parameters (RFC 8410), RSA with
//! sha256WithRSAEncryption and NULL parameters (RFC 4055), ECDSA with
//! ecdsa-with-SHA256/384 and absent parameters (RFC 5758). The policy
//! engine is consulted first, so a refused algorithm can never sign.

use der::asn1::{Null, ObjectIdentifier};
use der::Encode;
use rcgen::{
    SignatureAlgorithm, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384, PKCS_ED25519,
    PKCS_RSA_SHA256,
};
use ws_core::algorithms::SigAlg;
use ws_core::policy::{evaluate, Algorithm, Purpose, Verdict};

use crate::error::CaError;

/// The registry signature algorithm for an rcgen signing algorithm. Any
/// algorithm outside the four supported constants is a typed error naming
/// the algorithm only.
pub fn sig_alg_for(algorithm: &SignatureAlgorithm) -> Result<SigAlg, CaError> {
    if algorithm == &PKCS_ED25519 {
        Ok(SigAlg::Ed25519)
    } else if algorithm == &PKCS_RSA_SHA256 {
        Ok(SigAlg::RsaSha256)
    } else if algorithm == &PKCS_ECDSA_P256_SHA256 {
        Ok(SigAlg::EcdsaSha256)
    } else if algorithm == &PKCS_ECDSA_P384_SHA384 {
        Ok(SigAlg::EcdsaSha384)
    } else {
        Err(CaError::UnsupportedKeyType(format!(
            "signing is not supported for this CA key algorithm ({algorithm:?})"
        )))
    }
}

/// Judges signature `oid` for `purpose` against the policy engine: a
/// refusal is the typed [`CaError::PolicyRefused`], so a broken algorithm can
/// never reach a signing path.
pub fn check_signature_oid(oid: &str, purpose: Purpose) -> Result<(), CaError> {
    match evaluate(Algorithm::Signature(oid), purpose) {
        Verdict::Refused(refusal) => Err(CaError::PolicyRefused {
            code: refusal.code,
            reason: refusal.reason,
        }),
        Verdict::Allowed | Verdict::AllowedWithStatus(_) => Ok(()),
    }
}

/// The DER `AlgorithmIdentifier` for `algorithm`, after the policy engine
/// has judged it for `purpose` (a refusal is [`CaError::PolicyRefused`]).
pub fn algorithm_identifier(
    algorithm: &SignatureAlgorithm,
    purpose: Purpose,
) -> Result<Vec<u8>, CaError> {
    let sig = sig_alg_for(algorithm)?;
    check_signature_oid(sig.oid(), purpose)?;

    let der_err = |err: der::Error| CaError::X509(format!("DER encoding failed: {err}"));
    let oid = ObjectIdentifier::new(sig.oid())
        .map_err(|_| CaError::X509("registry signature OID is malformed".to_owned()))?;
    let mut content = oid.to_der().map_err(der_err)?;
    if sig.null_params() {
        content.extend_from_slice(&Null.to_der().map_err(der_err)?);
    }
    // The content is an OID plus at most a NULL: always under 128 bytes,
    // so the SEQUENCE length is the short form.
    let len = u8::try_from(content.len())
        .ok()
        .filter(|l| *l < 0x80)
        .ok_or_else(|| CaError::X509("AlgorithmIdentifier is unexpectedly long".to_owned()))?;
    let mut out = Vec::with_capacity(content.len() + 2);
    out.push(0x30);
    out.push(len);
    out.extend_from_slice(&content);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_rcgen_algorithm_is_a_typed_error() {
        let err = sig_alg_for(&rcgen::PKCS_RSA_SHA384).unwrap_err();
        assert!(matches!(err, CaError::UnsupportedKeyType(_)));
        let err = algorithm_identifier(&rcgen::PKCS_RSA_SHA512, Purpose::SignCrl).unwrap_err();
        assert!(matches!(err, CaError::UnsupportedKeyType(_)));
    }

    #[test]
    fn identifiers_match_the_rfc_encodings() {
        // ecdsa-with-SHA384, parameters absent.
        let p384 = algorithm_identifier(&PKCS_ECDSA_P384_SHA384, Purpose::SignCrl).unwrap();
        assert_eq!(
            p384,
            [0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03]
        );
        // sha256WithRSAEncryption with NULL parameters.
        let rsa = algorithm_identifier(&PKCS_RSA_SHA256, Purpose::SignOcsp).unwrap();
        assert_eq!(
            rsa,
            [
                0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05,
                0x00
            ]
        );
    }
}
