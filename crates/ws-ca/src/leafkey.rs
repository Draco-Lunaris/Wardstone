//! Pinnable leaf-key algorithms and their generation.
//!
//! A leaf profile pins its key algorithm ([`KeyAlg`], from the registry in
//! `ws_core::algorithms`); `ws_ca::issue`
//! checks a CSR's actual key algorithm against that pin, and Plan 2's
//! setup page generates the setup certificate's leaf key from the same
//! pin via [`generate_leaf_key`]. RSA keys are generated with the
//! pure-Rust `rsa` crate through [`crate::ca::generate_rsa`] — rcgen's
//! ring backend can parse and sign RSA but cannot generate it — while
//! Ed25519 and the ECDSA curves are generated inside rcgen.
//!
//! The registry ids are the values stored in the `certificates.key_type`
//! TEXT column (`rsa2048`, `rsa3072`, `rsa4096`, `ecdsa-p256`,
//! `ecdsa-p384`, `ed25519`); the serde names equal them.

use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384, PKCS_ED25519};
use ws_core::algorithms::{KeyAlg, KeyKind};

use crate::ca::generate_rsa;
use crate::error::CaError;

/// The CSR algorithm name — as `ws_ca::issue`'s SPKI parser spells it —
/// that this pin accepts, and the pinned RSA modulus size in bits
/// (`None` for the non-RSA pins). Derived from the registry row.
///
/// The pin is an EXACT match, the RSA family included: a profile
/// pinning `Rsa2048` rejects an RSA-3072 and an RSA-4096 CSR alike, and
/// each RSA size is its own pin. A CSR whose modulus size differs from
/// the pin is refused: an issued certificate whose key contradicts the
/// recorded profile is a policy violation invisible to the caller and
/// the auditor, the same class the not_after clamp refusal exists to
/// eliminate.
pub(crate) fn csr_constraint(alg: KeyAlg) -> (&'static str, Option<usize>) {
    let entry = alg.entry();
    let bits = match entry.kind {
        KeyKind::Rsa { bits } => Some(usize::from(bits)),
        _ => None,
    };
    (entry.spki_name, bits)
}

/// Generate a fresh leaf key of `key_type`: the rcgen key pair and its
/// PKCS#8 DER serialization (the exact bytes the caller is expected to
/// hand to the keystore's envelope store — or to sign a CSR with before
/// storing them).
///
/// RSA goes through [`crate::ca::generate_rsa`] (the `rsa` crate); the
/// other three algorithms are generated inside rcgen. The DER is the
/// plaintext PKCS#8 document: the brief pins the `Vec<u8>` return type
/// here because the caller encrypts these bytes immediately (keystore
/// envelope); a caller that keeps the pair in memory longer than one
/// statement should prefer the [`KeyPair`] half, which rcgen zeroizes.
pub fn generate_leaf_key(key_type: KeyAlg) -> Result<(KeyPair, Vec<u8>), CaError> {
    match key_type {
        KeyAlg::Rsa2048 => {
            let (key_pair, der) = generate_rsa(2048)?;
            Ok((key_pair, der.to_vec()))
        }
        KeyAlg::Rsa3072 => {
            let (key_pair, der) = generate_rsa(3072)?;
            Ok((key_pair, der.to_vec()))
        }
        KeyAlg::Rsa4096 => {
            let (key_pair, der) = generate_rsa(4096)?;
            Ok((key_pair, der.to_vec()))
        }
        KeyAlg::EcdsaP256 => generated_for(&PKCS_ECDSA_P256_SHA256),
        KeyAlg::EcdsaP384 => generated_for(&PKCS_ECDSA_P384_SHA384),
        KeyAlg::Ed25519 => generated_for(&PKCS_ED25519),
    }
}

/// Generate inside rcgen for one algorithm and return the pair with its
/// serialized PKCS#8 DER (rcgen's own plain copy; the pair's internal
/// serialization is dropped and zeroized via the `zeroize` feature).
fn generated_for(alg: &'static rcgen::SignatureAlgorithm) -> Result<(KeyPair, Vec<u8>), CaError> {
    let key_pair = KeyPair::generate_for(alg)?;
    let der = key_pair.serialize_der();
    Ok((key_pair, der))
}

#[cfg(test)]
mod tests {
    use super::{csr_constraint, generate_leaf_key};
    use ws_core::algorithms::KeyAlg;

    /// The CSR constraint is derived from the registry: the SPKI name
    /// and, for RSA only, the exact modulus size.
    #[test]
    fn csr_constraint_comes_from_the_registry() {
        assert_eq!(csr_constraint(KeyAlg::Rsa2048), ("RSA", Some(2048)));
        assert_eq!(csr_constraint(KeyAlg::Rsa3072), ("RSA", Some(3072)));
        assert_eq!(csr_constraint(KeyAlg::Rsa4096), ("RSA", Some(4096)));
        assert_eq!(csr_constraint(KeyAlg::EcdsaP256), ("ECDSA P-256", None));
        assert_eq!(csr_constraint(KeyAlg::EcdsaP384), ("ECDSA P-384", None));
        assert_eq!(csr_constraint(KeyAlg::Ed25519), ("Ed25519", None));
    }

    /// Every pinnable type generates a key, and the returned PKCS#8 DER
    /// re-imports into rcgen (the shape Plan 2's setup path depends on:
    /// store the DER, load it back as a usable key).
    #[test]
    fn every_type_generates_a_reimportable_key() {
        // The RSA sizes share the `generate_rsa` helper's whole code path
        // (only the bit count differs); 3072- and 4096-bit generation is
        // slow, so the fast 2048 one covers the path.
        for key_type in [
            KeyAlg::Ed25519,
            KeyAlg::EcdsaP256,
            KeyAlg::EcdsaP384,
            KeyAlg::Rsa2048,
        ] {
            let (key_pair, der) = generate_leaf_key(key_type).unwrap();
            // The DER is the SAME key the pair signs with: re-import it
            // and compare the public halves.
            let reimported = rcgen::KeyPair::try_from(der.as_slice())
                .unwrap_or_else(|e| panic!("{key_type:?}: DER must re-import, got {e}"));
            assert_eq!(
                key_pair.serialize_der(),
                reimported.serialize_der(),
                "{key_type:?}: the returned DER must serialize back to the pair"
            );
        }
    }
}
