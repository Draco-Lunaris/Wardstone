//! The algorithm registry: the one place that says which key and signature
//! algorithms Wardstone knows, what each can be used for, and how it is
//! classified. Policy decisions live in [`crate::policy`]; this module only
//! holds the facts.
//!
//! Classification source: NIST IR 8547 (final, October 2026), Table 3 —
//! ECDSA, EdDSA and RSA digital signatures are "deprecated after 2030,
//! disallowed after 2035" (read from the primary text, 2026-12-29). The
//! years are data in this table and nowhere else.
//!
//! Ids are the existing leaf spellings and double as the serde names and
//! the text stored in `cas.key_type` / `profile_revisions.key_type`.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// A key algorithm Wardstone can generate, pin in a profile and issue for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum KeyAlg {
    #[serde(rename = "rsa2048")]
    Rsa2048,
    #[serde(rename = "rsa3072")]
    Rsa3072,
    #[serde(rename = "rsa4096")]
    Rsa4096,
    #[serde(rename = "ecdsa-p256")]
    EcdsaP256,
    #[serde(rename = "ecdsa-p384")]
    EcdsaP384,
    #[serde(rename = "ed25519")]
    Ed25519,
}

/// Elliptic curves in the registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Curve {
    P256,
    P384,
}

/// The shape of a key, as the CSR parser sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    Rsa { bits: u16 },
    Ecdsa { curve: Curve },
    Ed25519,
}

/// Where an algorithm stands. `Refused` is the floor: never signed,
/// issued or accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Status {
    Recommended,
    Acceptable,
    /// Still allowed; `after` is the year after which NIST deprecates it
    /// (`None` when no year applies, e.g. a legacy CSR signature).
    Deprecated {
        after: Option<u16>,
    },
    Refused {
        reason: &'static str,
    },
}

/// The signature algorithm a key of this kind signs certificates, CRLs and
/// OCSP responses with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigAlg {
    Ed25519,
    RsaSha256,
    EcdsaSha256,
    EcdsaSha384,
}

impl SigAlg {
    /// Dotted OID of the signature algorithm.
    pub fn oid(&self) -> &'static str {
        match self {
            SigAlg::Ed25519 => "1.3.101.112",
            SigAlg::RsaSha256 => "1.2.840.113549.1.1.11",
            SigAlg::EcdsaSha256 => "1.2.840.10045.4.3.2",
            SigAlg::EcdsaSha384 => "1.2.840.10045.4.3.3",
        }
    }

    /// Whether the DER `AlgorithmIdentifier` carries explicit NULL
    /// parameters (RSA only; ECDSA and Ed25519 omit them).
    pub fn null_params(&self) -> bool {
        matches!(self, SigAlg::RsaSha256)
    }
}

/// One registry row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlgorithmEntry {
    pub id: &'static str,
    pub kind: KeyKind,
    pub classical_bits: u16,
    pub pq: bool,
    pub leaf: bool,
    pub ca: bool,
    pub status: Status,
    pub sig: SigAlg,
    /// The name `ws_ca::issue::alg_name` reports for a parsed SPKI.
    pub spki_name: &'static str,
}

/// NIST IR 8547 Table 3: quantum-vulnerable signatures (RSA, ECDSA, EdDSA)
/// are deprecated after 2030 and disallowed after 2035.
const CLASSICAL: Status = Status::Deprecated { after: Some(2030) };

static ENTRIES: [AlgorithmEntry; 6] = [
    AlgorithmEntry {
        id: "rsa2048",
        kind: KeyKind::Rsa { bits: 2048 },
        classical_bits: 112,
        pq: false,
        leaf: true,
        ca: true,
        status: CLASSICAL,
        sig: SigAlg::RsaSha256,
        spki_name: "RSA",
    },
    AlgorithmEntry {
        id: "rsa3072",
        kind: KeyKind::Rsa { bits: 3072 },
        classical_bits: 128,
        pq: false,
        leaf: true,
        ca: true,
        status: CLASSICAL,
        sig: SigAlg::RsaSha256,
        spki_name: "RSA",
    },
    AlgorithmEntry {
        id: "rsa4096",
        kind: KeyKind::Rsa { bits: 4096 },
        classical_bits: 152,
        pq: false,
        leaf: true,
        ca: true,
        status: CLASSICAL,
        sig: SigAlg::RsaSha256,
        spki_name: "RSA",
    },
    AlgorithmEntry {
        id: "ecdsa-p256",
        kind: KeyKind::Ecdsa { curve: Curve::P256 },
        classical_bits: 128,
        pq: false,
        leaf: true,
        ca: true,
        status: CLASSICAL,
        sig: SigAlg::EcdsaSha256,
        spki_name: "ECDSA P-256",
    },
    AlgorithmEntry {
        id: "ecdsa-p384",
        kind: KeyKind::Ecdsa { curve: Curve::P384 },
        classical_bits: 192,
        pq: false,
        leaf: true,
        ca: true,
        status: CLASSICAL,
        sig: SigAlg::EcdsaSha384,
        spki_name: "ECDSA P-384",
    },
    AlgorithmEntry {
        id: "ed25519",
        kind: KeyKind::Ed25519,
        classical_bits: 128,
        pq: false,
        leaf: true,
        ca: true,
        status: CLASSICAL,
        sig: SigAlg::Ed25519,
        spki_name: "Ed25519",
    },
];

impl KeyAlg {
    /// Every registered key algorithm, in registry order.
    pub const ALL: &'static [KeyAlg] = &[
        KeyAlg::Rsa2048,
        KeyAlg::Rsa3072,
        KeyAlg::Rsa4096,
        KeyAlg::EcdsaP256,
        KeyAlg::EcdsaP384,
        KeyAlg::Ed25519,
    ];

    /// The registry id: equals the serde name and the stored text.
    pub fn as_str(&self) -> &'static str {
        self.entry().id
    }

    /// Parses a registry id; exact match only.
    pub fn from_id(id: &str) -> Option<KeyAlg> {
        KeyAlg::ALL.iter().copied().find(|k| k.as_str() == id)
    }

    /// The registry row for this algorithm.
    pub fn entry(&self) -> &'static AlgorithmEntry {
        match self {
            KeyAlg::Rsa2048 => &ENTRIES[0],
            KeyAlg::Rsa3072 => &ENTRIES[1],
            KeyAlg::Rsa4096 => &ENTRIES[2],
            KeyAlg::EcdsaP256 => &ENTRIES[3],
            KeyAlg::EcdsaP384 => &ENTRIES[4],
            KeyAlg::Ed25519 => &ENTRIES[5],
        }
    }
}

/// Error from parsing an id that is not in the registry; carries the
/// offending text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownKeyAlg(pub String);

impl fmt::Display for UnknownKeyAlg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unknown key algorithm: {:?}", self.0)
    }
}

impl std::error::Error for UnknownKeyAlg {}

impl fmt::Display for KeyAlg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for KeyAlg {
    type Err = UnknownKeyAlg;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        KeyAlg::from_id(s).ok_or_else(|| UnknownKeyAlg(s.to_string()))
    }
}

/// A signature algorithm row, looked up by OID. Covers algorithms that may
/// appear on a CSR as well as the ones Wardstone signs with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignatureEntry {
    pub id: &'static str,
    pub oid: &'static str,
    pub status: Status,
}

const SHA1_REASON: &str = "SHA-1 is broken for signatures";
const MD5_REASON: &str = "MD5 is broken for signatures";

static SIGNATURES: [SignatureEntry; 10] = [
    SignatureEntry {
        id: "rsa-sha1",
        oid: "1.2.840.113549.1.1.5",
        status: Status::Refused {
            reason: SHA1_REASON,
        },
    },
    SignatureEntry {
        id: "rsa-md5",
        oid: "1.2.840.113549.1.1.4",
        status: Status::Refused { reason: MD5_REASON },
    },
    SignatureEntry {
        id: "rsa-sha256",
        oid: "1.2.840.113549.1.1.11",
        status: Status::Acceptable,
    },
    SignatureEntry {
        id: "rsa-sha384",
        oid: "1.2.840.113549.1.1.12",
        status: Status::Acceptable,
    },
    SignatureEntry {
        id: "rsa-sha512",
        oid: "1.2.840.113549.1.1.13",
        status: Status::Acceptable,
    },
    SignatureEntry {
        id: "rsa-pss",
        oid: "1.2.840.113549.1.1.10",
        status: Status::Acceptable,
    },
    SignatureEntry {
        id: "ecdsa-sha1",
        oid: "1.2.840.10045.4.1",
        status: Status::Refused {
            reason: SHA1_REASON,
        },
    },
    SignatureEntry {
        id: "ecdsa-sha256",
        oid: "1.2.840.10045.4.3.2",
        status: Status::Acceptable,
    },
    SignatureEntry {
        id: "ecdsa-sha384",
        oid: "1.2.840.10045.4.3.3",
        status: Status::Acceptable,
    },
    SignatureEntry {
        id: "ed25519",
        oid: "1.3.101.112",
        status: Status::Acceptable,
    },
];

/// Every signature row in the registry (CSR-visible and signing alike), so a
/// guard can walk the table instead of naming rows.
pub fn signatures() -> &'static [SignatureEntry] {
    &SIGNATURES
}

/// Looks a signature algorithm up by dotted OID.
pub fn signature_by_oid(oid: &str) -> Option<&'static SignatureEntry> {
    SIGNATURES.iter().find(|s| s.oid == oid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_round_trip_and_match_serde_names() {
        for k in KeyAlg::ALL {
            assert_eq!(KeyAlg::from_id(k.as_str()), Some(*k));
            assert_eq!(
                serde_json::to_value(k).unwrap(),
                serde_json::json!(k.as_str())
            );
            let back: KeyAlg = serde_json::from_value(serde_json::json!(k.as_str())).unwrap();
            assert_eq!(back, *k);
        }
        assert_eq!(KeyAlg::ALL.len(), 6);
    }

    #[test]
    fn from_id_rejects_near_misses() {
        for bad in [
            "ecdsa_p256",
            "RSA2048",
            "rsa-4096",
            "",
            "ed25519 ",
            "dilithium",
        ] {
            assert_eq!(KeyAlg::from_id(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn every_row_is_complete() {
        for k in KeyAlg::ALL {
            let e = k.entry();
            assert_eq!(e.id, k.as_str());
            assert!(!e.spki_name.is_empty());
            assert!(e.leaf && e.ca, "{} must be usable for leaf and CA", e.id);
            assert!(!e.pq);
            assert_eq!(e.status, Status::Deprecated { after: Some(2030) });
        }
    }

    #[test]
    fn rsa_rows_report_their_bits() {
        assert_eq!(KeyAlg::Rsa4096.entry().kind, KeyKind::Rsa { bits: 4096 });
        assert_eq!(KeyAlg::Rsa2048.entry().kind, KeyKind::Rsa { bits: 2048 });
        assert_eq!(KeyAlg::Rsa3072.entry().kind, KeyKind::Rsa { bits: 3072 });
        assert_eq!(
            KeyAlg::EcdsaP384.entry().kind,
            KeyKind::Ecdsa { curve: Curve::P384 }
        );
        assert_eq!(KeyAlg::Ed25519.entry().kind, KeyKind::Ed25519);
        assert_eq!(KeyAlg::EcdsaP384.entry().spki_name, "ECDSA P-384");
        assert_eq!(KeyAlg::Rsa4096.entry().spki_name, "RSA");
    }

    #[test]
    fn signature_floor_rows_are_refused() {
        for oid in [
            "1.2.840.113549.1.1.5",
            "1.2.840.113549.1.1.4",
            "1.2.840.10045.4.1",
        ] {
            let row = signature_by_oid(oid).unwrap();
            assert!(matches!(row.status, Status::Refused { .. }), "{oid}");
        }
        assert_eq!(
            signature_by_oid("1.2.840.113549.1.1.11").unwrap().status,
            Status::Acceptable
        );
        assert!(signature_by_oid("1.2.3.4").is_none());
    }

    #[test]
    fn display_and_from_str_use_the_registry_id() {
        for k in KeyAlg::ALL {
            assert_eq!(k.to_string(), k.as_str());
            assert_eq!(k.as_str().parse::<KeyAlg>().unwrap(), *k);
        }
        let err = "dilithium".parse::<KeyAlg>().unwrap_err();
        assert_eq!(err, UnknownKeyAlg("dilithium".to_string()));
        assert!(err.to_string().contains("dilithium"));
    }

    #[test]
    fn sig_alg_identifiers() {
        assert_eq!(SigAlg::Ed25519.oid(), "1.3.101.112");
        assert_eq!(SigAlg::RsaSha256.oid(), "1.2.840.113549.1.1.11");
        assert_eq!(SigAlg::EcdsaSha256.oid(), "1.2.840.10045.4.3.2");
        assert_eq!(SigAlg::EcdsaSha384.oid(), "1.2.840.10045.4.3.3");
        assert!(SigAlg::RsaSha256.null_params());
        assert!(!SigAlg::Ed25519.null_params());
        assert!(!SigAlg::EcdsaSha384.null_params());
        assert_eq!(KeyAlg::EcdsaP384.entry().sig, SigAlg::EcdsaSha384);
        assert_eq!(KeyAlg::Rsa4096.entry().sig, SigAlg::RsaSha256);
    }
}
