//! The certificate-authority domain model (`cas` rows) and its key type.

use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::algorithms::KeyAlg;

/// One row of `cas`: a certificate authority owned by a tenant.
#[derive(Debug, Clone, PartialEq)]
pub struct CaModel {
    /// Primary key (chosen by the caller, not a database default).
    pub id: Uuid,
    /// Owning tenant (`tenants.id`, insert-time FK).
    pub tenant_id: Uuid,
    /// CA name, unique per tenant (`UNIQUE (tenant_id, name)`).
    pub name: String,
    /// Certificate subject DN string.
    pub subject: String,
    /// True for trust anchors; intermediates are false and set `parent_id`.
    pub is_root: bool,
    /// Issuing parent CA for intermediates, `None` for roots.
    pub parent_id: Option<Uuid>,
    /// Key algorithm, stored as `text` in the `key_type` column.
    pub key_type: KeyAlg,
    /// Certificate validity start.
    pub not_before: DateTime<Utc>,
    /// Certificate validity end.
    pub not_after: DateTime<Utc>,
    /// PEM-encoded certificate.
    pub cert_pem: String,
    /// Path of the file holding the (envelope-encrypted) private key.
    pub key_file: String,
    /// Row creation time (database `now()` default).
    pub created_at: DateTime<Utc>,
}

/// # Unit tests
#[cfg(test)]
mod tests {
    use crate::algorithms::{KeyAlg, UnknownKeyAlg};

    /// A `key_type` column value written by anything but the registry
    /// must fail loudly as a typed error, never panic or become another
    /// algorithm — the old `ecdsa_p256` spelling included.
    #[test]
    fn an_unknown_key_type_text_is_a_typed_error_not_a_panic() {
        for bad in [
            "dilithium",
            "ecdsa_p256",
            "ecdsa",
            "ECDSA-P256",
            "p256",
            "EcdsaP256",
            "",
        ] {
            assert_eq!(KeyAlg::from_id(bad), None, "{bad:?}");
            assert_eq!(
                bad.parse::<KeyAlg>().unwrap_err(),
                UnknownKeyAlg(bad.to_string())
            );
        }
    }
}
