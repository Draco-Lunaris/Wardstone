//! The profile-name rule. A profile's name is a URL path segment (ACME lane
//! directories), so it is a lowercase DNS-label-like token and may never
//! collide with a static ACME path segment.

use std::fmt;

/// Names that are static segments of the ACME route tree; a profile with one
/// of these names would shadow (or be shadowed by) a real route.
const RESERVED: [&str; 11] = [
    "acct",
    "orders",
    "authz",
    "chall",
    "directory",
    "lanes",
    "new-nonce",
    "new-account",
    "new-order",
    "revoke-cert",
    "key-change",
];

/// Why a profile name was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileNameError {
    /// Not `^[a-z0-9][a-z0-9-]{0,62}$`.
    Invalid,
    /// A reserved ACME path word.
    Reserved(&'static str),
}

impl fmt::Display for ProfileNameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProfileNameError::Invalid => f.write_str(
                "a profile name is 1-63 characters of lowercase letters, digits and \
                 hyphens, starting with a letter or digit",
            ),
            ProfileNameError::Reserved(word) => {
                write!(f, "{word:?} is reserved and cannot be a profile name")
            }
        }
    }
}

impl std::error::Error for ProfileNameError {}

/// Enforces `^[a-z0-9][a-z0-9-]{0,62}$` and refuses the reserved words.
pub fn validate_profile_name(name: &str) -> Result<(), ProfileNameError> {
    let bytes = name.as_bytes();
    let valid = !bytes.is_empty()
        && bytes.len() <= 63
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-');
    if !valid {
        return Err(ProfileNameError::Invalid);
    }
    if let Some(word) = RESERVED.iter().find(|word| **word == name) {
        return Err(ProfileNameError::Reserved(word));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_and_unsafe_profile_names_are_refused() {
        let long = "a".repeat(64);
        for bad in [
            "Acct",
            "a b",
            "x/y",
            "orders",
            "lanes",
            "acct",
            "directory",
            "new-order",
            "",
            &long,
            "-lead",
            "dot.ted",
            "ünï",
        ] {
            assert!(
                validate_profile_name(bad).is_err(),
                "{bad:?} must be refused"
            );
        }
        for good in ["web-server", "web-server-ecdsa", "legacy", "a", "0day"] {
            assert!(validate_profile_name(good).is_ok(), "{good:?} must pass");
        }
        assert!(validate_profile_name(&"a".repeat(63)).is_ok());
    }
}
