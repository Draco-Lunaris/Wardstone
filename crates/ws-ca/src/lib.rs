//! ws-ca: certificate-authority engine — encrypted key store, CA creation,
//! issuance, and revocation primitives.

pub mod ca;
pub mod crl;
pub mod error;
pub mod issue;
pub mod keystore;
pub mod leafkey;
pub mod ocsp;
pub mod serial;
pub mod sigalg;

/// Re-export of [`ws_core::algorithms::KeyAlg`] so downstream crates can
/// consume the key-algorithm enum through `ws-ca` alone (the dependency
/// edge is ws-ca → ws-core, never the reverse). The same type is also
/// available at [`ws_ca::ca::KeyAlg`].
pub use ca::KeyAlg;
