//! The ONE place the TLS crypto provider is chosen.
//!
//! Two rustls providers are linked into this binary (`ring` for sqlx,
//! webpki and the custom signers; `aws-lc-rs` for rcgen and the serving
//! stack), so `ServerConfig::builder()` cannot pick one and panics: every
//! rustls config is built with an explicit provider, and the serving
//! config takes it from [`crypto_provider`]. Replacing the provider (for
//! example with a pure-Rust one that carries the same hybrid group) is a
//! change to this function alone.

use std::sync::Arc;

use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::CryptoProvider;

/// The serving provider: `aws-lc-rs` with the hybrid `X25519MLKEM768`
/// key exchange FIRST (preferred whenever the client offers it), then the
/// classical groups, so a client without PQ support still connects.
///
/// The group order is spelled out here rather than inherited from rustls's
/// `prefer-post-quantum` feature, so the preference cannot change with a
/// feature-unification accident elsewhere in the graph.
pub fn crypto_provider() -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        kx_group::X25519MLKEM768,
        kx_group::X25519,
        kx_group::SECP256R1,
        kx_group::SECP384R1,
    ];
    Arc::new(provider)
}
