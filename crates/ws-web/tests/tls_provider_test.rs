//! PQC agility Task 10: the TLS crypto-provider seam. The provider is
//! chosen in ONE function ([`ws_web::tls_provider::crypto_provider`]); these
//! tests pin what it offers (the hybrid `X25519MLKEM768` first, the
//! classical groups behind it) and that hybrid-capable and classical-only
//! clients both complete a handshake against the real serving config.
//!
//! DB-free: no advisory-lock key is taken.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls::NamedGroup;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use ws_ca::leafkey::generate_leaf_key;
use ws_core::algorithms::KeyAlg;
use ws_web::tls_provider::crypto_provider;
use ws_web::tls_signer::{rustls_server_config, ArenaKey, SwapResolver};

const TEST_NAME: &str = "localhost";

/// A self-signed P-256 leaf: the certificate DER and the key in the arena.
fn mint_leaf() -> (
    rustls::pki_types::CertificateDer<'static>,
    ws_secmem::SecretBuf,
) {
    let (key_pair, der) =
        generate_leaf_key(KeyAlg::EcdsaP256).expect("the leaf key generation succeeds");
    let mut params = rcgen::CertificateParams::default();
    let mut dn = rcgen::DistinguishedName::new();
    dn.push(rcgen::DnType::CommonName, TEST_NAME);
    params.distinguished_name = dn;
    params.subject_alt_names = vec![rcgen::SanType::DnsName(
        TEST_NAME.try_into().expect("a valid DNS name"),
    )];
    let certificate = params
        .self_signed(&key_pair)
        .expect("the self-signed certificate mints");
    let key = ws_secmem::global()
        .expect("the protected pool initializes")
        .alloc_copy(&der)
        .expect("the arena holds the serving key");
    (certificate.der().clone(), key)
}

async fn spawn_tls_server(config: rustls::ServerConfig) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the loopback TLS listener");
    let addr = listener.local_addr().expect("the local address");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                let mut buffer = [0u8; 64];
                let read = tls.read(&mut buffer).await.unwrap_or(0);
                let _ = tls.write_all(&buffer[..read]).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    addr
}

/// Handshake against `addr` with `provider`, echo once, and return the
/// key-exchange group the client negotiated.
async fn negotiated_group(
    provider: rustls::crypto::CryptoProvider,
    cert: &rustls::pki_types::CertificateDer<'static>,
    addr: SocketAddr,
) -> NamedGroup {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone()).expect("the certificate parses");
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .expect("the client protocol versions build")
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let exchange = async {
        let stream = tokio::net::TcpStream::connect(addr)
            .await
            .expect("the TCP connect");
        let mut tls = connector
            .connect(
                rustls::pki_types::ServerName::try_from(TEST_NAME).expect("a server name"),
                stream,
            )
            .await
            .expect("the TLS handshake completes");
        tls.write_all(b"ping").await.expect("the ping sends");
        let mut buffer = [0u8; 8];
        let read = tls.read(&mut buffer).await.expect("the pong arrives");
        assert_eq!(&buffer[..read], b"ping");
        tls.get_ref()
            .1
            .negotiated_key_exchange_group()
            .expect("a completed handshake names its group")
            .name()
    };
    tokio::time::timeout(Duration::from_secs(15), exchange)
        .await
        .expect("the exchange finishes")
}

#[test]
fn first_key_exchange_group_is_the_hybrid() {
    assert_eq!(
        crypto_provider().kx_groups[0].name(),
        NamedGroup::X25519MLKEM768
    );
}

#[test]
fn classical_groups_are_still_offered() {
    let names: Vec<NamedGroup> = crypto_provider()
        .kx_groups
        .iter()
        .map(|group| group.name())
        .collect();
    assert!(names.contains(&NamedGroup::X25519), "{names:?}");
    assert!(names.contains(&NamedGroup::secp256r1), "{names:?}");
}

#[tokio::test]
async fn a_hybrid_client_and_a_classical_only_client_both_complete_a_handshake() {
    let (cert, key) = mint_leaf();
    let resolver = Arc::new(SwapResolver::new());
    resolver.swap(vec![cert.clone()], ArenaKey::new(key, KeyAlg::EcdsaP256));
    let addr =
        spawn_tls_server(rustls_server_config(resolver).expect("the server config builds")).await;

    // A hybrid-preferring client (a browser's shape): the seam's own
    // provider, whose first group is the hybrid. (The stock aws-lc-rs
    // provider without rustls's `prefer-post-quantum` feature sends X25519
    // first, which would never exercise the hybrid.)
    let hybrid = negotiated_group((*crypto_provider()).clone(), &cert, addr).await;
    assert_eq!(
        hybrid,
        NamedGroup::X25519MLKEM768,
        "a hybrid-capable client gets the hybrid group"
    );

    let mut classical_only = rustls::crypto::aws_lc_rs::default_provider();
    classical_only.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
    let classical = negotiated_group(classical_only, &cert, addr).await;
    assert_eq!(
        classical,
        NamedGroup::X25519,
        "a classical-only client still connects, on X25519"
    );
}
