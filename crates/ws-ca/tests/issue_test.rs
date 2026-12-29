//! Integration tests for `ws_ca::issue` — leaf issuance from a CSR.
//!
//! Pure tests, no database: signing works against a temp-dir keystore and
//! an Ed25519 root created in-process (DB persistence of issued leaves is
//! Plan 2). Each test parses the issued certificate with x509-parser and
//! asserts the pinned issuance contract: verified CSR self-signature, the
//! CSR's own public key in the leaf, SAN/KU propagation, caller-supplied
//! serial roundtrip, and typed rejection of unsupported key algorithms.
//!
//! The bundled openssl fixtures are real, self-signature-verifying CSRs
//! (verified with `openssl req -verify` at generation time): P-521 and
//! Ed448 exercise whole unsupported algorithms, RSA-1024 the key-size
//! floor, and RSA-2048 a second encoder's interop with SANs.

use std::fs;
use std::net::IpAddr;

use x509_parser::certificate::X509Certificate;
use x509_parser::certification_request::X509CertificationRequest;
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::pem::parse_x509_pem;
use x509_parser::prelude::FromDer;

use ws_ca::ca::{create_root, CaLifetime, CaSpec};
use ws_ca::error::CaError;
use ws_ca::issue::{
    eku_to_rcgen, key_usage_to_rcgen, spki_name_is_registered, validate_csr, ExtKeyUsagePurpose,
    LeafSpec, SanEntry,
};
// The one key-usage vocabulary, re-exported by ws-ca from ws-core.
use ws_ca::issue::KeyUsagePurpose;
use ws_ca::keystore::KeyStore;
use ws_core::algorithms::KeyAlg;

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

/// A valid RSA-2048 CSR whose self-signature is sha1WithRSAEncryption
/// (`openssl req -new -sha1 -subj /CN=sha1.test`; `openssl req -verify` OK).
const RSA2048_SHA1_CSR_PEM: &str = "\
-----BEGIN CERTIFICATE REQUEST-----\n\
MIICWTCCAUECAQAwFDESMBAGA1UEAwwJc2hhMS50ZXN0MIIBIjANBgkqhkiG9w0B\n\
AQEFAAOCAQ8AMIIBCgKCAQEA5Ggm+JEq1xBCMW5NpUqVSjs8qlKrb7/F9JYayoxT\n\
5H1VM5lYXfSwJS5WNe//Bd7bRMFvMMGADmwYTeD0vXWKsy87PuTODZ1pq9TMkO3k\n\
Yxkv803LE71Tgr5VQZahvX68OeQ9E/z9dQnkZJD5QCh3Vxwl60MqrjCZEJVCQBTJ\n\
aS5TMiqvqXl1NHO2l6Rb/Xi28tLC5Gy+FDdB26Pr40os5rp5C5lhGWoBIWAflRtK\n\
DdHgRye8xAGh8HsstUCcE0wkfECoplIUXJkkn/fEKBuLuf8EWJoH2U6srSBOh3FQ\n\
GsBzgKHqQ5aDMpZma+pYyeMu+sT7LXwYfbym4hd+W5TnFQIDAQABoAAwDQYJKoZI\n\
hvcNAQEFBQADggEBANhnihfZlijbAuFwswOWfxkw5NxgVqU5zjMpaMJn2ts7rIdL\n\
7NyReKJSsMLPG6aPQLfZDOsXwecT0aaBDASZoEo2vP1hE8IuPm8pGk7fCk/04gCj\n\
yfbtI6JI4CvJ6RdHRKhaFU7eYKymseU70vbERl2AIYIufHJNQa1ykNWKetiKqNvF\n\
OXL8hK7mZA63LY5UtCVnIcgwI4Dy9FN1lfDFRGkC6B2Vz3ve2N+FpBPWgZaxuWmY\n\
AZv2gncY3uS9tG8MfzVO5Fm363NOWfWSAm4tiJhnurksxIvVOEI58k3woUA/hrV8\n\
EkkhFJQvOOn7t30HHjIOzm182dcV2OrCswq06xs=\n\
-----END CERTIFICATE REQUEST-----\n\
";

/// An RSA-2048 CSR whose self-signature is md5WithRSAEncryption
/// (`openssl req -new -md5 -subj /CN=md5.test`).
const RSA2048_MD5_CSR_PEM: &str = "\
-----BEGIN CERTIFICATE REQUEST-----\n\
MIICWDCCAUACAQAwEzERMA8GA1UEAwwIbWQ1LnRlc3QwggEiMA0GCSqGSIb3DQEB\n\
AQUAA4IBDwAwggEKAoIBAQDkaCb4kSrXEEIxbk2lSpVKOzyqUqtvv8X0lhrKjFPk\n\
fVUzmVhd9LAlLlY17/8F3ttEwW8wwYAObBhN4PS9dYqzLzs+5M4NnWmr1MyQ7eRj\n\
GS/zTcsTvVOCvlVBlqG9frw55D0T/P11CeRkkPlAKHdXHCXrQyquMJkQlUJAFMlp\n\
LlMyKq+peXU0c7aXpFv9eLby0sLkbL4UN0Hbo+vjSizmunkLmWEZagEhYB+VG0oN\n\
0eBHJ7zEAaHweyy1QJwTTCR8QKimUhRcmSSf98QoG4u5/wRYmgfZTqytIE6HcVAa\n\
wHOAoepDloMylmZr6ljJ4y76xPstfBh9vKbiF35blOcVAgMBAAGgADANBgkqhkiG\n\
9w0BAQQFAAOCAQEAEJDrof8dFPAYu7Kg3VUqsNhICOWCPEHlA5Rg5Qs3zHrw7iMy\n\
VC64HdjmPjMR2hvaUbyfOtiYQot0Erd3kypveWdFotdHpHRap/35QLT9JgIioMFr\n\
iZG28QtlptM4kRjwsQamdQduk+PBbqH01LCHTMfOlxb3W9BJlawyTqxdGhRkp3u3\n\
+wiZvd+IthOzUWS3uSiCWkC9fefwWxOVWFn0nZ0rTKQwy/bjrRmKrMd8VhBQrRSN\n\
BAcPjMT0hWDqChCFHXuhMRmnxF7EvnYsKYL1VVj9A+uV+wQAd4B6id6cr3yneWh/\n\
2im1pvIKbfg+jA7wBJlHIa7IF4vz5+RZyEMGbw==\n\
-----END CERTIFICATE REQUEST-----\n\
";

/// A valid, self-signature-verifying OpenSSL CSR with an RSA-2048 key and
/// DNS + IP SANs: a second independent encoder, exercising the interop
/// path (rcgen-issued roots x openssl-requested leaves).
const RSA2048_SAN_CSR_PEM: &str = "\
-----BEGIN CERTIFICATE REQUEST-----
MIICljCCAX4CAQAwHjEcMBoGA1UEAwwTaW50ZXJvcC1yc2EuZXhhbXBsZTCCASIw
DQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAJ4/Q0bWaLug+jQzvazZsETWme1W
efuLtumsnnJBOfSgqxsj/BNnhY4VwRJzpW+8Yd1kVScL298mi8A4LdNRzFrwsJp4
wk2QgejugomMskGptSI8BLbNYPNxrzpYkWTV98H0Wgu/BtDXb3KlGhwQpGWfksNN
js1pVrIX6gI0Dsuvd9JJOH8rrqGqgB70APUHsMuhGDgafv7heq3D+RNof10QR7S/
O21sWD8hAJTjxSafDAnJ5xuSS28oMZ155+JxPgtYU6XxqzScvYMylTX151DFNBj3
LaNDgR6qVAS5w45Y+yxYEtiZw492FYhWTSER3Wv7pLzZxLyH8wRCsbW8BykCAwEA
AaAzMDEGCSqGSIb3DQEJDjEkMCIwIAYDVR0RBBkwF4IPaW50ZXJvcC5leGFtcGxl
hwQKAABNMA0GCSqGSIb3DQEBCwUAA4IBAQBORlpx8BMVwjQhanItwMTKTaDHWRNF
v8z7P00NHG2HBsSNMp+5B9aa7lD6vRlEvfpcPsfRNdak5dgXUWHcqgVhTg1TiuVL
0sxXTnkFg8HiVpm8VQqeTc5T+jo5eEQmqdipmG8lrwXwZ1QPY24dh7UINVmfYhGm
ypsP3kJLr1HF/p4DBxpb/Gnz5613SzowbnajpcHDtCZwGsI1dfxTwWOJJBoGLI1s
hOmyT3A3NyXBAUGZ7ioKrqPEBgXzgFX97fgp4kEuJhJA+m8jpYNUBsJgxzpVKTKb
y7WFhKvmfcqLCOv9pCnpmyPI5CULBKgFHKBXPVDWUezvopdYfaPTgcig
-----END CERTIFICATE REQUEST-----
";

/// The untampered sibling of `TAMPERED_SIG_CSR_PEM` (below): an
/// openssl-minted P-256 CSR whose self-signature verifies
/// (`openssl req -verify`: OK, checked at generation time).
const TAMPER_ORIGINAL_CSR_PEM: &str = "\
-----BEGIN CERTIFICATE REQUEST-----
MIHbMIGCAgEAMCAxHjAcBgNVBAMMFXRhbXBlci10YXJnZXQuZXhhbXBsZTBZMBMG
ByqGSM49AgEGCCqGSM49AwEHA0IABMHzpmaOqaDsDfWgcgLIxtrGqQtfeL6kKRjq
t4hFMr/Cl/ID32JLGEhk2/7jERLYl4mkqtWcPxizPra+tpG1qj2gADAKBggqhkjO
PQQDAgNIADBFAiEA02tVMMue0OnlAqOWJ6a9FRl1pTwxZKvrqqRndhvE1MkCIHM5
RP+nQ4lKKTq3bTEuPgjdZ7dvg2tmF2VaTScmgNIc
-----END CERTIFICATE REQUEST-----
";

/// `TAMPER_ORIGINAL_CSR_PEM` with exactly one bit flipped inside the
/// signature value: the low bit of the ECDSA `s` integer's final byte
/// (DER offset 221 / 0x1c -> 0x1d, flipped offline before re-encoding).
/// Every DER length prefix is untouched, so the structure still
/// parses — only the signature is wrong (`openssl req -verify`: "self-
/// signature verify failure", `openssl asn1parse`: clean, checked at
/// generation time). Deterministic by construction: no base64 padding
/// mechanics involved.
const TAMPERED_SIG_CSR_PEM: &str = "\
-----BEGIN CERTIFICATE REQUEST-----
MIHbMIGCAgEAMCAxHjAcBgNVBAMMFXRhbXBlci10YXJnZXQuZXhhbXBsZTBZMBMGByqGSM49AgEG
CCqGSM49AwEHA0IABMHzpmaOqaDsDfWgcgLIxtrGqQtfeL6kKRjqt4hFMr/Cl/ID32JLGEhk2/7j
ERLYl4mkqtWcPxizPra+tpG1qj2gADAKBggqhkjOPQQDAgNIADBFAiEA02tVMMue0OnlAqOWJ6a9
FRl1pTwxZKvrqqRndhvE1MkCIHM5RP+nQ4lKKTq3bTEuPgjdZ7dvg2tmF2VaTScmgNId
-----END CERTIFICATE REQUEST-----
";

/// Algorithm-matrix fixtures: fresh openssl-minted CSRs, one per supported
/// algorithm (all `openssl req -verify` OK at generation time), each
/// issued against in the matrix test. Distinct from the rejection
/// fixtures above: these must reach full issuance.
const MATRIX_ED25519_CSR_PEM: &str = "\
-----BEGIN CERTIFICATE REQUEST-----
MIGgMFQCAQAwITEfMB0GA1UEAwwWbWF0cml4LWVkMjU1MTkuZXhhbXBsZTAqMAUG
AytlcAMhADPIIKp0e4Rn8/KWicQ7WVqmQp62U3bpX/BSX9wRRoB8oAAwBQYDK2Vw
A0EArLGLjYf2zxEHdOkEXWK4YjpFJKKJh+Pe3onfZUcuCrZEjrEJXbyKWYjtXFJN
AdnWyhiuIFgTVSSmDWxWyYUdAA==
-----END CERTIFICATE REQUEST-----
";

const MATRIX_P384_CSR_PEM: &str = "\
-----BEGIN CERTIFICATE REQUEST-----
MIIBFjCBnQIBADAeMRwwGgYDVQQDDBNtYXRyaXgtcDM4NC5leGFtcGxlMHYwEAYH
KoZIzj0CAQYFK4EEACIDYgAEsztf8B8cfrMObll3ZAzKtffwpi5OcC6cYrUY+lOK
QfEZzGS6Z2I1nt2hyqNwjinemYQcRXb+lBF6iv16/EWhngW0d/N2deu4a2Mojzc2
WNXlh1X3fQlaGvjlXnskoitJoAAwCgYIKoZIzj0EAwIDaAAwZQIwQDpp6rMsjC9j
zzKc895b3nwpewuB2VGOq4qyVCHHkCsNA6vv7WskR0LOV59unBEwAjEAo8c0bMHs
eLsUpYh1F00KHrIzic75oiFGRC7vfadCKhUwnVNeES8SpNUMFhgANWeF
-----END CERTIFICATE REQUEST-----
";

/// Dedicated RSA-2048 issuance fixture (no SANs): its modulus has its MSB
/// set (0xB1...), so x509-parser's sign-octet-counting key_size() reports
/// the full 2048 bits and the size gate passes exactly at the floor.
const MATRIX_RSA2048_CSR_PEM: &str = "\
-----BEGIN CERTIFICATE REQUEST-----
MIICZTCCAU0CAQAwIDEeMBwGA1UEAwwVbWF0cml4LXJzMjA0OC5leGFtcGxlMIIB
IjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAsflBbE4WQBnDJhiGtEu+E2u8
4bsuu4bZYGNMBFxyhbFXPdojwhmfuuL1e5N2AV5qVE+3NFl+vT6t9eBer3zfqQPK
10pStfx5uyRpF/yk03LYG85XkQPjMK2MwC/cAq99VuWTnOXrnuuv8Xi2BUC0JGNb
QBd22/GesP1VGfCipxqhizKqBXnV4j67E0IbUiTdMsJ6ns/GePg0j/XJoNJlzEgh
IR7zGAnlN1w7Ka65cDPah62ke6V3Onw/xsYdBDAjngXB+X0rzCCZtueBcWfOKm/V
HuvbbrFs9m2vWBGQmD5P9ir52fVey2oL9S3h9sZ2Gtl3jnL2q6ywzQzHdXgD4QID
AQABoAAwDQYJKoZIhvcNAQELBQADggEBAE0Y+tmzJ1LIqGaT40/7rWSWWYmPPp8I
Vii3kWWgjklEkM3v0nAQ0/nzpyLAWeiWjDKdIKQsr2vmqFXYQ0zWmOL6cIon5EQE
k3qwzHedBrnXMO/MSS670KBTf5tZPbWqW+5OOWCDp2e/qM9vulR9vTGOICzYRmXX
gy9zt0EtkDHzd0iC9wgHIRIJ3mw7SWmTDEgGgx39FPj6oDb7lYJA3sXK684cOewP
td77SW39sAaaAwWsG3ipFo3Sv/0hBY0rK+wZhqpF77BHnpezCKSG2livtN97n9Zt
Ll3dytFzElBbATfhvMNZiQtOoNzRdPORzup05EW8j/b/GrIIpjr8DOg=
-----END CERTIFICATE REQUEST-----
";

/// Dedicated RSA-3072 issuance fixture (same mint as the RSA-2048 one;
/// `openssl req -verify` OK at generation time): pins the EXACT-match
/// rule for RSA pins — an RSA-3072 CSR is refused under an Rsa2048 pin
/// and issues only under the exact Rsa3072 pin.
const MATRIX_RSA3072_CSR_PEM: &str = "\
-----BEGIN CERTIFICATE REQUEST-----
MIIDZTCCAc0CAQAwIDEeMBwGA1UEAwwVbWF0cml4LXJzMzA3Mi5leGFtcGxlMIIB
ojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEAsac2K2LmTWDC+XCbDiaP2IBe
noUS46dBbolg/ge6r7D6UCtvBDHLw1NH/puQiEDg/8hU+h+ERPq1NBXaNDP9XGOp
ZFWmpttl2B2ybV2rczjnU/DNiicIlS2s/k7oWD0JIMc50YHvk5s4E9j691sNMjtU
a+ChS0urNYZJ6yLndKK81wrxKQzHBUG24KwL6kyECwFlI2QD1r7dY+Yv+q4J11Ub
LCyj23z9mV04V3lj/vs8Tg5FZYjH38kEa2qaBqCHlGpbKpEPqIKfwYg2CPxkSU3k
Bh4lT0xy5JWKo66IN30l5/dFRHLE5TKQzZN3LnHqiR58LIrGMxXgOHvB3gqrbsJA
QFYVA+bFpgONYhyTsbfvV46Y7wPSA8//lzxWRXjxW+j3VFMTI9SxnuyfcL9pSbZW
7IXYIO791Ss5RwN0Xw0WAUodOBuhNE20oIQIeei7idwTmmqhpFejOZgAE/R5Ipj6
mHrP0Ev82y+lTQF4kYztDQG/HqEBqT5dSHYpiNc3AgMBAAGgADANBgkqhkiG9w0B
AQsFAAOCAYEAYlesUM3++2ACqJ7xybieQI0DTouiNM7zbTHiXWMuxpMatdk2QFd/
/AwXEXZaWsiLxEOtc54W6pqoJexgCObu+9FXwNtIxFonWWW5FKw+hKbQW7W6stKB
HUhspmsUKbyt9LZ3j70OBtdqpV+Cv7G0MOvQsoU4MH7+KNaei+Hk0LPhIUmIoQLX
oWx6Z5JSiFjeEn2FWN52YA1mb7XZ08ETga5HVFWKzoVwqXQvExSnX9H0UXy1Q+QT
3y1dn2OIVduEYnQ2vAtUBtA8dpLi2VUPzWWbbzfWz4UWb1Ly0J7jsqNKoswRScdr
VLt4VvO/0kVosItTrkj/dijRTdnX8a3pmkkVAFHSsF+vxbE2mMIkjOTYSgv4Emwl
Q4WSLVbTa7yDo6TXW3UWX4P1YzsyGxftcQ5co54IT+b0NEgnjwdZx9Z9EcWsE1Cw
BDO6XQFxrm3QHTnBl1gL1S3DaepDdyF9GzUR43p4SqH9FE1du5yBs4myG+2SmY9+
BzOP3jsC70WZ
-----END CERTIFICATE REQUEST-----
";

/// Dedicated RSA-4096 issuance fixture (`openssl req -verify` OK at
/// generation time): pins the EXACT-match rule for the 4096 pin — it is
/// refused under an Rsa2048 or Rsa3072 pin and issues under Rsa4096.
const MATRIX_RSA4096_CSR_PEM: &str = "\
-----BEGIN CERTIFICATE REQUEST-----
MIIEZTCCAk0CAQAwIDEeMBwGA1UEAwwVbWF0cml4LXJzNDA5Ni5leGFtcGxlMIIC
IjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEA2jab48GdwoADxYoMjXlUN1c2
M+K6Oda28gvMnIwB4xgCmpHtOqENIHnPZbFMHF4oZ0NW4ZwlNhGCvZrV54WBbQzD
hhUgVtAjACrlbPoYdFE7i7a1CosI7L44H8YoACcugxH7X517ZDCdP0cgEHQSte61
vrMjHhhsDgh3k1JGeoMDuV7kGZ3QSiQJkYwrXBpffdiCeBZMg2X+klLSH75V/mRU
TSKujgWycGkP0miDOl3pRBf/W++0NktrElnUBIisfb5Cusy8+8+/tTliski0LcCV
s/TzVhvQ0cKG6df6WcSg8kJh4+ORv1hBBNgJqTkRKnVp5O/20Y+yJKQkj9vQEaKp
EtuGwXkbewT+ogaITwl3jP+0KtpcPxBynSOqltvZ1nrtdr1fu1UkAhTxA8mQ+umn
UFh7daD8mMcFCvmUXPRkE0HzdatuDQ2Lx/+en8zWlcba1VJMgu/fCwWL8Jt3id7X
Jc6fKlrfTP8Dw/KTck7Os03qIhEUFwN4E50plW856nPF8ig6SG5U7GGXIn9e97FR
E9K0iK9JiKGlHEawNN0B4jnLnTh5+ge9FFZlNfVfR8ujVPzqXtk72jzXlFV2w6ME
yye0YYYihT7XSwIVQjCfWWb9BoWMvmVDmWKAMFxqlauQ0ixnKhnrRhBPAO+nJE4N
mngK5yOmehNnlQVmQs0CAwEAAaAAMA0GCSqGSIb3DQEBCwUAA4ICAQCwFwJTByxY
OeIU4Adt5fXVJqlhq4ByBvSNJAKvdBGlbKypSTUlG1FSr+rih0QHiVpCcpNt9gRj
nYtUk2JYCwi9mhtZAI9o3kXxB1KmIKYMuibpAhSWQBfBF1z4X8TwuuCPboE11wuT
ZFcL6AFiOsb7MgBGwd0EvzeqCe6j+Ghwu3erwUS5QBB4LIc+2TEkskQTRpIVpZY8
9yYQv8vLHhYH9VvAdUUiFA1+7gQmWxN6c33kIGpu5MPphjetFfxnScTkx6W8Ka1l
XdiE5Kst+FZK8Yw4jLrs2WX6FRqHzOVjHnx/U9bycDOz2hD2dVbLHlJCmq7sjCEF
iQUvTBCO68U/tUv2rNvh5QQ8X664TVK3yzXvFj7hsYJMsexUdS4zJZcMM8u7OYyA
mHuxrWKLTuI6v6J23c1Khl1R7QXPhYOXyyZsxy34ohmZjYahouiE6M21dv747Vbb
lyvTGDMMuMgiEJdIDnu/ZykHPQbDZ8SL/Kmc/mrjmr6f2QX/FwoprPpvyGcvDyrO
ZbZgmgtu8/lAGk7sQSXEb+tYqkPEkgeo5VFWxF0SUxlkT+A06jCQIdsOEm7YHk/q
Jelj+7lqL9rPWSIZVypWe1eV5sBb3tS7q2lsVlg/BTpF1xIf0jg74nUJG5m3DoBz
uyLbPFwsGo0ydrH2N/35N5HEPhiD1FHxwQ==
-----END CERTIFICATE REQUEST-----
";

/// Per-test temp keystore, mirroring the creation suite's pattern: unique
/// per test name and process id, swept before use so stale runs can't
/// interfere. The store is UNLOCKED (the seal-at-creation custody): the
/// master is minted straight into the protected arena — no plaintext
/// master file exists anywhere.
fn temp_keystore(test_name: &str) -> KeyStore {
    let dir = std::env::temp_dir().join(format!("ws-ca-issue-{test_name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let mem = ws_secmem::global().expect("the protected pool initializes");
    KeyStore::open_unlocked(
        &dir,
        mem.alloc_copy(&[7u8; 32])
            .expect("the arena holds the test master"),
    )
    .expect("open the unlocked test key store")
}

/// An Ed25519 root created against `keystore` (Task 5's tested path).
fn ed25519_root(ks: &mut KeyStore) -> ws_ca::ca::CreatedCa {
    let spec = CaSpec {
        name: "root".to_owned(),
        subject: "Wardstone Test Root".to_owned(),
        key_type: KeyAlg::Ed25519,
        lifetime: CaLifetime::Root,
    };
    create_root(&spec, ks).unwrap()
}

/// Mint a P-256 CSR in-test with rcgen: optional subject CN + DNS/IP/email
/// SANs + digitalSignature | keyEncipherment key usages, self-signed.
/// `cn: None` produces a CSR with an empty subject (the degenerate input
/// the CN policy must reject).
fn mint_p256_csr(cn: Option<&str>, sans: &[SanEntry]) -> String {
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();

    let mut params = rcgen::CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    if let Some(cn) = cn {
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
    }
    params.subject_alt_names = sans
        .iter()
        .map(|san| match san {
            SanEntry::Dns(d) => rcgen::SanType::DnsName(d.as_str().try_into().unwrap()),
            SanEntry::Ip(ip) => rcgen::SanType::IpAddress(*ip),
            SanEntry::Email(e) => rcgen::SanType::Rfc822Name(e.as_str().try_into().unwrap()),
        })
        .collect();
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::DigitalSignature,
        rcgen::KeyUsagePurpose::KeyEncipherment,
    ];

    let csr = params.serialize_request(&key_pair).unwrap();
    csr.pem().unwrap()
}

/// Parse a PEM certificate into an `X509Certificate` with a `'static`
/// lifetime (test-only leak of the DER bytes).
fn parse_cert(pem: &str) -> X509Certificate<'static> {
    let (_, parsed) = parse_x509_pem(pem.as_bytes()).unwrap();
    let contents: &'static [u8] = Box::leak(parsed.contents.into_boxed_slice());
    let (_, cert) = X509Certificate::from_der(contents).unwrap();
    cert
}

/// The parsed SAN `GeneralName`s of a certificate, or `None` when the
/// certificate carries no SAN extension at all.
fn cert_general_names<'a>(cert: &'a X509Certificate<'a>) -> Option<Vec<GeneralName<'a>>> {
    cert.iter_extensions()
        .find_map(|ext| match ext.parsed_extension() {
            ParsedExtension::SubjectAlternativeName(san) => Some(san.general_names.clone()),
            _ => None,
        })
}

#[test]
fn test_validate_csr_malformed_fails_typed() {
    let err = validate_csr("not a pem").unwrap_err();
    assert!(
        matches!(err, CaError::X509(_)),
        "malformed PEM must map to CaError::X509, got {err:?}"
    );

    // A well-formed PEM block with a non-CSR label is also a typed X509
    // failure (the DER is not a CSR), not a panic or a success.
    let wrong_label = "-----BEGIN PUBLIC KEY-----\nMAA=\n-----END PUBLIC KEY-----\n";
    let err = validate_csr(wrong_label).unwrap_err();
    assert!(matches!(err, CaError::X509(_)), "got {err:?}");

    // Truncated DER inside a correct CERTIFICATE REQUEST envelope: parse
    // must still fail typed.
    let truncated =
        "-----BEGIN CERTIFICATE REQUEST-----\nMIIB\n-----END CERTIFICATE REQUEST-----\n";
    let err = validate_csr(truncated).unwrap_err();
    assert!(matches!(err, CaError::X509(_)), "got {err:?}");
}

#[test]
fn test_validate_csr_reports_alg_cn_sans() {
    let info = validate_csr(&mint_p256_csr(
        Some("requested-name.example"),
        &[SanEntry::Dns("svc.example".to_owned())],
    ))
    .unwrap();
    assert_eq!(info.public_key_alg, "ECDSA P-256");
    assert_eq!(info.subject_cn.as_deref(), Some("requested-name.example"));
    assert_eq!(info.sans, vec![SanEntry::Dns("svc.example".to_owned())]);

    // No SANs requested -> empty list, CN still reported.
    let info = validate_csr(&mint_p256_csr(Some("bare.example"), &[])).unwrap();
    assert_eq!(info.public_key_alg, "ECDSA P-256");
    assert_eq!(info.subject_cn.as_deref(), Some("bare.example"));
    assert!(info.sans.is_empty());

    // Email SANs are parsed through and preserved.
    let info = validate_csr(&mint_p256_csr(
        Some("mail.example"),
        &[SanEntry::Email("ops@example.org".to_owned())],
    ))
    .unwrap();
    assert_eq!(
        info.sans,
        vec![SanEntry::Email("ops@example.org".to_owned())]
    );

    // The bundled RSA-2048 fixture (openssl-minted): algorithm name, CN,
    // and both SAN kinds parsed from a foreign encoder.
    let info = validate_csr(RSA2048_SAN_CSR_PEM).unwrap();
    assert_eq!(info.public_key_alg, "RSA");
    assert_eq!(info.subject_cn.as_deref(), Some("interop-rsa.example"));
    assert_eq!(
        info.sans,
        vec![
            SanEntry::Dns("interop.example".to_owned()),
            SanEntry::Ip(IpAddr::from([10, 0, 0, 77])),
        ]
    );

    // spki_name_is_registered pins the supported set at the name level: the
    // three supported families are true, everything else false.
    assert!(spki_name_is_registered("Ed25519"));
    assert!(spki_name_is_registered("ECDSA P-256"));
    assert!(spki_name_is_registered("ECDSA P-384"));
    assert!(spki_name_is_registered("RSA"));
    assert!(!spki_name_is_registered("ECDSA P-521"));
    assert!(!spki_name_is_registered("Ed448"));
    assert!(!spki_name_is_registered("RSA-PSS"));
    assert!(!spki_name_is_registered("DSA"));
    assert!(!spki_name_is_registered("dilithium"));
    // Case matters: the names are the function's own canonical outputs.
    assert!(!spki_name_is_registered("rsa"));
    assert!(!spki_name_is_registered("ed25519"));

    // A valid but unsupported CSR still validates structurally — validate
    // and sign have deliberately different contracts.
    let info = validate_csr(P521_CSR_PEM).unwrap();
    assert_eq!(info.public_key_alg, "ECDSA P-521");
    assert_eq!(info.subject_cn.as_deref(), Some("unsupported-p521.example"));
    let info = validate_csr(RSA1024_CSR_PEM).unwrap();
    assert_eq!(info.public_key_alg, "RSA");
    let info = validate_csr(ED448_CSR_PEM).unwrap();
    assert_eq!(info.public_key_alg, "Ed448");
}

#[test]
fn test_issue_from_csr_rejects_unsupported_key() {
    let mut ks = temp_keystore("reject-unsupported");
    let root = ed25519_root(&mut ks);
    let spec = LeafSpec {
        sans: vec![SanEntry::Dns("ignored.example".to_owned())],
        key_usages: vec![KeyUsagePurpose::DigitalSignature],
        ekus: vec![ExtKeyUsagePurpose::ServerAuth],
        key_type: KeyAlg::EcdsaP256,
        lifetime: chrono::Duration::days(30),
        subject_cn: None,
        serial: 1,
    };

    // P-521: known curve, unsupported family. Typed rejection, no panic,
    // and the message names the offending algorithm.
    let err =
        ws_ca::issue::sign_leaf_with(&root.cert_pem, &root.private_key_der, P521_CSR_PEM, &spec)
            .unwrap_err();
    assert!(
        matches!(err, CaError::PolicyRefused { code: "unregistered_algorithm", ref reason } if reason.contains("P-521")),
        "P-521 CSR must be a policy refusal naming the algorithm, got {err:?}"
    );

    // Ed448: structurally valid and self-signature-valid, but outside the
    // supported set and outside ring's verification range — the algorithm
    // gate must fire first and type the failure ourselves.
    let err =
        ws_ca::issue::sign_leaf_with(&root.cert_pem, &root.private_key_der, ED448_CSR_PEM, &spec)
            .unwrap_err();
    assert!(
        matches!(err, CaError::PolicyRefused { code: "unregistered_algorithm", ref reason } if reason.contains("Ed448")),
        "Ed448 CSR must be a policy refusal naming the algorithm, got {err:?}"
    );

    // RSA-1024: supported family (RSA) but below the 2048-bit floor. The
    // size half of the gate must also be UnsupportedKeyType (ring would
    // happily sign it; Wardstone refuses).
    let err = ws_ca::issue::sign_leaf_with(
        &root.cert_pem,
        &root.private_key_der,
        RSA1024_CSR_PEM,
        &spec,
    )
    .unwrap_err();
    assert!(
        matches!(err, CaError::PolicyRefused { code: "rsa_below_floor", ref reason } if reason.contains("2048")),
        "RSA-1024 CSR must be a policy refusal citing the size floor, got {err:?}"
    );
}

#[test]
fn test_issue_from_csr_rejects_bad_signature() {
    let mut ks = temp_keystore("reject-bad-sig");
    let root = ed25519_root(&mut ks);

    // A openssl-minted P-256 CSR whose *signature value* was tampered at
    // the byte level before encoding (the low bit of the ECDSA `s`
    // integer's final byte, flipped offline): every DER length prefix is
    // untouched, so the structure still parses — only the signature is
    // wrong (`openssl req -verify` reports "self-signature verify failure"
    // for this exact blob and OK for TAMPER_ORIGINAL). The tamper lands in
    // the signature field deterministically on every run, independent of
    // base64 padding mechanics: the pinned requirement is that the CA
    // verifies the CSR's self-signature before signing and fails typed.
    let err = ws_ca::issue::sign_leaf_with(
        &root.cert_pem,
        &root.private_key_der,
        TAMPERED_SIG_CSR_PEM,
        &LeafSpec {
            sans: vec![],
            key_usages: vec![KeyUsagePurpose::DigitalSignature],
            ekus: vec![ExtKeyUsagePurpose::ServerAuth],
            key_type: KeyAlg::EcdsaP256,
            lifetime: chrono::Duration::days(30),
            subject_cn: None,
            serial: 1,
        },
    )
    .unwrap_err();
    assert!(
        matches!(err, CaError::X509(ref msg) if msg.contains("signature")),
        "a CSR whose self-signature does not verify must be X509 naming the \
         signature failure, got {err:?}"
    );

    // Provenance: the untampered sibling (identical except that one bit)
    // verifies and issues, so the rejection above is attributable to the
    // signature tamper alone, not to the CSR's structure.
    let issued = ws_ca::issue::sign_leaf_with(
        &root.cert_pem,
        &root.private_key_der,
        TAMPER_ORIGINAL_CSR_PEM,
        &LeafSpec {
            sans: vec![],
            key_usages: vec![KeyUsagePurpose::DigitalSignature],
            ekus: vec![ExtKeyUsagePurpose::ServerAuth],
            key_type: KeyAlg::EcdsaP256,
            lifetime: chrono::Duration::days(30),
            subject_cn: None,
            serial: 2,
        },
    )
    .unwrap();
    assert_eq!(issued.serial, 2);
}

#[test]
fn test_issue_leaf_happy_path() {
    let mut ks = temp_keystore("happy-path");
    let root = ed25519_root(&mut ks);

    let sans = vec![
        SanEntry::Dns("svc.example".to_owned()),
        SanEntry::Ip(IpAddr::from([203, 0, 113, 7])),
    ];
    let csr = mint_p256_csr(Some("leaf-subject.example"), &sans);
    let serial: u128 = 0x0123_4567_89ab_cdef_0123_4567_89ab_cdef;
    let spec = LeafSpec {
        sans,
        key_usages: vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ],
        ekus: vec![ExtKeyUsagePurpose::ServerAuth],
        key_type: KeyAlg::EcdsaP256,
        lifetime: chrono::Duration::days(30),
        subject_cn: Some("leaf-subject.example".to_owned()),
        serial,
    };

    let issued =
        ws_ca::issue::sign_leaf_with(&root.cert_pem, &root.private_key_der, &csr, &spec).unwrap();

    assert!(issued.cert_pem.starts_with("-----BEGIN CERTIFICATE-----"));
    assert_eq!(issued.serial, serial, "serial must roundtrip unchanged");
    assert_eq!(
        issued.not_after - issued.not_before,
        chrono::Duration::days(30),
        "the spec's 30-day lifetime becomes the certificate's span exactly"
    );
    assert!(issued.not_before <= chrono::Utc::now() + chrono::Duration::minutes(5));

    let (_, root_pem) = parse_x509_pem(root.cert_pem.as_bytes()).unwrap();
    let root_cert = root_pem.parse_x509().unwrap();
    let cert = parse_cert(&issued.cert_pem);

    // The leaf is issued by the root, signed with the root's algorithm,
    // and the root's key actually verifies the leaf's signature.
    assert_eq!(cert.issuer(), root_cert.subject());
    assert_eq!(
        cert.signature_algorithm.algorithm.to_id_string(),
        "1.3.101.112",
        "an Ed25519 CA signs leaves with id-Ed25519"
    );
    root_cert
        .verify_signature(None)
        .expect("fixture root self-signature must verify");
    cert.verify_signature(Some(root_cert.public_key()))
        .expect("the root's public key must verify the leaf's signature");

    // The leaf's public key is the CSR's public key (a P-256 point).
    match cert.public_key().parsed().unwrap() {
        x509_parser::public_key::PublicKey::EC(ec) => assert_eq!(ec.key_size(), 256),
        other => panic!("expected an EC public key, got {other:?}"),
    }
    assert_eq!(
        cert.public_key().algorithm.algorithm.to_id_string(),
        "1.2.840.10045.2.1",
        "leaf SPKI must carry id-ecPublicKey"
    );

    // SANs propagated from the spec.
    let names = cert_general_names(&cert).expect("SAN extension present");
    assert_eq!(names.len(), 2, "expected DNS + IP SANs, got {names:?}");
    assert!(
        names
            .iter()
            .any(|n| matches!(n, GeneralName::DNSName(d) if d == &"svc.example")),
        "DNS SAN missing"
    );
    assert!(
        names
            .iter()
            .any(|n| matches!(n, GeneralName::IPAddress(ip) if *ip == [203u8, 0, 113, 7])),
        "IP SAN missing"
    );

    // Key usages exactly as requested (critical per Task 5's profile).
    let ku = cert.key_usage().unwrap().unwrap();
    assert!(ku.critical);
    assert!(ku.value.digital_signature());
    assert!(ku.value.key_encipherment());
    assert!(!ku.value.key_cert_sign(), "a leaf is not a CA");

    // Not a CA.
    let bc = cert.basic_constraints().unwrap().unwrap();
    assert!(!bc.value.ca);

    // Subject CN as specified.
    let cn = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .unwrap();
    assert_eq!(cn, "leaf-subject.example");

    // Serial encodes back to exactly the caller-supplied u128.
    assert_eq!(
        cert.serial.to_bytes_be(),
        serial.to_be_bytes().to_vec(),
        "issued certificate serial must equal the spec serial"
    );

    // Parsed validity matches the returned timestamps exactly (both are
    // whole seconds) and spans 30 days.
    let validity = cert.validity();
    assert_eq!(
        validity.not_after.timestamp() - validity.not_before.timestamp(),
        30 * 86_400
    );
    assert_eq!(
        validity.not_before.timestamp(),
        issued.not_before.timestamp()
    );
    assert_eq!(validity.not_after.timestamp(), issued.not_after.timestamp());

    // Structural echo: validate_csr on the CSR agrees with what we issued.
    let info = validate_csr(&csr).unwrap();
    assert_eq!(info.public_key_alg, "ECDSA P-256");
    assert_eq!(info.subject_cn.as_deref(), Some("leaf-subject.example"));
}

#[test]
fn test_issue_leaf_lifetime_span_is_exact_and_optional_cn() {
    let mut ks = temp_keystore("lifetime-span");
    let root = ed25519_root(&mut ks);

    let csr = mint_p256_csr(Some("minimal.example"), &[]);
    let spec = LeafSpec {
        sans: vec![],
        key_usages: vec![KeyUsagePurpose::DigitalSignature],
        ekus: vec![ExtKeyUsagePurpose::ServerAuth],
        key_type: KeyAlg::EcdsaP256,
        // The lifetime is the certificate's SPAN: ws-ca computes
        // not_before (the midnight UTC skew margin) internally, and
        // not_after is exactly one lifetime later. The caller can never
        // supply an absolute instant (it cannot observe the internal
        // not_before), so the span it asks for is the span it gets.
        lifetime: chrono::Duration::days(7),
        // subject_cn None: keep the CSR's own subject (minted with CN).
        subject_cn: None,
        serial: 42,
    };

    let issued =
        ws_ca::issue::sign_leaf_with(&root.cert_pem, &root.private_key_der, &csr, &spec).unwrap();
    assert_eq!(issued.serial, 42);
    assert_eq!(
        issued.not_after - issued.not_before,
        chrono::Duration::days(7),
        "the issued span must equal the requested lifetime exactly"
    );

    let cert = parse_cert(&issued.cert_pem);
    let validity = cert.validity();
    assert_eq!(
        validity.not_after.timestamp() - validity.not_before.timestamp(),
        7 * 86_400,
        "the parsed certificate must span exactly the requested lifetime"
    );
    assert_eq!(
        validity.not_before.timestamp(),
        issued.not_before.timestamp()
    );
    assert_eq!(validity.not_after.timestamp(), issued.not_after.timestamp());

    // No SANs requested -> no SAN extension on the leaf.
    assert!(
        cert_general_names(&cert).is_none(),
        "leaf must not carry a SAN extension the CSR/spec never asked for"
    );

    // subject_cn None keeps the CSR's CN.
    let cn = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .unwrap();
    assert_eq!(cn, "minimal.example");

    // The public key is still the CSR's (a P-256 point).
    match cert.public_key().parsed().unwrap() {
        x509_parser::public_key::PublicKey::EC(ec) => assert_eq!(ec.key_size(), 256),
        other => panic!("expected an EC public key, got {other:?}"),
    }
}

#[test]
fn test_issue_leaf_rejects_unusable_subject() {
    let mut ks = temp_keystore("cn-policy");
    let root = ed25519_root(&mut ks);
    let base = LeafSpec {
        sans: vec![],
        key_usages: vec![KeyUsagePurpose::DigitalSignature],
        ekus: vec![ExtKeyUsagePurpose::ServerAuth],
        key_type: KeyAlg::EcdsaP256,
        lifetime: chrono::Duration::days(30),
        subject_cn: None,
        serial: 7,
    };

    // CSR has a CN but the spec overrides it with whitespace: an empty
    // subject must not silently issue.
    let csr = mint_p256_csr(Some("has-cn.example"), &[]);
    let err = ws_ca::issue::sign_leaf_with(
        &root.cert_pem,
        &root.private_key_der,
        &csr,
        &LeafSpec {
            subject_cn: Some("   ".to_owned()),
            ..base.clone()
        },
    )
    .unwrap_err();
    assert!(
        matches!(err, CaError::X509(ref msg) if msg.contains("subject")),
        "blank subject_cn must be a typed X509 error, got {err:?}"
    );

    // CSR with an empty subject and no CN in the spec either: no usable
    // subject anywhere -> typed rejection, never an invalid certificate.
    let subject_less = mint_p256_csr(None, &[]);
    let err = ws_ca::issue::sign_leaf_with(
        &root.cert_pem,
        &root.private_key_der,
        &subject_less,
        &LeafSpec {
            subject_cn: None,
            ..base
        },
    )
    .unwrap_err();
    assert!(
        matches!(err, CaError::X509(ref msg) if msg.contains("subject")),
        "empty CSR subject with no override must be a typed X509 error, got {err:?}"
    );
}

#[test]
fn test_issue_leaf_serial_encodes_edge_values() {
    let mut ks = temp_keystore("serial-edges");
    let root = ed25519_root(&mut ks);
    let csr = mint_p256_csr(Some("serial.example"), &[]);
    let spec_for = |serial: u128| LeafSpec {
        sans: vec![],
        key_usages: vec![KeyUsagePurpose::DigitalSignature],
        ekus: vec![ExtKeyUsagePurpose::ServerAuth],
        key_type: KeyAlg::EcdsaP256,
        lifetime: chrono::Duration::days(30),
        subject_cn: None,
        serial,
    };

    // u128::MAX and 2^127: 16 bytes all set / high bit set — the case a
    // naive DER INTEGER writer would encode as negative. The positive
    // writer must prepend the 0x00 sign octet, and the parsed value still
    // round-trips to exactly the caller's serial. Smaller values (255)
    // cover the leading-zero-stripping path: DER canonicalizes to the
    // minimal positive encoding, so the parsed and re-encoded values must
    // compare equal, per-value, for every case.
    for serial in [
        u128::MAX,
        2u128.pow(127),
        u128::from(u8::MAX),
        0x0123_4567_89ab_cdef_0123_4567_89ab_cdef,
        u128::from(u16::MAX),
    ] {
        let issued = ws_ca::issue::sign_leaf_with(
            &root.cert_pem,
            &root.private_key_der,
            &csr,
            &spec_for(serial),
        )
        .unwrap();
        assert_eq!(issued.serial, serial);
        let cert = parse_cert(&issued.cert_pem);
        // The value must round-trip exactly (the raw octet count differs
        // for small serials: DER strips leading zeros and prepends the
        // sign octet only when the first data byte has its high bit set).
        assert_eq!(
            x509_parser::num_bigint::BigUint::from_bytes_be(&cert.serial.to_bytes_be()),
            x509_parser::num_bigint::BigUint::from(serial),
            "serial {serial} must round-trip through DER"
        );
        // RFC 5280 section 4.1.2.2: 20 octets at most — 17 for u128::MAX.
        assert!(cert.serial.to_bytes_be().len() <= 20);
    }

    // Serial 0 is not a positive integer (RFC 5280 section 4.1.2.2): it
    // must be a typed rejection, never an issued certificate.
    let err =
        ws_ca::issue::sign_leaf_with(&root.cert_pem, &root.private_key_der, &csr, &spec_for(0))
            .unwrap_err();
    assert!(
        matches!(err, CaError::X509(ref msg) if msg.contains("serial")),
        "serial 0 must be a typed X509 rejection, got {err:?}"
    );

    // Two consecutive issue calls share the CSR; the serials differ only
    // because the caller supplied different values (no minting here).
    let a =
        ws_ca::issue::sign_leaf_with(&root.cert_pem, &root.private_key_der, &csr, &spec_for(1000))
            .unwrap();
    let b =
        ws_ca::issue::sign_leaf_with(&root.cert_pem, &root.private_key_der, &csr, &spec_for(2000))
            .unwrap();
    assert_ne!(a.serial, b.serial);
}

/// Issue a leaf from an openssl-minted CSR of `alg`, and pin the full
/// algorithm mapping: the leaf's SPKI (algorithm OIDs + key bits) equals
/// the CSR's SPKI byte-for-byte, the root's key verifies the leaf's
/// signature, and the returned algorithm label round-trips through
/// `validate_csr`. This exercises `alg_name`'s OID arms and
/// `csr_public_key_data`'s algorithm mapping for every supported family
/// from a second, independent encoder.
fn issue_from_matrix_csr(
    root: &ws_ca::ca::CreatedCa,
    csr_pem: &str,
    expected_alg: &str,
    key_type: KeyAlg,
) {
    let info = validate_csr(csr_pem).unwrap();
    assert_eq!(info.public_key_alg, expected_alg);

    let spec = LeafSpec {
        sans: vec![],
        key_usages: vec![KeyUsagePurpose::DigitalSignature],
        ekus: vec![ExtKeyUsagePurpose::ServerAuth],
        // The pin matches the CSR's actual algorithm for each matrix row.
        key_type,
        lifetime: chrono::Duration::days(30),
        subject_cn: None,
        serial: 77,
    };
    let issued =
        ws_ca::issue::sign_leaf_with(&root.cert_pem, &root.private_key_der, csr_pem, &spec)
            .unwrap();
    assert_eq!(issued.serial, 77);

    let cert = parse_cert(&issued.cert_pem);
    let (_, csr_pem_block) = parse_x509_pem(csr_pem.as_bytes()).unwrap();
    let (_, csr) = X509CertificationRequest::from_der(csr_pem_block.contents.as_slice()).unwrap();
    let csr_spki = &csr.certification_request_info.subject_pki;
    // SPKI byte equality: leaf carries the requester's key, field by field.
    assert_eq!(
        cert.public_key().algorithm.algorithm,
        csr_spki.algorithm.algorithm,
        "{expected_alg}: leaf and CSR SPKI algorithm OIDs must match"
    );
    assert_eq!(
        cert.public_key().subject_public_key.data,
        csr_spki.subject_public_key.data,
        "{expected_alg}: leaf key bits must be the CSR's"
    );

    // The root's public key verifies the leaf's signature.
    let (_, root_pem) = parse_x509_pem(root.cert_pem.as_bytes()).unwrap();
    let root_cert = root_pem.parse_x509().unwrap();
    cert.verify_signature(Some(root_cert.public_key()))
        .unwrap_or_else(|e| panic!("{expected_alg} leaf must verify under the root's key: {e}"));
}

#[test]
fn test_issue_leaf_algorithm_matrix_from_openssl_csrs() {
    let mut ks = temp_keystore("alg-matrix");
    let root = ed25519_root(&mut ks);

    // One leaf per supported algorithm, each from a fresh openssl-minted
    // fixture (all `openssl req -verify` OK at generation time), each under
    // the matching profile pin.
    issue_from_matrix_csr(&root, MATRIX_ED25519_CSR_PEM, "Ed25519", KeyAlg::Ed25519);
    issue_from_matrix_csr(&root, MATRIX_P384_CSR_PEM, "ECDSA P-384", KeyAlg::EcdsaP384);
    issue_from_matrix_csr(&root, MATRIX_RSA2048_CSR_PEM, "RSA", KeyAlg::Rsa2048);
}

/// A non-positive lifetime would issue a certificate whose window never
/// opens (not_after at or before not_before): typed rejection, never
/// issuance.
#[test]
fn test_issue_leaf_refuses_non_positive_lifetime() {
    let mut ks = temp_keystore("zero-lifetime");
    let root = ed25519_root(&mut ks);
    let csr = mint_p256_csr(Some("expired.example"), &[]);

    for lifetime in [chrono::Duration::zero(), chrono::Duration::seconds(-86_400)] {
        let err = ws_ca::issue::sign_leaf_with(
            &root.cert_pem,
            &root.private_key_der,
            &csr,
            &LeafSpec {
                sans: vec![],
                key_usages: vec![KeyUsagePurpose::DigitalSignature],
                ekus: vec![ExtKeyUsagePurpose::ServerAuth],
                key_type: KeyAlg::EcdsaP256,
                lifetime,
                subject_cn: None,
                serial: 5,
            },
        )
        .unwrap_err();
        assert!(
            matches!(err, CaError::X509(ref msg) if msg.contains("lifetime")),
            "a non-positive lifetime must be a typed X509 rejection, got {err:?}"
        );
    }
}

#[test]
fn test_issue_leaf_keeps_csr_public_key_not_ca_key() {
    let mut ks = temp_keystore("key-binding");
    let root = ed25519_root(&mut ks);

    // Two CSRs with the same subject but different P-256 keys: the issued
    // leaf must contain the corresponding CSR's key, not the CA's or the
    // other request's.
    let csr_a = mint_p256_csr(Some("bind.example"), &[]);
    let csr_b = mint_p256_csr(Some("bind.example"), &[]);
    assert_ne!(csr_a, csr_b, "independent CSRs must differ");

    let issued_a = ws_ca::issue::sign_leaf_with(
        &root.cert_pem,
        &root.private_key_der,
        &csr_a,
        &LeafSpec {
            sans: vec![],
            key_usages: vec![KeyUsagePurpose::DigitalSignature],
            ekus: vec![ExtKeyUsagePurpose::ServerAuth],
            key_type: KeyAlg::EcdsaP256,
            lifetime: chrono::Duration::days(30),
            subject_cn: None,
            serial: 9001,
        },
    )
    .unwrap();

    let cert = parse_cert(&issued_a.cert_pem);

    // Parse the CSR that was actually signed and compare SPKI fields.
    let (_, csr_pem) = parse_x509_pem(csr_a.as_bytes()).unwrap();
    let (_, csr) = x509_parser::certification_request::X509CertificationRequest::from_der(
        csr_pem.contents.as_slice(),
    )
    .unwrap();
    let csr_spki = &csr.certification_request_info.subject_pki;

    assert_eq!(
        cert.public_key().algorithm.algorithm,
        csr_spki.algorithm.algorithm,
        "leaf and CSR SPKI algorithms must match"
    );
    assert_eq!(
        cert.public_key().subject_public_key.data,
        csr_spki.subject_public_key.data,
        "the leaf's public key must be the CSR's public key"
    );
    assert_ne!(
        cert.public_key().subject_public_key.data,
        root_cert_spki_public_bytes(&root.cert_pem),
        "the leaf must never embed the CA's own public key"
    );
}

/// The CA certificate's raw subject public key bits.
fn root_cert_spki_public_bytes(root_cert_pem: &str) -> Vec<u8> {
    let (_, pem) = parse_x509_pem(root_cert_pem.as_bytes()).unwrap();
    let cert = pem.parse_x509().unwrap();
    cert.public_key().subject_public_key.data.to_vec()
}

/// An end-entity certificate and its key, used as an ILLEGAL issuer.
fn end_entity_issuer(ks: &mut KeyStore) -> (String, Vec<u8>) {
    let root = ed25519_root(ks);
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params = rcgen::CertificateParams::default();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "not-a-ca.example");
    params.subject_alt_names = vec![rcgen::SanType::DnsName(
        "not-a-ca.example".try_into().unwrap(),
    )];
    let csr = params.serialize_request(&key_pair).unwrap();

    let issued = ws_ca::issue::sign_leaf_with(
        &root.cert_pem,
        &root.private_key_der,
        &csr.pem().unwrap(),
        &LeafSpec {
            sans: vec![SanEntry::Dns("not-a-ca.example".to_owned())],
            key_usages: vec![KeyUsagePurpose::DigitalSignature],
            ekus: vec![ExtKeyUsagePurpose::ServerAuth],
            key_type: KeyAlg::EcdsaP256,
            lifetime: chrono::Duration::days(30),
            subject_cn: None,
            serial: 0x4321,
        },
    )
    .expect("issue the end-entity certificate");
    (issued.cert_pem, key_pair.serialize_der())
}

/// An end-entity certificate is never a valid issuer: a leaf signed by
/// one produces a chain that relying parties reject ("invalid CA
/// certificate" / "key usage does not include certificate signing").
#[test]
fn test_issue_leaf_from_non_ca_issuer_is_refused() {
    let mut ks = temp_keystore("non-ca-issuer");
    let (leaf_pem, leaf_key) = end_entity_issuer(&mut ks);
    let csr = mint_p256_csr(Some("victim.example"), &[]);

    let err = ws_ca::issue::sign_leaf_with(
        &leaf_pem,
        &leaf_key,
        &csr,
        &LeafSpec {
            sans: vec![],
            key_usages: vec![KeyUsagePurpose::DigitalSignature],
            ekus: vec![ExtKeyUsagePurpose::ServerAuth],
            key_type: KeyAlg::EcdsaP256,
            lifetime: chrono::Duration::days(30),
            subject_cn: None,
            serial: 0x1111,
        },
    )
    .expect_err("an end-entity issuer must be refused");
    match err {
        CaError::X509(msg) => assert!(
            msg.contains("not a CA"),
            "the refusal must say the issuer is not a CA, got: {msg}"
        ),
        other => panic!("expected a typed CaError::X509, got {other:?}"),
    }
}

/// A leaf whose lifetime spans beyond the issuing CA's `notAfter` is
/// REFUSED — Plan 1 silently clamped it, and a certificate that silently
/// differs from its profile is a policy violation invisible to both the
/// caller and the auditor. The refusal names both instants.
#[test]
fn test_issue_leaf_refuses_lifetime_beyond_ca_not_after() {
    let mut ks = temp_keystore("leaf-beyond-ca");
    let root = ed25519_root(&mut ks);
    let csr = mint_p256_csr(Some("beyond.example"), &[]);

    // Ask for a leaf that outlives the 10-year root.
    let lifetime = chrono::Duration::days(7300);
    // ws-ca computes not_before internally (midnight UTC one day before
    // today); recompute the same instant here so the requested not_after
    // — the one the engine would have baked into the certificate — can be
    // named in the assertions.
    let not_before = (chrono::Utc::now() - chrono::Duration::days(1))
        .date_naive()
        .and_hms_opt(0, 0, 0)
        .unwrap()
        .and_utc();
    let requested_not_after = not_before + lifetime;

    let err = ws_ca::issue::sign_leaf_with(
        &root.cert_pem,
        &root.private_key_der,
        &csr,
        &LeafSpec {
            sans: vec![],
            key_usages: vec![KeyUsagePurpose::DigitalSignature],
            ekus: vec![ExtKeyUsagePurpose::ServerAuth],
            key_type: KeyAlg::EcdsaP256,
            lifetime,
            subject_cn: None,
            serial: 0x2222,
        },
    )
    .unwrap_err();
    match err {
        CaError::X509(msg) => {
            let ca_not_after = parse_cert(&root.cert_pem).validity().not_after.timestamp();
            assert!(
                msg.contains(&requested_not_after.timestamp().to_string()),
                "the refusal must name the leaf's requested not_after \
                 ({requested_not_after}), got: {msg}"
            );
            assert!(
                msg.contains(&ca_not_after.to_string()),
                "the refusal must name the CA's not_after ({ca_not_after}), got: {msg}"
            );
        }
        other => panic!("expected a typed CaError::X509, got {other:?}"),
    }
}

/// A leaf with pinned EKUs carries the extendedKeyUsage extension with
/// exactly those purposes.
#[test]
fn test_issue_leaf_carries_eku_extension() {
    let mut ks = temp_keystore("eku-carried");
    let root = ed25519_root(&mut ks);
    let csr = mint_p256_csr(Some("eku.example"), &[]);

    let issued = ws_ca::issue::sign_leaf_with(
        &root.cert_pem,
        &root.private_key_der,
        &csr,
        &LeafSpec {
            sans: vec![],
            key_usages: vec![KeyUsagePurpose::DigitalSignature],
            ekus: vec![
                ExtKeyUsagePurpose::ServerAuth,
                ExtKeyUsagePurpose::ClientAuth,
                ExtKeyUsagePurpose::TimeStamping,
            ],
            key_type: KeyAlg::EcdsaP256,
            lifetime: chrono::Duration::days(30),
            subject_cn: None,
            serial: 0xE0,
        },
    )
    .unwrap();

    let cert = parse_cert(&issued.cert_pem);
    let eku = cert
        .extended_key_usage()
        .unwrap()
        .expect("the extendedKeyUsage extension must be present");
    assert!(eku.value.server_auth, "EKU must carry id-kp-serverAuth");
    assert!(eku.value.client_auth, "EKU must carry id-kp-clientAuth");
    assert!(eku.value.time_stamping, "EKU must carry id-kp-timeStamping");
    assert!(
        !eku.value.code_signing && !eku.value.email_protection && !eku.value.ocsp_signing,
        "unpinned EKU purposes must be absent"
    );
}

/// An empty EKU list is illegal: an ABSENT extendedKeyUsage extension is
/// more permissive than any pinned list (RFC 5280 section 4.2.1.12 — a
/// certificate without it is usable for every purpose), so "no EKUs" can
/// only be a caller bug, never a profile. Typed rejection, never issuance.
#[test]
fn test_issue_leaf_refuses_empty_eku_list() {
    let mut ks = temp_keystore("empty-eku");
    let root = ed25519_root(&mut ks);
    let csr = mint_p256_csr(Some("no-eku.example"), &[]);
    let err = ws_ca::issue::sign_leaf_with(
        &root.cert_pem,
        &root.private_key_der,
        &csr,
        &LeafSpec {
            sans: vec![],
            key_usages: vec![KeyUsagePurpose::DigitalSignature],
            ekus: vec![],
            key_type: KeyAlg::EcdsaP256,
            lifetime: chrono::Duration::days(30),
            subject_cn: None,
            serial: 0xE1,
        },
    )
    .unwrap_err();
    assert!(
        matches!(err, CaError::X509(ref msg) if msg.contains("extendedKeyUsage")),
        "an empty EKU list must be a typed X509 rejection, got {err:?}"
    );
}

/// An empty key-usage list is illegal for the same reason: an ABSENT
/// keyUsage extension makes the certificate UNRESTRICTED (RFC 5280
/// section 4.2.1.3), which is more permissive than any pinned list.
#[test]
fn test_issue_leaf_refuses_empty_key_usage_list() {
    let mut ks = temp_keystore("empty-ku");
    let root = ed25519_root(&mut ks);
    let csr = mint_p256_csr(Some("no-ku.example"), &[]);
    let err = ws_ca::issue::sign_leaf_with(
        &root.cert_pem,
        &root.private_key_der,
        &csr,
        &LeafSpec {
            sans: vec![],
            key_usages: vec![],
            ekus: vec![ExtKeyUsagePurpose::ServerAuth],
            key_type: KeyAlg::EcdsaP256,
            lifetime: chrono::Duration::days(30),
            subject_cn: None,
            serial: 0xE1,
        },
    )
    .unwrap_err();
    assert!(
        matches!(err, CaError::X509(ref msg) if msg.contains("keyUsage")),
        "an empty key-usage list must be a typed X509 rejection, got {err:?}"
    );
}

/// The profile's key_type pin is enforced against the CSR's actual key:
/// a matching pin issues; a mismatched family, or an RSA key whose
/// modulus size differs from the pinned size, is a typed rejection —
/// the pin matches EXACTLY (RSA included), so the deliberately narrowed
/// accepted set cannot be widened by a stronger-than-pinned key.
#[test]
fn test_issue_leaf_key_type_pin() {
    let mut ks = temp_keystore("key-pin");
    let root = ed25519_root(&mut ks);
    let p256_csr = mint_p256_csr(Some("pin.example"), &[]);

    let spec_for = |key_type: KeyAlg, serial: u128| LeafSpec {
        sans: vec![],
        key_usages: vec![KeyUsagePurpose::DigitalSignature],
        ekus: vec![ExtKeyUsagePurpose::ServerAuth],
        key_type,
        lifetime: chrono::Duration::days(30),
        subject_cn: None,
        serial,
    };

    // Matching pin: a P-256 CSR against an EcdsaP256 profile issues.
    let issued = ws_ca::issue::sign_leaf_with(
        &root.cert_pem,
        &root.private_key_der,
        &p256_csr,
        &spec_for(KeyAlg::EcdsaP256, 0xE2),
    )
    .unwrap();
    assert_eq!(issued.serial, 0xE2);

    // Mismatched family: a P-256 CSR against an Rsa2048 profile is a
    // typed rejection naming both the CSR's algorithm and the pin.
    let err = ws_ca::issue::sign_leaf_with(
        &root.cert_pem,
        &root.private_key_der,
        &p256_csr,
        &spec_for(KeyAlg::Rsa2048, 0xE3),
    )
    .unwrap_err();
    assert!(
        matches!(err, CaError::UnsupportedKeyType(ref msg)
            if msg.contains("RSA") && msg.contains("P-256")),
        "a P-256 CSR under an Rsa2048 pin must be an UnsupportedKeyType naming both \
         algorithms, got {err:?}"
    );

    // Wrong modulus size, weaker side: an RSA-2048 CSR against an
    // Rsa3072 profile — the family matches, the size does not.
    let err = ws_ca::issue::sign_leaf_with(
        &root.cert_pem,
        &root.private_key_der,
        MATRIX_RSA2048_CSR_PEM,
        &spec_for(KeyAlg::Rsa3072, 0xE4),
    )
    .unwrap_err();
    assert!(
        matches!(err, CaError::UnsupportedKeyType(ref msg) if msg.contains("3072")),
        "an RSA-2048 CSR under an Rsa3072 pin must be refused citing the pinned \
         size, got {err:?}"
    );

    // Wrong modulus size, stronger side (the exact-match rule): an
    // RSA-3072 CSR against an Rsa2048 profile is refused too. A stronger
    // key than pinned is STILL a policy violation — the cert row and the
    // audit record would read `rsa2048` while the issued key is 3072
    // bits, and nothing an auditor can see marks the contradiction.
    let err = ws_ca::issue::sign_leaf_with(
        &root.cert_pem,
        &root.private_key_der,
        MATRIX_RSA3072_CSR_PEM,
        &spec_for(KeyAlg::Rsa2048, 0xE6),
    )
    .unwrap_err();
    assert!(
        matches!(err, CaError::UnsupportedKeyType(ref msg) if msg.contains("2048")),
        "an RSA-3072 CSR under an Rsa2048 pin must be refused citing the pinned \
         size, got {err:?}"
    );

    // The matching RSA pins issue: each CSR under the pin of its exact
    // size.
    let issued = ws_ca::issue::sign_leaf_with(
        &root.cert_pem,
        &root.private_key_der,
        MATRIX_RSA2048_CSR_PEM,
        &spec_for(KeyAlg::Rsa2048, 0xE5),
    )
    .unwrap();
    assert_eq!(issued.serial, 0xE5);
    let issued = ws_ca::issue::sign_leaf_with(
        &root.cert_pem,
        &root.private_key_der,
        MATRIX_RSA3072_CSR_PEM,
        &spec_for(KeyAlg::Rsa3072, 0xE7),
    )
    .unwrap();
    assert_eq!(issued.serial, 0xE7);
}

/// The boundary converters map every Wardstone variant onto the engine's
/// enum, by value. (Free functions on purpose: a method would put `rcgen`
/// into `ws-core`, and a `From` impl would violate the orphan rule.)
#[test]
fn test_key_usage_and_eku_converters_map_every_variant() {
    assert_eq!(
        key_usage_to_rcgen(KeyUsagePurpose::DigitalSignature),
        rcgen::KeyUsagePurpose::DigitalSignature
    );
    assert_eq!(
        key_usage_to_rcgen(KeyUsagePurpose::KeyEncipherment),
        rcgen::KeyUsagePurpose::KeyEncipherment
    );
    assert_eq!(
        key_usage_to_rcgen(KeyUsagePurpose::DataEncipherment),
        rcgen::KeyUsagePurpose::DataEncipherment
    );
    assert_eq!(
        key_usage_to_rcgen(KeyUsagePurpose::KeyAgreement),
        rcgen::KeyUsagePurpose::KeyAgreement
    );
    assert_eq!(
        key_usage_to_rcgen(KeyUsagePurpose::KeyCertSign),
        rcgen::KeyUsagePurpose::KeyCertSign
    );
    assert_eq!(
        key_usage_to_rcgen(KeyUsagePurpose::CrlSign),
        rcgen::KeyUsagePurpose::CrlSign
    );
    assert_eq!(
        key_usage_to_rcgen(KeyUsagePurpose::ContentCommitment),
        rcgen::KeyUsagePurpose::ContentCommitment
    );
    assert_eq!(
        key_usage_to_rcgen(KeyUsagePurpose::EncipherOnly),
        rcgen::KeyUsagePurpose::EncipherOnly
    );
    assert_eq!(
        key_usage_to_rcgen(KeyUsagePurpose::DecipherOnly),
        rcgen::KeyUsagePurpose::DecipherOnly
    );

    assert_eq!(
        eku_to_rcgen(ExtKeyUsagePurpose::ServerAuth),
        rcgen::ExtendedKeyUsagePurpose::ServerAuth
    );
    assert_eq!(
        eku_to_rcgen(ExtKeyUsagePurpose::ClientAuth),
        rcgen::ExtendedKeyUsagePurpose::ClientAuth
    );
    assert_eq!(
        eku_to_rcgen(ExtKeyUsagePurpose::CodeSigning),
        rcgen::ExtendedKeyUsagePurpose::CodeSigning
    );
    assert_eq!(
        eku_to_rcgen(ExtKeyUsagePurpose::EmailProtection),
        rcgen::ExtendedKeyUsagePurpose::EmailProtection
    );
    assert_eq!(
        eku_to_rcgen(ExtKeyUsagePurpose::OcspSigning),
        rcgen::ExtendedKeyUsagePurpose::OcspSigning
    );
    assert_eq!(
        eku_to_rcgen(ExtKeyUsagePurpose::TimeStamping),
        rcgen::ExtendedKeyUsagePurpose::TimeStamping
    );
}

/// A leaf issued by an ECDSA P-256 root CA: the leaf's SIGNATURE ALGORITHM
/// follows the CA's key (ecdsa-with-SHA256, OID 1.2.840.10045.4.3.2) and
/// the CA's public key verifies the leaf — issuance works against an ECDSA
/// CA with no `UnsupportedKeyType`. A behavior pin for the CRL/OCSP twins:
/// wherever a CA signs, the algorithm choice comes from the CA key.
#[test]
fn test_leaf_signed_by_ecdsa_root_follows_the_ca_algorithm() {
    let mut ks = temp_keystore("leaf-from-ecdsa-root");
    let root = create_root(
        &CaSpec {
            name: "root".to_owned(),
            subject: "Wardstone Test Root ECDSA".to_owned(),
            key_type: KeyAlg::EcdsaP256,
            lifetime: CaLifetime::Root,
        },
        &mut ks,
    )
    .unwrap();

    let csr = mint_p256_csr(
        Some("leaf.example.test"),
        &[SanEntry::Dns("leaf.example.test".to_owned())],
    );
    let leaf = ws_ca::issue::sign_leaf_with(
        &root.cert_pem,
        &root.private_key_der,
        &csr,
        &LeafSpec {
            sans: vec![SanEntry::Dns("leaf.example.test".to_owned())],
            key_usages: vec![KeyUsagePurpose::DigitalSignature],
            ekus: vec![ExtKeyUsagePurpose::ServerAuth],
            key_type: KeyAlg::EcdsaP256,
            lifetime: chrono::Duration::days(30),
            subject_cn: Some("leaf.example.test".to_string()),
            serial: 1,
        },
    )
    .expect("an ECDSA CA signs a leaf; the CSR gate accepts a supported leaf key");

    let leaf_cert = parse_cert(&leaf.cert_pem);
    assert_eq!(
        leaf_cert.signature_algorithm.algorithm.to_id_string(),
        "1.2.840.10045.4.3.2",
        "the leaf signature algorithm follows the CA key, not the leaf key"
    );

    let root_cert = parse_cert(&root.cert_pem);
    leaf_cert
        .verify_signature(Some(root_cert.public_key()))
        .expect("the ECDSA root's public key must verify the leaf's signature");

    // The CSR's public key (a P-256 point) is the leaf's public key, and
    // the requested SAN propagated.
    match leaf_cert.public_key().parsed().unwrap() {
        x509_parser::public_key::PublicKey::EC(ec) => assert_eq!(ec.key_size(), 256),
        other => panic!("expected an EC public key, got {other:?}"),
    }
    assert_eq!(
        cert_general_names(&leaf_cert).and_then(|names| match names.first() {
            Some(GeneralName::DNSName(d)) => Some(*d),
            _ => None,
        }),
        Some("leaf.example.test"),
        "the CSR's SAN lands on the issued leaf"
    );

    // The discriminating case: an RSA-2048 leaf issued by the ECDSA CA.
    // The leaf's OWN key is RSA — if the signature algorithm followed the
    // LEAF key it would be RSA; it must be ecdsa-with-SHA256, proving the
    // signature follows the CA key.
    let rsa_leaf = ws_ca::issue::sign_leaf_with(
        &root.cert_pem,
        &root.private_key_der,
        MATRIX_RSA2048_CSR_PEM,
        &LeafSpec {
            sans: vec![],
            key_usages: vec![KeyUsagePurpose::DigitalSignature],
            ekus: vec![ExtKeyUsagePurpose::ServerAuth],
            key_type: KeyAlg::Rsa2048,
            lifetime: chrono::Duration::days(30),
            subject_cn: Some("matrix-rs2048.example".to_string()),
            serial: 2,
        },
    )
    .expect("the ECDSA CA also signs an rsa2048 leaf");
    let rsa_leaf_cert = parse_cert(&rsa_leaf.cert_pem);
    assert_eq!(
        rsa_leaf_cert.signature_algorithm.algorithm.to_id_string(),
        "1.2.840.10045.4.3.2",
        "the RSA leaf issued by the ECDSA CA is ECDSA-signed — algorithm \
         follows the CA key, not the leaf key"
    );
    match rsa_leaf_cert.public_key().parsed().unwrap() {
        x509_parser::public_key::PublicKey::RSA(k) => assert_eq!(k.key_size(), 2048),
        other => panic!("expected an RSA public key, got {other:?}"),
    }
    rsa_leaf_cert
        .verify_signature(Some(root_cert.public_key()))
        .expect("the ECDSA root's public key must verify the RSA leaf's signature");
}

/// Invariant 8: an RSA-4096 CSR is refused by an Rsa2048 pin and by an
/// Rsa3072 pin with the typed pin-mismatch error naming the pinned size —
/// exact match, never a clamp.
#[test]
fn rsa4096_csr_is_refused_by_an_rsa2048_pin_and_by_an_rsa3072_pin() {
    let mut ks = temp_keystore("rsa4096-refused");
    let root = ed25519_root(&mut ks);
    for (pin, pinned_bits, serial) in [
        (KeyAlg::Rsa2048, "2048", 0xF1u128),
        (KeyAlg::Rsa3072, "3072", 0xF2u128),
    ] {
        let spec = LeafSpec {
            sans: vec![],
            key_usages: vec![KeyUsagePurpose::DigitalSignature],
            ekus: vec![ExtKeyUsagePurpose::ServerAuth],
            key_type: pin,
            lifetime: chrono::Duration::days(30),
            subject_cn: None,
            serial,
        };
        let err = ws_ca::issue::sign_leaf_with(
            &root.cert_pem,
            &root.private_key_der,
            MATRIX_RSA4096_CSR_PEM,
            &spec,
        )
        .unwrap_err();
        assert!(
            matches!(err, CaError::UnsupportedKeyType(ref msg) if msg.contains(pinned_bits)),
            "an RSA-4096 CSR under the {pin:?} pin must be refused citing the pinned size, got {err:?}"
        );
    }
}

#[test]
fn rsa4096_csr_is_accepted_by_an_rsa4096_pin() {
    let mut ks = temp_keystore("rsa4096-accepted");
    let root = ed25519_root(&mut ks);
    issue_from_matrix_csr(&root, MATRIX_RSA4096_CSR_PEM, "RSA", KeyAlg::Rsa4096);
}

#[test]
fn spki_names_are_registered_exactly() {
    assert!(spki_name_is_registered("Ed25519"));
    assert!(spki_name_is_registered("ECDSA P-256"));
    assert!(spki_name_is_registered("ECDSA P-384"));
    assert!(spki_name_is_registered("RSA"));
    for no in [
        "ECDSA P-521",
        "Ed448",
        "RSA-PSS",
        "DSA",
        "dilithium",
        "rsa",
        "ed25519",
    ] {
        assert!(!spki_name_is_registered(no), "{no}");
    }
}

fn rsa2048_spec() -> LeafSpec {
    LeafSpec {
        sans: vec![SanEntry::Dns("sha1.test".to_owned())],
        key_usages: vec![KeyUsagePurpose::DigitalSignature],
        ekus: vec![ExtKeyUsagePurpose::ServerAuth],
        key_type: KeyAlg::Rsa2048,
        lifetime: chrono::Duration::days(30),
        subject_cn: None,
        serial: 5,
    }
}

/// The owner's carve-out: a SHA-1 CSR self-signature is only a proof of
/// possession, so a good key is issued — signed by the CA with the CA's own
/// strong algorithm — and the weak signature is reported.
#[test]
fn sha1_signed_csr_with_a_good_key_is_issued_with_sha256_and_flagged() {
    let mut ks = temp_keystore("sha1-csr");
    let root = ed25519_root(&mut ks);
    let issued = ws_ca::issue::sign_leaf_with(
        &root.cert_pem,
        &root.private_key_der,
        RSA2048_SHA1_CSR_PEM,
        &rsa2048_spec(),
    )
    .expect("a SHA-1 CSR over a good key is issued");
    assert_eq!(
        issued.warnings,
        vec![ws_ca::issue::IssuanceWarning::WeakCsrSignature]
    );
    assert_eq!(issued.warnings[0].as_str(), "weak_csr_signature");

    let cert = parse_cert(&issued.cert_pem);
    // The certificate's own signature is the CA's (Ed25519), never SHA-1.
    assert_eq!(
        cert.signature_algorithm.algorithm.to_id_string(),
        "1.3.101.112"
    );
    let (_, root_pem) = parse_x509_pem(root.cert_pem.as_bytes()).unwrap();
    let root_cert = root_pem.parse_x509().unwrap();
    cert.verify_signature(Some(root_cert.public_key()))
        .expect("the issued leaf verifies under the root");
}

/// A SHA-256 CSR carries no warning.
#[test]
fn a_strong_csr_signature_carries_no_warning() {
    let mut ks = temp_keystore("strong-csr");
    let root = ed25519_root(&mut ks);
    let issued = ws_ca::issue::sign_leaf_with(
        &root.cert_pem,
        &root.private_key_der,
        MATRIX_RSA2048_CSR_PEM,
        &rsa2048_spec(),
    )
    .unwrap();
    assert!(issued.warnings.is_empty());
}

#[test]
fn rsa1024_csr_is_refused_with_rsa_below_floor() {
    let mut ks = temp_keystore("rsa1024-policy");
    let root = ed25519_root(&mut ks);
    let err = ws_ca::issue::sign_leaf_with(
        &root.cert_pem,
        &root.private_key_der,
        RSA1024_CSR_PEM,
        &rsa2048_spec(),
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            CaError::PolicyRefused {
                code: "rsa_below_floor",
                ..
            }
        ),
        "got {err:?}"
    );
}

#[test]
fn md5_signed_csr_is_refused() {
    let mut ks = temp_keystore("md5-csr");
    let root = ed25519_root(&mut ks);
    let err = ws_ca::issue::sign_leaf_with(
        &root.cert_pem,
        &root.private_key_der,
        RSA2048_MD5_CSR_PEM,
        &rsa2048_spec(),
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            CaError::PolicyRefused {
                code: "broken_signature_algorithm",
                ..
            }
        ),
        "got {err:?}"
    );
}

/// Policy is consulted before Wardstone signs anything: a SHA-1 signing
/// purpose is a typed policy refusal, never an identifier.
#[test]
fn a_refused_signature_algorithm_is_never_signed() {
    let err = ws_ca::sigalg::check_signature_oid(
        "1.2.840.113549.1.1.5",
        ws_core::policy::Purpose::SignCertificate,
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            CaError::PolicyRefused {
                code: "broken_signature_algorithm",
                ..
            }
        ),
        "got {err:?}"
    );
}
