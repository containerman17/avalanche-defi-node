//! TLS 1.3 client config. Like avalanchego (`network/peer/tls_config.go`):
//! no CA check, any self-signed certificate with an ECDSA P-256 or RSA
//! 2048/4096 key; the node ID is the hash of the certificate. We still check
//! the server's handshake signature with the certificate's key, so the node
//! ID is proven.

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};

use crate::keys::Identity;

const OID_EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

/// Read one DER TLV; returns (tag, content, rest).
fn tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, b) = b.split_first()?;
    let (&l0, mut b) = b.split_first()?;
    let len = if l0 < 0x80 {
        l0 as usize
    } else {
        let n = (l0 & 0x7f) as usize;
        if n == 0 || n > 3 || b.len() < n {
            return None;
        }
        let mut l = 0usize;
        for &x in &b[..n] {
            l = (l << 8) | x as usize;
        }
        b = &b[n..];
        l
    };
    if b.len() < len {
        return None;
    }
    Some((tag, &b[..len], &b[len..]))
}

pub enum PeerKey<'a> {
    /// uncompressed EC point
    Ec(&'a [u8]),
    /// RSAPublicKey DER
    Rsa(&'a [u8]),
}

/// The public key of a staking certificate, walking the DER as
/// `staking/parse.go` ParseCertificate does.
pub fn cert_public_key(der: &[u8]) -> Option<PeerKey<'_>> {
    if der.len() > 2048 {
        return None; // staking.MaxCertificateLen
    }
    let (_, cert, _) = tlv(der)?;
    let (_, mut tbs, _) = tlv(cert)?;
    if tbs.first() == Some(&0xa0) {
        tbs = tlv(tbs)?.2; // version
    }
    for _ in 0..5 {
        // serial, sig alg, issuer, validity, subject
        tbs = tlv(tbs)?.2;
    }
    let (_, spki, _) = tlv(tbs)?;
    let (_, alg, rest) = tlv(spki)?;
    let (_, oid, _) = tlv(alg)?;
    let (tag, bits, _) = tlv(rest)?;
    if tag != 0x03 || bits.first() != Some(&0) {
        return None;
    }
    let key = &bits[1..];
    if oid == OID_EC {
        Some(PeerKey::Ec(key))
    } else if oid == OID_RSA {
        Some(PeerKey::Rsa(key))
    } else {
        None
    }
}

/// Check `sig` over `msg` with the certificate key (handshake signatures and
/// signed IPs).
pub fn verify_with_cert(cert: &[u8], scheme: SignatureScheme, msg: &[u8], sig: &[u8]) -> bool {
    use ring::signature as s;
    let Some(k) = cert_public_key(cert) else { return false };
    let alg: &dyn s::VerificationAlgorithm = match (&k, scheme) {
        (PeerKey::Ec(_), SignatureScheme::ECDSA_NISTP256_SHA256) => &s::ECDSA_P256_SHA256_ASN1,
        (PeerKey::Rsa(_), SignatureScheme::RSA_PSS_SHA256) => &s::RSA_PSS_2048_8192_SHA256,
        (PeerKey::Rsa(_), SignatureScheme::RSA_PSS_SHA384) => &s::RSA_PSS_2048_8192_SHA384,
        (PeerKey::Rsa(_), SignatureScheme::RSA_PSS_SHA512) => &s::RSA_PSS_2048_8192_SHA512,
        (PeerKey::Rsa(_), SignatureScheme::RSA_PKCS1_SHA256) => &s::RSA_PKCS1_2048_8192_SHA256,
        _ => return false,
    };
    let key = match k {
        PeerKey::Ec(b) | PeerKey::Rsa(b) => b,
    };
    s::UnparsedPublicKey::new(alg, key).verify(msg, sig).is_ok()
}

#[derive(Debug)]
struct AnyCert;

impl ServerCertVerifier for AnyCert {
    fn verify_server_cert(&self, end: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        if cert_public_key(end).is_none() {
            return Err(rustls::Error::General("unsupported staking certificate".into()));
        }
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 not allowed".into()))
    }
    fn verify_tls13_signature(&self, msg: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        if verify_with_cert(cert, dss.scheme, msg, dss.signature()) {
            Ok(HandshakeSignatureValid::assertion())
        } else {
            Err(rustls::Error::General("bad handshake signature".into()))
        }
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256, SignatureScheme::RSA_PSS_SHA256, SignatureScheme::RSA_PSS_SHA384, SignatureScheme::RSA_PSS_SHA512]
    }
}

pub fn client_config(id: &Identity) -> Arc<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cert = CertificateDer::from(id.cert_der.clone());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(id.tls_pkcs8.clone()));
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCert))
        .with_client_auth_cert(vec![cert], key)
        .expect("client cert");
    cfg.resumption = rustls::client::Resumption::disabled();
    cfg.enable_sni = false;
    Arc::new(cfg)
}
