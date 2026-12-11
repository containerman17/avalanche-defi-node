//! Throwaway identity: ECDSA P-256 TLS key with a self-signed staking
//! certificate, and a BLS key. Both made at first start and kept in one file.
//!
//! The certificate has the shape avalanchego makes (`staking/tls.go`
//! NewCertAndKeyBytes): serial 0, empty issuer and subject, not before
//! 1999-12-31, not after 2099-12-31, key usage digitalSignature, basic
//! constraints, ECDSA-SHA256 self signature.

use std::io::{self, Write};
use std::path::Path;

use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

use crate::ids::NodeId;

const TBS_PREFIX: &str = "3081b7a003020102020100300a06082a8648ce3d04030230003020170d3939313233313030303030305a180f32303939313233313030303030305a30003059301306072a8648ce3d020106082a8648ce3d030107034200";
const TBS_SUFFIX: &str = "a320301e300e0603551d0f0101ff040403020780300c0603551d130101ff04023000";
const SIG_ALG: &str = "300a06082a8648ce3d040302";

/// BLS proof-of-possession ciphersuite (`utils/crypto/bls/ciphersuite.go`).
pub const BLS_POP_DST: &[u8] = b"BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

fn der_len(n: usize, out: &mut Vec<u8>) {
    if n < 128 {
        out.push(n as u8);
    } else if n < 256 {
        out.extend_from_slice(&[0x81, n as u8]);
    } else {
        out.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]);
    }
}

pub struct Identity {
    pub tls_pkcs8: Vec<u8>,
    pub cert_der: Vec<u8>,
    pub bls_sk: blst::min_pk::SecretKey,
    pub node_id: NodeId,
    key: EcdsaKeyPair,
}

impl Identity {
    /// Make a new random identity.
    pub fn generate() -> Identity {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).expect("keygen");
        let ikm: [u8; 32] = ring::rand::generate(&rng).expect("rng").expose();
        let bls_sk = blst::min_pk::SecretKey::key_gen(&ikm, &[]).expect("bls keygen");
        Identity::from_parts(pkcs8.as_ref().to_vec(), None, bls_sk).expect("own key")
    }

    /// Build from a PKCS#8 key; makes the certificate if `cert` is None.
    pub fn from_parts(tls_pkcs8: Vec<u8>, cert: Option<Vec<u8>>, bls_sk: blst::min_pk::SecretKey) -> Option<Identity> {
        let rng = SystemRandom::new();
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &tls_pkcs8, &rng).ok()?;
        let cert_der = match cert {
            Some(c) => c,
            None => make_cert(&key),
        };
        let node_id = NodeId::from_cert(&cert_der);
        Some(Identity { tls_pkcs8, cert_der, bls_sk, node_id, key })
    }

    /// Load `dir/avanet.key`, or make it (mode 0600) at first start.
    pub fn load_or_create(dir: &Path) -> io::Result<Identity> {
        let p = dir.join("avanet.key");
        if let Ok(s) = std::fs::read_to_string(&p) {
            let mut pk = None;
            let mut cert = None;
            let mut bls = None;
            for l in s.lines() {
                let mut it = l.split_whitespace();
                match (it.next(), it.next()) {
                    (Some("tls_pkcs8"), Some(v)) => pk = unhex(v),
                    (Some("cert"), Some(v)) => cert = unhex(v),
                    (Some("bls_sk"), Some(v)) => bls = unhex(v).and_then(|b| blst::min_pk::SecretKey::from_bytes(&b).ok()),
                    _ => {}
                }
            }
            let bad = || io::Error::new(io::ErrorKind::InvalidData, format!("bad key file {}", p.display()));
            return Identity::from_parts(pk.ok_or_else(bad)?, Some(cert.ok_or_else(bad)?), bls.ok_or_else(bad)?).ok_or_else(bad);
        }
        std::fs::create_dir_all(dir)?;
        let id = Identity::generate();
        let tmp = dir.join("avanet.key.tmp");
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
            writeln!(f, "# avanet throwaway identity {}", id.node_id)?;
            writeln!(f, "tls_pkcs8 {}", hex(&id.tls_pkcs8))?;
            writeln!(f, "cert {}", hex(&id.cert_der))?;
            writeln!(f, "bls_sk {}", hex(&id.bls_sk.to_bytes()))?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, &p)?;
        Ok(id)
    }

    pub fn tls_public_key(&self) -> &[u8] {
        self.key.public_key().as_ref()
    }

    pub fn bls_public_key(&self) -> [u8; 48] {
        self.bls_sk.sk_to_pk().compress()
    }

    /// ECDSA-SHA256 (ASN.1) signature with the TLS key.
    pub fn sign_tls(&self, msg: &[u8]) -> Vec<u8> {
        self.key.sign(&SystemRandom::new(), msg).expect("sign").as_ref().to_vec()
    }

    pub fn sign_bls_pop(&self, msg: &[u8]) -> [u8; 96] {
        self.bls_sk.sign(msg, BLS_POP_DST, &[]).compress()
    }

    /// Signed IP: (unsigned bytes, TLS signature, BLS signature) for the
    /// handshake (`network/peer/ip.go` UnsignedIP.bytes and Sign).
    pub fn sign_ip(&self, ip: std::net::IpAddr, port: u16, timestamp: u64) -> (Vec<u8>, Vec<u8>, [u8; 96]) {
        let u = unsigned_ip_bytes(ip, port, timestamp);
        let tls = self.sign_tls(&u);
        let bls = self.sign_bls_pop(&u);
        (u, tls, bls)
    }
}

/// 16-byte IP (IPv4 mapped), 2-byte port BE, 8-byte timestamp BE.
pub fn unsigned_ip_bytes(ip: std::net::IpAddr, port: u16, timestamp: u64) -> Vec<u8> {
    let a = match ip {
        std::net::IpAddr::V4(v) => v.to_ipv6_mapped().octets(),
        std::net::IpAddr::V6(v) => v.octets(),
    };
    let mut u = Vec::with_capacity(26);
    u.extend_from_slice(&a);
    u.extend_from_slice(&port.to_be_bytes());
    u.extend_from_slice(&timestamp.to_be_bytes());
    u
}

fn make_cert(key: &EcdsaKeyPair) -> Vec<u8> {
    let mut tbs = unhex(TBS_PREFIX).unwrap();
    tbs.extend_from_slice(key.public_key().as_ref()); // 65-byte uncompressed point
    tbs.extend_from_slice(&unhex(TBS_SUFFIX).unwrap());
    let sig = key.sign(&SystemRandom::new(), &tbs).expect("sign cert");
    let sig = sig.as_ref();
    let mut body = tbs;
    body.extend_from_slice(&unhex(SIG_ALG).unwrap());
    body.push(0x03);
    der_len(sig.len() + 1, &mut body);
    body.push(0);
    body.extend_from_slice(sig);
    let mut c = vec![0x30];
    der_len(body.len(), &mut c);
    c.extend_from_slice(&body);
    c
}
