use anyhow::{ensure, Result};
use common_proto::{KeyCert, PayloadType, SignedKeyCert};
use ed25519_dalek::{SigningKey, VerifyingKey};
use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private, Public},
    x509::{extension::*, X509NameBuilder, X509Req, X509},
};
use prost::Message;
use std::{
    fs,
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::Path,
};

fn save(dir: &Path, name: &str, data: &[u8]) -> Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dir.join(name))?;
    file.write_all(data)?;
    file.sync_all()?;
    Ok(())
}

pub fn random() -> Result<[u8; 32]> {
    let mut b = [0; 32];
    openssl::rand::rand_bytes(&mut b)?;
    Ok(b)
}
fn tls_key() -> Result<PKey<Private>> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    Ok(PKey::from_ec_key(EcKey::generate(&group)?)?)
}
fn certificate(
    name: &str,
    key: &PKey<Public>,
    issuer: Option<&X509>,
    signer: &PKey<Private>,
    server: bool,
) -> Result<X509> {
    let mut n = X509NameBuilder::new()?;
    n.append_entry_by_text("CN", name)?;
    let n = n.build();
    let mut b = X509::builder()?;
    b.set_version(2)?;
    let serial = BigNum::from_slice(&random()?[..16])?.to_asn1_integer()?;
    b.set_serial_number(&serial)?;
    b.set_subject_name(&n)?;
    b.set_issuer_name(issuer.map(|x| x.subject_name()).unwrap_or(&n))?;
    b.set_pubkey(key)?;
    let from = Asn1Time::days_from_now(0)?;
    let to = Asn1Time::days_from_now(if issuer.is_none() { 3650 } else { 90 })?;
    b.set_not_before(&from)?;
    b.set_not_after(&to)?;
    if issuer.is_none() {
        b.append_extension(BasicConstraints::new().critical().ca().build()?)?;
        b.append_extension(
            KeyUsage::new()
                .critical()
                .key_cert_sign()
                .crl_sign()
                .build()?,
        )?;
    } else {
        b.append_extension(BasicConstraints::new().critical().build()?)?;
        b.append_extension(KeyUsage::new().critical().digital_signature().build()?)?;
        if server {
            let mut san = SubjectAlternativeName::new();
            if name.parse::<std::net::IpAddr>().is_ok() {
                san.ip(name);
            } else {
                ensure!(
                    name.bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-'),
                    "invalid DNS name"
                );
                san.dns(name);
            }
            let ext = san.build(&b.x509v3_context(issuer.map(|x| x.as_ref()), None))?;
            b.append_extension(ext)?;
            b.append_extension(ExtendedKeyUsage::new().server_auth().build()?)?;
        } else {
            b.append_extension(ExtendedKeyUsage::new().client_auth().build()?)?;
        }
    }
    b.sign(signer, MessageDigest::sha256())?;
    Ok(b.build())
}
pub fn init(dir: &Path, offline: &Path, name: &str) -> Result<()> {
    let root = SigningKey::from_bytes(&random()?);

    let ca_key = tls_key()?;
    let server_key = tls_key()?;
    let ca = certificate(
        "NAL Agent CA",
        &PKey::public_key_from_der(&ca_key.public_key_to_der()?)?,
        None,
        &ca_key,
        false,
    )?;
    let server = certificate(
        name,
        &PKey::public_key_from_der(&server_key.public_key_to_der()?)?,
        Some(&ca),
        &ca_key,
        true,
    )?;
    fs::DirBuilder::new().mode(0o700).create(offline)?;
    save(offline, "root.key", &root.to_bytes())?;
    fs::DirBuilder::new().mode(0o700).create(dir)?;
    for (file, data) in [
        ("root.pub", root.verifying_key().to_bytes().to_vec()),
        ("ca.key", ca_key.private_key_to_pem_pkcs8()?),
        ("ca.pem", ca.to_pem()?),
        ("server.key", server_key.private_key_to_pem_pkcs8()?),
        ("server.pem", server.to_pem()?),
    ] {
        save(dir, file, &data)?;
    }
    upgrade(dir, offline)?;
    Ok(())
}
pub fn upgrade(dir: &Path, offline: &Path) -> Result<()> {
    let root = SigningKey::from_bytes(&bytes(&offline.join("root.key"))?);
    ensure!(
        root.verifying_key().to_bytes() == bytes(&dir.join("root.pub"))?,
        "wrong offline root"
    );
    let dest = dir.join("usage-keys");
    if dest.exists() {
        Keys::load(dir)?;
        return Ok(());
    }
    let staging = dir.join(format!(".new-{}", hex::encode(random()?)));
    fs::DirBuilder::new().mode(0o700).create(&staging)?;
    for (name, kind) in [
        ("bundle", PayloadType::Bundle),
        ("time", PayloadType::TimeToken),
        ("grant", PayloadType::Grant),
        ("v2", PayloadType::BundleV2),
        ("recovery", PayloadType::RecoveryManifest),
    ] {
        let key = SigningKey::from_bytes(&random()?);
        let public_key = key.verifying_key().to_bytes().to_vec();
        let cert = common_crypto::certify(
            &root,
            &KeyCert {
                key_id: hex::encode(&public_key),
                public_key,
                usages: vec![kind as i32],
                not_before: super::now(),
                not_after: super::now() + 86400 * 90,
            },
        );
        save(&staging, &format!("{name}.key"), &key.to_bytes())?;
        save(&staging, &format!("{name}.cert"), &cert.encode_to_vec())?;
    }
    fs::File::open(&staging)?.sync_all()?;
    fs::rename(staging, dest)?;
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}
fn bytes(path: &Path) -> Result<[u8; 32]> {
    fs::read(path)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid key length"))
}
pub struct UsageKey(pub SigningKey, pub SignedKeyCert);
pub struct Keys {
    pub time: UsageKey,
    pub grant: UsageKey,
    pub v2: UsageKey,
    pub recovery: UsageKey,
    pub signing: SigningKey,
    pub root: VerifyingKey,
    pub cert: SignedKeyCert,
    ca: X509,
    ca_key: PKey<Private>,
}
impl Keys {
    pub fn load(dir: &Path) -> Result<Self> {
        let load = |name: &str| -> Result<UsageKey> {
            let base = dir.join("usage-keys");
            Ok(UsageKey(
                SigningKey::from_bytes(&bytes(&base.join(format!("{name}.key")))?),
                SignedKeyCert::decode(fs::read(base.join(format!("{name}.cert")))?.as_slice())?,
            ))
        };
        let UsageKey(signing, cert) = load("bundle")?;
        Ok(Self {
            signing,
            cert,
            time: load("time")?,
            grant: load("grant")?,
            v2: load("v2")?,
            recovery: load("recovery")?,
            root: VerifyingKey::from_bytes(&bytes(&dir.join("root.pub"))?)?,

            ca: X509::from_pem(&fs::read(dir.join("ca.pem"))?)?,
            ca_key: PKey::private_key_from_pem(&fs::read(dir.join("ca.key"))?)?,
        })
    }
    pub fn issue(&self, id: &str, csr: &[u8]) -> Result<X509> {
        let req = X509Req::from_der(csr).or_else(|_| X509Req::from_pem(csr))?;
        let key = req.public_key()?;
        ensure!(req.verify(&key)?, "invalid CSR signature");
        certificate(id, &key, Some(&self.ca), &self.ca_key, false)
    }
}

pub fn sign_revocations(offline: &Path, input: &Path, output: &Path) -> Result<()> {
    let root = SigningKey::from_bytes(&bytes(&offline.join("root.key"))?);
    let set = serde_json::from_slice(&std::fs::read(input)?)?;
    let signed = common_crypto::sign_revocation_set(&root, &set)?;
    std::fs::File::create_new(output)?.write_all(&signed.encode_to_vec())?;
    Ok(())
}
