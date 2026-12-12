use super::*;
use common_proto::m2::{BundleV2, RecoveryManifest};
use std::{
    fs,
    io::{Read, Write},
    path::Path,
};

const MAX_CIP: u64 = 32 * 1024 * 1024;
pub(crate) fn read_object(dir: &Path, digest: &[u8]) -> Result<Vec<u8>> {
    ensure!(digest.len() == 32, "invalid artifact digest");
    let file = fs::File::open(dir.join(hex::encode(digest)))?;
    let mut bytes = Vec::new();
    file.take(MAX_CIP + 1).read_to_end(&mut bytes)?;
    ensure!(
        !bytes.is_empty() && bytes.len() <= MAX_CIP as usize && sha256(&bytes) == digest,
        "invalid artifact content"
    );
    Ok(bytes)
}
/// The operator supplies observed ConfigCI metadata and files from the protected Windows builder.
pub fn prepare(
    keys_dir: &Path,
    bundle_file: &Path,
    manifest_file: &Path,
    dir: &Path,
) -> Result<String> {
    let db = std::env::var_os("NAL_DB").unwrap_or_else(|| "/var/lib/nal/server.sqlite".into());
    let app = App::open(Path::new(&db), keys_dir)?;
    prepare_with_app(&app, bundle_file, manifest_file, dir)
}
fn prepare_with_app(
    app: &App,
    bundle_file: &Path,
    manifest_file: &Path,
    dir: &Path,
) -> Result<String> {
    let ids = app.revocations(&*app.read()?)?.1;
    let mut bundle: BundleV2 = serde_json::from_slice(&fs::read(bundle_file)?)?;
    let mut template: serde_json::Value = serde_json::from_slice(&fs::read(manifest_file)?)?;
    template
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("invalid manifest template"))?
        .entry("arm_nonce")
        .or_insert_with(|| serde_json::json!([]));
    let mut manifest: RecoveryManifest = serde_json::from_value(template)?;
    let keys = &app.keys;
    let recovery_cert = KeyCert::decode(keys.recovery.1.certificate.as_slice())?;
    let bundle_cert = KeyCert::decode(keys.v2.1.certificate.as_slice())?;
    let cert_end = recovery_cert.not_after.min(bundle_cert.not_after);
    ensure!(
        (bundle.issued..bundle.expires).contains(&now()),
        "bundle outside online validity period"
    );
    manifest.expires = manifest
        .issued
        .checked_add(30 * 86400)
        .ok_or_else(|| anyhow::anyhow!("invalid issue time"))?
        .min(cert_end);
    ensure!(
        manifest.expires > bundle.expires,
        "recovery requires a longer signing-key lifetime"
    );
    manifest.arm_nonce = keys::random()?.to_vec();
    let raw = common_crypto::sign_recovery_manifest(&keys.recovery.0, &keys.recovery.1, &manifest)
        .encode_to_vec();
    let digest = sha256(&raw);
    bundle.recovery_manifest_digest = digest.to_vec();
    ensure!(!bundle.host_ids.is_empty(), "no target hosts");
    let raw_bundle = common_crypto::sign_bundle_v2(&keys.v2.0, &keys.v2.1, &bundle).encode_to_vec();
    let floor = common_crypto::BundleFloor {
        highest_seen: bundle.version,
        digest: sha256(&raw_bundle),
        phase: common_crypto::Phase::Applied,
        min_domain: 2,
    };
    let profiles = manifest
        .cip_bindings
        .iter()
        .map(|c| &c.build_profile)
        .collect::<std::collections::BTreeSet<_>>();
    ensure!(
        !profiles.is_empty() && !manifest.allowed_recovery_sids.is_empty(),
        "missing recovery bindings"
    );
    for profile in profiles {
        let files = manifest
            .cip_bindings
            .iter()
            .filter(|c| &c.build_profile == profile)
            .map(|c| {
                Ok((
                    &c.policy_guid,
                    read_object(dir, &c.normal_xml_sha256)?,
                    read_object(dir, &c.normal_cip_sha256)?,
                    read_object(dir, &c.recovery_xml_sha256)?,
                    read_object(dir, &c.recovery_cip_sha256)?,
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        let images = files
            .iter()
            .map(|(id, nx, nc, rx, rc)| common_crypto::RecoveryImage {
                policy_guid: id,
                normal_xml: nx,
                normal_cip: nc,
                recovery_xml: rx,
                recovery_cip: rc,
            })
            .collect::<Vec<_>>();
        for host in &bundle.host_ids {
            common_crypto::verify_recovery_kit_for_break_glass(
                &raw_bundle,
                &raw,
                &common_crypto::Trust {
                    roots: &[keys.root],
                    trusted_unix_seconds: now(),
                    revoked_key_ids: &ids,
                },
                &common_crypto::BundleTarget {
                    group: &bundle.group_id,
                    host,
                    generation: bundle.target_generation,
                    features: &bundle.required_features,
                },
                &floor,
                &common_crypto::RecoveryInputs {
                    arm_nonce: manifest.arm_nonce.as_slice().try_into()?,
                    caller_sids: &[&manifest.allowed_recovery_sids[0]],
                    build_profile: profile,
                    images: &images,
                },
            )?;
        }
    }
    let name = hex::encode(digest);
    let dest = dir.join(&name);
    if !dest.exists() {
        let tmp = dir.join(format!(".recovery-{}", hex::encode(keys::random()?)));
        let mut file = fs::File::create_new(&tmp)?;
        file.write_all(&raw)?;
        file.sync_all()?;
        fs::rename(tmp, &dest)?;
        fs::File::open(dir)?.sync_all()?;
    }
    ensure!(read_object(dir, &digest)? == raw, "digest collision");
    Ok(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use common_proto::m2::{artifact::Source, Artifact, CipBinding};
    #[test]
    fn recovery_artifacts_round_trip_by_digest_and_detect_modified_cip() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let keys = dir.path().join("keys");
        crate::keys::init(&keys, &dir.path().join("offline"), "localhost")?;
        let store = dir.path().join("artifacts");
        fs::create_dir(&store)?;
        let put = |bytes: &[u8]| -> Result<Vec<u8>> {
            let digest = sha256(bytes);
            fs::write(store.join(hex::encode(digest)), bytes)?;
            Ok(digest.to_vec())
        };
        let guid = "27f1cb68-e1cf-4fb4-8154-1c119ed45f78".to_string();
        let xml = b"<test-policy/>";
        let apps = format!(
            "<AppLockerPolicy>{}</AppLockerPolicy>",
            ["Exe", "Dll", "Script", "Msi", "Appx"]
                .map(|k| format!(r#"<RuleCollection Type="{k}" EnforcementMode="AuditOnly"/>"#))
                .join("")
        )
        .into_bytes();
        let recovery = format!(
            r#"<SiPolicy xmlns="urn:schemas-microsoft-com:sipolicy"><PolicyID>{{{guid}}}</PolicyID><BasePolicyID>{{{guid}}}</BasePolicyID><VersionEx>0.0.0.3</VersionEx><Rules><Rule><Option>Enabled:Audit Mode</Option></Rule></Rules></SiPolicy>"#
        );
        let binding = CipBinding {
            build_profile: "unit".into(),
            policy_guid: guid.clone(),
            base_guid: guid.clone(),
            normal_version_ex: 2,
            recovery_version_ex: 3,
            normal_xml_sha256: put(xml)?,
            recovery_xml_sha256: put(recovery.as_bytes())?,
            normal_cip_sha256: put(b"fixture normal CIP")?,
            recovery_cip_sha256: put(b"fixture recovery CIP")?,
        };
        let b = BundleV2 {
            version: 2,
            schema_major: 2,
            group_id: "default".into(),
            target_generation: 1,
            issued: now() - 1,
            expires: now() + 300,
            host_ids: vec!["host".into()],
            artifacts: vec![Artifact {
                kind: "wdac-base".into(),
                policy_guid: guid.clone(),
                base_guid: guid,
                version_ex: 2,
                source: Some(Source::InlineXml(xml.to_vec())),
                sha256: sha256(xml).to_vec(),
                build_profile: "unit".into(),
            }],
            ..Default::default()
        };
        let m = RecoveryManifest {
            normal_bundle_version: 2,
            recovery_bundle_version: 3,
            host_ids: b.host_ids.clone(),
            issued: now(),
            expires: now() + 600,
            cip_bindings: vec![binding.clone()],
            applocker_audit_xml_sha256: sha256(&apps).to_vec(),
            applocker_audit_xml: apps,
            allowed_recovery_sids: vec!["S-1-5-32-544".into()],
            ..Default::default()
        };
        let bp = dir.path().join("bundle.json");
        let mp = dir.path().join("manifest.json");
        fs::write(&bp, serde_json::to_vec(&b)?)?;
        fs::write(&mp, serde_json::to_vec(&m)?)?;
        let app = App::open(Path::new(":memory:"), &keys)?;
        let id = prepare_with_app(&app, &bp, &mp, &store)?;
        let bytes = read_object(&store, &hex::decode(&id)?)?;
        assert_eq!(id, hex::encode(sha256(&bytes)));
        assert_eq!(
            SignedEnvelope::decode(&bytes[..])?.r#type,
            PayloadType::RecoveryManifest as i32
        );
        let issued = RecoveryManifest::decode(&SignedEnvelope::decode(&bytes[..])?.payload[..])?;
        assert!(
            issued.expires > b.expires
                && issued.arm_nonce.len() == 32
                && issued.arm_nonce != [0; 32]
        );
        let mut enforcing = m.clone();
        enforcing.applocker_audit_xml = String::from_utf8(enforcing.applocker_audit_xml)?
            .replace("AuditOnly", "Enabled")
            .into_bytes();
        enforcing.applocker_audit_xml_sha256 = sha256(&enforcing.applocker_audit_xml).to_vec();
        fs::write(&mp, serde_json::to_vec(&enforcing)?)?;
        assert!(prepare_with_app(&app, &bp, &mp, &store).is_err());
        fs::write(&mp, serde_json::to_vec(&m)?)?;
        assert_ne!(prepare_with_app(&app, &bp, &mp, &store)?, id);
        fs::write(
            store.join(hex::encode(&binding.recovery_cip_sha256)),
            b"changed",
        )?;
        assert!(prepare_with_app(&app, &bp, &mp, &store).is_err());
        Ok(())
    }
}
