use super::*;
use m2::SignedRevocationSet;

impl App {
    pub fn register_revocations(&self, raw: &[u8]) -> Result<()> {
        let signed = SignedRevocationSet::decode(raw)?;
        let mut c = self.conn()?;
        let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let floor = tx
            .query_row("SELECT epoch,digest FROM revocations WHERE id=1", [], |r| {
                Ok((r.get::<_, u64>(0)?, r.get::<_, [u8; 32]>(1)?))
            })
            .optional()?;
        let verified = common_crypto::verify_revocation_set(
            &self.keys.root,
            &signed.raw_payload,
            &signed.signature,
            now() as u64,
            floor.map_or(0, |v| v.0),
            floor.as_ref().map(|v| &v.1),
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO revocations VALUES(1,?,?,?)",
            params![verified.epoch(), verified.digest(), raw],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn revocations(
        &self,
        c: &Connection,
    ) -> Result<(Option<SignedRevocationSet>, Vec<String>)> {
        let row = c
            .query_row(
                "SELECT raw,epoch,digest FROM revocations WHERE id=1",
                [],
                |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, u64>(1)?,
                        r.get::<_, [u8; 32]>(2)?,
                    ))
                },
            )
            .optional()?;
        let Some((raw, epoch, digest)) = row else {
            return Ok((None, vec![]));
        };
        let signed = SignedRevocationSet::decode(&raw[..])?;
        let time = now();
        let verified = common_crypto::verify_revocation_set(
            &self.keys.root,
            &signed.raw_payload,
            &signed.signature,
            time as u64,
            epoch,
            Some(&digest),
        )?;
        let ids = verified.merged_key_ids(&common_crypto::Trust {
            roots: &[self.keys.root],
            revoked_key_ids: &[],
            trusted_unix_seconds: time,
        });
        Ok((Some(signed), ids))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn concurrent_imports_preserve_highest_epoch_across_restart() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let keydir = dir.path().join("keys");
        let offline = dir.path().join("offline");
        keys::init(&keydir, &offline, "localhost")?;
        let path = dir.path().join("db");
        let root = ed25519_dalek::SigningKey::from_bytes(
            &std::fs::read(offline.join("root.key"))?.try_into().unwrap(),
        );
        let signed = |epoch| {
            common_crypto::sign_revocation_set(
                &root,
                &m2::RevocationSet {
                    epoch,
                    revoked_key_ids: vec![epoch.to_string()],
                    issued_at_unix: now() as u64 - 1,
                    expires_at_unix: now() as u64 + 60,
                },
            )
            .unwrap()
            .encode_to_vec()
        };
        let first = App::open(&path, &keydir)?;
        let second = App::open(&path, &keydir)?;
        let barrier = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            let lower = scope.spawn(|| {
                barrier.wait();
                first.register_revocations(&signed(1))
            });
            barrier.wait();
            second.register_revocations(&signed(2)).unwrap();
            let _ = lower.join().unwrap();
        });
        let reopened = App::open(&path, &keydir)?;
        assert!(reopened.register_revocations(&signed(1)).is_err());
        assert_eq!(reopened.revocations(&*reopened.read()?)?.1, vec!["2"]);
        Ok(())
    }
}
