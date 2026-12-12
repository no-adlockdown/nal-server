use super::*;
use ldap3::{adapters::PagedResults, LdapConnAsync, Scope, SearchEntry};
use serde::{Deserialize, Serialize};
use std::env;
#[derive(Serialize, Deserialize)]
struct Principal {
    dn: String,
    classes: Vec<String>,
    sid: Option<String>,
    account: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    member_of: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    primary_group: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    group_type: Option<i32>,
}
fn sid(raw: &[u8]) -> Result<String> {
    ensure!(
        raw.len() >= 8 && raw[0] == 1 && raw.len() == 8 + 4 * raw[1] as usize,
        "invalid objectSid"
    );
    let mut s = format!(
        "S-1-{}",
        raw[2..8].iter().fold(0u64, |a, b| (a << 8) + *b as u64)
    );
    for b in raw[8..].chunks_exact(4) {
        s.push_str(&format!("-{}", u32::from_le_bytes(b.try_into()?)));
    }
    Ok(s)
}
async fn fetch() -> Result<Vec<Principal>> {
    if let Ok(file) = env::var("NAL_AD_FIXTURE") {
        return Ok(serde_json::from_slice(&std::fs::read(file)?)?);
    }
    let url = env::var("NAL_LDAP_URL")?;
    ensure!(url.starts_with("ldaps://"), "LDAPS required for bind");
    let (conn, mut ldap) = LdapConnAsync::new(&url).await?;
    ldap3::drive!(conn);
    let password = zeroize::Zeroizing::new(env::var("NAL_LDAP_PASSWORD")?);
    ensure!(!password.is_empty(), "empty bind password");
    ldap.simple_bind(&env::var("NAL_LDAP_BIND_DN")?, &password)
        .await?
        .success()?;
    let mut stream = ldap
        .streaming_search_with(
            PagedResults::new(500),
            &env::var("NAL_LDAP_BASE_DN")?,
            Scope::Subtree,
            "(|(objectClass=user)(objectClass=group)(objectClass=organizationalUnit))",
            vec![
                "objectClass",
                "objectSid",
                "sAMAccountName",
                "memberOf",
                "primaryGroupID",
                "groupType",
            ],
        )
        .await?;
    let mut list = Vec::new();
    while let Some(entry) = stream.next().await? {
        if !entry.is_ref() {
            let e = SearchEntry::construct(entry);
            let raw = e
                .bin_attrs
                .get("objectSid")
                .and_then(|v| v.first())
                .map(Vec::as_slice)
                .or_else(|| {
                    e.attrs
                        .get("objectSid")
                        .and_then(|v| v.first())
                        .map(String::as_bytes)
                });
            list.push(Principal {
                dn: e.dn,
                member_of: e.attrs.get("memberOf").cloned().unwrap_or_default(),
                primary_group: e
                    .attrs
                    .get("primaryGroupID")
                    .and_then(|v| v.first())
                    .map(|s| s.parse())
                    .transpose()?,
                group_type: e
                    .attrs
                    .get("groupType")
                    .and_then(|v| v.first())
                    .map(|s| s.parse())
                    .transpose()?,
                classes: e.attrs.get("objectClass").cloned().unwrap_or_default(),
                account: e
                    .attrs
                    .get("sAMAccountName")
                    .and_then(|v| v.first())
                    .cloned(),
                sid: raw.map(sid).transpose()?,
            });
        }
    }
    stream.finish().await.success()?;
    ldap.unbind().await?;
    Ok(list)
}
pub async fn sync(app: &App) -> Result<usize> {
    let _guard = app.sync.lock().await;
    let result = tokio::time::timeout(std::time::Duration::from_secs(120), fetch())
        .await
        .map_err(anyhow::Error::from)
        .and_then(|r| r);
    let list = match result {
        Ok(v) => v,
        Err(e) => {
            app.conn()?.execute(
                "INSERT OR REPLACE INTO directory_state VALUES(1,?,0)",
                [now()],
            )?;
            return Err(e);
        }
    };
    if let Err(e) = replace_snapshot(app, &list) {
        app.conn()?.execute(
            "INSERT OR REPLACE INTO directory_state VALUES(1,?,0)",
            [now()],
        )?;
        return Err(e);
    }
    Ok(list.len())
}
fn replace_snapshot(app: &App, list: &[Principal]) -> Result<()> {
    use std::collections::{HashMap, HashSet};
    let groups: HashMap<_, _> = list
        .iter()
        .filter_map(|p| Some((p.dn.to_lowercase(), (p.sid.as_ref()?, p.group_type? < 0))))
        .collect();
    let security: HashSet<_> = groups
        .values()
        .filter(|(_, enabled)| *enabled)
        .map(|(sid, _)| sid.as_str())
        .collect();
    let mut c = app.conn()?;
    let tx = c.transaction()?;
    tx.execute("DELETE FROM ad_principals", [])?;
    tx.execute("DELETE FROM group_edge", [])?;
    let generation = now();
    for p in list {
        ensure!(!p.dn.is_empty(), "empty DN");
        tx.execute(
            "INSERT INTO ad_principals VALUES(?,?)",
            params![p.dn, serde_json::to_string(p)?],
        )?;
        let Some(member) = &p.sid else { continue };
        for dn in &p.member_of {
            let (parent, enabled) = groups
                .get(&dn.to_lowercase())
                .ok_or_else(|| anyhow::anyhow!("unresolved parent group"))?;
            if *enabled {
                tx.execute(
                    "INSERT OR IGNORE INTO group_edge VALUES(?,?,?)",
                    params![generation, member, parent],
                )?;
            }
        }
        if let Some(rid) = p.primary_group {
            let domain = member
                .rsplit_once('-')
                .ok_or_else(|| anyhow::anyhow!("invalid SID"))?
                .0;
            let group = format!("{domain}-{rid}");
            ensure!(security.contains(group.as_str()), "missing primary group");
            tx.execute(
                "INSERT OR IGNORE INTO group_edge VALUES(?,?,?)",
                params![generation, member, group],
            )?;
        }
    }
    tx.execute(
        "INSERT OR REPLACE INTO directory_state VALUES(1,?,1)",
        [generation],
    )?;
    tx.execute("DELETE FROM admin_session WHERE role<>'Bootstrap' AND NOT EXISTS(SELECT 1 FROM ad_principals WHERE json_extract(data,'$.sid')=admin_session.sid)",[])?;
    tx.commit()?;
    Ok(())
}
fn ancestors(c: &Connection, user: &str) -> Result<Vec<String>> {
    let mut stmt=c.prepare("WITH RECURSIVE ancestors(sid) AS (SELECT group_sid FROM group_edge WHERE member_sid=? UNION SELECT e.group_sid FROM group_edge e JOIN ancestors a ON e.member_sid=a.sid LIMIT 4097) SELECT sid FROM ancestors")?;
    let list = stmt
        .query_map([user], |r| r.get(0))?
        .collect::<rusqlite::Result<Vec<String>>>()?;
    ensure!(list.len() <= 4096, "group traversal limit");
    Ok(list)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn binary_sid() {
        assert_eq!(
            sid(&[1, 1, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0]).unwrap(),
            "S-1-5-32"
        );
        assert!(sid(&[1, 2]).is_err());
    }
}

fn account_filter(account: &str) -> String {
    format!(
        "(&(objectCategory=person)(objectClass=user)(sAMAccountName={}))",
        ldap3::ldap_escape(account)
    )
}
fn active_account(e: &SearchEntry) -> Result<()> {
    let flag = |name: &str| -> Result<u32> {
        Ok(e.attrs
            .get(name)
            .and_then(|v| v.first())
            .ok_or_else(|| anyhow::anyhow!("account state unavailable"))?
            .parse()?)
    };
    ensure!(
        flag("userAccountControl")? & 2 == 0
            && flag("msDS-User-Account-Control-Computed")? & 16 == 0,
        "inactive account"
    );
    Ok(())
}
/// AD computes tokenGroups over transitive security membership including the primary group.
pub(crate) async fn identity(
    app: &App,
    account: &str,
    password: Option<&str>,
) -> Result<(String, String, Vec<String>)> {
    ensure!(
        !account.is_empty() && password != Some(""),
        "invalid credentials"
    );
    let url = env::var("NAL_LDAP_URL")?;
    ensure!(url.starts_with("ldaps://"), "LDAPS required");
    let (conn, mut ldap) = LdapConnAsync::new(&url).await?;
    ldap3::drive!(conn);
    let secret = zeroize::Zeroizing::new(env::var("NAL_LDAP_PASSWORD")?);
    ensure!(!secret.is_empty(), "empty service password");
    ldap.simple_bind(&env::var("NAL_LDAP_BIND_DN")?, &secret)
        .await?
        .success()?;
    let filter = account_filter(account);
    let (matches, _) = ldap
        .search(
            &env::var("NAL_LDAP_BASE_DN")?,
            Scope::Subtree,
            &filter,
            vec!["1.1"],
        )
        .await?
        .success()?;
    ensure!(matches.len() == 1, "unknown account");
    let dn = SearchEntry::construct(matches.into_iter().next().unwrap()).dn;
    let (rows, _) = ldap
        .search(
            &dn,
            Scope::Base,
            "(objectClass=user)",
            vec![
                "objectSid",
                "userAccountControl",
                "msDS-User-Account-Control-Computed",
                "tokenGroups",
            ],
        )
        .await?
        .success()?;
    let e = SearchEntry::construct(
        rows.into_iter()
            .next()
            .ok_or_else(|| anyhow::anyhow!("missing account"))?,
    );
    active_account(&e)?;
    let values = |name: &str| -> Vec<&[u8]> {
        e.bin_attrs
            .get(name)
            .into_iter()
            .flatten()
            .map(Vec::as_slice)
            .chain(
                e.attrs
                    .get(name)
                    .into_iter()
                    .flatten()
                    .map(String::as_bytes),
            )
            .collect()
    };
    let user = sid(values("objectSid")
        .first()
        .ok_or_else(|| anyhow::anyhow!("missing SID"))?)?;
    let groups = values("tokenGroups")
        .into_iter()
        .map(sid)
        .collect::<Result<Vec<_>>>()?;
    if let Some(pw) = password {
        ldap.simple_bind(&dn, pw).await?.success()?;
    }
    ldap.unbind().await?;
    let c = app.read()?;
    let healthy: bool = c.query_row(
        "SELECT EXISTS(SELECT 1 FROM directory_state WHERE healthy=1 AND synced>?)",
        [now() - 1800],
        |r| r.get(0),
    )?;
    ensure!(healthy, "directory generation is stale");
    let verified_groups = ancestors(&c, &user)?;
    let groups: Vec<_> = groups
        .into_iter()
        .filter(|g| verified_groups.contains(g))
        .collect();
    for (role, var) in [
        ("Admin", "NAL_ADMIN_GROUP_SID"),
        ("PolicyPublisher", "NAL_PUBLISHER_GROUP_SID"),
        ("AclAdmin", "NAL_ACL_GROUP_SID"),
        ("Approver", "NAL_APPROVER_GROUP_SID"),
        ("Auditor", "NAL_AUDITOR_GROUP_SID"),
    ] {
        let mut rings = Vec::new();
        for group in &groups {
            let mut query = c.prepare(
                "SELECT ring FROM role_binding WHERE group_sid=? AND role=? ORDER BY ring",
            )?;
            for ring in query.query_map(params![group, role], |r| r.get::<_, String>(0))? {
                rings.push(ring?)
            }
        }
        if env::var(var).is_ok_and(|s| groups.contains(&s)) {
            rings.push("default".into())
        }
        rings.sort();
        rings.dedup();
        if !rings.is_empty() {
            return Ok((user, role.into(), rings));
        }
    }
    anyhow::bail!("no role")
}

#[cfg(test)]
mod authorization_tests {
    use super::*;
    #[test]
    fn t17_filter_and_account_state_fail_closed() {
        assert_eq!(
            account_filter("a*)(x=y"),
            r"(&(objectCategory=person)(objectClass=user)(sAMAccountName=a\2a\29\28x=y))"
        );
        let mut e = SearchEntry {
            dn: "CN=test".into(),
            attrs: Default::default(),
            bin_attrs: Default::default(),
        };
        for (uac, computed, ok) in [
            (512, None, false),
            (512, Some(0), true),
            (514, Some(0), false),
            (512, Some(16), false),
        ] {
            e.attrs
                .insert("userAccountControl".into(), vec![uac.to_string()]);
            if let Some(n) = computed {
                e.attrs.insert(
                    "msDS-User-Account-Control-Computed".into(),
                    vec![n.to_string()],
                );
            }
            assert_eq!(active_account(&e).is_ok(), ok);
        }
    }
    #[test]
    fn t17_primary_group_ancestors_cycle_and_atomic_removal() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let keydir = dir.path().join("keys");
        crate::keys::init(&keydir, &dir.path().join("offline"), "localhost")?;
        let app = App::open(&dir.path().join("db"), &keydir)?;
        let mut list: Vec<Principal> = serde_json::from_str(
            r#"[
        {"dn":"CN=user","classes":["user"],"account":"u","sid":"S-1-5-21-1-2-3-1000","primary_group":513},
        {"dn":"CN=primary","classes":["group"],"sid":"S-1-5-21-1-2-3-513","group_type":-2147483646,"member_of":["CN=admins"]},
        {"dn":"CN=admins","classes":["group"],"sid":"S-1-5-21-1-2-3-1002","group_type":-2147483646,"member_of":["CN=primary"]}
        ]"#,
        )?;
        replace_snapshot(&app, &list)?;
        let query = || ancestors(&*app.read()?, "S-1-5-21-1-2-3-1000");
        assert_eq!(query()?.len(), 2);
        list[1].member_of.clear();
        replace_snapshot(&app, &list)?;
        assert_eq!(query()?, ["S-1-5-21-1-2-3-513"]);
        list[1].member_of.push("missing".into());
        assert!(replace_snapshot(&app, &list).is_err());
        assert_eq!(query()?.len(), 1);
        Ok(())
    }
}
