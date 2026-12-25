//! Explicit administrator approval for a service's exact signer and build.
//! This is not the desktop publisher trust store and never enrolls a key.
use super::native::{self, Admin, CHANGED, Stamp};
use bundle_core::{
    Result,
    service::{self, Manifest, Network, Resources},
};
use bundle_format::service::VerifiedServiceSnapshot;
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{MapAccess, Visitor, value::MapAccessDeserializer},
};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, ffi::CString, fmt, fs::File, marker::PhantomData};
const MAX_POLICY: u64 = 64 * 1024;
pub(super) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
pub(super) fn valid_sha(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub(super) fn token(id: &str) -> Result<String> {
    service::validate_id(id)?;
    let mut h = Sha256::new();
    h.update(b"Bundle.ServiceIdentity.v1\0");
    h.update(u32::try_from(id.len())?.to_be_bytes());
    h.update(id.as_bytes());
    Ok(hex(&h.finalize()))
}
pub(super) fn account_name(token: &str) -> Result<String> {
    if !valid_sha(token) {
        return Err("invalid service identity token".into());
    }
    Ok(format!("bsvc-{}", &token[..24]))
}
// Named objects only, including nested values: a derived serde struct also
// accepts positional arrays. Keep strict duplicate/unknown field handling.
pub(super) fn object<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    de: D,
) -> std::result::Result<T, D::Error> {
    struct Obj<T>(PhantomData<T>);
    impl<'de, T: Deserialize<'de>> Visitor<'de> for Obj<T> {
        type Value = T;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a named service administration object")
        }
        fn visit_map<A: MapAccess<'de>>(self, map: A) -> std::result::Result<T, A::Error> {
            T::deserialize(MapAccessDeserializer::new(map))
        }
    }
    de.deserialize_map(Obj(PhantomData))
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(super) struct Limits {
    pub(super) memory_max_bytes: u64,
    pub(super) cpu_quota_percent: u32,
    pub(super) tasks_max: u32,
    pub(super) limit_nofile: u32,
}
impl<'de> Deserialize<'de> for Limits {
    fn deserialize<D: Deserializer<'de>>(de: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            memory_max_bytes: u64,
            cpu_quota_percent: u32,
            tasks_max: u32,
            limit_nofile: u32,
        }
        let v: Fields = object(de)?;
        Ok(Self {
            memory_max_bytes: v.memory_max_bytes,
            cpu_quota_percent: v.cpu_quota_percent,
            tasks_max: v.tasks_max,
            limit_nofile: v.limit_nofile,
        })
    }
}
impl Limits {
    fn validate(&self) -> Result<()> {
        if !(service::MIN_MEMORY_BYTES..=service::MAX_MEMORY_BYTES).contains(&self.memory_max_bytes)
            || !(1..=1000).contains(&self.cpu_quota_percent)
            || !(1..=1024).contains(&self.tasks_max)
            || !(32..=4096).contains(&self.limit_nofile)
        {
            return Err("service policy resource ceilings are outside supported bounds".into());
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct Approval {
    sha256: String,
    publisher: String,
}
impl<'de> Deserialize<'de> for Approval {
    fn deserialize<D: Deserializer<'de>>(de: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            sha256: String,
            publisher: String,
        }
        let f: Fields = object(de)?;
        Ok(Self {
            sha256: f.sha256,
            publisher: f.publisher,
        })
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(super) struct Policy {
    pub(super) version: u32,
    pub(super) id: String,
    pub(super) account: String,
    pub(super) uid: u32,
    pub(super) gid: u32,
    pub(super) limits: Limits,
    approved: Vec<Approval>,
}
impl<'de> Deserialize<'de> for Policy {
    fn deserialize<D: Deserializer<'de>>(de: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            version: u32,
            id: String,
            account: String,
            uid: u32,
            gid: u32,
            limits: Limits,
            approved: Vec<Approval>,
        }
        let f: Fields = object(de)?;
        Ok(Self {
            version: f.version,
            id: f.id,
            account: f.account,
            uid: f.uid,
            gid: f.gid,
            limits: f.limits,
            approved: f.approved,
        })
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(super) struct Effective {
    pub(super) resources: Resources,
    pub(super) limit_nofile: u32,
}
impl<'de> Deserialize<'de> for Effective {
    fn deserialize<D: Deserializer<'de>>(de: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            resources: Resources,
            limit_nofile: u32,
        }
        let f: Fields = object(de)?;
        Ok(Self {
            resources: f.resources,
            limit_nofile: f.limit_nofile,
        })
    }
}
pub(super) fn valid_account_id(id: u32) -> bool {
    (1..=65533).contains(&id)
}
impl Policy {
    pub(super) fn validate(&self, expected_token: &str) -> Result<()> {
        if self.version != 1
            || token(&self.id)? != expected_token
            || self.account != account_name(expected_token)?
            || !valid_account_id(self.uid)
            || !valid_account_id(self.gid)
        {
            return Err("service policy identity/account is invalid".into());
        }
        self.limits.validate()?;
        if !(1..=32).contains(&self.approved.len()) {
            return Err("service policy requires one to 32 approved revisions".into());
        }
        let mut seen = BTreeSet::new();
        for a in &self.approved {
            if !valid_sha(&a.sha256) || !valid_sha(&a.publisher) || !seen.insert(&a.sha256) {
                return Err("service policy revision approval is invalid or duplicate".into());
            }
        }
        Ok(())
    }
    pub(super) fn authorize(&self, verified: &VerifiedServiceSnapshot) -> Result<Effective> {
        Ok(self.authorize_with_approval(verified)?.effective)
    }
    /// Return the exact approved row from the captured policy, not an assumed
    /// key/digest. Installation uses the same effective result and error order.
    pub(super) fn authorize_with_approval(
        &self,
        verified: &VerifiedServiceSnapshot,
    ) -> Result<Authorization<'_>> {
        let key = hex(verified.require_signed()?);
        let package = verified.package();
        let digest = hex(package.digest());
        self.authorize_claims(package.manifest(), &digest, &key)
    }
    // Sealed-snapshot authorization above is the only production caller.
    fn authorize_claims(
        &self,
        manifest: &Manifest,
        digest: &str,
        key: &str,
    ) -> Result<Authorization<'_>> {
        if self.id != manifest.id {
            return Err("service artifact digest and publisher are not explicitly approved".into());
        }
        let approval = self
            .approved
            .iter()
            .find(|a| a.sha256 == digest && a.publisher == key)
            .ok_or("service artifact digest and publisher are not explicitly approved")?;
        let r = &manifest.resources;
        if r.network != Network::None
            || r.cpu_quota_percent > self.limits.cpu_quota_percent
            || r.memory_max_bytes > self.limits.memory_max_bytes
            || r.tasks_max > self.limits.tasks_max
        {
            return Err("signed service resources exceed the administrator ceiling".into());
        }
        Ok(Authorization {
            sha256: &approval.sha256,
            publisher: &approval.publisher,
            effective: Effective {
                resources: r.clone(),
                limit_nofile: self.limits.limit_nofile,
            },
        })
    }
}
pub(super) struct Authorization<'a> {
    pub(super) sha256: &'a str,
    pub(super) publisher: &'a str,
    pub(super) effective: Effective,
}
pub(super) struct PolicyPin {
    file: File,
    leaf: CString,
    pub(super) stamp: Stamp,
    bytes: Vec<u8>,
    pub(super) sha256: String,
    pub(super) policy: Policy,
}
impl PolicyPin {
    pub(super) fn open(admin: &Admin, parent: &File, id_token: &str) -> Result<Self> {
        if !valid_sha(id_token) {
            return Err("invalid service identity token".into());
        }
        let leaf = native::name(&format!("{id_token}.json"))?;
        let (file, stamp) =
            native::held_regular(admin, parent, &leaf, 0, Some(0), Some(0o600), MAX_POLICY)?;
        let bytes = native::read_exact_bytes(&file, stamp)?;
        let policy: Policy = serde_json::from_slice(&bytes)?;
        policy.validate(id_token)?;
        let sha256 = hex(&Sha256::digest(&bytes));
        let pin = Self {
            file,
            leaf,
            stamp,
            bytes,
            sha256,
            policy,
        };
        pin.current(parent)?;
        Ok(pin)
    }
    pub(super) fn current(&self, parent: &File) -> Result<()> {
        self.stamp.check_named(parent, &self.leaf, &self.file)?;
        native::no_acl(&self.file, false)?;
        if native::read_exact_bytes(&self.file, self.stamp)? != self.bytes {
            return Err(CHANGED.into());
        }
        self.stamp.check_named(parent, &self.leaf, &self.file)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_policy_identity_and_nested_object_schema() {
        let id = "org.example.worker";
        let t = token(id).unwrap();
        let mut v = serde_json::json!({"version":1,"id":id,"account":account_name(&t).unwrap(),"uid":995,"gid":995,"limits":{"memory_max_bytes":268435456,"cpu_quota_percent":100,"tasks_max":32,"limit_nofile":256},"approved":[{"sha256":"a".repeat(64),"publisher":"b".repeat(64)}]});
        let p: Policy = serde_json::from_value(v.clone()).unwrap();
        p.validate(&t).unwrap();
        v["limits"] = serde_json::json!([268435456, 100, 32, 256]);
        assert!(serde_json::from_value::<Policy>(v.clone()).is_err());
        v["limits"] = serde_json::json!({"memory_max_bytes":268435456,"cpu_quota_percent":100,"tasks_max":32,"limit_nofile":4097});
        assert!(
            serde_json::from_value::<Policy>(v)
                .unwrap()
                .validate(&t)
                .is_err()
        );
    }
    #[test]
    fn selected_current_approval_and_limits_are_exact() {
        let id = "org.example.worker";
        let t = token(id).unwrap();
        let d = "a".repeat(64);
        let k = "b".repeat(64);
        let m: Manifest=serde_json::from_value(serde_json::json!({"version":1,"profile":"service","id":id,"entrypoint":"bin/worker","resources":{"network":"none","cpu_quota_percent":50,"memory_max_bytes":16777216,"tasks_max":12}})).unwrap();
        let mut p:Policy=serde_json::from_value(serde_json::json!({"version":1,"id":id,"account":account_name(&t).unwrap(),"uid":995,"gid":995,"limits":{"memory_max_bytes":268435456,"cpu_quota_percent":100,"tasks_max":32,"limit_nofile":256},"approved":[{"sha256":"c".repeat(64),"publisher":"d".repeat(64)},{"sha256":d,"publisher":k}]})).unwrap();
        p.validate(&t).unwrap();
        let a = p.authorize_claims(&m, &d, &k).unwrap();
        assert_eq!(a.sha256, d);
        assert_eq!(a.publisher, k);
        assert_eq!(a.effective.resources, m.resources);
        assert!(p.authorize_claims(&m, &d, &"0".repeat(64)).is_err());
        p.limits.limit_nofile = 1024;
        assert_eq!(
            p.authorize_claims(&m, &d, &k)
                .unwrap()
                .effective
                .limit_nofile,
            1024
        );
        p.limits.tasks_max = 8;
        assert!(p.authorize_claims(&m, &d, &k).is_err());
    }
    #[test]
    fn reject_reserved_ids_and_noncanonical_hashes() {
        for bad in [0, 65534, 65535, u32::MAX, 1 << 31] {
            assert!(!valid_account_id(bad));
        }
        assert!(!valid_sha(&"A".repeat(64)));
        assert!(valid_sha(&"a".repeat(64)));
        assert_ne!(
            token("org.example.one").unwrap(),
            token("org.example.two").unwrap()
        );
    }
}
