//! Frozen schema-1 historical definition record codec. A decoded record is never
//! positive activation authorization: its old authority witness is historical,
//! and actual ownership must be established with protected native custody of
//! the record and exact unit. No policy, artifact, manager, account, or file
//! access is performed here.
use super::{
    AccountEvidence, ActivationPlan, MAX_NOFILE, MEMORY_PAGE_BYTES, MIN_ENTRY_BYTES, MIN_NOFILE,
    ManagerExpectation, PlanBody, activation_entrypoint, identity_token, plan_hash, sha256, unit,
    valid_id_number, valid_sha,
};
use bundle_core::{
    Result,
    service::{self, Network},
};
use bundle_fs::tree;
use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{MapAccess, Visitor, value::MapAccessDeserializer},
};
use std::{fmt, marker::PhantomData};

pub(in crate::service) const MAX_ACTIVATION_RECORD_BYTES: usize = 64 * 1024;
pub(in crate::service) const MAX_DEFINITION_UNIT_BYTES: usize = 16 * 1024;

/// Derived serde structs also accept positional arrays. Explicitly require
/// a named object at each record/plan/account decode boundary; Resources
/// already has its own strict named-object decoder.
pub(super) fn object<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    de: D,
) -> std::result::Result<T, D::Error> {
    struct Named<T>(PhantomData<T>);
    impl<'de, T: Deserialize<'de>> Visitor<'de> for Named<T> {
        type Value = T;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a named activation record object")
        }
        fn visit_map<A: MapAccess<'de>>(self, map: A) -> std::result::Result<T, A::Error> {
            T::deserialize(MapAccessDeserializer::new(map))
        }
    }
    de.deserialize_map(Named(PhantomData))
}

/// V1 never authorizes boot. A required explicit null, not an Option that
/// silently treats a missing field as absent approval. Later boot authority
/// requires a separately reviewed persisted codec/version and exact plan.
struct NoBoot;
impl Serialize for NoBoot {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_unit()
    }
}
impl<'de> Deserialize<'de> for NoBoot {
    fn deserialize<D: Deserializer<'de>>(de: D) -> std::result::Result<Self, D::Error> {
        <()>::deserialize(de)?;
        Ok(Self)
    }
}

/// Single historical canonical body: no duplicated unit/account/limit state,
/// mutable publication status, arbitrary path or independently supplied unit
/// text. The inner plan's boot_authorized=false is part of its old H. `boot`
/// is separately null-only in this record version. Fields are private and
/// there is intentionally no public Deserialize implementation.
#[derive(Serialize)]
pub(in crate::service) struct ActivationRecord {
    schema: u32,
    plan: PlanBody,
    activation_plan_sha256: String,
    boot: NoBoot,
}
impl ActivationRecord {
    /// This constructor is not permission to write. The caller must use the
    /// actual generated plan from the fresh exclusive complete positive proof.
    pub(in crate::service) fn from_generated(plan: &ActivationPlan) -> Result<Self> {
        let record = Self {
            schema: 1,
            plan: plan.body.clone(),
            activation_plan_sha256: plan.activation_plan_sha256.clone(),
            boot: NoBoot,
        };
        record.validate(&record.plan.token)?;
        record.encode()?;
        Ok(record)
    }
    pub(in crate::service) fn encode(&self) -> Result<Vec<u8>> {
        let bytes = serde_json::to_vec(self)?;
        if bytes.is_empty() || bytes.len() > MAX_ACTIVATION_RECORD_BYTES {
            return Err("service activation record exceeds bound".into());
        }
        Ok(bytes)
    }
    /// Strict, bounded historical ownership candidate. No current package or
    /// policy is required for this pure validation; actual native record/unit
    /// ownership and manager identity are separate later checks.
    pub(in crate::service) fn decode(bytes: &[u8], expected_token: &str) -> Result<Self> {
        if bytes.is_empty() || bytes.len() > MAX_ACTIVATION_RECORD_BYTES {
            return Err("service activation record exceeds bound".into());
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            schema: u32,
            #[serde(deserialize_with = "object")]
            plan: PlanBody,
            activation_plan_sha256: String,
            boot: NoBoot,
        }
        struct Named(Wire);
        impl<'de> Deserialize<'de> for Named {
            fn deserialize<D: Deserializer<'de>>(de: D) -> std::result::Result<Self, D::Error> {
                Ok(Self(object(de)?))
            }
        }
        let Named(wire) =
            serde_json::from_slice(bytes).map_err(|_| "invalid service activation record JSON")?;
        let record = Self {
            schema: wire.schema,
            plan: wire.plan,
            activation_plan_sha256: wire.activation_plan_sha256,
            boot: wire.boot,
        };
        record.validate(expected_token)?;
        if record.encode()? != bytes {
            return Err("noncanonical service activation record".into());
        }
        Ok(record)
    }
    pub(in crate::service) fn id(&self) -> &str {
        &self.plan.id
    }
    pub(in crate::service) fn token(&self) -> &str {
        &self.plan.token
    }
    pub(in crate::service) fn digest(&self) -> &str {
        &self.plan.sha256
    }
    pub(in crate::service) fn publisher(&self) -> &str {
        &self.plan.publisher
    }
    pub(in crate::service) fn plan_sha256(&self) -> &str {
        &self.activation_plan_sha256
    }
    pub(in crate::service) fn unit_name(&self) -> &str {
        &self.plan.unit_name
    }
    pub(in crate::service) fn unit_bytes(&self) -> &[u8] {
        self.plan.unit_contents.as_bytes()
    }
    pub(in crate::service) fn unit_sha256(&self) -> &str {
        &self.plan.unit_sha256
    }
    pub(in crate::service) fn authority_sha256(&self) -> &str {
        &self.plan.authority_sha256
    }
    pub(in crate::service) fn installed_record_sha256(&self) -> &str {
        &self.plan.installed_record_sha256
    }
    pub(in crate::service) fn current_policy_sha256(&self) -> &str {
        &self.plan.current_policy_sha256
    }
    /// Historical safe-template expectation for independent ownership/reduction
    /// checks, never the currently authorized positive activation plan.
    pub(in crate::service) fn manager_expectation(&self) -> ManagerExpectation<'_> {
        ManagerExpectation(&self.plan)
    }

    fn validate(&self, expected_token: &str) -> Result<()> {
        let p = &self.plan;
        if self.schema != 1
            || p.schema != 1
            || p.operation != "service_activation_plan"
            || p.boot_authorized
        {
            return Err(
                "unsupported service activation record schema/template/boot authority".into(),
            );
        }
        service::validate_id(&p.id)?;
        let token = identity_token(&p.id)?;
        if p.token != token
            || p.token != expected_token
            || p.unit_name != format!("bundle-service-{token}.service")
            || p.account.name != format!("bsvc-{}", &token[..24])
            || !valid_id_number(p.account.uid)
            || !valid_id_number(p.account.gid)
        {
            return Err("invalid service activation record identity".into());
        }
        for value in [
            &p.sha256,
            &p.publisher,
            &p.artifact_sha256,
            &p.manifest_sha256,
            &p.installed_record_sha256,
            &p.installed_policy_sha256,
            &p.current_policy_sha256,
            &p.authority_sha256,
            &p.entry_sha256,
            &p.guard_sha256,
            &p.unit_sha256,
            &self.activation_plan_sha256,
        ] {
            if !valid_sha(value) {
                return Err("invalid service activation record hash".into());
            }
        }
        p.resources.validate()?;
        if p.resources.network != Network::None
            || p.memory_page_bytes != MEMORY_PAGE_BYTES
            || p.effective_memory_max_bytes
                != p.resources.memory_max_bytes - p.resources.memory_max_bytes % MEMORY_PAGE_BYTES
            || !(MIN_NOFILE..=MAX_NOFILE).contains(&p.installed_limit_nofile)
            || !(MIN_NOFILE..=MAX_NOFILE).contains(&p.limit_nofile)
        {
            return Err("invalid service activation record resource limits".into());
        }
        activation_entrypoint(&p.entrypoint)?;
        if p.entrypoint.len() > tree::MAX_PATH_BYTES
            || !(MIN_ENTRY_BYTES..=tree::MAX_DATA_BYTES).contains(&p.entry_len)
            || p.unit_contents.len() > MAX_DEFINITION_UNIT_BYTES
        {
            return Err("invalid service activation record entry or unit bounds".into());
        }
        // The exact typed historical renderer is the sole source of
        // unit bytes. Recomputed hashes cannot authorize mixed templates or
        // edited arbitrary unit text.
        let expected = unit(
            p.template,
            &p.id,
            &p.sha256,
            &p.token,
            AccountEvidence {
                name: &p.account.name,
                uid: p.account.uid,
                gid: p.account.gid,
            },
            &p.entrypoint,
            &p.entry_sha256,
            p.entry_len,
            &p.guard_sha256,
            p.resources.cpu_quota_percent,
            p.effective_memory_max_bytes,
            p.resources.tasks_max,
            p.limit_nofile,
        );
        if p.unit_contents != expected
            || p.unit_sha256 != sha256(expected.as_bytes())
            || self.activation_plan_sha256 != plan_hash(p)?
        {
            return Err(
                "service activation record does not match the exact frozen unit and plan hash"
                    .into(),
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Template, hex};
    use super::*;
    fn generated() -> ActivationRecord {
        ActivationRecord::from_generated(&super::super::test_activation_plan()).unwrap()
    }
    #[test]
    fn exact_historical_record_roundtrip_and_manager_expectation() {
        let plan = super::super::test_activation_plan();
        let record = ActivationRecord::from_generated(&plan).unwrap();
        let encoded = record.encode().unwrap();
        assert_eq!(encoded.len(), 4477);
        assert_eq!(
            sha256(&encoded),
            "f3c492b87d8e68d5a00a737878b5a5f563aaf344eca9aca668e0722c1f9ebafc"
        );
        let decoded = ActivationRecord::decode(&encoded, record.token()).unwrap();
        assert_eq!(decoded.encode().unwrap(), encoded);
        assert_eq!(decoded.plan_sha256(), plan.sha256());
        assert_eq!(decoded.unit_name(), plan.unit_name());
        assert_eq!(decoded.unit_bytes(), plan.unit_contents().as_bytes());
        assert_eq!(decoded.unit_sha256(), sha256(decoded.unit_bytes()));
        assert_eq!(
            decoded.manager_expectation().argv(),
            plan.manager_expectation().argv()
        );
        let json: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(json["plan"]["boot_authorized"], false);
        assert!(json["boot"].is_null());
        assert!(ActivationRecord::decode(&encoded, &"0".repeat(64)).is_err());
    }
    #[test]
    fn exact_v2_roundtrip_and_no_mixed_or_unknown_historical_template() {
        let v2 = super::super::test_activation_plan_v2();
        let record = ActivationRecord::from_generated(&v2).unwrap();
        let bytes = record.encode().unwrap();
        let decoded = ActivationRecord::decode(&bytes, record.token()).unwrap();
        assert_eq!(decoded.encode().unwrap(), bytes);
        assert_eq!(decoded.plan_sha256(), v2.sha256());
        assert_eq!(
            decoded.manager_expectation().template(),
            Template::OfflineV2
        );
        assert_eq!(
            decoded.manager_expectation().argv(),
            v2.manager_expectation().argv()
        );
        assert_eq!(decoded.unit_bytes(), v2.unit_contents().as_bytes());

        let mut mixed = generated();
        mixed.plan.template = Template::OfflineV2;
        mixed.activation_plan_sha256 = plan_hash(&mixed.plan).unwrap();
        assert!(ActivationRecord::decode(&mixed.encode().unwrap(), mixed.token()).is_err());

        let mut mixed = ActivationRecord::from_generated(&v2).unwrap();
        mixed.plan.template = Template::OfflineV1;
        mixed.activation_plan_sha256 = plan_hash(&mixed.plan).unwrap();
        assert!(ActivationRecord::decode(&mixed.encode().unwrap(), mixed.token()).is_err());

        for (from, to) in [
            (
                "ExecStart=/run/bundle-service-guard v2 ",
                "ExecStart=/run/bundle-service-guard v1 ",
            ),
            (" +/proc/sys", ""),
            (" -+/dev/ptmx", ""),
        ] {
            let mut mixed = ActivationRecord::from_generated(&v2).unwrap();
            mixed.plan.unit_contents = mixed.plan.unit_contents.replace(from, to);
            mixed.plan.unit_sha256 = sha256(mixed.unit_bytes());
            mixed.activation_plan_sha256 = plan_hash(&mixed.plan).unwrap();
            assert!(ActivationRecord::decode(&mixed.encode().unwrap(), mixed.token()).is_err());
        }

        let wire = String::from_utf8(bytes).unwrap();
        for invalid in [
            r#""root-directory-offline-v3""#,
            r#""ROOT-DIRECTORY-OFFLINE-V2""#,
            "null",
            "2",
            r#"{"root-directory-offline-v2":null}"#,
        ] {
            assert!(serde_json::from_str::<Template>(invalid).is_err());
            let bad = wire.replace(r#""root-directory-offline-v2""#, invalid);
            assert!(ActivationRecord::decode(bad.as_bytes(), record.token()).is_err());
        }
    }

    #[test]
    fn strict_canonical_object_and_required_null_boot() {
        let record = generated();
        let text = String::from_utf8(record.encode().unwrap()).unwrap();
        for bad in [
            format!(" {text}"),
            text.replacen("\"schema\":1", "\"schema\":1,\"schema\":1", 1),
            text.replacen(
                "\"schema\":1,\"operation\"",
                "\"schema\":1,\"schema\":1,\"operation\"",
                1,
            ),
            text.replacen("\"uid\":12001", "\"uid\":12001,\"uid\":12001", 1),
            text.replacen(",\"boot\":null", "", 1),
            text.replacen("\"boot\":null", "\"boot\":true", 1),
            text.replacen("\"boot\":null", "\"boot\":{}", 1),
            text.replacen("\"boot\":null", "\"extra\":0,\"boot\":null", 1),
            "[]".to_owned(),
            "null".to_owned(),
        ] {
            assert!(
                ActivationRecord::decode(bad.as_bytes(), record.token()).is_err(),
                "accepted malformed record"
            );
        }
        let mut value: serde_json::Value = serde_json::from_str(&text).unwrap();
        let plan = value["plan"].clone();
        value["plan"] = serde_json::json!([]);
        assert!(
            ActivationRecord::decode(&serde_json::to_vec(&value).unwrap(), record.token()).is_err()
        );
        value["plan"] = plan;
        value["plan"]["account"] = serde_json::json!(["invalid", 1, 1]);
        assert!(
            ActivationRecord::decode(&serde_json::to_vec(&value).unwrap(), record.token()).is_err()
        );
        let mut value: serde_json::Value = serde_json::from_str(&text).unwrap();
        value["plan"]["resources"] = serde_json::json!(["none", 50, 16777216, 16]);
        assert!(
            ActivationRecord::decode(&serde_json::to_vec(&value).unwrap(), record.token()).is_err()
        );
        assert!(
            ActivationRecord::decode(&vec![b' '; MAX_ACTIVATION_RECORD_BYTES + 1], record.token())
                .is_err()
        );
    }
    #[test]
    fn even_consistent_hashes_cannot_authorize_edited_unit_text() {
        let mut record = generated();
        record
            .plan
            .unit_contents
            .push_str("\n[Service]\nExecStartPost=/bin/false\n");
        record.plan.unit_sha256 = sha256(record.unit_bytes());
        record.activation_plan_sha256 = plan_hash(&record.plan).unwrap();
        assert!(ActivationRecord::decode(&record.encode().unwrap(), record.token()).is_err());
    }
    #[test]
    fn coherent_historical_impossible_entries_and_raw_json_errors_fail_closed() {
        let rebuild = |record: &mut ActivationRecord| {
            let p = &mut record.plan;
            p.unit_contents = unit(
                p.template,
                &p.id,
                &p.sha256,
                &p.token,
                AccountEvidence {
                    name: &p.account.name,
                    uid: p.account.uid,
                    gid: p.account.gid,
                },
                &p.entrypoint,
                &p.entry_sha256,
                p.entry_len,
                &p.guard_sha256,
                p.resources.cpu_quota_percent,
                p.effective_memory_max_bytes,
                p.resources.tasks_max,
                p.limit_nofile,
            );
            p.unit_sha256 = sha256(p.unit_contents.as_bytes());
            record.activation_plan_sha256 = plan_hash(p).unwrap();
        };
        for path in super::super::V1_EMPTY_DIRECTORIES
            .iter()
            .flat_map(|dir| [dir.to_string(), format!("{dir}/worker")])
            .chain(
                super::super::V1_REAL_DIRECTORIES
                    .iter()
                    .map(|dir| dir.to_string()),
            )
        {
            let mut bad = generated();
            bad.plan.entrypoint = path;
            rebuild(&mut bad);
            assert!(ActivationRecord::decode(&bad.encode().unwrap(), bad.token()).is_err());
        }
        let mut bad = generated();
        bad.plan.entry_len = MIN_ENTRY_BYTES - 1;
        rebuild(&mut bad);
        assert!(ActivationRecord::decode(&bad.encode().unwrap(), bad.token()).is_err());
        let record = generated();
        let raw = String::from_utf8(record.encode().unwrap())
            .unwrap()
            .replacen("\"boot\":null", "\"untrusted-field-value\":null", 1);
        let Err(error) = ActivationRecord::decode(raw.as_bytes(), record.token()) else {
            panic!("invalid JSON accepted")
        };
        assert_eq!(error.to_string(), "invalid service activation record JSON");
    }

    #[test]
    fn old_policy_hash_is_historical_but_unsafe_typed_fields_are_rejected() {
        let mut historical = generated();
        historical.plan.current_policy_sha256 = hex(&[0x99; 32]);
        historical.activation_plan_sha256 = plan_hash(&historical.plan).unwrap();
        let old =
            ActivationRecord::decode(&historical.encode().unwrap(), historical.token()).unwrap();
        assert_eq!(old.current_policy_sha256(), &hex(&[0x99; 32]));
        for mutate in [
            (|p: &mut PlanBody| p.account.uid = 0) as fn(&mut PlanBody),
            |p| p.memory_page_bytes = 8192,
            |p| p.entrypoint = "usr/lib/modules/program".to_owned(),
            |p| p.entry_len = 0,
            |p| p.boot_authorized = true,
            |p| p.unit_name = "other.service".to_owned(),
            |p| p.authority_sha256 = "A".repeat(64),
        ] {
            let mut bad = generated();
            mutate(&mut bad.plan);
            bad.activation_plan_sha256 = plan_hash(&bad.plan).unwrap();
            assert!(ActivationRecord::decode(&bad.encode().unwrap(), bad.token()).is_err());
        }
    }
}
