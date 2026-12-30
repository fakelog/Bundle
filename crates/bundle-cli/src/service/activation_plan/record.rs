//! Frozen schema-1 historical definition record codec and dormant, strict
//! boot-aware schema-2 transitions. A decoded record is never positive
//! activation or boot authorization: its old authority witness is historical,
//! and actual ownership must be established with protected native custody of
//! the record and exact unit. No policy, artifact, manager, account, or file
//! access is performed here.
use super::{
    AccountEvidence, ActivationPlan, MAX_NOFILE, MEMORY_PAGE_BYTES, MIN_ENTRY_BYTES, MIN_NOFILE,
    ManagerExpectation, PlanBody, activation_entrypoint, hex, identity_token, plan_hash, sha256,
    unit, valid_id_number, valid_sha,
};
use bundle_core::{
    Result,
    service::{self, Network},
};
use bundle_fs::tree;
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{MapAccess, Visitor, value::MapAccessDeserializer},
};
use sha2::{Digest, Sha256};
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

const ENABLE_BOOT_PLAN_DOMAIN: &[u8] = b"Bundle.ServiceEnableBootPlan.v1\0";
const BOOT_TRANSITION: &str = "invalid or changed service boot record transition";

/// Private wire fields. Only the full named/canonical ActivationRecord
/// decoder can construct historical persisted metadata; no standalone
/// Deserialize or raw public constructor is available for BootGrant.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BootGrantFields {
    predecessor_record_sha256: String,
    current_policy_sha256: String,
    current_limit_nofile_ceiling: u32,
    authority_sha256: String,
    boot_plan_sha256: String,
}

/// Canonical historical grant or pure proposal, never a current authority
/// or proof that the exact boot link exists. The concrete caller must
/// independently authenticate the entire native/manager transaction.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub(in crate::service) struct BootGrant(BootGrantFields);
#[allow(dead_code)] // Dormant until the reviewed boot-aware caller.
impl BootGrant {
    pub(in crate::service) fn predecessor_record_sha256(&self) -> &str {
        &self.0.predecessor_record_sha256
    }
    pub(in crate::service) fn current_policy_sha256(&self) -> &str {
        &self.0.current_policy_sha256
    }
    pub(in crate::service) fn current_limit_nofile_ceiling(&self) -> u32 {
        self.0.current_limit_nofile_ceiling
    }
    pub(in crate::service) fn authority_sha256(&self) -> &str {
        &self.0.authority_sha256
    }
    pub(in crate::service) fn boot_plan_sha256(&self) -> &str {
        &self.0.boot_plan_sha256
    }
}

/// Required explicit null or a named grant object. In particular a missing
/// wire field, positional array or boolean cannot become a null grant.
fn boot_field<'de, D: Deserializer<'de>>(
    de: D,
) -> std::result::Result<Option<BootGrant>, D::Error> {
    struct BootField;
    impl<'de> Visitor<'de> for BootField {
        type Value = Option<BootGrant>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an explicit null or named service boot grant object")
        }
        fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_map<A: MapAccess<'de>>(
            self,
            map: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            Ok(Some(BootGrant(BootGrantFields::deserialize(
                MapAccessDeserializer::new(map),
            )?)))
        }
    }
    de.deserialize_any(BootField)
}

// Exact ordered H body. The immutable historical A already commits to
// ID/token/D/P/unit/guard/resources and the frozen renderer. The versioned
// domain denotes only its fixed persistent boot-link authorization. No
// raw successor record bytes, self-referential field or current policy
// lookup participates in historical decoding.
#[derive(Serialize)]
struct EnableBootPlanBody<'a> {
    schema: u32,
    operation: &'static str,
    activation_plan_sha256: &'a str,
    boot_generation: u64,
    predecessor_record_sha256: &'a str,
    current_policy_sha256: &'a str,
    current_limit_nofile_ceiling: u32,
    authority_sha256: &'a str,
}
fn boot_plan_hash(activation: &str, generation: u64, grant: &BootGrant) -> Result<String> {
    let bytes = serde_json::to_vec(&EnableBootPlanBody {
        schema: 1,
        operation: "service_enable_boot_plan",
        activation_plan_sha256: activation,
        boot_generation: generation,
        predecessor_record_sha256: grant.predecessor_record_sha256(),
        current_policy_sha256: grant.current_policy_sha256(),
        current_limit_nofile_ceiling: grant.current_limit_nofile_ceiling(),
        authority_sha256: grant.authority_sha256(),
    })?;
    let mut h = Sha256::new();
    h.update(ENABLE_BOOT_PLAN_DOMAIN);
    h.update(u64::try_from(bytes.len())?.to_be_bytes());
    h.update(&bytes);
    Ok(hex(&h.finalize()))
}

/// Single canonical historical record: no duplicated unit/account/limit
/// state or independently supplied unit text. The original plan's
/// boot_authorized=false remains part of its original historical A.
/// Schema1 bytes are frozen: absent generation and explicit null boot;
/// schema2 uses a required alternating generation and separate grant.
/// All fields are private and there is no public Deserialize.
#[derive(Serialize)]
pub(in crate::service) struct ActivationRecord {
    schema: u32,
    plan: PlanBody,
    activation_plan_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    boot_generation: Option<u64>,
    boot: Option<BootGrant>,
}
impl ActivationRecord {
    /// This constructor is not permission to write. The caller must use the
    /// actual generated plan from the fresh exclusive complete positive proof.
    pub(in crate::service) fn from_generated(plan: &ActivationPlan) -> Result<Self> {
        let record = Self {
            schema: 1,
            plan: plan.body.clone(),
            activation_plan_sha256: plan.activation_plan_sha256.clone(),
            boot_generation: None,
            boot: None,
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
    #[cfg(test)]
    pub(in crate::service) fn decode(bytes: &[u8], expected_token: &str) -> Result<Self> {
        // Existing callers remain schema1-only until their actual owned
        // boot-link and manager-state checks become enabled-aware.
        Self::decode_inner(bytes, expected_token, false)
    }
    #[allow(dead_code)]
    pub(in crate::service) fn decode_boot_aware(
        bytes: &[u8],
        expected_token: &str,
    ) -> Result<Self> {
        Self::decode_inner(bytes, expected_token, true)
    }
    fn decode_inner(bytes: &[u8], expected_token: &str, boot_aware: bool) -> Result<Self> {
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
            boot_generation: Option<u64>,
            #[serde(deserialize_with = "boot_field")]
            boot: Option<BootGrant>,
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
            boot_generation: wire.boot_generation,
            boot: wire.boot,
        };
        if !boot_aware && record.schema != 1 {
            return Err(
                "unsupported service activation record schema/template/boot authority".into(),
            );
        }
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
    #[cfg(test)]
    pub(in crate::service) fn installed_record_sha256(&self) -> &str {
        &self.plan.installed_record_sha256
    }
    #[cfg(test)]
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
        if !matches!(self.schema, 1 | 2)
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
        self.validate_boot()
    }

    fn validate_boot(&self) -> Result<()> {
        match (self.schema, self.boot_generation, &self.boot) {
            (1, None, None) => Ok(()),
            (2, Some(generation), Some(grant)) => self.validate_boot_grant(generation, grant),
            (2, Some(generation), None) if generation >= 2 && generation % 2 == 0 => Ok(()),
            _ => Err(BOOT_TRANSITION.into()),
        }
    }
    // For an odd granted generation the sole legal predecessor is the
    // identical historical definition at the immediately preceding even,
    // explicitly disabled generation. Generation zero uses the frozen
    // original schema1 bytes. Reconstruct the canonical encoding purely:
    // do not validate recursively or consult any record on disk.
    fn disabled_predecessor_sha256(&self, generation: u64) -> Result<String> {
        let previous = generation.checked_sub(1).ok_or(BOOT_TRANSITION)?;
        if previous % 2 != 0 {
            return Err(BOOT_TRANSITION.into());
        }
        let predecessor = Self {
            schema: if previous == 0 { 1 } else { 2 },
            plan: self.plan.clone(),
            activation_plan_sha256: self.activation_plan_sha256.clone(),
            boot_generation: (previous != 0).then_some(previous),
            boot: None,
        };
        Ok(sha256(&predecessor.encode()?))
    }
    fn validate_boot_grant(&self, generation: u64, grant: &BootGrant) -> Result<()> {
        // Preserve a representable revocation for every enabled grant.
        if generation % 2 != 1
            || generation == u64::MAX
            || !(self.plan.limit_nofile..=MAX_NOFILE)
                .contains(&grant.current_limit_nofile_ceiling())
            || ![
                grant.predecessor_record_sha256(),
                grant.current_policy_sha256(),
                grant.authority_sha256(),
                grant.boot_plan_sha256(),
            ]
            .iter()
            .all(|value| valid_sha(value))
            || grant.predecessor_record_sha256() != self.disabled_predecessor_sha256(generation)?
            || grant.boot_plan_sha256()
                != boot_plan_hash(&self.activation_plan_sha256, generation, grant)?
        {
            return Err(BOOT_TRANSITION.into());
        }
        Ok(())
    }
}

#[allow(dead_code)] // Pure boot-aware codec; no existing lifecycle routing uses it yet.
impl ActivationRecord {
    /// Semantic generation zero is the exact original schema1 record,
    /// not an eagerly migrated record or an implicit boot grant.
    pub(in crate::service) fn boot_generation(&self) -> u64 {
        self.boot_generation.unwrap_or(0)
    }
    pub(in crate::service) fn boot_grant(&self) -> Option<&BootGrant> {
        self.boot.as_ref()
    }

    fn require_predecessor(&self, expected_sha256: &str, expected_generation: u64) -> Result<()> {
        self.validate(self.token())?;
        if self.boot_generation() != expected_generation
            || !valid_sha(expected_sha256)
            || sha256(&self.encode()?) != expected_sha256
        {
            return Err(BOOT_TRANSITION.into());
        }
        Ok(())
    }

    /// Pure exact proposal using the canonical predecessor raw SHA and
    /// generation. Current policy/authority are supplied evidence hashes,
    /// NOT independently authenticated by this codec. The next caller
    /// must separately establish actual current positive native custody,
    /// exact policy and the administrator's explicit plan-H approval.
    pub(in crate::service) fn prepare_boot_grant(
        &self,
        expected_record_sha256: &str,
        expected_generation: u64,
        current_policy_sha256: &str,
        current_limit_nofile_ceiling: u32,
        authority_sha256: &str,
    ) -> Result<BootGrant> {
        self.require_predecessor(expected_record_sha256, expected_generation)?;
        let generation = expected_generation.checked_add(1).ok_or(BOOT_TRANSITION)?;
        if self.boot.is_some()
            || generation % 2 != 1
            || generation == u64::MAX
            || !valid_sha(current_policy_sha256)
            || !valid_sha(authority_sha256)
            || !(self.plan.limit_nofile..=MAX_NOFILE).contains(&current_limit_nofile_ceiling)
        {
            return Err(BOOT_TRANSITION.into());
        }
        let mut grant = BootGrant(BootGrantFields {
            predecessor_record_sha256: expected_record_sha256.to_owned(),
            current_policy_sha256: current_policy_sha256.to_owned(),
            current_limit_nofile_ceiling,
            authority_sha256: authority_sha256.to_owned(),
            boot_plan_sha256: String::new(),
        });
        grant.0.boot_plan_sha256 =
            boot_plan_hash(&self.activation_plan_sha256, generation, &grant)?;
        self.validate_boot_grant(generation, &grant)?;
        Ok(grant)
    }

    /// Pure successor only. This does not publish, enable or grant any
    /// authority. Recompute the exact proposal from the same validated
    /// predecessor and compare the independently supplied approved H.
    pub(in crate::service) fn with_boot_grant(
        &self,
        expected_record_sha256: &str,
        expected_generation: u64,
        grant: &BootGrant,
        approved_plan_sha256: &str,
    ) -> Result<Self> {
        let expected = self.prepare_boot_grant(
            expected_record_sha256,
            expected_generation,
            grant.current_policy_sha256(),
            grant.current_limit_nofile_ceiling(),
            grant.authority_sha256(),
        )?;
        if &expected != grant || expected.boot_plan_sha256() != approved_plan_sha256 {
            return Err(BOOT_TRANSITION.into());
        }
        self.boot_successor(expected_generation, Some(expected))
    }

    /// Pure historical reduction only, independent of current positive
    /// policy or artifact/guard admission. Exact predecessor and original
    /// grant H are required; no data, unit/link or record write occurs.
    pub(in crate::service) fn without_boot_grant(
        &self,
        expected_record_sha256: &str,
        expected_generation: u64,
        expected_old_grant_sha256: &str,
    ) -> Result<Self> {
        self.require_predecessor(expected_record_sha256, expected_generation)?;
        if self.boot_grant().map(BootGrant::boot_plan_sha256) != Some(expected_old_grant_sha256) {
            return Err(BOOT_TRANSITION.into());
        }
        self.boot_successor(expected_generation, None)
    }

    fn boot_successor(&self, generation: u64, boot: Option<BootGrant>) -> Result<Self> {
        let record = Self {
            schema: 2,
            plan: self.plan.clone(),
            activation_plan_sha256: self.activation_plan_sha256.clone(),
            boot_generation: Some(generation.checked_add(1).ok_or(BOOT_TRANSITION)?),
            boot,
        };
        record.validate(record.token())?;
        record.encode()?;
        Ok(record)
    }
}

/// Synthetic valid schema2 historical records for isolated manager/codec
/// fixtures. No real current authority, permissions or file operations.
#[cfg(test)]
pub(in crate::service) fn test_boot_aware_record(enabled: bool) -> ActivationRecord {
    let old = ActivationRecord::from_generated(&super::test_activation_plan_v2()).unwrap();
    let prior = sha256(&old.encode().unwrap());
    let grant = old
        .prepare_boot_grant(&prior, 0, &hex(&[0x11; 32]), MAX_NOFILE, &hex(&[0x22; 32]))
        .unwrap();
    let record = old
        .with_boot_grant(&prior, 0, &grant, grant.boot_plan_sha256())
        .unwrap();
    if enabled {
        record
    } else {
        record
            .without_boot_grant(
                &sha256(&record.encode().unwrap()),
                1,
                grant.boot_plan_sha256(),
            )
            .unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::super::Template;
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
        assert_eq!(
            decoded.installed_record_sha256(),
            plan.manager_expectation().installed_record_sha256()
        );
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
    fn boot_fixture() -> ActivationRecord {
        ActivationRecord::from_generated(&super::super::test_activation_plan_v2()).unwrap()
    }
    fn proposal(record: &ActivationRecord) -> BootGrant {
        record
            .prepare_boot_grant(
                &sha256(&record.encode().unwrap()),
                record.boot_generation(),
                &hex(&[0x11; 32]),
                MAX_NOFILE,
                &hex(&[0x22; 32]),
            )
            .unwrap()
    }
    fn enabled_fixture(record: &ActivationRecord) -> ActivationRecord {
        let grant = proposal(record);
        record
            .with_boot_grant(
                &sha256(&record.encode().unwrap()),
                record.boot_generation(),
                &grant,
                grant.boot_plan_sha256(),
            )
            .unwrap()
    }

    #[test]
    fn boot_aware_old_golden_and_exact_new_wire_and_hash() {
        let original = generated();
        let old = original.encode().unwrap();
        assert_eq!(old.len(), 4477);
        assert_eq!(
            sha256(&old),
            "f3c492b87d8e68d5a00a737878b5a5f563aaf344eca9aca668e0722c1f9ebafc"
        );
        let same = ActivationRecord::decode_boot_aware(&old, original.token()).unwrap();
        assert_eq!(same.encode().unwrap(), old);
        assert_eq!(same.boot_generation(), 0);
        assert!(same.boot_grant().is_none());

        let legacy = boot_fixture();
        let old = legacy.encode().unwrap();
        let prior = sha256(&old);
        let grant = proposal(&legacy);
        assert_eq!(grant.predecessor_record_sha256(), prior);
        let policy = hex(&[0x11; 32]);
        let authority = hex(&[0x22; 32]);
        // Independent exact fixed-order canonical body and framed H.
        let body = format!(
            r#"{{"schema":1,"operation":"service_enable_boot_plan","activation_plan_sha256":"{}","boot_generation":1,"predecessor_record_sha256":"{}","current_policy_sha256":"{}","current_limit_nofile_ceiling":4096,"authority_sha256":"{}"}}"#,
            legacy.plan_sha256(),
            prior,
            policy,
            authority
        );
        let mut frame = Vec::from(&b"Bundle.ServiceEnableBootPlan.v1\0"[..]);
        frame.extend_from_slice(&(body.len() as u64).to_be_bytes());
        frame.extend_from_slice(body.as_bytes());
        let expected_h = sha256(&frame);
        assert_eq!(grant.boot_plan_sha256(), expected_h);
        let nested = format!(
            r#"{{"predecessor_record_sha256":"{prior}","current_policy_sha256":"{policy}","current_limit_nofile_ceiling":4096,"authority_sha256":"{authority}","boot_plan_sha256":"{expected_h}"}}"#
        );
        let enabled = legacy
            .with_boot_grant(&prior, 0, &grant, &expected_h)
            .unwrap();
        let actual = enabled.encode().unwrap();
        let expected = std::str::from_utf8(&old)
            .unwrap()
            .replacen("\"schema\":1", "\"schema\":2", 1)
            .replacen(
                "\"boot\":null",
                &format!("\"boot_generation\":1,\"boot\":{nested}"),
                1,
            );
        assert_eq!(actual, expected.as_bytes());
        assert_eq!(legacy.encode().unwrap(), old);
        assert!(ActivationRecord::decode(&actual, legacy.token()).is_err());
        let roundtrip = ActivationRecord::decode_boot_aware(&actual, legacy.token()).unwrap();
        assert_eq!(roundtrip.encode().unwrap(), actual);
        assert_eq!(roundtrip.boot_generation(), 1);
        assert_eq!(roundtrip.boot_grant(), Some(&grant));
        assert_eq!(roundtrip.plan_sha256(), legacy.plan_sha256());
        assert_eq!(roundtrip.unit_bytes(), legacy.unit_bytes());
        assert_eq!(roundtrip.unit_sha256(), legacy.unit_sha256());
        assert_eq!(roundtrip.digest(), legacy.digest());
        assert_eq!(roundtrip.publisher(), legacy.publisher());
        assert_eq!(
            roundtrip.manager_expectation().argv(),
            legacy.manager_expectation().argv()
        );
        assert!(!roundtrip.plan.boot_authorized);
    }

    #[test]
    fn boot_transition_exact_predecessor_generation_and_h_no_aba() {
        let old = boot_fixture();
        let prior = sha256(&old.encode().unwrap());
        let grant = proposal(&old);
        let policy = grant.current_policy_sha256();
        let authority = grant.authority_sha256();
        let wrong = hex(&[0xaa; 32]);
        assert!(
            old.prepare_boot_grant(&wrong, 0, policy, MAX_NOFILE, authority)
                .is_err()
        );
        assert!(
            old.prepare_boot_grant(&prior, 2, policy, MAX_NOFILE, authority)
                .is_err()
        );
        for nofile in [old.plan.limit_nofile - 1, MAX_NOFILE + 1] {
            assert!(
                old.prepare_boot_grant(&prior, 0, policy, nofile, authority)
                    .is_err()
            );
        }
        assert!(
            old.prepare_boot_grant(&prior, 0, "bad", MAX_NOFILE, authority)
                .is_err()
        );
        assert!(
            old.prepare_boot_grant(&prior, 0, policy, MAX_NOFILE, "bad")
                .is_err()
        );
        assert!(old.with_boot_grant(&prior, 0, &grant, &wrong).is_err());
        assert!(
            old.without_boot_grant(&prior, 0, grant.boot_plan_sha256())
                .is_err()
        );
        let enabled = enabled_fixture(&old);
        let first = sha256(&enabled.encode().unwrap());
        assert!(
            enabled
                .prepare_boot_grant(&first, 1, policy, MAX_NOFILE, authority)
                .is_err()
        );
        assert!(
            enabled
                .without_boot_grant(&prior, 1, grant.boot_plan_sha256())
                .is_err()
        );
        assert!(
            enabled
                .without_boot_grant(&first, 0, grant.boot_plan_sha256())
                .is_err()
        );
        assert!(enabled.without_boot_grant(&first, 1, &wrong).is_err());
        let disabled = enabled
            .without_boot_grant(&first, 1, grant.boot_plan_sha256())
            .unwrap();
        assert_eq!(disabled.boot_generation(), 2);
        assert!(disabled.boot_grant().is_none());
        assert_eq!(disabled.plan_sha256(), old.plan_sha256());
        assert_eq!(disabled.unit_bytes(), old.unit_bytes());
        let disabled_bytes = disabled.encode().unwrap();
        let disabled_sha = sha256(&disabled_bytes);
        assert!(ActivationRecord::decode(&disabled_bytes, old.token()).is_err());
        assert_eq!(
            ActivationRecord::decode_boot_aware(&disabled_bytes, old.token())
                .unwrap()
                .encode()
                .unwrap(),
            disabled_bytes
        );
        assert!(
            disabled
                .with_boot_grant(&disabled_sha, 2, &grant, grant.boot_plan_sha256())
                .is_err()
        );
        let next = proposal(&disabled);
        assert_ne!(next.boot_plan_sha256(), grant.boot_plan_sha256());
        assert_eq!(next.predecessor_record_sha256(), disabled_sha);
        let reenabled = disabled
            .with_boot_grant(&disabled_sha, 2, &next, next.boot_plan_sha256())
            .unwrap();
        assert_eq!(reenabled.boot_generation(), 3);
        assert_eq!(reenabled.boot_grant(), Some(&next));
        let mut different = boot_fixture();
        different.plan.current_policy_sha256 = wrong.clone();
        different.activation_plan_sha256 = plan_hash(&different.plan).unwrap();
        let other_sha = sha256(&different.encode().unwrap());
        assert!(
            different
                .with_boot_grant(&other_sha, 0, &grant, grant.boot_plan_sha256())
                .is_err()
        );
        // Even a grant embedded into a different valid historical plan
        // cannot retain an H for a different A.
        different.schema = 2;
        different.boot_generation = Some(1);
        different.boot = Some(grant);
        assert!(
            ActivationRecord::decode_boot_aware(&different.encode().unwrap(), different.token())
                .is_err()
        );
    }

    #[test]
    fn strict_boot_aware_shape_parity_and_immutable_history() {
        let legacy = boot_fixture();
        let old = String::from_utf8(legacy.encode().unwrap()).unwrap();
        let enabled = enabled_fixture(&legacy);
        let text = String::from_utf8(enabled.encode().unwrap()).unwrap();
        let grant = enabled.boot_grant().unwrap();
        let nested = serde_json::to_string(grant).unwrap();
        let exact_h = format!("\"boot_plan_sha256\":\"{}\"", grant.boot_plan_sha256());
        let cap = format!("\"current_limit_nofile_ceiling\":{}", MAX_NOFILE);
        for bad in [
            old.replacen("\"boot\":null", "\"boot_generation\":null,\"boot\":null", 1),
            old.replacen("\"boot\":null", "\"boot_generation\":0,\"boot\":null", 1),
            text.replacen("\"schema\":2", "\"schema\":1", 1),
            text.replacen("\"boot_generation\":1,", "", 1),
            text.replacen("\"boot_generation\":1", "\"boot_generation\":null", 1),
            text.replacen("\"boot_generation\":1", "\"boot_generation\":0", 1),
            text.replacen("\"boot_generation\":1", "\"boot_generation\":2", 1),
            text.replacen("\"boot_generation\":1", "\"boot_generation\":-1", 1),
            text.replacen("\"boot_generation\":1", "\"boot_generation\":\"1\"", 1),
            text.replacen(
                "\"boot_generation\":1",
                "\"boot_generation\":1,\"boot_generation\":1",
                1,
            ),
            text.replacen(&format!(",\"boot\":{nested}"), "", 1),
            text.replacen(&nested, "null", 1),
            text.replacen(&nested, "true", 1),
            text.replacen(&nested, "[]", 1),
            text.replacen(&nested, "{}", 1),
            text.replacen(&exact_h, "\"boot_plan_sha256\":null", 1),
            text.replacen(&format!(",{exact_h}"), "", 1),
            text.replacen(&exact_h, &format!("{exact_h},{exact_h}"), 1),
            text.replacen(&exact_h, &format!("{exact_h},\"unknown\":true"), 1),
            text.replacen(
                &exact_h,
                &format!("\"boot_plan_sha256\":\"{}\"", "A".repeat(64)),
                1,
            ),
            text.replacen(&cap, "\"current_limit_nofile_ceiling\":null", 1),
            text.replacen(&cap, "\"current_limit_nofile_ceiling\":4097", 1),
            format!(" {text}"),
        ] {
            assert_ne!(bad, text);
            assert!(
                ActivationRecord::decode_boot_aware(bad.as_bytes(), legacy.token()).is_err(),
                "accepted malformed boot record"
            );
        }
        // An even-generation state must explicitly contain null;
        // omitted boot fields never become an inferred reduction.
        let first = sha256(&enabled.encode().unwrap());
        let disabled = enabled
            .without_boot_grant(&first, 1, grant.boot_plan_sha256())
            .unwrap();
        let disabled_text = String::from_utf8(disabled.encode().unwrap()).unwrap();
        assert!(
            ActivationRecord::decode_boot_aware(
                disabled_text.replacen(",\"boot\":null", "", 1).as_bytes(),
                legacy.token()
            )
            .is_err()
        );
        // A recomputed H cannot override the frozen inherited resource
        // floor or re-rendered historical unit even with valid types.
        let mut bad = enabled_fixture(&legacy);
        let mut wrong = bad.boot.take().unwrap();
        wrong.0.current_limit_nofile_ceiling = legacy.plan.limit_nofile - 1;
        wrong.0.boot_plan_sha256 = boot_plan_hash(bad.plan_sha256(), 1, &wrong).unwrap();
        bad.boot = Some(wrong);
        assert!(
            ActivationRecord::decode_boot_aware(&bad.encode().unwrap(), legacy.token()).is_err()
        );
        let mut mixed = enabled_fixture(&legacy);
        mixed.plan.template = Template::OfflineV1;
        mixed.activation_plan_sha256 = plan_hash(&mixed.plan).unwrap();
        let mut grant = mixed.boot.take().unwrap();
        grant.0.boot_plan_sha256 = boot_plan_hash(mixed.plan_sha256(), 1, &grant).unwrap();
        mixed.boot = Some(grant);
        assert!(
            ActivationRecord::decode_boot_aware(&mixed.encode().unwrap(), legacy.token()).is_err()
        );
    }

    #[test]
    fn boot_grant_h_cannot_bind_an_impossible_canonical_predecessor() {
        let legacy = boot_fixture();
        let legacy_sha = sha256(&legacy.encode().unwrap());
        let first = enabled_fixture(&legacy);
        let first_sha = sha256(&first.encode().unwrap());
        let disabled = first
            .without_boot_grant(
                &first_sha,
                1,
                first.boot_grant().unwrap().boot_plan_sha256(),
            )
            .unwrap();
        let disabled_sha = sha256(&disabled.encode().unwrap());
        let third = enabled_fixture(&disabled);
        assert_eq!(
            first.boot_grant().unwrap().predecessor_record_sha256(),
            legacy_sha
        );
        assert_eq!(
            third.boot_grant().unwrap().predecessor_record_sha256(),
            disabled_sha
        );
        assert_ne!(legacy_sha, disabled_sha);
        for (mut record, wrong) in [(first, disabled_sha), (third, legacy_sha)] {
            // Same valid shape, lowercase hashes, canonical wire and
            // recomputed H, but the predecessor is a different legal
            // generation of this exact immutable history.
            let mut grant = record.boot.take().unwrap();
            grant.0.predecessor_record_sha256 = wrong;
            grant.0.boot_plan_sha256 =
                boot_plan_hash(record.plan_sha256(), record.boot_generation(), &grant).unwrap();
            record.boot = Some(grant);
            assert!(
                ActivationRecord::decode_boot_aware(&record.encode().unwrap(), record.token())
                    .is_err()
            );
        }
    }

    #[test]
    fn boot_generation_reserves_a_reduction_and_never_wraps() {
        let legacy = boot_fixture();
        let mut historic = enabled_fixture(&legacy);
        let generation = u64::MAX - 2; // last allowed odd generation
        historic.boot_generation = Some(generation);
        let mut grant = historic.boot.take().unwrap();
        grant.0.predecessor_record_sha256 =
            historic.disabled_predecessor_sha256(generation).unwrap();
        grant.0.boot_plan_sha256 =
            boot_plan_hash(historic.plan_sha256(), generation, &grant).unwrap();
        historic.boot = Some(grant.clone());
        let bytes = historic.encode().unwrap();
        let parsed = ActivationRecord::decode_boot_aware(&bytes, legacy.token()).unwrap();
        let terminal = parsed
            .without_boot_grant(&sha256(&bytes), generation, grant.boot_plan_sha256())
            .unwrap();
        assert_eq!(terminal.boot_generation(), u64::MAX - 1);
        assert!(terminal.boot_grant().is_none());
        let terminal_bytes = terminal.encode().unwrap();
        let terminal =
            ActivationRecord::decode_boot_aware(&terminal_bytes, legacy.token()).unwrap();
        assert!(
            terminal
                .prepare_boot_grant(
                    &sha256(&terminal_bytes),
                    u64::MAX - 1,
                    grant.current_policy_sha256(),
                    MAX_NOFILE,
                    grant.authority_sha256()
                )
                .is_err()
        );
        historic.boot_generation = Some(u64::MAX);
        grant.0.predecessor_record_sha256 = historic.disabled_predecessor_sha256(u64::MAX).unwrap();
        grant.0.boot_plan_sha256 =
            boot_plan_hash(historic.plan_sha256(), u64::MAX, &grant).unwrap();
        historic.boot = Some(grant);
        assert!(
            ActivationRecord::decode_boot_aware(&historic.encode().unwrap(), legacy.token())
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
