use crate::SdkError;
use capgate_crypto::{ValidatedEpoch, key_id, trust_digest};
use capgate_protocol::{
    Deployment, EncodedKey, EnforcementMode, ObservationPolicy, PolicyRecord, ProfileId,
    SCHEMA_VERSION, SCHEMA_VERSION_V3, TrustBundle, TrustEntry, TrustRole,
};

/// Initial policy and pinned authorities, independent of any local storage.
pub struct Provisioning {
    pub deployment: Deployment,
    pub profile: ProfileId,
    pub mode: EnforcementMode,
    pub epoch: u64,
    pub ttl_limit: u64,
    pub skew: u64,
    pub root: EncodedKey,
    pub gateway: EncodedKey,
    pub valid_from: u64,
    pub valid_until: u64,
}

impl Provisioning {
    pub fn build(self) -> Result<ValidatedEpoch, SdkError> {
        self.build_with_schema(SCHEMA_VERSION)
    }

    pub fn build_with_schema(self, schema: u16) -> Result<ValidatedEpoch, SdkError> {
        self.build_with_schema_and_observation(schema, None)
    }

    pub fn build_with_observation(
        self,
        observation: ObservationPolicy,
    ) -> Result<ValidatedEpoch, SdkError> {
        self.build_with_schema_and_observation(SCHEMA_VERSION_V3, Some(observation))
    }

    pub fn build_with_schema_and_observation(
        self,
        schema: u16,
        observation: Option<ObservationPolicy>,
    ) -> Result<ValidatedEpoch, SdkError> {
        let Self {
            deployment,
            profile,
            mode,
            epoch,
            ttl_limit,
            skew,
            root,
            gateway,
            valid_from,
            valid_until,
        } = self;
        let mut entries = vec![
            TrustEntry {
                role: TrustRole::Root,
                key: root,
                valid_from,
                valid_until,
                revoked_at: 0,
            },
            TrustEntry {
                role: TrustRole::ReceiptSigner,
                key: gateway,
                valid_from,
                valid_until,
                revoked_at: 0,
            },
        ];
        entries.sort_by_key(|e| (e.role, key_id(&e.key)));
        let trust = TrustBundle { epoch, entries };
        let policy = PolicyRecord {
            deployment,
            profile,
            mode,
            epoch,
            ttl_limit,
            skew,
            schema,
            trust_digest: trust_digest(profile.commitment_suite(), &trust),
            observation,
        };

        Ok(ValidatedEpoch::validate(policy, trust)?)
    }
}
