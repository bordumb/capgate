use crate::SdkError;
use capgate_crypto::{ValidatedEpoch, key_id, trust_digest};
use capgate_protocol::{
    Deployment, EncodedKey, EnforcementMode, PolicyRecord, ProfileId, SCHEMA_VERSION, TrustBundle,
    TrustEntry, TrustRole,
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
        };

        Ok(ValidatedEpoch::validate(policy, trust)?)
    }
}
