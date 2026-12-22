//! Schema 3 observation policy, batched observation record, tampering matrix, redaction,
//! `--require-strict-read-log`, and second-domain catalogue adapter verification tests.

use capgate_crypto::redaction::{
    JournalEntry, OmissionEntry, OmissionEntryFields, OmissionKind, OmissionManifest,
};
use capgate_crypto::{
    EpochInterval, KeyPair, ValidatedEpoch, VerifyOptions, compute_observation_part_digest,
    compute_output_digest, digest_slot, key_id, sign_log_record, sign_observation_batch,
    sign_observations_record, trust_digest, verify_log_from_genesis,
    verify_redacted_log_from_genesis,
};
use capgate_protocol::{
    AdapterCallV2, AuthRecordBody, BackendId, CallOperation, CanonicalName, DecisionKind,
    DelegationChain, Deployment, DomainId, EnforcementMode, ExecOutcome, HopBody, HopV2Ext,
    MatchMode, NAMESPACE_FILESYSTEM, OBSERVATION_FLAG_CLOSED, OBSERVATION_FLAG_OPENED,
    OBSERVATION_FLAG_RECOVERED, ObjectId, ObservableEntry, ObservationBatch,
    ObservationBatchParams, ObservationOpening, ObservationPolicy, ObservationRelease,
    ObservationRequest, ObservationResult, ObservationsRecordBody, ObservationsRecordParams,
    ParsedRecord, PolicyRecord, ProfileId, QuotaLimit, ReasonCode, RecordCommon, RecordDomain,
    RedactedObservationSlot, RequestKind, ResourceScope, RevokeOrderBody, RevokeSubmission,
    SCHEMA_VERSION_V2, SCHEMA_VERSION_V3, ScopeKind, SuiteId, TrustBundle, TrustEntry, TrustRole,
    TypedToolCall, Writer, encode_observation_openings, encode_redacted_observation_openings,
    evaluate_revoke,
};
use std::collections::BTreeMap;

struct ObsFixture {
    dep: Deployment,
    root: KeyPair,
    gw: KeyPair,
    leaf: KeyPair,
    now: u64,
    trust: TrustBundle,
}

impl ObsFixture {
    fn new(now: u64) -> Self {
        let root = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
        let gw = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
        let leaf = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
        let dep = Deployment {
            audience: CanonicalName::parse("obs-test").unwrap(),
            workspace: ObjectId::from_bytes([0x41; 16]).unwrap(),
        };
        let mut entries = vec![
            TrustEntry {
                role: TrustRole::Root,
                key: root.public_key(),
                valid_from: now - 3600,
                valid_until: now + 86_400,
                revoked_at: 0,
            },
            TrustEntry {
                role: TrustRole::ReceiptSigner,
                key: gw.public_key(),
                valid_from: now - 3600,
                valid_until: now + 86_400,
                revoked_at: 0,
            },
        ];
        entries.sort_by_key(|e| (e.role, key_id(&e.key)));
        let trust = TrustBundle { epoch: 1, entries };
        Self {
            dep,
            root,
            gw,
            leaf,
            now,
            trust,
        }
    }

    fn epoch(&self, epoch_num: u64, obs: ObservationPolicy) -> ValidatedEpoch {
        let mut trust = self.trust.clone();
        trust.epoch = epoch_num;
        let profile = ProfileId::Ed25519Compat;
        let policy = PolicyRecord {
            deployment: self.dep.clone(),
            profile,
            mode: EnforcementMode::Enforced,
            epoch: epoch_num,
            ttl_limit: 86_400,
            skew: 30,
            schema: SCHEMA_VERSION_V3,
            trust_digest: trust_digest(profile.commitment_suite(), &trust),
            observation: Some(obs),
        };
        ValidatedEpoch::validate(policy, trust).unwrap()
    }

    fn mint_fs_chain(
        &self,
        scope_path: &str,
        mask: u64,
        quotas: Vec<QuotaLimit>,
    ) -> DelegationChain {
        let hop_body = HopBody {
            chain_id: ObjectId::from_bytes([0x55; 16]).unwrap(),
            index: 0,
            revocation_id: ObjectId::from_bytes([0x66; 16]).unwrap(),
            parent_kid: self.root.kid(),
            parent_suite: self.root.suite(),
            child: self.leaf.public_key(),
            deployment: self.dep.clone(),
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, scope_path).unwrap(),
            mask,
            can_delegate: false,
            not_before: self.now - 60,
            exp: self.now + 3600,
            previous: [0u8; 64],
        };
        let body_bytes = if quotas.is_empty() {
            hop_body.to_bytes()
        } else {
            let ext =
                HopV2Ext::new(&hop_body.scope, NAMESPACE_FILESYSTEM, Vec::new(), quotas).unwrap();
            hop_body.to_v2_bytes(&ext).unwrap()
        };
        self.finish_single_hop(&body_bytes)
    }

    fn mint_adapter_chain(&self, ns: u16, scope_path: &str, mask: u64) -> DelegationChain {
        let hop_body = HopBody {
            chain_id: ObjectId::from_bytes([0x59; 16]).unwrap(),
            index: 0,
            revocation_id: ObjectId::from_bytes([0x69; 16]).unwrap(),
            parent_kid: self.root.kid(),
            parent_suite: self.root.suite(),
            child: self.leaf.public_key(),
            deployment: self.dep.clone(),
            scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, scope_path).unwrap(),
            mask,
            can_delegate: false,
            not_before: self.now - 60,
            exp: self.now + 3600,
            previous: [0u8; 64],
        };
        let ext = HopV2Ext::new(&hop_body.scope, ns, Vec::new(), Vec::new()).unwrap();
        let body_bytes = hop_body.to_v2_bytes(&ext).unwrap();
        self.finish_single_hop(&body_bytes)
    }

    fn finish_single_hop(&self, body_bytes: &[u8]) -> DelegationChain {
        let sig = self
            .root
            .sign_domain(DomainId::RootGrant, body_bytes)
            .unwrap();
        let mut w = Writer::new();
        w.write_u16(capgate_protocol::PROTOCOL_VERSION);
        w.write_u8(1);
        w.write_blob(body_bytes);
        w.write_bytes(&sig);
        DelegationChain::decode_exact(&w.into_bytes()).unwrap()
    }

    fn make_opening(
        &self,
        tag: u8,
        call: TypedToolCall,
        ts: u64,
        out: &[u8],
    ) -> ObservationOpening {
        let mut req_salt = [tag.max(1); 32];
        req_salt[0] = tag.wrapping_add(1).max(1);
        let mut res_salt = [tag.wrapping_add(100).max(1); 32];
        res_salt[0] = tag.wrapping_add(101).max(1);
        let request = ObservationRequest::new(req_salt, ts, call).unwrap();
        let out_dig = compute_output_digest(self.gw.suite(), out).into_bytes();
        let result = ObservationResult::new(res_salt, ts, ExecOutcome::Succeeded, out_dig).unwrap();
        ObservationOpening::new(request, result)
    }

    fn sign_batch_record(
        &self,
        epoch: &ValidatedEpoch,
        chain: &DelegationChain,
        (log_index, prev_hash, recorded_at): (u64, [u8; 64], u64),
        (first_seq, flags, batch_id_byte): (u64, u8, u8),
        openings: &[ObservationOpening],
    ) -> (Vec<u8>, [u8; 64]) {
        let req_digests: Vec<[u8; 64]> = openings
            .iter()
            .map(|o| {
                compute_observation_part_digest(self.leaf.suite(), &o.request().to_bytes())
                    .into_bytes()
            })
            .collect();
        let res_digests: Vec<[u8; 64]> = openings
            .iter()
            .map(|o| {
                compute_observation_part_digest(self.gw.suite(), &o.result().to_bytes())
                    .into_bytes()
            })
            .collect();
        let chain_digest =
            digest_slot(self.leaf.suite(), DomainId::ChainDigest, chain.raw()).into_bytes();
        let batch = ObservationBatch::new(ObservationBatchParams {
            deployment: self.dep.clone(),
            policy_digest: *epoch.policy_digest().as_bytes(),
            chain_digest,
            leaf_kid: self.leaf.kid(),
            batch_id: ObjectId::from_bytes([batch_id_byte.max(1); 16]).unwrap(),
            first_seq,
            flags,
            request_digests: req_digests,
        })
        .unwrap();
        let leaf_sig = if (flags & OBSERVATION_FLAG_RECOVERED) != 0 {
            Vec::new()
        } else {
            sign_observation_batch(&self.leaf, &batch).unwrap()
        };
        let body = ObservationsRecordBody::new(ObservationsRecordParams {
            common: RecordCommon {
                log_index,
                recorded_at,
                deployment: self.dep.clone(),
                policy_digest: *epoch.policy_digest().as_bytes(),
                signer_kid: self.gw.kid(),
                previous_record_hash: prev_hash,
            },
            chain_bytes: chain.raw().to_vec(),
            batch_bytes: batch.to_bytes(),
            leaf_signature: leaf_sig,
            result_digests: res_digests,
            backend: BackendId::ReferenceRust,
        })
        .unwrap();
        let openings_bytes = encode_observation_openings(openings);
        let (raw, hash) = sign_observations_record(&self.gw, &body, &openings_bytes).unwrap();
        (raw, hash.into_bytes())
    }

    fn sign_revoke_record(
        &self,
        epoch: &ValidatedEpoch,
        chain: &DelegationChain,
        log_index: u64,
        prev_hash: [u8; 64],
        recorded_at: u64,
    ) -> (Vec<u8>, [u8; 64]) {
        let hop0 = chain.hops()[0].body();
        let tcd = digest_slot(self.root.suite(), DomainId::ChainDigest, chain.raw()).into_bytes();
        let order = RevokeOrderBody {
            deployment: self.dep.clone(),
            policy_digest: *epoch.policy_digest().as_bytes(),
            chain_id: hop0.chain_id,
            index: 0,
            revocation_id: hop0.revocation_id,
            target_chain_digest: tcd,
            issuer_kid: self.root.kid(),
            order_id: ObjectId::from_bytes([0x99; 16]).unwrap(),
            issued_at: recorded_at,
        };
        let order_bytes = order.to_bytes();
        let sig = self
            .root
            .sign_domain(DomainId::Revocation, &order_bytes)
            .unwrap();
        let mut w = Writer::new();
        w.write_blob(chain.raw());
        w.write_blob(&order_bytes);
        w.write_bytes(&sig);
        let rev_raw = w.into_bytes();
        let rev_sub = RevokeSubmission::decode_exact(&rev_raw).unwrap();
        let verified =
            capgate_crypto::verify_revoke_submission(&rev_sub, epoch, recorded_at).unwrap();
        let eval_req = verified.build_eval_envelope(false).unwrap();
        let (_, req_payload) = capgate_protocol::decode_envelope(&eval_req).unwrap();
        let dec =
            evaluate_revoke(&capgate_protocol::RevokeRequestV1::decode_exact(req_payload).unwrap());
        let auth = AuthRecordBody {
            common: RecordCommon {
                log_index,
                recorded_at,
                deployment: self.dep.clone(),
                policy_digest: *epoch.policy_digest().as_bytes(),
                signer_kid: self.gw.kid(),
                previous_record_hash: prev_hash,
            },
            receipt_id: ObjectId::from_bytes([0x9a; 16]).unwrap(),
            request_kind: RequestKind::Revoke,
            evidence: rev_raw,
            eval_request: eval_req,
            decision: dec.encode_envelope(),
            backend: BackendId::ReferenceRust,
            elf_sha256: [0; 32],
            elf_sha512: [0; 64],
            host_flags: 0,
        };
        let (raw, hash) = sign_log_record(&self.gw, RecordDomain::Auth, &auth.to_bytes()).unwrap();
        (raw, hash.into_bytes())
    }
}

fn single_epoch_opts(
    epoch: &ValidatedEpoch,
    now: u64,
) -> (BTreeMap<u64, ValidatedEpoch>, VerifyOptions) {
    let mut history = BTreeMap::new();
    history.insert(epoch.policy().epoch, epoch.clone());
    let opts = VerifyOptions {
        effective_intervals: Some(vec![EpochInterval {
            epoch: epoch.policy().epoch,
            policy_digest: *epoch.policy_digest().as_bytes(),
            valid_from: now - 3600,
            valid_until: now + 86_400,
        }]),
        ..Default::default()
    };
    (history, opts)
}

fn read_call(path: &str) -> TypedToolCall {
    TypedToolCall::new_with_schema(
        SCHEMA_VERSION_V2,
        CallOperation::ReadFile,
        ResourceScope::parse_fs(MatchMode::Exact, path).unwrap(),
        None,
    )
    .unwrap()
}

fn catalogue_call(leaf: &KeyPair, ns: u16, op_bit: u8, path: &str, body: &[u8]) -> TypedToolCall {
    let target =
        ResourceScope::parse_with_kind(ScopeKind::ResourcePath, MatchMode::Exact, path).unwrap();
    let args_digest = digest_slot(leaf.suite(), DomainId::CallArgs, body).into_bytes();
    let adapter = AdapterCallV2::new(ns, op_bit, target, None, args_digest, body.to_vec()).unwrap();
    TypedToolCall::new_adapter_v2(adapter).unwrap()
}

#[test]
fn schema3_policy_rejects_bad_observable_encodings_and_preserves_strict_vs_fast() {
    assert!(ObservableEntry::new(NAMESPACE_FILESYSTEM, 0).is_err());
    assert!(
        ObservableEntry::new(
            NAMESPACE_FILESYSTEM,
            CallOperation::WriteFile.required_mask()
        )
        .is_err()
    );
    let e1 = ObservableEntry::new(NAMESPACE_FILESYSTEM, 0x03).unwrap();
    let e2 = ObservableEntry::new(200, 0x01).unwrap();
    assert!(ObservationPolicy::new(ObservationRelease::Fast, vec![e2, e1]).is_err());
    assert!(ObservationPolicy::new(ObservationRelease::Fast, vec![e1, e1]).is_err());

    let fx = ObsFixture::new(1_760_000_000);
    let obs_pol = ObservationPolicy::new(ObservationRelease::Strict, vec![e1, e2]).unwrap();
    let epoch = fx.epoch(1, obs_pol);
    let chain = fx.mint_fs_chain("src", 0x03, Vec::new());
    let op = fx.make_opening(1, read_call("src/a.rs"), fx.now, b"abc");
    let (rec, _) = fx.sign_batch_record(&epoch, &chain, (1, [0; 64], fx.now), (1, 0, 1), &[op]);
    let (history, opts) = single_epoch_opts(&epoch, fx.now);
    assert!(verify_log_from_genesis(&[rec], &fx.dep, &history, &opts).is_err());
}

#[test]
fn strict_mode_and_require_strict_read_log_rejects_strict_to_fast_rotation() {
    let fx = ObsFixture::new(1_760_000_000);
    let chain = fx.mint_fs_chain("src", 0x03, Vec::new());
    let ep_strict = fx.epoch(
        1,
        ObservationPolicy::default_filesystem(ObservationRelease::Strict),
    );
    let op1 = fx.make_opening(1, read_call("src/a.rs"), fx.now, b"hello");
    let (r1, _) = fx.sign_batch_record(&ep_strict, &chain, (1, [0; 64], fx.now), (1, 0, 1), &[op1]);
    let (history, mut opts) = single_epoch_opts(&ep_strict, fx.now);
    opts.require_strict_read_log = true;
    let rep = verify_log_from_genesis(std::slice::from_ref(&r1), &fx.dep, &history, &opts).unwrap();
    assert_eq!(
        (
            rep.strict_observations,
            rep.fast_observations,
            rep.unclosed_observation_sessions
        ),
        (1, 0, 0)
    );

    let ep_fast2 = fx.epoch(
        2,
        ObservationPolicy::default_filesystem(ObservationRelease::Fast),
    );
    let mut rot_hist = BTreeMap::new();
    rot_hist.insert(1, ep_strict.clone());
    rot_hist.insert(2, ep_fast2.clone());
    let rot_opts = VerifyOptions {
        require_strict_read_log: true,
        effective_intervals: Some(vec![
            EpochInterval {
                epoch: 1,
                policy_digest: *ep_strict.policy_digest().as_bytes(),
                valid_from: fx.now - 3600,
                valid_until: fx.now + 10,
            },
            EpochInterval {
                epoch: 2,
                policy_digest: *ep_fast2.policy_digest().as_bytes(),
                valid_from: fx.now + 10,
                valid_until: fx.now + 86_400,
            },
        ]),
        ..Default::default()
    };
    assert!(verify_log_from_genesis(&[r1], &fx.dep, &rot_hist, &rot_opts).is_err());
}

#[test]
fn fast_sessions_unclosed_tracking_and_recovered_revocation_cutoff() {
    let fx = ObsFixture::new(1_760_000_000);
    let chain = fx.mint_fs_chain("src", 0x03, Vec::new());
    let ep_fast = fx.epoch(
        1,
        ObservationPolicy::default_filesystem(ObservationRelease::Fast),
    );
    let (f1, h1) = fx.sign_batch_record(
        &ep_fast,
        &chain,
        (1, [0; 64], fx.now),
        (1, OBSERVATION_FLAG_OPENED, 10),
        &[],
    );
    let op_a = fx.make_opening(2, read_call("src/a.rs"), fx.now, b"aaa");
    let op_b = fx.make_opening(3, read_call("src/b.rs"), fx.now, b"bbb");
    let (f2, _) = fx.sign_batch_record(
        &ep_fast,
        &chain,
        (2, h1, fx.now + 1),
        (1, OBSERVATION_FLAG_CLOSED, 11),
        &[op_a, op_b],
    );
    let (f_hist, f_opts) = single_epoch_opts(&ep_fast, fx.now);
    let rep = verify_log_from_genesis(&[f1.clone(), f2], &fx.dep, &f_hist, &f_opts).unwrap();
    assert_eq!(
        (rep.fast_observations, rep.unclosed_observation_sessions),
        (2, 0)
    );

    let rep_open =
        verify_log_from_genesis(std::slice::from_ref(&f1), &fx.dep, &f_hist, &f_opts).unwrap();
    assert_eq!(rep_open.unclosed_observation_sessions, 1);

    let (rev_rec, rev_h) = fx.sign_revoke_record(&ep_fast, &chain, 2, h1, fx.now + 5);
    let pre_rev_op = fx.make_opening(4, read_call("src/a.rs"), fx.now + 4, b"pre");
    let (rec_ok, _) = fx.sign_batch_record(
        &ep_fast,
        &chain,
        (3, rev_h, fx.now + 6),
        (1, OBSERVATION_FLAG_RECOVERED | OBSERVATION_FLAG_CLOSED, 12),
        &[pre_rev_op],
    );
    let rep_rec = verify_log_from_genesis(
        &[f1.clone(), rev_rec.clone(), rec_ok],
        &fx.dep,
        &f_hist,
        &f_opts,
    )
    .unwrap();
    assert_eq!(
        (
            rep_rec.recovered_observations,
            rep_rec.recovered_after_revocation_observations,
            rep_rec.unclosed_observation_sessions
        ),
        (1, 1, 1)
    );

    let post_rev_op = fx.make_opening(5, read_call("src/a.rs"), fx.now + 6, b"post");
    let (rec_late, _) = fx.sign_batch_record(
        &ep_fast,
        &chain,
        (3, rev_h, fx.now + 7),
        (1, OBSERVATION_FLAG_RECOVERED | OBSERVATION_FLAG_CLOSED, 13),
        &[post_rev_op],
    );
    let err = verify_log_from_genesis(&[f1, rev_rec, rec_late], &fx.dep, &f_hist, &f_opts)
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("entry 0"),
        "expected entry index in error: {err}"
    );
}

#[test]
fn bad_batch_semantics_tampering_names_bad_entry() {
    let fx = ObsFixture::new(1_760_000_000);
    let ep = fx.epoch(
        1,
        ObservationPolicy::default_filesystem(ObservationRelease::Fast),
    );
    let chain = fx.mint_fs_chain("src", 0x07, Vec::new());
    let (history, opts) = single_epoch_opts(&ep, fx.now);
    let (open_rec, h1) = fx.sign_batch_record(
        &ep,
        &chain,
        (1, [0; 64], fx.now),
        (1, OBSERVATION_FLAG_OPENED, 20),
        &[],
    );
    let ok0 = fx.make_opening(1, read_call("src/a.rs"), fx.now, b"ok");
    let denied1 = fx.make_opening(2, read_call("secrets/key.txt"), fx.now, b"nope");
    let (r_denied, _) = fx.sign_batch_record(
        &ep,
        &chain,
        (2, h1, fx.now),
        (1, OBSERVATION_FLAG_CLOSED, 21),
        &[ok0.clone(), denied1],
    );
    assert!(
        verify_log_from_genesis(&[open_rec.clone(), r_denied], &fx.dep, &history, &opts)
            .unwrap_err()
            .to_string()
            .contains("entry 1")
    );

    let write_call = TypedToolCall::new_with_schema(
        SCHEMA_VERSION_V2,
        CallOperation::WriteFile,
        ResourceScope::parse_fs(MatchMode::Exact, "src/a.rs").unwrap(),
        Some("mut".into()),
    )
    .unwrap();
    let (r_write, _) = fx.sign_batch_record(
        &ep,
        &chain,
        (2, h1, fx.now),
        (1, OBSERVATION_FLAG_CLOSED, 22),
        &[fx.make_opening(3, write_call, fx.now, b"")],
    );
    assert!(
        verify_log_from_genesis(&[open_rec.clone(), r_write], &fx.dep, &history, &opts)
            .unwrap_err()
            .to_string()
            .contains("entry 0")
    );

    let (r_dup, _) = fx.sign_batch_record(
        &ep,
        &chain,
        (2, h1, fx.now),
        (1, OBSERVATION_FLAG_CLOSED, 23),
        &[ok0.clone(), ok0.clone()],
    );
    assert!(
        verify_log_from_genesis(&[open_rec.clone(), r_dup], &fx.dep, &history, &opts)
            .unwrap_err()
            .to_string()
            .contains("entry 1")
    );

    let (r_seq, _) = fx.sign_batch_record(
        &ep,
        &chain,
        (2, h1, fx.now),
        (2, OBSERVATION_FLAG_CLOSED, 24),
        std::slice::from_ref(&ok0),
    );
    assert!(
        verify_log_from_genesis(&[open_rec, r_seq], &fx.dep, &history, &opts)
            .unwrap_err()
            .to_string()
            .contains("entry 0")
    );
}

#[test]
fn bad_batch_wire_openings_signature_and_quota_grant_rejected() {
    let fx = ObsFixture::new(1_760_000_000);
    let ep = fx.epoch(
        1,
        ObservationPolicy::default_filesystem(ObservationRelease::Fast),
    );
    let chain = fx.mint_fs_chain("src", 0x07, Vec::new());
    let (history, opts) = single_epoch_opts(&ep, fx.now);
    let (open_rec, h1) = fx.sign_batch_record(
        &ep,
        &chain,
        (1, [0; 64], fx.now),
        (1, OBSERVATION_FLAG_OPENED, 20),
        &[],
    );
    let ok0 = fx.make_opening(1, read_call("src/a.rs"), fx.now, b"ok");
    let ok1 = fx.make_opening(4, read_call("src/b.rs"), fx.now, b"b");
    let (r_good, _) = fx.sign_batch_record(
        &ep,
        &chain,
        (2, h1, fx.now),
        (1, OBSERVATION_FLAG_CLOSED, 25),
        &[ok0.clone(), ok1.clone()],
    );
    let parsed = ParsedRecord::finish_with_suite(&r_good, fx.gw.suite()).unwrap();

    let (r_swap, _) = ParsedRecord::encode_observations_raw(
        &parsed.body,
        &parsed.signature,
        &encode_observation_openings(&[ok1, ok0.clone()]),
    )
    .unwrap();
    assert!(
        verify_log_from_genesis(&[open_rec.clone(), r_swap], &fx.dep, &history, &opts)
            .unwrap_err()
            .to_string()
            .contains("entry 0")
    );

    let (r_rem, _) = ParsedRecord::encode_observations_raw(
        &parsed.body,
        &parsed.signature,
        &encode_observation_openings(std::slice::from_ref(&ok0)),
    )
    .unwrap();
    assert!(verify_log_from_genesis(&[open_rec.clone(), r_rem], &fx.dep, &history, &opts).is_err());

    let mut bad_gw = r_good;
    bad_gw[parsed.signed_prefix_len - 1] ^= 0x01;
    assert!(verify_log_from_genesis(&[open_rec, bad_gw], &fx.dep, &history, &opts).is_err());

    let q_chain = fx.mint_fs_chain("src", 0x03, vec![QuotaLimit::new(0, 1, 10).unwrap()]);
    let (r_q_open, _) = fx.sign_batch_record(
        &ep,
        &q_chain,
        (1, [0; 64], fx.now),
        (1, OBSERVATION_FLAG_OPENED, 26),
        &[],
    );
    assert!(verify_log_from_genesis(&[r_q_open], &fx.dep, &history, &opts).is_err());
}

fn build_observation_omission_manifest(
    dep: &Deployment,
    batch_hash: [u8; 64],
    obs_body: &ObservationsRecordBody,
    positions: Vec<u16>,
) -> OmissionManifest {
    let entry = OmissionEntry::new(OmissionEntryFields {
        log_index: 2,
        record_hash: batch_hash,
        receipt_id: obs_body.batch().batch_id(),
        kind: OmissionKind::ObservationOpening,
        action_digest: [0; 64],
        chain_digest: *obs_body.batch().chain_digest(),
        omitted_byte_len: 128,
        reason: "withhold_secret_path".into(),
        decision: DecisionKind::Allow,
        reason_code: ReasonCode::Ok,
        backend: BackendId::ReferenceRust,
        host_flags: 0,
        stream_key_bytes: None,
        stream_seq_after: None,
        reserved_quotas: Vec::new(),
        omitted_positions: positions,
    })
    .unwrap();
    OmissionManifest::new(dep.clone(), 2, batch_hash, "0.2.0".into(), vec![entry]).unwrap()
}

#[test]
fn single_entry_batch_redaction_preserves_signatures_and_hides_withheld_path() {
    let fx = ObsFixture::new(1_760_000_000);
    let ep = fx.epoch(
        1,
        ObservationPolicy::default_filesystem(ObservationRelease::Fast),
    );
    let chain = fx.mint_fs_chain("src", 0x03, Vec::new());
    let (history, opts) = single_epoch_opts(&ep, fx.now);
    let (open_rec, h1) = fx.sign_batch_record(
        &ep,
        &chain,
        (1, [0; 64], fx.now),
        (1, OBSERVATION_FLAG_OPENED, 30),
        &[],
    );
    let op0 = fx.make_opening(1, read_call("src/public.rs"), fx.now, b"pub");
    let secret_path = "src/ultra_secret_payroll.rs";
    let op1 = fx.make_opening(2, read_call(secret_path), fx.now, b"secret");
    let op2 = fx.make_opening(3, read_call("src/readme.md"), fx.now, b"doc");
    let (batch_rec, batch_hash) = fx.sign_batch_record(
        &ep,
        &chain,
        (2, h1, fx.now),
        (1, OBSERVATION_FLAG_CLOSED, 31),
        &[op0.clone(), op1, op2.clone()],
    );

    let parsed = ParsedRecord::finish_with_suite(&batch_rec, fx.gw.suite()).unwrap();
    let obs_body = ObservationsRecordBody::decode_exact(&parsed.body).unwrap();
    let redacted_openings = encode_redacted_observation_openings(&[
        RedactedObservationSlot::Disclosed(Box::new(op0)),
        RedactedObservationSlot::Withheld,
        RedactedObservationSlot::Disclosed(Box::new(op2)),
    ]);
    let (redacted_rec, prefix_len) =
        ParsedRecord::encode_observations_raw(&parsed.body, &parsed.signature, &redacted_openings)
            .unwrap();
    assert_eq!(
        digest_slot(
            fx.gw.suite(),
            DomainId::RecordDigest,
            &redacted_rec[..prefix_len]
        )
        .into_bytes(),
        batch_hash
    );
    assert!(
        !redacted_rec
            .windows(secret_path.len())
            .any(|w| w == secret_path.as_bytes())
    );
    assert!(
        verify_log_from_genesis(
            &[open_rec.clone(), redacted_rec.clone()],
            &fx.dep,
            &history,
            &opts
        )
        .is_err()
    );

    let manifest = build_observation_omission_manifest(&fx.dep, batch_hash, &obs_body, vec![1]);
    assert!(!manifest.to_canonical_json().contains(secret_path));
    let entries = vec![
        JournalEntry::Verbatim(open_rec),
        JournalEntry::Verbatim(redacted_rec),
    ];
    let rep =
        verify_redacted_log_from_genesis(&entries, &manifest, &fx.dep, &history, &opts).unwrap();
    assert_eq!(
        (
            rep.disclosed_actions_replayed,
            rep.withheld_actions_commitment_checked,
            rep.report.fast_observations
        ),
        (2, 1, 3)
    );
}

#[test]
fn second_domain_local_catalogue_adapter_composes_without_core_changes() {
    const NS_CATALOGUE: u16 = 200;
    let fx = ObsFixture::new(1_760_000_000);
    let obs_pol = ObservationPolicy::new(
        ObservationRelease::Fast,
        vec![ObservableEntry::new(NS_CATALOGUE, 0x01).unwrap()],
    )
    .unwrap();
    let ep = fx.epoch(1, obs_pol);
    let chain = fx.mint_adapter_chain(NS_CATALOGUE, "parts/bolts", 0x03);
    let (history, mut opts) = single_epoch_opts(&ep, fx.now);
    opts.observable_adapters.insert(NS_CATALOGUE, 0x01);

    let (open_rec, h1) = fx.sign_batch_record(
        &ep,
        &chain,
        (1, [0; 64], fx.now),
        (1, OBSERVATION_FLAG_OPENED, 40),
        &[],
    );
    let lookup_op = fx.make_opening(
        1,
        catalogue_call(&fx.leaf, NS_CATALOGUE, 0, "parts/bolts/m6", b"sku=m6"),
        fx.now,
        b"in-stock",
    );
    let (batch_ok, _) = fx.sign_batch_record(
        &ep,
        &chain,
        (2, h1, fx.now),
        (1, OBSERVATION_FLAG_CLOSED, 41),
        &[lookup_op],
    );
    let rep =
        verify_log_from_genesis(&[open_rec.clone(), batch_ok], &fx.dep, &history, &opts).unwrap();
    assert_eq!(
        (rep.fast_observations, rep.unclosed_observation_sessions),
        (1, 0)
    );

    let order_op = fx.make_opening(
        2,
        catalogue_call(&fx.leaf, NS_CATALOGUE, 1, "parts/bolts/m6", b"qty=5"),
        fx.now,
        b"ordered",
    );
    let (batch_bad, _) = fx.sign_batch_record(
        &ep,
        &chain,
        (2, h1, fx.now),
        (1, OBSERVATION_FLAG_CLOSED, 42),
        &[order_op],
    );
    let err = verify_log_from_genesis(&[open_rec, batch_bad], &fx.dep, &history, &opts)
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("entry 0"),
        "order in batch should name entry 0: {err}"
    );
}
