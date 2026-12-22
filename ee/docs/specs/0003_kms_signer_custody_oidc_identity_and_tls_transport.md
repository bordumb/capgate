# EE Spec 0003 — External KMS/HSM signer custody, cryptographic OIDC principal binding, AEAD-sealed vaults and session retention

**Status** Complete.

**Evidence** The vendor-blind [`DomainSigner`](../../../crates/capgate-crypto/src/suite.rs) trait and mandatory post-sign [`sign_domain_verified`](../../../crates/capgate-crypto/src/suite.rs) / [`sign_log_record`](../../../crates/capgate-crypto/src/verify.rs) verification guards are implemented in `capgate-crypto`, `capgate-runtime` ([lib.rs](../../../crates/capgate-runtime/src/lib.rs)) and `capgate-sdk` ([lib.rs](../../../crates/capgate-sdk/src/lib.rs)), verified in [integration/signer_checks.rs](../../../crates/capgate-crypto/tests/integration/signer_checks.rs). Out-of-process Unix-socket and loopback-mTLS [`KmsCustodySigner`](../../crates/capgate-ee-broker/src/kms.rs) / [`HermeticKmsEngine`](../../crates/capgate-ee-broker/src/kms.rs) and ChaCha20-Poly1305 [`SealedVaultEnvelope`](../../crates/capgate-ee-broker/src/sealed_vault.rs) (`EESV` v1) are implemented in `capgate-ee-broker` and wired into `capgate-ee` ([main.rs](../../crates/capgate-ee-cli/src/main.rs), [kms_cli.rs](../../crates/capgate-ee-cli/src/kms_cli.rs)). Offline-pinned [`OidcPrincipalVerifier`](../../crates/capgate-ee-sessions/src/oidc.rs) (`cnf.kid == leaf_kid` PoP, monotonic `clock_hwm` and [`RoleCeiling`](../../crates/capgate-ee-sessions/src/oidc.rs) enforcement) and retention-bounded [`purge_expired_sessions`](../../crates/capgate-ee-sessions/src/gc.rs) are implemented in `capgate-ee-sessions` ([supervisor.rs](../../crates/capgate-ee-sessions/src/supervisor.rs)); [`PostgresTlsMode`](../../crates/capgate-ee-postgres/src/tls.rs) (`DisableLoopbackOnly` and `Require`) is enforced across all `ee/` PostgreSQL connections; and all positive and negative-control acceptance gates (including pure Apache-2.0 `capgate verify-receipt` offline replay) are verified in [kms_oidc_vault_tls_acceptance.rs](../../crates/capgate-ee-cli/tests/kms_oidc_vault_tls_acceptance.rs).

This specification defines external KMS/HSM signing custody, cryptographic OIDC
identity-assertion verification for fleet sessions, AEAD-sealed secretless vault
storage at rest, PostgreSQL TLS enforcement and retention-bounded session
garbage collection under `ee/`, extending
[EE Spec 0001](0001_enterprise_edition_and_fleet_state.md) and
[EE Spec 0002](0002_enterprise_sessions_and_change_governance.md) while
preserving the domain-blind boundaries of
[Spec 0000](../../../docs/specs/0000_design_philosophy.md) and 100%
vendor-independent offline verification under
[Spec 0001](../../../docs/specs/0001_initial_spec.md) and
[Spec 0010](../../../docs/specs/0010_incident_reconstruction.md).

## 1. Keep private keys in HSMs, bind real corporate identities and leave open receipts

> When an enterprise runs stateless `capgate-ee` gateway replicas across cloud
> zones, neither the gateway's `ReceiptSigner` private key nor custodian keys
> should sit as raw hex files on gateway disks, nor should `SecretlessVault`
> credentials rest in cleartext JSON. When an engineer starts a session, the
> supervisor should verify a signed corporate identity token bound to that
> engineer's ephemeral `leaf_kid` and role ceiling rather than trusting a
> caller-supplied `--principal` string. Expired sessions and abandoned staged
> overlays should be purged deterministically after their retention window—and
> every exported audit bundle must still verify offline using only the public
> Apache-2.0 `capgate` binary with `ee/` deleted.

## 2. Work backwards from enterprise custody, identity and secret-storage failures

| Failure mode | Required behavior |
|---|---|
| A container memory dump or stolen config volume exposes raw `ReceiptSigner` private keys or downstream API tokens. | Abstract record/hop signing behind a narrow `DomainSigner` trait (`public_key`, `kid`, `sign_domain`) so `ee/` delegates signing over a loopback/Unix-socket KMS/HSM boundary without loading raw signing keys into gateway config, and store `SecretlessVault` maps in AEAD-sealed envelopes bound to `(deployment, vault_id, key_version)` AAD with zeroizing in-memory buffers. |
| A caller invokes `session-register --principal cfo@corp` with a valid low-privilege `.cap` chain or replays a colleague's bearer OIDC JWT from another machine. | Require a cryptographically verified identity assertion signed by a pinned enterprise identity issuer (`TrustBundle`-style offline JWKS/issuer bundle, zero live open-internet fetches during admission) binding `iss`, `aud == deployment.audience`, `nbf <= now < exp` against monotonic `clock_hwm`, and `cnf.kid == hex(leaf_kid)` proof-of-possession, mapped against server-pinned role ceilings. |
| A slow or failing external KMS call happens mid-transaction without bounds, or emits a non-standard signature wrapper. | Enforce bounded KMS RPC timeouts inside `ee/`, emit strictly canonical Capgate base-suite signatures (`SuiteId` `1`, `2`, `3`, or `4` per [Spec 0022](../../../docs/specs/0022_schema_v2_policy_simulation_and_slh_dsa_profile.md)) over canonical `T(s, d, P)`, and abort `Tx1`/`Tx2`/`Tx3` cleanly with zero partial commit if signing fails. |
| A misconfigured `ee/` replica connects to a remote PostgreSQL cluster over unencrypted TCP despite `require_tls = true`. | Enforce explicit PostgreSQL TLS policy in `ee/` connection configuration (`Disable` allowed only when explicitly configured for local loopback sockets/tests; `Require` fails closed before opening queries if TLS negotiation fails). |
| Thousands of expired `ee_fleet_sessions` and `ee_staged_workspace_edits` accumulate indefinitely—or an aggressive GC sweep deletes a frozen session whose `ReviewedWorkspaceAdapter` `Apply` attempt is still `CLAIMED` (`Unknown`). | Provide deterministic `purge_expired_sessions` garbage collection that deletes only `EXPIRED`, `REVOKED` or `DISCARDED` sessions past `expired_at + retention_grace_s` with **zero** pending/claimed `ee_workspace_publications` or unresolved gateway attempts. |

## 3. Normative contracts

### 3.1 Narrow `DomainSigner` trait and `ee/` KMS/HSM signer custody

1. **Apache-2.0 `DomainSigner` seam (`crates/capgate-crypto` & `crates/capgate-runtime`).**
   - Define a domain-blind `DomainSigner: Send + Sync` trait in `capgate-crypto`
     exposing `fn public_key(&self) -> &EncodedKey`, `fn kid(&self) -> [u8; 32]`,
     and `fn sign_domain(&self, domain: DomainId, payload: &[u8]) -> Result<Vec<u8>, CryptoError>`,
     implemented directly for `KeyPair`. Keep zero KMS, network or `ee/` terms in
     `crates/*`.
   - Allow `Gateway` in `capgate-runtime` to accept `Arc<dyn DomainSigner>` (with
     ergonomic `From<KeyPair>` compatibility so existing callers remain
     unchanged), validating `verify_domain(signer.public_key(), domain, payload,
     &sig)` immediately after external signing before committing any record so a
     faulty HSM/KMS can never persist an unverifiable receipt!
2. **Enterprise KMS/HSM signer (`ee/`).**
   - Implement `KmsCustodySigner` in `ee/` supporting loopback-pinned TLS/Unix
     domain socket KMS signing endpoints (`POST /v1/sign` carrying `key_uri`,
     `suite_id`, `domain_id` and base64/hex `payload` with bounded timeout and
     mTLS/token auth) plus a hermetic out-of-process KMS daemon fixture for CI
     where private keys exist exclusively inside the KMS process memory space.
   - Support KMS-backed signing for gateway `ReceiptSigner`, root/intermediate
     grant issuance and custodian `DomainId::ThresholdShare = 17` co-signing.

### 3.2 AEAD-sealed `SecretlessVault` at rest

- Define `SealedVaultEnvelope` (`magic = b"EESV"`, `version = 1u16`, `kek_id`,
  `key_version: u32`, `nonce`, `ciphertext_and_tag`) using an audited,
  non-copyleft AEAD primitive (recorded in `ee/compliance/cargo-licenses.csv`).
- Bind canonical Additional Authenticated Data
  `AAD = b"capgate/ee/sealed-vault/v1\0" || deployment_bytes || vault_id || key_version_le`
  so an encrypted vault blob cannot be transplanted across deployments, vault
  IDs or rolled-back key versions.
- Unseal strictly in memory via a KMS wrap/unwrap call or externally injected
  KEK handle, wrap plaintext credential bytes in `Zeroizing<Vec<u8>>`, and fail
  closed on authentication-tag, AAD or KEK mismatch.

### 3.3 Cryptographic OIDC / signed identity-token admission (`OidcPrincipalVerifier`)

Extend `FleetSessionSupervisor` ([EE Spec 0002 §3.2](0002_enterprise_sessions_and_change_governance.md#32-fleet-session-registry-fleetsessionsupervisor)):

1. **Pinned offline identity trust.** Configure `OidcIssuerPolicy` with pinned
   issuer identifier `iss`, pinned issuer verification keys (`EncodedKey` or
   canonical Ed25519 / PQC-hybrid / ML-DSA identity keys), required `aud`
   matching `deployment.audience`, max token lifetime, and role-mapping table
   `group_or_role -> RoleCeiling { allowed_namespaces, allowed_scopes, allowed_ops, max_ttl_s, quota_ceilings }`.
2. **Proof-of-possession (`cnf.kid`) & monotonic clock check.** When OIDC
   enforcement is enabled on `FleetSessionSupervisor`, `register_session`
   requires a signed identity assertion whose signature verifies under a pinned
   issuer key, whose `[nbf, exp)` window contains `max(now, deployment_heads.clock_hwm)`,
   whose `cnf.kid` equals the caller's authenticated `session.leaf_kid`
   (preventing bearer-token theft/replay under a different key), and whose
   resolved `RoleCeiling` contains the presented `DelegationChain`'s namespace,
   scope, capability mask, TTL and quota bounds. Store verified `(oidc_iss,
   oidc_sub, verified_roles)` in `ee_fleet_sessions` (never trusting an
   unverified `--principal` flag when OIDC policy is active).

### 3.4 PostgreSQL TLS policy & retention-bounded session GC

- Add explicit `PostgresTlsMode` (`DisableLoopbackOnly`, `Require`) to
  `ee/crates/capgate-ee-postgres`: `DisableLoopbackOnly` rejects non-loopback
  hosts (`127.0.0.1`, `::1`, Unix socket paths) fail-closed; `Require` enforces
  TLS transport negotiation with optional pinned root CA bundle.
- Add `FleetSessionSupervisor::purge_expired_sessions(now, retention_grace_s)`
  running inside a serialized PostgreSQL transaction that deletes terminal
  (`EXPIRED`, `REVOKED`, `DISCARDED`) sessions and their `ee_staged_workspace_edits`
  strictly when `terminal_at + retention_grace_s <= now` and zero unresolved
  publications reference `session_id`, returning an auditable summary of purged
  vs retained-due-to-lock session IDs.

## 4. Acceptance and audit gates

- [x] **Out-of-process KMS custody + faulty-HSM negative control + pure OSS replay.** Run a multi-replica `Gateway<PostgresStateBackend>` whose `ReceiptSigner` lives exclusively in a separate loopback KMS process (zero private key bytes in gateway memory/config), verify post-sign `verify_domain` catches and aborts a fault-injected corrupted KMS signature before PostgreSQL commit, and verify exported receipts offline with pure Apache-2.0 `capgate verify-receipt` (`rm -rf ee/`).
- [x] **Cryptographic OIDC PoP admission & negative controls.** Verify `register_session` succeeds with a valid issuer-signed identity token bound to `cnf.kid == leaf_kid` within its `RoleCeiling`, and fails closed on wrong issuer signature, wrong `aud`, expired/rolled-back `clock_hwm` timestamp, `cnf.kid != leaf_kid` (stolen bearer token), or `.cap` grant exceeding the user's OIDC `RoleCeiling`.
- [x] **AEAD-sealed vault & TLS loopback/remote negative controls.** Verify `SealedVaultEnvelope` unseals valid credentials into zeroizing buffers and rejects 1-bit ciphertext tamper, wrong `deployment` AAD, or wrong `kek_id`; verify `PostgresTlsMode::DisableLoopbackOnly` rejects non-loopback database hosts fail-closed.
- [x] **Retention GC safety.** Prove `purge_expired_sessions` removes expired/discarded overlays past `retention_grace_s` while refusing to delete active sessions, sessions inside `retention_grace_s`, or frozen sessions with an unresolved `CLAIMED` publication.
