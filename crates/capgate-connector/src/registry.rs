//! Domain-blind `ConnectorAdapter` (`namespace_id = 10`) implementing `ResourceAdapter`
//! and local `<home>/connectors/` persisted registry (`Spec 0034 §3, §4`).

use crate::call::{decode_and_verify_call, peek_connector_name};
use crate::error::{ConnectorError, NAMESPACE_CONNECTOR};
use crate::http_engine::{execute_http_call, reconcile_http_call};
use crate::pin::ProgramRuntimePolicy;
use crate::program_engine::{execute_program_call, reconcile_program_call};
use crate::schema::{ConnectorBackend, ConnectorSpec};
use crate::scrub::CredentialStore;
use crate::tls::HttpRuntimePolicy;
use capgate_protocol::{MAX_QUOTA_SLOTS, ProfileId, TypedToolCall};
use capgate_runtime::{AdapterExecOutcome, AdapterReconcileOutcome, ResourceAdapter, RuntimeError};
use std::collections::BTreeMap;

/// Loaded connector paired with its owner-supplied credentials and transport policy.
#[derive(Clone)]
pub struct LoadedConnector {
    pub(crate) spec: ConnectorSpec,
    pub(crate) credentials: CredentialStore,
    pub(crate) http_policy: HttpRuntimePolicy,
    pub(crate) program_policy: Option<ProgramRuntimePolicy>,
}

impl LoadedConnector {
    pub fn new_http(
        spec: ConnectorSpec,
        credentials: CredentialStore,
        http_policy: HttpRuntimePolicy,
    ) -> Result<Self, ConnectorError> {
        let declared = spec.declared_credentials();
        credentials.verify_all_declared(&declared)?;
        Ok(Self {
            spec,
            credentials,
            http_policy,
            program_policy: None,
        })
    }

    pub fn new_program(
        spec: ConnectorSpec,
        credentials: CredentialStore,
        program_policy: ProgramRuntimePolicy,
    ) -> Result<Self, ConnectorError> {
        let declared = spec.declared_credentials();
        credentials.verify_all_declared(&declared)?;
        Ok(Self {
            spec,
            credentials,
            http_policy: HttpRuntimePolicy::default(),
            program_policy: Some(program_policy),
        })
    }

    pub fn spec(&self) -> &ConnectorSpec {
        &self.spec
    }
}

/// Shared `ResourceAdapter` multiplexing all installed connectors under `namespace_id = 10`.
pub struct ConnectorAdapter {
    connectors: BTreeMap<String, LoadedConnector>,
}

impl ConnectorAdapter {
    pub fn new() -> Self {
        Self {
            connectors: BTreeMap::new(),
        }
    }

    pub fn register(&mut self, loaded: LoadedConnector) -> Result<(), ConnectorError> {
        let name = loaded.spec.name.clone();
        if self.connectors.contains_key(&name) {
            return Err(ConnectorError::Schema(format!(
                "duplicate connector '{name}' registered"
            )));
        }
        self.connectors.insert(name, loaded);
        Ok(())
    }

    pub fn get(&self, name: &str) -> Option<&LoadedConnector> {
        self.connectors.get(name)
    }

    pub fn is_empty(&self) -> bool {
        self.connectors.is_empty()
    }
}

impl Default for ConnectorAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl ResourceAdapter for ConnectorAdapter {
    fn namespace_id(&self) -> u16 {
        NAMESPACE_CONNECTOR
    }

    fn executor_id(&self) -> &str {
        "capgate-connector-v1"
    }

    fn derive_cost(&self, call: &TypedToolCall) -> Result<[u64; MAX_QUOTA_SLOTS], RuntimeError> {
        let name = peek_connector_name(call)?;
        let loaded = self
            .connectors
            .get(&name)
            .ok_or(ConnectorError::UnknownConnector(name))?;
        let verified = decode_and_verify_call(&loaded.spec, call)?;
        Ok(verified.cost)
    }

    fn execute(
        &self,
        idempotency_key: &[u8; 32],
        call: &TypedToolCall,
        _profile: ProfileId,
    ) -> AdapterExecOutcome {
        let name = match peek_connector_name(call) {
            Ok(n) => n,
            Err(e) => return AdapterExecOutcome::ConfirmedNoEffect(e.into()),
        };
        let Some(loaded) = self.connectors.get(&name) else {
            return AdapterExecOutcome::ConfirmedNoEffect(
                ConnectorError::UnknownConnector(name).into(),
            );
        };
        let verified = match decode_and_verify_call(&loaded.spec, call) {
            Ok(v) => v,
            Err(e) => return AdapterExecOutcome::ConfirmedNoEffect(e.into()),
        };
        match &loaded.spec.backend {
            ConnectorBackend::Http { origin, steps } => {
                let Some(op_steps) = steps.get(&verified.operation_name) else {
                    return AdapterExecOutcome::ConfirmedNoEffect(
                        ConnectorError::UnknownOperation {
                            connector: name,
                            operation: verified.operation_name,
                        }
                        .into(),
                    );
                };
                execute_http_call(
                    origin,
                    op_steps,
                    &verified,
                    idempotency_key,
                    &loaded.credentials,
                    &loaded.http_policy,
                )
            }
            ConnectorBackend::Program(prog) => {
                let Some(policy) = &loaded.program_policy else {
                    return AdapterExecOutcome::ConfirmedNoEffect(
                        ConnectorError::ProgramFault("missing program runtime policy".into())
                            .into(),
                    );
                };
                execute_program_call(
                    prog,
                    &verified,
                    idempotency_key,
                    &loaded.credentials,
                    policy,
                )
            }
        }
    }

    fn reconcile(
        &self,
        idempotency_key: &[u8; 32],
        call: &TypedToolCall,
        _profile: ProfileId,
    ) -> Result<AdapterReconcileOutcome, RuntimeError> {
        let name = peek_connector_name(call)?;
        let loaded = self
            .connectors
            .get(&name)
            .ok_or_else(|| ConnectorError::UnknownConnector(name.clone()))?;
        let verified = decode_and_verify_call(&loaded.spec, call)?;
        match &loaded.spec.backend {
            ConnectorBackend::Http { origin, steps } => {
                let op_steps = steps.get(&verified.operation_name).ok_or_else(|| {
                    ConnectorError::UnknownOperation {
                        connector: name,
                        operation: verified.operation_name.clone(),
                    }
                })?;
                reconcile_http_call(
                    origin,
                    &op_steps.find,
                    &verified,
                    idempotency_key,
                    &loaded.credentials,
                    &loaded.http_policy,
                )
            }
            ConnectorBackend::Program(prog) => {
                let policy = loaded.program_policy.as_ref().ok_or_else(|| {
                    ConnectorError::ProgramFault("missing program runtime policy".into())
                })?;
                reconcile_program_call(
                    prog,
                    &verified,
                    idempotency_key,
                    &loaded.credentials,
                    policy,
                )
            }
        }
    }
}
