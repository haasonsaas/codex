use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::SecondsFormat;
use chrono::Utc;
use codex_app_server_protocol::CollabAgentStatus;
use codex_app_server_protocol::CommandAction;
use codex_app_server_protocol::DynamicToolCallOutputContentItem;
use codex_app_server_protocol::ServerNotification;
use codex_app_server_protocol::ServerRequest;
use codex_app_server_protocol::ThreadItem;
use codex_app_server_protocol::ThreadTokenUsageUpdatedNotification;
use codex_config::types::EvalopsConfig;
use codex_config::types::EvalopsRedactionMode;
use codex_config::types::EvalopsTraceMode;
use serde::Serialize;
use serde_json::Value;
use serde_json::json;
use sha2::Digest;
use sha2::Sha256;
use uuid::Uuid;

const AGENT_WORKFORCE_NATIVE_EVENT_SCHEMA: &str = "agent_workforce_native_event.v1";
const EVALOPS_SEND_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Clone)]
pub(crate) struct EvalopsSink {
    config: EvalopsConfig,
    sender: Arc<dyn EvalopsEventSender>,
    resolver: Arc<dyn EvalopsEndpointResolver>,
    env_var: Arc<dyn Fn(&str) -> Option<String> + Send + Sync>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EvalopsEmitResult {
    Disabled,
    UnsafeEndpoint,
    TokenEnvMissing,
    Sent,
    Failed,
}

#[async_trait]
pub(crate) trait EvalopsEventSender: Send + Sync {
    async fn send_agent_workforce_native_event_v1(
        &self,
        endpoint: String,
        token: String,
        event: NativeAgentEventV1,
    ) -> Result<(), EvalopsSendError>;
}

#[async_trait]
pub(crate) trait EvalopsEndpointResolver: Send + Sync {
    async fn resolve_endpoint_ips(
        &self,
        host: &str,
        port: u16,
    ) -> Result<Vec<IpAddr>, EvalopsEndpointError>;
}

#[derive(Debug)]
pub(crate) enum EvalopsSendError {
    Request(String),
    Status(u16),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EvalopsEndpointError {
    Invalid,
    NonHttps,
    Localhost,
    PrivateAddress,
    PrivateLink,
    ResolutionFailed,
}

impl std::fmt::Display for EvalopsSendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Request(err) => write!(f, "request failed: {err}"),
            Self::Status(status) => write!(f, "request failed with status {status}"),
        }
    }
}

impl std::fmt::Display for EvalopsEndpointError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let reason = match self {
            Self::Invalid => "invalid endpoint URL",
            Self::NonHttps => "endpoint must use HTTPS",
            Self::Localhost => "localhost endpoints are disabled",
            Self::PrivateAddress => "private network endpoints are disabled",
            Self::PrivateLink => "private-link endpoints are disabled",
            Self::ResolutionFailed => "endpoint host resolution failed",
        };
        f.write_str(reason)
    }
}

impl EvalopsSink {
    pub(crate) fn from_config(config: &EvalopsConfig) -> Self {
        Self {
            config: config.clone(),
            sender: Arc::new(ReqwestEvalopsEventSender::default()),
            resolver: Arc::new(SystemEvalopsEndpointResolver),
            env_var: Arc::new(|name| std::env::var(name).ok()),
        }
    }

    pub(crate) fn disabled() -> Self {
        Self {
            config: EvalopsConfig::default(),
            sender: Arc::new(ReqwestEvalopsEventSender::default()),
            resolver: Arc::new(SystemEvalopsEndpointResolver),
            env_var: Arc::new(|name| std::env::var(name).ok()),
        }
    }

    pub(crate) fn emit_server_request(&self, request: &ServerRequest) {
        if !self.has_configured_mcp_event_sink() {
            return;
        }
        if let Some(event) = native_event_from_server_request(&self.config, request) {
            self.emit_fire_and_forget(event);
        }
    }

    pub(crate) fn emit_server_notification(&self, notification: &ServerNotification) {
        if !self.has_configured_mcp_event_sink() {
            return;
        }
        if let Some(event) = native_event_from_server_notification(&self.config, notification) {
            self.emit_fire_and_forget(event);
        }
    }

    pub(crate) async fn emit(&self, event: NativeAgentEventV1) -> EvalopsEmitResult {
        let Some(endpoint) = self.configured_endpoint() else {
            return EvalopsEmitResult::Disabled;
        };
        if let Err(err) = self.validate_endpoint(&endpoint).await {
            tracing::warn!("evalops native event endpoint rejected: {err}");
            return EvalopsEmitResult::UnsafeEndpoint;
        }
        let Some(token_env) = self.configured_token_env() else {
            return EvalopsEmitResult::Disabled;
        };
        if self.config.trace_mode != EvalopsTraceMode::McpEvents {
            return EvalopsEmitResult::Disabled;
        }
        let Some(token) = (self.env_var)(&token_env).filter(|value| !value.is_empty()) else {
            return EvalopsEmitResult::TokenEnvMissing;
        };

        match self
            .sender
            .send_agent_workforce_native_event_v1(endpoint, token, event)
            .await
        {
            Ok(()) => EvalopsEmitResult::Sent,
            Err(err) => {
                tracing::warn!("evalops native event send failed: {err}");
                EvalopsEmitResult::Failed
            }
        }
    }

    fn emit_fire_and_forget(&self, event: NativeAgentEventV1) {
        let sink = self.clone();
        tokio::spawn(async move {
            let _ = sink.emit(event).await;
        });
    }

    fn has_configured_mcp_event_sink(&self) -> bool {
        self.config.trace_mode == EvalopsTraceMode::McpEvents
            && self.configured_endpoint().is_some()
            && self.configured_token_env().is_some()
    }

    fn configured_endpoint(&self) -> Option<String> {
        self.config.endpoint.as_deref().and_then(non_empty_trimmed)
    }

    fn configured_token_env(&self) -> Option<String> {
        self.config.token_env.as_deref().and_then(non_empty_trimmed)
    }

    async fn validate_endpoint(&self, endpoint: &str) -> Result<(), EvalopsEndpointError> {
        let endpoint = parse_evalops_endpoint(endpoint)?;
        if endpoint.host_ip.is_some() {
            return Ok(());
        }
        let resolved_ips = self
            .resolver
            .resolve_endpoint_ips(&endpoint.host, endpoint.port)
            .await?;
        if resolved_ips.is_empty() || resolved_ips.iter().any(|ip| ip_is_private_or_local(*ip)) {
            return Err(EvalopsEndpointError::PrivateAddress);
        }
        Ok(())
    }
}

#[derive(Default)]
struct ReqwestEvalopsEventSender {
    client: Option<reqwest::Client>,
}

struct SystemEvalopsEndpointResolver;

#[async_trait]
impl EvalopsEventSender for ReqwestEvalopsEventSender {
    async fn send_agent_workforce_native_event_v1(
        &self,
        endpoint: String,
        token: String,
        event: NativeAgentEventV1,
    ) -> Result<(), EvalopsSendError> {
        let client = self
            .client
            .clone()
            .unwrap_or_else(codex_login::default_client::build_reqwest_client);
        let response = client
            .post(endpoint)
            .timeout(EVALOPS_SEND_TIMEOUT)
            .bearer_auth(token)
            .header("Content-Type", "application/json")
            .json(&event)
            .send()
            .await
            .map_err(|err| EvalopsSendError::Request(err.to_string()))?;

        if response.status().is_success() {
            Ok(())
        } else {
            Err(EvalopsSendError::Status(response.status().as_u16()))
        }
    }
}

#[async_trait]
impl EvalopsEndpointResolver for SystemEvalopsEndpointResolver {
    async fn resolve_endpoint_ips(
        &self,
        host: &str,
        port: u16,
    ) -> Result<Vec<IpAddr>, EvalopsEndpointError> {
        let addrs = tokio::net::lookup_host((host, port))
            .await
            .map_err(|_| EvalopsEndpointError::ResolutionFailed)?;
        Ok(addrs.map(|addr| addr.ip()).collect())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) struct NativeAgentEventV1 {
    pub(crate) schema_version: &'static str,
    pub(crate) envelope_id: String,
    pub(crate) event_type: &'static str,
    pub(crate) observed_at: String,
    pub(crate) emitter: NativeEmitter,
    pub(crate) source_authority: NativeSourceAuthority,
    pub(crate) tenant: NativeTenant,
    pub(crate) agent_instance_id: &'static str,
    pub(crate) associated_human: NativeAssociatedHuman,
    pub(crate) run: NativeRun,
    pub(crate) timeline_correlation: NativeTimelineCorrelation,
    pub(crate) action: NativeAction,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) policy: Option<NativePolicy>,
    pub(crate) credential_assumption: NativeCredentialAssumption,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) model_usage: Option<NativeModelUsage>,
    pub(crate) evidence: NativeEvidence,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) struct NativeEmitter {
    pub(crate) emitter: &'static str,
    pub(crate) component: &'static str,
    pub(crate) emitter_owner: &'static str,
    pub(crate) emitter_version: &'static str,
    pub(crate) agent_type: &'static str,
    pub(crate) surface: &'static str,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) struct NativeSourceAuthority {
    pub(crate) declared_authority: &'static str,
    pub(crate) evidence_authority: &'static str,
    pub(crate) provenance_verified: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) struct NativeTenant {
    pub(crate) organization_id: &'static str,
    pub(crate) workspace_id: &'static str,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) struct NativeAssociatedHuman {
    pub(crate) subject: &'static str,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) struct NativeRun {
    pub(crate) run_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) turn_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) thread_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) codex_thread_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) codex_turn_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) struct NativeTimelineCorrelation {
    pub(crate) source_event_ref: String,
    pub(crate) native_action_correlation_id: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) struct NativeAction {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) sequence: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) tool_call_id: Option<String>,
    pub(crate) action_intent: NativeActionIntent,
    pub(crate) action_kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) tool_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) mutates_resource: Option<bool>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) resource_refs: Vec<String>,
    pub(crate) safe_args_summary: Value,
    pub(crate) safe_args_hash: String,
    pub(crate) status: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) struct NativeActionIntent {
    pub(crate) primitive: &'static str,
    pub(crate) normalized: &'static str,
    pub(crate) proof_status: &'static str,
    pub(crate) confidence: &'static str,
    pub(crate) source: &'static str,
    pub(crate) raw_payload: &'static str,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) struct NativePolicy {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) policy_decision_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) approval_ref: Option<String>,
    pub(crate) decision: &'static str,
    pub(crate) risk: &'static str,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) struct NativeCredentialAssumption {
    pub(crate) credential_subject: &'static str,
    pub(crate) proof_status: &'static str,
    pub(crate) declared_authority: &'static str,
    pub(crate) provenance_verified: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) struct NativeModelUsage {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) request_id: Option<String>,
    pub(crate) input_tokens: i64,
    pub(crate) cached_input_tokens: i64,
    pub(crate) output_tokens: i64,
    pub(crate) reasoning_output_tokens: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) struct NativeEvidence {
    pub(crate) refs: Vec<NativeEvidenceRef>,
    pub(crate) source_event_ref: String,
    pub(crate) missing_evidence: Vec<NativeMissingEvidence>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) struct NativeEvidenceRef {
    pub(crate) kind: &'static str,
    #[serde(rename = "ref")]
    pub(crate) ref_value: String,
    pub(crate) observed_at: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) struct NativeMissingEvidence {
    pub(crate) code: &'static str,
    pub(crate) severity: &'static str,
    pub(crate) owner: &'static str,
    pub(crate) detail: &'static str,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) struct NativeCorrelation {
    pub(crate) thread_id: Option<String>,
    pub(crate) turn_id: Option<String>,
    pub(crate) item_id: Option<String>,
    pub(crate) app_server_request_id: Option<String>,
    pub(crate) response_id: Option<String>,
    pub(crate) request_id: Option<String>,
    pub(crate) response_id_semantics: &'static str,
    pub(crate) cost_proof: &'static str,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) struct NativeActionSummary {
    pub(crate) kind: &'static str,
    pub(crate) name: Option<String>,
    pub(crate) status: Option<String>,
    pub(crate) error_present: Option<bool>,
    pub(crate) duration_ms: Option<u64>,
    pub(crate) counts: NativeActionCounts,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) struct NativeActionCounts {
    pub(crate) command_action_count: Option<u64>,
    pub(crate) command_read_count: Option<u64>,
    pub(crate) command_list_files_count: Option<u64>,
    pub(crate) command_search_count: Option<u64>,
    pub(crate) command_unknown_count: Option<u64>,
    pub(crate) file_change_count: Option<u64>,
    pub(crate) mcp_result_content_count: Option<u64>,
    pub(crate) mcp_structured_content_present: Option<bool>,
    pub(crate) mcp_meta_present: Option<bool>,
    pub(crate) dynamic_output_content_count: Option<u64>,
    pub(crate) dynamic_output_text_count: Option<u64>,
    pub(crate) dynamic_output_image_count: Option<u64>,
    pub(crate) receiver_thread_count: Option<u64>,
    pub(crate) agent_state_count: Option<u64>,
    pub(crate) completed_agent_count: Option<u64>,
    pub(crate) failed_agent_count: Option<u64>,
    pub(crate) available_decision_count: Option<u64>,
    pub(crate) requested_additional_permissions: Option<bool>,
    pub(crate) requested_network_access: Option<bool>,
}

pub(crate) fn native_event_from_server_request(
    config: &EvalopsConfig,
    request: &ServerRequest,
) -> Option<NativeAgentEventV1> {
    match request {
        ServerRequest::CommandExecutionRequestApproval { request_id, params } => {
            let requested_network_access = params.network_approval_context.is_some()
                || params
                    .proposed_network_policy_amendments
                    .as_ref()
                    .is_some_and(|amendments| !amendments.is_empty())
                || params
                    .additional_permissions
                    .as_ref()
                    .and_then(|permissions| permissions.network.as_ref())
                    .and_then(|network| network.enabled)
                    .unwrap_or(false);
            let requested_additional_permissions = params.additional_permissions.is_some();
            Some(base_event(
                config,
                "approval.requested",
                NativeCorrelation {
                    thread_id: Some(params.thread_id.clone()),
                    turn_id: Some(params.turn_id.clone()),
                    item_id: Some(params.item_id.clone()),
                    app_server_request_id: Some(request_id.to_string()),
                    ..empty_correlation()
                },
                Some(NativeActionSummary {
                    kind: "approval_request",
                    name: Some("command_execution".to_string()),
                    status: Some("requested".to_string()),
                    error_present: None,
                    duration_ms: None,
                    counts: NativeActionCounts {
                        available_decision_count: params
                            .available_decisions
                            .as_ref()
                            .map(|decisions| usize_to_u64(decisions.len())),
                        requested_additional_permissions: Some(requested_additional_permissions),
                        requested_network_access: Some(requested_network_access),
                        ..params
                            .command_actions
                            .as_ref()
                            .map(|actions| command_action_counts(actions))
                            .unwrap_or_default()
                    },
                }),
                None,
            ))
        }
        ServerRequest::FileChangeRequestApproval { request_id, params } => Some(base_event(
            config,
            "approval.requested",
            NativeCorrelation {
                thread_id: Some(params.thread_id.clone()),
                turn_id: Some(params.turn_id.clone()),
                item_id: Some(params.item_id.clone()),
                app_server_request_id: Some(request_id.to_string()),
                ..empty_correlation()
            },
            Some(NativeActionSummary {
                kind: "approval_request",
                name: Some("file_change".to_string()),
                status: Some("requested".to_string()),
                error_present: None,
                duration_ms: None,
                counts: NativeActionCounts {
                    requested_additional_permissions: Some(params.grant_root.is_some()),
                    requested_network_access: Some(false),
                    ..Default::default()
                },
            }),
            None,
        )),
        ServerRequest::PermissionsRequestApproval { request_id, params } => {
            let requested_network_access = params
                .permissions
                .network
                .as_ref()
                .and_then(|network| network.enabled)
                .unwrap_or(false);
            Some(base_event(
                config,
                "approval.requested",
                NativeCorrelation {
                    thread_id: Some(params.thread_id.clone()),
                    turn_id: Some(params.turn_id.clone()),
                    item_id: Some(params.item_id.clone()),
                    app_server_request_id: Some(request_id.to_string()),
                    ..empty_correlation()
                },
                Some(NativeActionSummary {
                    kind: "approval_request",
                    name: Some("permissions".to_string()),
                    status: Some("requested".to_string()),
                    error_present: None,
                    duration_ms: None,
                    counts: NativeActionCounts {
                        requested_additional_permissions: Some(
                            requested_network_access || params.permissions.file_system.is_some(),
                        ),
                        requested_network_access: Some(requested_network_access),
                        ..Default::default()
                    },
                }),
                None,
            ))
        }
        _ => None,
    }
}

pub(crate) fn native_event_from_server_notification(
    config: &EvalopsConfig,
    notification: &ServerNotification,
) -> Option<NativeAgentEventV1> {
    match notification {
        ServerNotification::ThreadTokenUsageUpdated(notification) => {
            Some(model_usage_event(config, notification))
        }
        ServerNotification::ItemCompleted(notification) => tool_completed_event(
            config,
            &notification.thread_id,
            &notification.turn_id,
            &notification.item,
        ),
        _ => None,
    }
}

fn model_usage_event(
    config: &EvalopsConfig,
    notification: &ThreadTokenUsageUpdatedNotification,
) -> NativeAgentEventV1 {
    let model_usage = notification.token_usage.model_usage.as_ref();
    base_event(
        config,
        "model.usage",
        NativeCorrelation {
            thread_id: Some(notification.thread_id.clone()),
            turn_id: Some(notification.turn_id.clone()),
            response_id: model_usage.map(|usage| usage.response_id.clone()),
            request_id: model_usage.and_then(|usage| usage.request_id.clone()),
            ..empty_correlation()
        },
        Some(NativeActionSummary {
            kind: "model_usage",
            name: None,
            status: Some("observed".to_string()),
            error_present: None,
            duration_ms: None,
            counts: NativeActionCounts::default(),
        }),
        Some(NativeModelUsage {
            request_id: model_usage
                .map(|usage| usage.response_id.clone())
                .or_else(|| model_usage.and_then(|usage| usage.request_id.clone())),
            input_tokens: notification.token_usage.total.input_tokens,
            cached_input_tokens: notification.token_usage.total.cached_input_tokens,
            output_tokens: notification.token_usage.total.output_tokens,
            reasoning_output_tokens: notification.token_usage.total.reasoning_output_tokens,
        }),
    )
}

fn tool_completed_event(
    config: &EvalopsConfig,
    thread_id: &str,
    turn_id: &str,
    item: &ThreadItem,
) -> Option<NativeAgentEventV1> {
    let (item_id, action) = match item {
        ThreadItem::CommandExecution {
            id,
            source,
            status,
            command_actions,
            exit_code,
            duration_ms,
            ..
        } => (
            id.clone(),
            NativeActionSummary {
                kind: "tool.completed",
                name: Some(format!("command_execution.{source:?}")),
                status: Some(format!("{status:?}")),
                error_present: Some(exit_code.is_some_and(|code| code != 0)),
                duration_ms: duration_ms.and_then(i64_to_u64),
                counts: command_action_counts(command_actions),
            },
        ),
        ThreadItem::FileChange {
            id,
            changes,
            status,
        } => (
            id.clone(),
            NativeActionSummary {
                kind: "tool.completed",
                name: Some("apply_patch".to_string()),
                status: Some(format!("{status:?}")),
                error_present: None,
                duration_ms: None,
                counts: NativeActionCounts {
                    file_change_count: Some(usize_to_u64(changes.len())),
                    ..Default::default()
                },
            },
        ),
        ThreadItem::McpToolCall {
            id,
            server,
            tool,
            status,
            result,
            error,
            duration_ms,
            ..
        } => (
            id.clone(),
            NativeActionSummary {
                kind: "tool.completed",
                name: Some(format!("mcp.{server}.{tool}")),
                status: Some(format!("{status:?}")),
                error_present: Some(error.is_some()),
                duration_ms: duration_ms.and_then(i64_to_u64),
                counts: NativeActionCounts {
                    mcp_result_content_count: result
                        .as_ref()
                        .map(|result| usize_to_u64(result.content.len())),
                    mcp_structured_content_present: result
                        .as_ref()
                        .map(|result| result.structured_content.is_some()),
                    mcp_meta_present: result.as_ref().map(|result| result.meta.is_some()),
                    ..Default::default()
                },
            },
        ),
        ThreadItem::DynamicToolCall {
            id,
            namespace,
            tool,
            status,
            content_items,
            success,
            duration_ms,
            ..
        } => {
            let counts = content_items
                .as_ref()
                .map(|items| dynamic_output_counts(items.as_slice()))
                .unwrap_or_default();
            (
                id.clone(),
                NativeActionSummary {
                    kind: "tool.completed",
                    name: Some(match namespace {
                        Some(namespace) => format!("dynamic.{namespace}.{tool}"),
                        None => format!("dynamic.{tool}"),
                    }),
                    status: Some(format!("{status:?}")),
                    error_present: success.map(|success| !success),
                    duration_ms: duration_ms.and_then(i64_to_u64),
                    counts,
                },
            )
        }
        ThreadItem::CollabAgentToolCall {
            id,
            tool,
            status,
            receiver_thread_ids,
            agents_states,
            ..
        } => {
            let completed_agent_count = agents_states
                .values()
                .filter(|state| state.status == CollabAgentStatus::Completed)
                .count();
            let failed_agent_count = agents_states
                .values()
                .filter(|state| {
                    matches!(
                        state.status,
                        CollabAgentStatus::Errored | CollabAgentStatus::Interrupted
                    )
                })
                .count();
            (
                id.clone(),
                NativeActionSummary {
                    kind: "tool.completed",
                    name: Some(format!("collab_agent.{tool:?}")),
                    status: Some(format!("{status:?}")),
                    error_present: None,
                    duration_ms: None,
                    counts: NativeActionCounts {
                        receiver_thread_count: Some(usize_to_u64(receiver_thread_ids.len())),
                        agent_state_count: Some(usize_to_u64(agents_states.len())),
                        completed_agent_count: Some(usize_to_u64(completed_agent_count)),
                        failed_agent_count: Some(usize_to_u64(failed_agent_count)),
                        ..Default::default()
                    },
                },
            )
        }
        _ => return None,
    };

    Some(base_event(
        config,
        "tool.completed",
        NativeCorrelation {
            thread_id: Some(thread_id.to_string()),
            turn_id: Some(turn_id.to_string()),
            item_id: Some(item_id),
            ..empty_correlation()
        },
        Some(action),
        None,
    ))
}

fn base_event(
    config: &EvalopsConfig,
    event_type: &'static str,
    correlation: NativeCorrelation,
    action: Option<NativeActionSummary>,
    model_usage: Option<NativeModelUsage>,
) -> NativeAgentEventV1 {
    let observed_at = now_rfc3339();
    let action_summary = action.unwrap_or_else(|| default_action_summary(event_type));
    let mutation = mutation_classification(&action_summary);
    let action_intent = action_intent(event_type, &action_summary, mutation);
    let native_action_correlation_id = native_action_correlation_id(&correlation, event_type);
    let safe_args_summary = safe_args_summary(
        config,
        &correlation,
        &action_summary,
        mutation,
        action_intent,
        model_usage.as_ref(),
    );
    let safe_args_hash = safe_hash(&safe_args_summary);
    let source_event_ref =
        source_event_ref(event_type, &native_action_correlation_id, &safe_args_hash);

    NativeAgentEventV1 {
        schema_version: AGENT_WORKFORCE_NATIVE_EVENT_SCHEMA,
        envelope_id: Uuid::now_v7().to_string(),
        event_type,
        observed_at: observed_at.clone(),
        emitter: NativeEmitter {
            emitter: "openai/codex",
            component: "codex.app_server",
            emitter_owner: "codex.app_server.protocol_hook",
            emitter_version: "codex-app-server-protocol-v2",
            agent_type: "codex",
            surface: "app_server",
        },
        source_authority: NativeSourceAuthority {
            declared_authority: "native_observed",
            evidence_authority: "native_observed",
            provenance_verified: false,
        },
        tenant: NativeTenant {
            organization_id: "unknown",
            workspace_id: "unknown",
        },
        agent_instance_id: "codex.app_server.unknown",
        associated_human: NativeAssociatedHuman { subject: "unknown" },
        run: NativeRun {
            run_id: correlation
                .thread_id
                .as_deref()
                .unwrap_or("codex.app_server.unknown_run")
                .to_string(),
            turn_id: correlation.turn_id.clone(),
            thread_id: correlation.thread_id.clone(),
            codex_thread_id: correlation.thread_id.clone(),
            codex_turn_id: correlation.turn_id.clone(),
        },
        timeline_correlation: NativeTimelineCorrelation {
            source_event_ref: source_event_ref.clone(),
            native_action_correlation_id,
        },
        action: NativeAction {
            sequence: correlation
                .app_server_request_id
                .as_deref()
                .and_then(|id| id.parse::<u64>().ok()),
            tool_call_id: correlation.item_id.clone(),
            action_intent,
            action_kind: action_kind(&action_summary),
            tool_name: action_summary.name.clone(),
            mutates_resource: mutation.mutates_resource,
            resource_refs: Vec::new(),
            safe_args_summary,
            safe_args_hash,
            status: contract_status(event_type, &action_summary),
        },
        policy: policy_summary(&correlation, event_type),
        credential_assumption: NativeCredentialAssumption {
            credential_subject: "unknown",
            proof_status: "missing",
            declared_authority: "unknown",
            provenance_verified: false,
        },
        model_usage,
        evidence: NativeEvidence {
            refs: vec![NativeEvidenceRef {
                kind: "native_event",
                ref_value: source_event_ref.clone(),
                observed_at,
            }],
            source_event_ref,
            missing_evidence: missing_evidence(),
        },
    }
}

fn empty_correlation() -> NativeCorrelation {
    NativeCorrelation {
        thread_id: None,
        turn_id: None,
        item_id: None,
        app_server_request_id: None,
        response_id: None,
        request_id: None,
        response_id_semantics: "correlation_only",
        cost_proof: "missing_provider_meter_reconciliation",
    }
}

fn default_action_summary(event_type: &'static str) -> NativeActionSummary {
    NativeActionSummary {
        kind: event_type,
        name: None,
        status: None,
        error_present: None,
        duration_ms: None,
        counts: NativeActionCounts::default(),
    }
}

fn native_action_correlation_id(correlation: &NativeCorrelation, event_type: &str) -> String {
    [
        "codex.app_server",
        event_type,
        correlation.thread_id.as_deref().unwrap_or("unknown_thread"),
        correlation.turn_id.as_deref().unwrap_or("unknown_turn"),
        correlation.item_id.as_deref().unwrap_or("unknown_item"),
        correlation
            .app_server_request_id
            .as_deref()
            .unwrap_or("unknown_request"),
    ]
    .join("/")
}

fn source_event_ref(
    event_type: &str,
    native_action_correlation_id: &str,
    safe_args_hash: &str,
) -> String {
    format!(
        "codex.app_server:{event_type}:{native_action_correlation_id}:safe_args_hash={safe_args_hash}:safe_ref_count=1"
    )
}

fn safe_args_summary(
    config: &EvalopsConfig,
    correlation: &NativeCorrelation,
    action: &NativeActionSummary,
    mutation: MutationClassification,
    action_intent: NativeActionIntent,
    model_usage: Option<&NativeModelUsage>,
) -> Value {
    json!({
        "summary_kind": action.kind,
        "status": action.status.as_deref(),
        "error_present": action.error_present,
        "duration_ms": action.duration_ms,
        "counts": &action.counts,
        "mutation_classification": mutation_classification_value(mutation),
        "action_intent": action_intent_value(action_intent),
        "destination": destination_summary(action),
        "safe_next_action": safe_next_action(action),
        "trace_mode": config.trace_mode,
        "redaction": redaction_summary(config.redaction_mode),
        "correlation": {
            "response_id": correlation.response_id.as_deref(),
            "request_id": correlation.request_id.as_deref(),
            "response_id_semantics": correlation.response_id_semantics,
            "cost_proof": correlation.cost_proof,
        },
        "principal": {
            "subject": "unknown",
            "proof_status": "unverified",
        },
        "credential_assumption": {
            "credential_subject": "unknown",
            "proof_status": "missing",
            "declared_authority": "unknown",
            "provenance_verified": false,
        },
        "model_usage_counts": model_usage,
        "coverage": {
            "disabled_config_emits_nothing": true,
            "configured_native_sink_only": true,
        },
    })
}

fn redaction_summary(mode: EvalopsRedactionMode) -> Value {
    json!({
        "mode": mode,
        "prompt": "omitted",
        "tool_arguments": "omitted",
        "tool_outputs": "omitted",
        "mcp_results": "omitted",
        "mcp_meta": "omitted",
        "transcript": "omitted",
        "image_bytes": "omitted",
        "raw_response_items": "omitted",
        "provider_raw_response": "omitted",
        "shell_output": "omitted",
        "credential_values": "omitted",
        "env_values": "omitted",
        "bearer_tokens": "omitted",
    })
}

fn action_intent(
    event_type: &str,
    action: &NativeActionSummary,
    mutation: MutationClassification,
) -> NativeActionIntent {
    let normalized = normalized_action_intent(event_type, action, mutation);
    let confidence = if normalized == "unknown" || mutation.coverage == "partial" {
        "low"
    } else if mutation.coverage == "heuristic" {
        "medium"
    } else {
        "high"
    };
    let proof_status = if normalized == "unknown" || mutation.coverage == "partial" {
        "partial"
    } else {
        "normalized_from_safe_metadata"
    };

    NativeActionIntent {
        primitive: "ActionIntent",
        normalized,
        proof_status,
        confidence,
        source: "codex_app_server_safe_event_metadata",
        raw_payload: "omitted",
    }
}

fn normalized_action_intent(
    event_type: &str,
    action: &NativeActionSummary,
    mutation: MutationClassification,
) -> &'static str {
    if event_type == "approval.requested" {
        return match action.name.as_deref() {
            Some("command_execution") => "approval_request.command_execution",
            Some("file_change") => "approval_request.file_change",
            Some("permissions") => "approval_request.permissions",
            _ => "approval_request.unknown",
        };
    }
    if action.kind == "model_usage" {
        return "model_usage.observe_usage";
    }
    if action.name.as_deref() == Some("apply_patch") {
        return "file_change.apply_patch";
    }
    if action
        .name
        .as_deref()
        .is_some_and(|name| name.starts_with("command_execution."))
    {
        return if mutation.mutates_resource == Some(false) {
            "command_execution.read_only"
        } else {
            "command_execution.unknown_effect"
        };
    }
    match action.name.as_deref() {
        Some(name) if name.starts_with("mcp.") => "tool_call.mcp",
        Some(name) if name.starts_with("dynamic.") => "tool_call.dynamic",
        Some(name) if name.starts_with("collab_agent.") => "agent_delegation.collab_agent",
        _ => "unknown",
    }
}

fn action_intent_value(intent: NativeActionIntent) -> Value {
    json!({
        "primitive": intent.primitive,
        "normalized": intent.normalized,
        "proof_status": intent.proof_status,
        "confidence": intent.confidence,
        "source": intent.source,
        "raw_payload": intent.raw_payload,
    })
}

fn destination_summary(action: &NativeActionSummary) -> Value {
    json!({
        "network_access_requested": action.counts.requested_network_access,
        "destination_ref": "omitted",
        "proof_status": if action.counts.requested_network_access == Some(true) {
            "requested_unverified"
        } else {
            "not_observed"
        },
    })
}

fn safe_next_action(action: &NativeActionSummary) -> &'static str {
    let status = action.status.as_deref().unwrap_or_default().to_lowercase();
    if status.contains("denied") || status.contains("declined") {
        return "do_not_execute_denied_action";
    }
    if action.kind == "approval_request" {
        return "authorized_reviewer_decide_pending_approval";
    }
    if mutation_classification(action).coverage == "partial" {
        return "recover_or_attach_missing_platform_evidence";
    }
    "retain_for_audit_or_join_platform_evidence"
}

fn action_kind(action: &NativeActionSummary) -> &'static str {
    match action.kind {
        "model_usage" => "usage",
        "approval_request" => "approval",
        _ if action
            .name
            .as_deref()
            .is_some_and(|name| name == "apply_patch") =>
        {
            "file_change"
        }
        _ if action
            .name
            .as_deref()
            .is_some_and(|name| name.starts_with("command_execution.")) =>
        {
            "command"
        }
        _ if action
            .name
            .as_deref()
            .is_some_and(|name| name.starts_with("mcp.")) =>
        {
            "mcp"
        }
        _ if action.kind.starts_with("tool.") => "tool",
        _ => "unknown",
    }
}

fn contract_status(event_type: &str, action: &NativeActionSummary) -> &'static str {
    if event_type == "approval.requested" {
        return "attempted";
    }
    if action.error_present == Some(true) {
        return "failed";
    }
    let status = action.status.as_deref().unwrap_or_default().to_lowercase();
    if status.contains("denied") || status.contains("declined") {
        "denied"
    } else if status.contains("failed") || status.contains("error") {
        "failed"
    } else if status.contains("skipped") || status.contains("cancel") {
        "skipped"
    } else if event_type == "tool.attempted" {
        "attempted"
    } else {
        "completed"
    }
}

fn policy_summary(correlation: &NativeCorrelation, event_type: &str) -> Option<NativePolicy> {
    (event_type == "approval.requested").then(|| NativePolicy {
        policy_decision_ref: correlation
            .app_server_request_id
            .as_ref()
            .map(|request_id| format!("codex.app_server.approval_request:{request_id}")),
        approval_ref: correlation
            .app_server_request_id
            .as_ref()
            .map(|request_id| format!("codex.app_server.approval:{request_id}")),
        decision: "require_approval",
        risk: "unknown",
    })
}

fn missing_evidence() -> Vec<NativeMissingEvidence> {
    vec![
        NativeMissingEvidence {
            code: "credential_assumption.unproven",
            severity: "blocking_for_platform_native",
            owner: "platform.secret_broker",
            detail: "Codex app-server emitted a local action timeline, but Platform has not joined it to Identity, AgentRuntime, Secret Broker, LLM Gateway, or Meter credential evidence.",
        },
        NativeMissingEvidence {
            code: "source_authority.platform_join_missing",
            severity: "warning",
            owner: "platform.agent_runtime",
            detail: "Native Codex observation is not Platform-native provenance until an ingestion join verifies it.",
        },
    ]
}

fn non_empty_trimmed(value: &str) -> Option<String> {
    let trimmed = value.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

struct ParsedEvalopsEndpoint {
    host: String,
    host_ip: Option<IpAddr>,
    port: u16,
}

fn parse_evalops_endpoint(endpoint: &str) -> Result<ParsedEvalopsEndpoint, EvalopsEndpointError> {
    let url = reqwest::Url::parse(endpoint).map_err(|_| EvalopsEndpointError::Invalid)?;
    if url.scheme() != "https" {
        return Err(EvalopsEndpointError::NonHttps);
    }
    let host = url.host_str().ok_or(EvalopsEndpointError::Invalid)?;
    let host_lower = host.to_ascii_lowercase();
    if host_lower == "localhost" || host_lower.ends_with(".localhost") {
        return Err(EvalopsEndpointError::Localhost);
    }
    if host_lower.contains("privatelink")
        || host_lower.contains(".vpce.")
        || host_lower.ends_with(".internal")
        || host_lower.ends_with(".local")
    {
        return Err(EvalopsEndpointError::PrivateLink);
    }
    let host_ip = host.parse::<IpAddr>().ok();
    if host_ip.is_some_and(ip_is_private_or_local) {
        return Err(EvalopsEndpointError::PrivateAddress);
    }
    Ok(ParsedEvalopsEndpoint {
        host: host.to_string(),
        host_ip,
        port: url.port_or_known_default().unwrap_or(443),
    })
}

fn ip_is_private_or_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_unspecified()
        }
        IpAddr::V6(ip) => {
            ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_unique_local()
                || ip.is_unicast_link_local()
        }
    }
}

fn validate_evalops_endpoint_static(endpoint: &str) -> Result<(), EvalopsEndpointError> {
    parse_evalops_endpoint(endpoint).map(|_| ())
}

#[allow(dead_code)]
fn command_action_counts(command_actions: &[CommandAction]) -> NativeActionCounts {
    let mut counts = NativeActionCounts {
        command_action_count: Some(usize_to_u64(command_actions.len())),
        command_read_count: Some(0),
        command_list_files_count: Some(0),
        command_search_count: Some(0),
        command_unknown_count: Some(0),
        ..Default::default()
    };
    for action in command_actions {
        match action {
            CommandAction::Read { .. } => {
                counts.command_read_count = counts.command_read_count.map(|n| n + 1);
            }
            CommandAction::ListFiles { .. } => {
                counts.command_list_files_count = counts.command_list_files_count.map(|n| n + 1);
            }
            CommandAction::Search { .. } => {
                counts.command_search_count = counts.command_search_count.map(|n| n + 1);
            }
            CommandAction::Unknown { .. } => {
                counts.command_unknown_count = counts.command_unknown_count.map(|n| n + 1);
            }
        }
    }
    counts
}

fn command_actions_are_read_only(counts: &NativeActionCounts) -> bool {
    counts.command_action_count.unwrap_or(0) > 0 && counts.command_unknown_count.unwrap_or(0) == 0
}

fn command_actions_are_unknown(counts: &NativeActionCounts) -> bool {
    counts.command_unknown_count.unwrap_or(0) > 0 || counts.command_action_count.unwrap_or(0) == 0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MutationClassification {
    mutates_resource: Option<bool>,
    coverage: &'static str,
    basis: &'static str,
}

fn mutation_classification(action: &NativeActionSummary) -> MutationClassification {
    if action.name.as_deref() == Some("apply_patch") {
        return MutationClassification {
            mutates_resource: Some(true),
            coverage: "classified",
            basis: "codex_file_change_event",
        };
    }
    if action
        .name
        .as_deref()
        .is_some_and(|name| name.starts_with("command_execution."))
    {
        if command_actions_are_read_only(&action.counts) {
            return MutationClassification {
                mutates_resource: Some(false),
                coverage: "classified",
                basis: "codex_parsed_readonly_command_actions",
            };
        }
        if command_actions_are_unknown(&action.counts) {
            return MutationClassification {
                mutates_resource: None,
                coverage: "partial",
                basis: "codex_command_actions_unknown_raw_command_withheld",
            };
        }
    }
    if let Some(name) = action.name.as_deref() {
        if safe_tool_name_looks_mutating(name) {
            return MutationClassification {
                mutates_resource: Some(true),
                coverage: "heuristic",
                basis: "safe_tool_name_mutating_verb",
            };
        }
        if safe_tool_name_looks_read_only(name) {
            return MutationClassification {
                mutates_resource: Some(false),
                coverage: "heuristic",
                basis: "safe_tool_name_readonly_verb",
            };
        }
    }
    MutationClassification {
        mutates_resource: None,
        coverage: "partial",
        basis: "tool_surface_not_fully_classified",
    }
}

fn safe_tool_name_looks_mutating(name: &str) -> bool {
    tool_name_tokens(name).iter().any(|token| {
        matches!(
            token.as_str(),
            "apply"
                | "approve"
                | "click"
                | "commit"
                | "create"
                | "delete"
                | "deploy"
                | "edit"
                | "execute"
                | "exec"
                | "install"
                | "merge"
                | "patch"
                | "post"
                | "push"
                | "put"
                | "remove"
                | "run"
                | "send"
                | "spawnagent"
                | "submit"
                | "type"
                | "update"
                | "upload"
                | "write"
        )
    })
}

fn safe_tool_name_looks_read_only(name: &str) -> bool {
    tool_name_tokens(name).iter().any(|token| {
        matches!(
            token.as_str(),
            "cat"
                | "fetch"
                | "find"
                | "get"
                | "grep"
                | "inspect"
                | "list"
                | "lookup"
                | "query"
                | "read"
                | "search"
                | "show"
                | "status"
                | "view"
        )
    })
}

fn tool_name_tokens(name: &str) -> Vec<String> {
    name.to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|token| !token.is_empty())
        .map(ToString::to_string)
        .collect()
}

fn mutation_classification_value(classification: MutationClassification) -> Value {
    json!({
        "mutates_resource": classification.mutates_resource,
        "coverage": classification.coverage,
        "basis": classification.basis,
    })
}

fn dynamic_output_counts(items: &[DynamicToolCallOutputContentItem]) -> NativeActionCounts {
    let mut counts = NativeActionCounts {
        dynamic_output_content_count: Some(usize_to_u64(items.len())),
        dynamic_output_text_count: Some(0),
        dynamic_output_image_count: Some(0),
        ..Default::default()
    };
    for item in items {
        match item {
            DynamicToolCallOutputContentItem::InputText { .. } => {
                counts.dynamic_output_text_count = counts.dynamic_output_text_count.map(|n| n + 1);
            }
            DynamicToolCallOutputContentItem::InputImage { .. } => {
                counts.dynamic_output_image_count =
                    counts.dynamic_output_image_count.map(|n| n + 1);
            }
        }
    }
    counts
}

fn usize_to_u64(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

fn i64_to_u64(value: i64) -> Option<u64> {
    u64::try_from(value).ok()
}

fn now_rfc3339() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn safe_hash(value: &Value) -> String {
    let bytes = serde_json::to_vec(value).unwrap_or_default();
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity("sha256:".len() + digest.len() * 2);
    out.push_str("sha256:");
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use codex_app_server_protocol::CommandExecutionRequestApprovalParams;
    use codex_app_server_protocol::CommandExecutionSource;
    use codex_app_server_protocol::CommandExecutionStatus;
    use codex_app_server_protocol::DynamicToolCallStatus;
    use codex_app_server_protocol::FileUpdateChange;
    use codex_app_server_protocol::McpToolCallResult;
    use codex_app_server_protocol::McpToolCallStatus;
    use codex_app_server_protocol::PatchApplyStatus;
    use codex_app_server_protocol::PatchChangeKind;
    use codex_app_server_protocol::RequestId;
    use codex_app_server_protocol::ServerRequestPayload;
    use codex_app_server_protocol::ThreadModelUsageMetadata;
    use codex_app_server_protocol::ThreadTokenUsage;
    use codex_app_server_protocol::TokenUsageBreakdown;
    use serde_json::json;
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;
    use std::sync::atomic::Ordering;

    #[derive(Default)]
    struct MockEvalopsSender {
        sends: Mutex<Vec<MockSend>>,
    }

    struct MockEvalopsResolver {
        ips: Vec<IpAddr>,
    }

    struct CountingEvalopsResolver {
        ips: Vec<IpAddr>,
        resolves: Arc<AtomicUsize>,
    }

    struct MockSend {
        endpoint: String,
        token: String,
        event: NativeAgentEventV1,
    }

    #[async_trait]
    impl EvalopsEventSender for MockEvalopsSender {
        async fn send_agent_workforce_native_event_v1(
            &self,
            endpoint: String,
            token: String,
            event: NativeAgentEventV1,
        ) -> Result<(), EvalopsSendError> {
            self.sends.lock().expect("mock sends lock").push(MockSend {
                endpoint,
                token,
                event,
            });
            Ok(())
        }
    }

    #[async_trait]
    impl EvalopsEndpointResolver for MockEvalopsResolver {
        async fn resolve_endpoint_ips(
            &self,
            _host: &str,
            _port: u16,
        ) -> Result<Vec<IpAddr>, EvalopsEndpointError> {
            Ok(self.ips.clone())
        }
    }

    #[async_trait]
    impl EvalopsEndpointResolver for CountingEvalopsResolver {
        async fn resolve_endpoint_ips(
            &self,
            _host: &str,
            _port: u16,
        ) -> Result<Vec<IpAddr>, EvalopsEndpointError> {
            self.resolves.fetch_add(1, Ordering::SeqCst);
            Ok(self.ips.clone())
        }
    }

    fn configured_evalops() -> EvalopsConfig {
        EvalopsConfig {
            endpoint: Some("https://evalops.example/native".to_string()),
            token_env: Some("EVALOPS_TOKEN".to_string()),
            trace_mode: EvalopsTraceMode::McpEvents,
            redaction_mode: EvalopsRedactionMode::Safe,
        }
    }

    fn sink_with_mock(
        config: EvalopsConfig,
        sender: Arc<MockEvalopsSender>,
        env_var: impl Fn(&str) -> Option<String> + Send + Sync + 'static,
    ) -> EvalopsSink {
        sink_with_mock_resolver(
            config,
            sender,
            Arc::new(MockEvalopsResolver {
                ips: vec!["93.184.216.34".parse().expect("public test ip")],
            }),
            env_var,
        )
    }

    fn sink_with_mock_resolver(
        config: EvalopsConfig,
        sender: Arc<MockEvalopsSender>,
        resolver: Arc<dyn EvalopsEndpointResolver>,
        env_var: impl Fn(&str) -> Option<String> + Send + Sync + 'static,
    ) -> EvalopsSink {
        EvalopsSink {
            config,
            sender,
            resolver,
            env_var: Arc::new(env_var),
        }
    }

    fn sample_event() -> NativeAgentEventV1 {
        base_event(
            &configured_evalops(),
            "tool.completed",
            empty_correlation(),
            None,
            None,
        )
    }

    #[tokio::test]
    async fn evalops_sink_disabled_without_endpoint_or_token_env() {
        let sender = Arc::new(MockEvalopsSender::default());
        let sink = sink_with_mock(
            EvalopsConfig {
                endpoint: Some("https://evalops.example/native".to_string()),
                token_env: None,
                trace_mode: EvalopsTraceMode::McpEvents,
                redaction_mode: EvalopsRedactionMode::Safe,
            },
            Arc::clone(&sender),
            |_| Some("secret-token".to_string()),
        );

        let result = sink.emit(sample_event()).await;

        assert_eq!(result, EvalopsEmitResult::Disabled);
        assert!(sender.sends.lock().expect("mock sends lock").is_empty());
    }

    #[tokio::test]
    async fn evalops_disabled_config_means_no_send_zero_native_coverage() {
        let sender = Arc::new(MockEvalopsSender::default());
        let endpoint_resolves = Arc::new(AtomicUsize::new(0));
        let env_reads = Arc::new(AtomicUsize::new(0));
        let env_reads_for_sink = Arc::clone(&env_reads);
        let sink = sink_with_mock_resolver(
            EvalopsConfig::default(),
            Arc::clone(&sender),
            Arc::new(CountingEvalopsResolver {
                ips: vec!["93.184.216.34".parse().expect("public test ip")],
                resolves: Arc::clone(&endpoint_resolves),
            }),
            move |_| {
                env_reads_for_sink.fetch_add(1, Ordering::SeqCst);
                Some("secret-token".to_string())
            },
        );

        let result = sink.emit(sample_event()).await;

        assert_eq!(result, EvalopsEmitResult::Disabled);
        assert_eq!(
            endpoint_resolves.load(Ordering::SeqCst),
            0,
            "disabled [evalops] must not resolve or validate a sink endpoint"
        );
        assert_eq!(
            env_reads.load(Ordering::SeqCst),
            0,
            "disabled [evalops] must not dereference token_env"
        );
        assert!(
            sender.sends.lock().expect("mock sends lock").is_empty(),
            "disabled [evalops] is unmonitored/zero coverage, not a successful clean signal"
        );
    }

    #[tokio::test]
    async fn evalops_sink_does_not_send_when_token_env_missing() {
        let sender = Arc::new(MockEvalopsSender::default());
        let sink = sink_with_mock(configured_evalops(), Arc::clone(&sender), |_| None);

        let result = sink.emit(sample_event()).await;

        assert_eq!(result, EvalopsEmitResult::TokenEnvMissing);
        assert!(sender.sends.lock().expect("mock sends lock").is_empty());
    }

    #[tokio::test]
    async fn evalops_sink_sends_agent_workforce_native_event_v1_when_configured() {
        let sender = Arc::new(MockEvalopsSender::default());
        let sink = sink_with_mock(configured_evalops(), Arc::clone(&sender), |name| {
            (name == "EVALOPS_TOKEN").then(|| "secret-token".to_string())
        });

        let result = sink.emit(sample_event()).await;

        assert_eq!(result, EvalopsEmitResult::Sent);
        let sends = sender.sends.lock().expect("mock sends lock");
        assert_eq!(sends.len(), 1);
        assert_eq!(sends[0].endpoint, "https://evalops.example/native");
        assert_eq!(sends[0].token, "secret-token");
        assert_eq!(
            sends[0].event.schema_version,
            "agent_workforce_native_event.v1"
        );
        let payload = serde_json::to_string(&sends[0].event).expect("serialize event");
        assert!(!payload.contains("secret-token"));
    }

    #[tokio::test]
    async fn evalops_sink_rejects_unsafe_endpoint_before_token_env_lookup() {
        let sender = Arc::new(MockEvalopsSender::default());
        let env_reads = Arc::new(AtomicUsize::new(0));
        let env_reads_for_sink = Arc::clone(&env_reads);
        let sink = sink_with_mock(
            EvalopsConfig {
                endpoint: Some("http://localhost:4318/native".to_string()),
                token_env: Some("EVALOPS_TOKEN".to_string()),
                trace_mode: EvalopsTraceMode::McpEvents,
                redaction_mode: EvalopsRedactionMode::Safe,
            },
            Arc::clone(&sender),
            move |_| {
                env_reads_for_sink.fetch_add(1, Ordering::SeqCst);
                Some("secret-token".to_string())
            },
        );

        let result = sink.emit(sample_event()).await;

        assert_eq!(result, EvalopsEmitResult::UnsafeEndpoint);
        assert_eq!(env_reads.load(Ordering::SeqCst), 0);
        assert!(sender.sends.lock().expect("mock sends lock").is_empty());
        assert_eq!(
            validate_evalops_endpoint_static("https://127.0.0.1/native"),
            Err(EvalopsEndpointError::PrivateAddress)
        );
        assert_eq!(
            validate_evalops_endpoint_static("https://collector.privatelink.example/native"),
            Err(EvalopsEndpointError::PrivateLink)
        );
    }

    #[tokio::test]
    async fn evalops_sink_rejects_public_hostname_that_resolves_private_before_token_env_lookup() {
        let sender = Arc::new(MockEvalopsSender::default());
        let env_reads = Arc::new(AtomicUsize::new(0));
        let env_reads_for_sink = Arc::clone(&env_reads);
        let sink = sink_with_mock_resolver(
            EvalopsConfig {
                endpoint: Some("https://collector.example/native".to_string()),
                token_env: Some("EVALOPS_TOKEN".to_string()),
                trace_mode: EvalopsTraceMode::McpEvents,
                redaction_mode: EvalopsRedactionMode::Safe,
            },
            Arc::clone(&sender),
            Arc::new(MockEvalopsResolver {
                ips: vec!["10.0.0.7".parse().expect("private test ip")],
            }),
            move |_| {
                env_reads_for_sink.fetch_add(1, Ordering::SeqCst);
                Some("secret-token".to_string())
            },
        );

        let result = sink.emit(sample_event()).await;

        assert_eq!(result, EvalopsEmitResult::UnsafeEndpoint);
        assert_eq!(env_reads.load(Ordering::SeqCst), 0);
        assert!(sender.sends.lock().expect("mock sends lock").is_empty());
    }

    #[test]
    fn evalops_payload_redacts_prompt_tool_args_and_outputs() {
        let mcp_event = native_event_from_server_notification(
            &configured_evalops(),
            &ServerNotification::ItemCompleted(
                codex_app_server_protocol::ItemCompletedNotification {
                    thread_id: "thread-1".to_string(),
                    turn_id: "turn-1".to_string(),
                    completed_at_ms: 123,
                    item: ThreadItem::McpToolCall {
                        id: "item-1".to_string(),
                        server: "server-a".to_string(),
                        tool: "lookup".to_string(),
                        status: McpToolCallStatus::Completed,
                        arguments: json!({"api_key": "RAW_TOOL_ARG"}),
                        mcp_app_resource_uri: None,
                        plugin_id: None,
                        result: Some(Box::new(McpToolCallResult {
                            content: vec![json!({"type": "text", "text": "RAW_TOOL_OUTPUT"})],
                            structured_content: Some(json!({"secret": "RAW_STRUCTURED_OUTPUT"})),
                            meta: Some(json!({"trace": "RAW_META"})),
                        })),
                        error: None,
                        duration_ms: Some(42),
                    },
                },
            ),
        )
        .expect("mcp event");
        let collab_event = native_event_from_server_notification(
            &configured_evalops(),
            &ServerNotification::ItemCompleted(
                codex_app_server_protocol::ItemCompletedNotification {
                    thread_id: "thread-1".to_string(),
                    turn_id: "turn-1".to_string(),
                    completed_at_ms: 123,
                    item: ThreadItem::CollabAgentToolCall {
                        id: "item-2".to_string(),
                        tool: codex_app_server_protocol::CollabAgentTool::SpawnAgent,
                        status: codex_app_server_protocol::CollabAgentToolCallStatus::Completed,
                        sender_thread_id: "thread-1".to_string(),
                        receiver_thread_ids: vec!["thread-2".to_string()],
                        prompt: Some("RAW_PROMPT".to_string()),
                        model: Some("gpt-test".to_string()),
                        reasoning_effort: None,
                        agents_states: HashMap::new(),
                    },
                },
            ),
        )
        .expect("collab event");

        let payload =
            serde_json::to_string(&vec![mcp_event, collab_event]).expect("serialize native event");
        assert!(!payload.contains("RAW_TOOL_ARG"));
        assert!(!payload.contains("RAW_TOOL_OUTPUT"));
        assert!(!payload.contains("RAW_STRUCTURED_OUTPUT"));
        assert!(!payload.contains("RAW_META"));
        assert!(!payload.contains("RAW_PROMPT"));
        assert!(payload.contains("\"tool_arguments\":\"omitted\""));
        assert!(payload.contains("\"tool_outputs\":\"omitted\""));
        assert!(payload.contains("\"raw_response_items\":\"omitted\""));
    }

    #[test]
    fn evalops_mutation_classification_uses_safe_counts_and_marks_partial_coverage() {
        let read_only_command = native_event_from_server_notification(
            &configured_evalops(),
            &ServerNotification::ItemCompleted(
                codex_app_server_protocol::ItemCompletedNotification {
                    thread_id: "thread-1".to_string(),
                    turn_id: "turn-1".to_string(),
                    completed_at_ms: 200,
                    item: ThreadItem::CommandExecution {
                        id: "item-read".to_string(),
                        command: "cat RAW_COMMAND".to_string(),
                        cwd: codex_utils_absolute_path::AbsolutePathBuf::try_from("/tmp").unwrap(),
                        process_id: None,
                        source: CommandExecutionSource::Agent,
                        status: CommandExecutionStatus::Completed,
                        command_actions: vec![CommandAction::Read {
                            command: "cat RAW_COMMAND".to_string(),
                            name: "cat".to_string(),
                            path: codex_utils_absolute_path::AbsolutePathBuf::try_from(
                                "/tmp/file.txt",
                            )
                            .unwrap(),
                        }],
                        aggregated_output: Some("RAW_OUTPUT".to_string()),
                        exit_code: Some(0),
                        duration_ms: Some(10),
                    },
                },
            ),
        )
        .expect("read-only command event");
        let unknown_command = native_event_from_server_notification(
            &configured_evalops(),
            &ServerNotification::ItemCompleted(
                codex_app_server_protocol::ItemCompletedNotification {
                    thread_id: "thread-1".to_string(),
                    turn_id: "turn-1".to_string(),
                    completed_at_ms: 201,
                    item: ThreadItem::CommandExecution {
                        id: "item-unknown".to_string(),
                        command: "rm RAW_COMMAND".to_string(),
                        cwd: codex_utils_absolute_path::AbsolutePathBuf::try_from("/tmp").unwrap(),
                        process_id: None,
                        source: CommandExecutionSource::Agent,
                        status: CommandExecutionStatus::Completed,
                        command_actions: vec![CommandAction::Unknown {
                            command: "rm RAW_COMMAND".to_string(),
                        }],
                        aggregated_output: Some("RAW_OUTPUT".to_string()),
                        exit_code: Some(0),
                        duration_ms: Some(11),
                    },
                },
            ),
        )
        .expect("unknown command event");
        let github_create_pr = native_event_from_server_notification(
            &configured_evalops(),
            &ServerNotification::ItemCompleted(
                codex_app_server_protocol::ItemCompletedNotification {
                    thread_id: "thread-1".to_string(),
                    turn_id: "turn-1".to_string(),
                    completed_at_ms: 202,
                    item: ThreadItem::McpToolCall {
                        id: "item-mcp".to_string(),
                        server: "github".to_string(),
                        tool: "create_pull_request".to_string(),
                        status: McpToolCallStatus::Completed,
                        arguments: json!({"title": "RAW_TOOL_ARG"}),
                        mcp_app_resource_uri: None,
                        plugin_id: None,
                        result: None,
                        error: None,
                        duration_ms: Some(12),
                    },
                },
            ),
        )
        .expect("github mcp event");
        let browser_click = native_event_from_server_notification(
            &configured_evalops(),
            &ServerNotification::ItemCompleted(
                codex_app_server_protocol::ItemCompletedNotification {
                    thread_id: "thread-1".to_string(),
                    turn_id: "turn-1".to_string(),
                    completed_at_ms: 203,
                    item: ThreadItem::DynamicToolCall {
                        id: "item-browser".to_string(),
                        namespace: Some("browser".to_string()),
                        tool: "click".to_string(),
                        arguments: json!({"selector": "RAW_TOOL_ARG"}),
                        status: DynamicToolCallStatus::Completed,
                        content_items: None,
                        success: Some(true),
                        duration_ms: Some(13),
                    },
                },
            ),
        )
        .expect("browser dynamic event");

        assert_eq!(read_only_command.action.mutates_resource, Some(false));
        assert_eq!(
            read_only_command.action.safe_args_summary["mutation_classification"]["coverage"],
            "classified"
        );
        assert_eq!(
            read_only_command.action.safe_args_summary["counts"]["command_read_count"],
            1
        );
        assert_eq!(unknown_command.action.mutates_resource, None);
        assert_eq!(
            unknown_command.action.safe_args_summary["mutation_classification"]["coverage"],
            "partial"
        );
        assert_eq!(
            unknown_command.action.safe_args_summary["mutation_classification"]["basis"],
            "codex_command_actions_unknown_raw_command_withheld"
        );
        assert_eq!(github_create_pr.action.mutates_resource, Some(true));
        assert_eq!(
            github_create_pr.action.safe_args_summary["mutation_classification"]["coverage"],
            "heuristic"
        );
        assert_eq!(browser_click.action.mutates_resource, Some(true));
        assert_eq!(
            browser_click.action.safe_args_summary["mutation_classification"]["basis"],
            "safe_tool_name_mutating_verb"
        );

        let payload = serde_json::to_string(&vec![
            read_only_command,
            unknown_command,
            github_create_pr,
            browser_click,
        ])
        .expect("serialize classified events");
        assert!(!payload.contains("RAW_COMMAND"));
        assert!(!payload.contains("RAW_OUTPUT"));
        assert!(!payload.contains("RAW_TOOL_ARG"));
    }

    #[test]
    fn evalops_action_intent_normalizes_for_security_decision_packet_without_raw_payloads() {
        let approval = native_event_from_server_request(
            &configured_evalops(),
            &ServerRequestPayload::CommandExecutionRequestApproval(
                CommandExecutionRequestApprovalParams {
                    thread_id: "thread-1".to_string(),
                    turn_id: "turn-1".to_string(),
                    item_id: "item-approval".to_string(),
                    started_at_ms: 100,
                    approval_id: None,
                    reason: Some("RAW_REASON".to_string()),
                    network_approval_context: None,
                    command: Some("echo RAW_COMMAND".to_string()),
                    cwd: None,
                    command_actions: Some(vec![CommandAction::Unknown {
                        command: "echo RAW_COMMAND".to_string(),
                    }]),
                    additional_permissions: None,
                    proposed_execpolicy_amendment: None,
                    proposed_network_policy_amendments: None,
                    available_decisions: None,
                },
            )
            .request_with_id(RequestId::Integer(8)),
        )
        .expect("approval intent event");
        let read_only_command = native_event_from_server_notification(
            &configured_evalops(),
            &ServerNotification::ItemCompleted(
                codex_app_server_protocol::ItemCompletedNotification {
                    thread_id: "thread-1".to_string(),
                    turn_id: "turn-1".to_string(),
                    completed_at_ms: 210,
                    item: ThreadItem::CommandExecution {
                        id: "item-read".to_string(),
                        command: "rg RAW_COMMAND".to_string(),
                        cwd: codex_utils_absolute_path::AbsolutePathBuf::try_from("/tmp").unwrap(),
                        process_id: None,
                        source: CommandExecutionSource::Agent,
                        status: CommandExecutionStatus::Completed,
                        command_actions: vec![CommandAction::Search {
                            command: "rg RAW_COMMAND".to_string(),
                            query: Some("RAW_QUERY".to_string()),
                            path: Some("/tmp".to_string()),
                        }],
                        aggregated_output: Some("RAW_OUTPUT".to_string()),
                        exit_code: Some(0),
                        duration_ms: Some(10),
                    },
                },
            ),
        )
        .expect("read-only intent event");
        let mcp_lookup = native_event_from_server_notification(
            &configured_evalops(),
            &ServerNotification::ItemCompleted(
                codex_app_server_protocol::ItemCompletedNotification {
                    thread_id: "thread-1".to_string(),
                    turn_id: "turn-1".to_string(),
                    completed_at_ms: 211,
                    item: ThreadItem::McpToolCall {
                        id: "item-mcp".to_string(),
                        server: "github".to_string(),
                        tool: "get_issue".to_string(),
                        status: McpToolCallStatus::Completed,
                        arguments: json!({"issue": "RAW_TOOL_ARG"}),
                        mcp_app_resource_uri: None,
                        plugin_id: None,
                        result: None,
                        error: None,
                        duration_ms: Some(12),
                    },
                },
            ),
        )
        .expect("mcp intent event");
        let usage = native_event_from_server_notification(
            &configured_evalops(),
            &ServerNotification::ThreadTokenUsageUpdated(ThreadTokenUsageUpdatedNotification {
                thread_id: "thread-1".to_string(),
                turn_id: "turn-1".to_string(),
                token_usage: ThreadTokenUsage {
                    total: token_usage_breakdown(21),
                    last: token_usage_breakdown(8),
                    model_context_window: Some(4096),
                    model_usage: None,
                },
            }),
        )
        .expect("usage intent event");

        assert_eq!(approval.action.action_intent.primitive, "ActionIntent");
        assert_eq!(
            approval.action.action_intent.normalized,
            "approval_request.command_execution"
        );
        assert_eq!(approval.action.action_intent.raw_payload, "omitted");
        assert_eq!(
            read_only_command.action.action_intent.normalized,
            "command_execution.read_only"
        );
        assert_eq!(read_only_command.action.action_intent.confidence, "high");
        assert_eq!(mcp_lookup.action.action_intent.normalized, "tool_call.mcp");
        assert_eq!(mcp_lookup.action.action_intent.confidence, "medium");
        assert_eq!(
            usage.action.action_intent.normalized,
            "model_usage.observe_usage"
        );
        assert_eq!(
            usage.action.safe_args_summary["action_intent"]["normalized"],
            "model_usage.observe_usage"
        );

        let payload = serde_json::to_string(&vec![approval, read_only_command, mcp_lookup, usage])
            .expect("serialize action intent events");
        assert!(payload.contains("\"primitive\":\"ActionIntent\""));
        assert!(!payload.contains("RAW_REASON"));
        assert!(!payload.contains("RAW_COMMAND"));
        assert!(!payload.contains("RAW_QUERY"));
        assert!(!payload.contains("RAW_OUTPUT"));
        assert!(!payload.contains("RAW_TOOL_ARG"));
    }

    #[tokio::test]
    async fn evalops_emitted_envelope_hydrates_security_decision_packet_and_receipt_safely() {
        let approval = native_event_from_server_request(
            &configured_evalops(),
            &ServerRequestPayload::CommandExecutionRequestApproval(
                CommandExecutionRequestApprovalParams {
                    thread_id: "thread-1".to_string(),
                    turn_id: "turn-1".to_string(),
                    item_id: "item-approval".to_string(),
                    started_at_ms: 100,
                    approval_id: None,
                    reason: Some("RAW_REASON".to_string()),
                    network_approval_context: None,
                    command: Some("echo RAW_COMMAND".to_string()),
                    cwd: None,
                    command_actions: Some(vec![CommandAction::Unknown {
                        command: "echo RAW_COMMAND".to_string(),
                    }]),
                    additional_permissions: None,
                    proposed_execpolicy_amendment: None,
                    proposed_network_policy_amendments: None,
                    available_decisions: None,
                },
            )
            .request_with_id(RequestId::Integer(9)),
        )
        .expect("approval event for receipt proof");
        let sender = Arc::new(MockEvalopsSender::default());
        let sink = sink_with_mock(configured_evalops(), Arc::clone(&sender), |name| {
            (name == "EVALOPS_TOKEN").then(|| "SECRET_TOKEN_VALUE".to_string())
        });

        let result = sink.emit(approval).await;

        assert_eq!(result, EvalopsEmitResult::Sent);
        let sends = sender.sends.lock().expect("mock sends lock");
        assert_eq!(sends.len(), 1);
        assert_eq!(sends[0].endpoint, "https://evalops.example/native");
        assert_eq!(sends[0].token, "SECRET_TOKEN_VALUE");
        let event = &sends[0].event;

        assert_eq!(event.schema_version, "agent_workforce_native_event.v1");
        assert_eq!(event.event_type, "approval.requested");
        assert!(!event.envelope_id.is_empty());
        assert_eq!(event.emitter.emitter, "openai/codex");
        assert_eq!(event.emitter.component, "codex.app_server");
        assert_eq!(event.source_authority.declared_authority, "native_observed");
        assert!(!event.source_authority.provenance_verified);
        assert_eq!(event.tenant.organization_id, "unknown");
        assert_eq!(event.associated_human.subject, "unknown");
        assert_eq!(event.run.thread_id.as_deref(), Some("thread-1"));
        assert_eq!(event.run.turn_id.as_deref(), Some("turn-1"));

        assert_eq!(event.action.tool_call_id.as_deref(), Some("item-approval"));
        assert_eq!(event.action.action_kind, "approval");
        assert_eq!(
            event.action.action_intent.normalized,
            "approval_request.command_execution"
        );
        assert_eq!(event.action.action_intent.proof_status, "partial");
        assert_eq!(event.action.action_intent.confidence, "low");
        assert_eq!(event.action.action_intent.raw_payload, "omitted");
        assert!(event.action.safe_args_hash.starts_with("sha256:"));
        assert_eq!(
            event.action.safe_args_summary["action_intent"]["primitive"],
            "ActionIntent"
        );
        assert_eq!(
            event.action.safe_args_summary["redaction"]["env_values"],
            "omitted"
        );
        assert_eq!(
            event.action.safe_args_summary["redaction"]["bearer_tokens"],
            "omitted"
        );

        let policy = event.policy.as_ref().expect("approval policy projection");
        assert_eq!(policy.decision, "require_approval");
        assert_eq!(policy.risk, "unknown");
        assert_eq!(
            policy.policy_decision_ref.as_deref(),
            Some("codex.app_server.approval_request:9")
        );
        assert_eq!(
            policy.approval_ref.as_deref(),
            Some("codex.app_server.approval:9")
        );

        assert_eq!(event.credential_assumption.credential_subject, "unknown");
        assert_eq!(event.credential_assumption.proof_status, "missing");
        assert!(!event.credential_assumption.provenance_verified);
        assert_eq!(
            event.action.safe_args_summary["correlation"]["cost_proof"],
            "missing_provider_meter_reconciliation"
        );
        assert_eq!(
            event.action.safe_args_summary["correlation"]["response_id_semantics"],
            "correlation_only"
        );

        assert_eq!(event.evidence.refs.len(), 1);
        assert_eq!(event.evidence.refs[0].kind, "native_event");
        assert_eq!(
            event.evidence.refs[0].ref_value,
            event.evidence.source_event_ref
        );
        assert!(
            event
                .timeline_correlation
                .source_event_ref
                .contains("safe_args_hash=sha256:")
        );
        assert!(event.evidence.source_event_ref.contains("safe_ref_count=1"));
        assert!(
            event
                .evidence
                .missing_evidence
                .iter()
                .any(|missing| missing.code == "credential_assumption.unproven")
        );
        assert!(
            event
                .evidence
                .missing_evidence
                .iter()
                .any(|missing| missing.code == "source_authority.platform_join_missing")
        );

        let payload = serde_json::to_string(event).expect("serialize emitted receipt proof");
        assert!(!payload.contains("RAW_REASON"));
        assert!(!payload.contains("RAW_COMMAND"));
        assert!(!payload.contains("SECRET_TOKEN_VALUE"));
        assert!(!payload.contains("EVALOPS_TOKEN"));
        assert!(!payload.contains("meter_usage_ref"));
        assert!(!payload.contains("total_cost_usd"));
    }

    #[test]
    fn evalops_security_engineer_primitives_cover_denied_actions_and_cost_envelope() {
        let denied_file_change = native_event_from_server_notification(
            &configured_evalops(),
            &ServerNotification::ItemCompleted(
                codex_app_server_protocol::ItemCompletedNotification {
                    thread_id: "thread-1".to_string(),
                    turn_id: "turn-1".to_string(),
                    completed_at_ms: 220,
                    item: ThreadItem::FileChange {
                        id: "item-denied".to_string(),
                        changes: vec![FileUpdateChange {
                            path: "src/main.rs".to_string(),
                            kind: PatchChangeKind::Update { move_path: None },
                            diff: "RAW_DIFF".to_string(),
                        }],
                        status: PatchApplyStatus::Declined,
                    },
                },
            ),
        )
        .expect("denied file change event");
        let model_usage = native_event_from_server_notification(
            &configured_evalops(),
            &ServerNotification::ThreadTokenUsageUpdated(ThreadTokenUsageUpdatedNotification {
                thread_id: "thread-1".to_string(),
                turn_id: "turn-1".to_string(),
                token_usage: ThreadTokenUsage {
                    total: token_usage_breakdown(42),
                    last: token_usage_breakdown(8),
                    model_context_window: Some(4096),
                    model_usage: Some(ThreadModelUsageMetadata {
                        response_id: "resp_cost_correlation".to_string(),
                        request_id: Some("req_cost_correlation".to_string()),
                    }),
                },
            }),
        )
        .expect("cost envelope event");

        assert_eq!(denied_file_change.action.action_kind, "file_change");
        assert_eq!(denied_file_change.action.status, "denied");
        assert_eq!(denied_file_change.action.mutates_resource, Some(true));
        assert_eq!(
            denied_file_change.action.safe_args_summary["safe_next_action"],
            "do_not_execute_denied_action"
        );
        assert_eq!(
            denied_file_change.action.safe_args_summary["destination"]["destination_ref"],
            "omitted"
        );
        assert_eq!(
            denied_file_change.action.safe_args_summary["destination"]["proof_status"],
            "not_observed"
        );
        assert_eq!(
            denied_file_change.action.safe_args_summary["counts"]["file_change_count"],
            1
        );
        assert_eq!(
            denied_file_change.credential_assumption.proof_status,
            "missing"
        );
        assert!(
            denied_file_change
                .evidence
                .missing_evidence
                .iter()
                .any(|missing| missing.code == "credential_assumption.unproven")
        );

        assert_eq!(model_usage.event_type, "model.usage");
        assert_eq!(model_usage.action.action_kind, "usage");
        assert_eq!(
            model_usage.action.safe_args_summary["correlation"]["response_id"],
            "resp_cost_correlation"
        );
        assert_eq!(
            model_usage.action.safe_args_summary["correlation"]["request_id"],
            "req_cost_correlation"
        );
        assert_eq!(
            model_usage.action.safe_args_summary["correlation"]["cost_proof"],
            "missing_provider_meter_reconciliation"
        );
        assert_eq!(
            model_usage
                .model_usage
                .as_ref()
                .map(|usage| usage.input_tokens),
            Some(21)
        );
        assert_eq!(
            model_usage.action.safe_args_summary["redaction"]["provider_raw_response"],
            "omitted"
        );

        let payload =
            serde_json::to_string(&vec![denied_file_change, model_usage]).expect("serialize");
        assert!(!payload.contains("RAW_DIFF"));
        assert!(!payload.contains("meter_usage_ref"));
        assert!(!payload.contains("total_cost_usd"));
    }

    #[test]
    fn evalops_payload_marks_principal_credentials_and_cost_unverified_or_missing() {
        let event = sample_event();

        assert_eq!(event.associated_human.subject, "unknown");
        assert_eq!(event.tenant.organization_id, "unknown");
        assert_eq!(event.tenant.workspace_id, "unknown");
        assert!(!event.source_authority.provenance_verified);
        assert_eq!(event.credential_assumption.credential_subject, "unknown");
        assert_eq!(event.credential_assumption.proof_status, "missing");
        assert_eq!(event.credential_assumption.declared_authority, "unknown");
        assert!(!event.credential_assumption.provenance_verified);
        assert!(event.model_usage.is_none());
        assert!(
            event
                .evidence
                .missing_evidence
                .iter()
                .any(|missing| missing.code == "credential_assumption.unproven")
        );
    }

    #[test]
    fn evalops_payload_treats_response_id_as_correlation_not_cost_proof() {
        let event = native_event_from_server_notification(
            &configured_evalops(),
            &ServerNotification::ThreadTokenUsageUpdated(ThreadTokenUsageUpdatedNotification {
                thread_id: "thread-1".to_string(),
                turn_id: "turn-1".to_string(),
                token_usage: ThreadTokenUsage {
                    total: token_usage_breakdown(21),
                    last: token_usage_breakdown(8),
                    model_context_window: Some(4096),
                    model_usage: Some(ThreadModelUsageMetadata {
                        response_id: "resp_123".to_string(),
                        request_id: Some("req_123".to_string()),
                    }),
                },
            }),
        )
        .expect("model usage event");

        assert_eq!(
            event.action.safe_args_summary["correlation"]["response_id"],
            "resp_123"
        );
        assert_eq!(
            event.action.safe_args_summary["correlation"]["request_id"],
            "req_123"
        );
        assert_eq!(
            event.action.safe_args_summary["correlation"]["response_id_semantics"],
            "correlation_only"
        );
        assert_eq!(
            event.action.safe_args_summary["correlation"]["cost_proof"],
            "missing_provider_meter_reconciliation"
        );
        assert_eq!(
            event
                .model_usage
                .as_ref()
                .and_then(|usage| usage.request_id.as_deref()),
            Some("resp_123")
        );
        let payload = serde_json::to_string(&event).expect("serialize model usage event");
        assert!(!payload.contains("meter_usage_ref"));
        assert!(!payload.contains("total_cost_usd"));
        assert_eq!(event.credential_assumption.proof_status, "missing");
    }

    #[test]
    fn evalops_event_shape_for_approval_tool_and_model_usage() {
        let approval = native_event_from_server_request(
            &configured_evalops(),
            &ServerRequestPayload::CommandExecutionRequestApproval(
                CommandExecutionRequestApprovalParams {
                    thread_id: "thread-1".to_string(),
                    turn_id: "turn-1".to_string(),
                    item_id: "item-approval".to_string(),
                    started_at_ms: 100,
                    approval_id: None,
                    reason: Some("RAW_REASON".to_string()),
                    network_approval_context: None,
                    command: Some("echo RAW_COMMAND".to_string()),
                    cwd: None,
                    command_actions: Some(Vec::new()),
                    additional_permissions: None,
                    proposed_execpolicy_amendment: None,
                    proposed_network_policy_amendments: None,
                    available_decisions: None,
                },
            )
            .request_with_id(RequestId::Integer(7)),
        )
        .expect("approval event");
        let tool = native_event_from_server_notification(
            &configured_evalops(),
            &ServerNotification::ItemCompleted(
                codex_app_server_protocol::ItemCompletedNotification {
                    thread_id: "thread-1".to_string(),
                    turn_id: "turn-1".to_string(),
                    completed_at_ms: 200,
                    item: ThreadItem::CommandExecution {
                        id: "item-tool".to_string(),
                        command: "echo RAW_COMMAND".to_string(),
                        cwd: codex_utils_absolute_path::AbsolutePathBuf::try_from("/tmp").unwrap(),
                        process_id: None,
                        source: CommandExecutionSource::Agent,
                        status: CommandExecutionStatus::Completed,
                        command_actions: Vec::new(),
                        aggregated_output: Some("RAW_OUTPUT".to_string()),
                        exit_code: Some(0),
                        duration_ms: Some(10),
                    },
                },
            ),
        )
        .expect("tool event");
        let usage = native_event_from_server_notification(
            &configured_evalops(),
            &ServerNotification::ThreadTokenUsageUpdated(ThreadTokenUsageUpdatedNotification {
                thread_id: "thread-1".to_string(),
                turn_id: "turn-1".to_string(),
                token_usage: ThreadTokenUsage {
                    total: token_usage_breakdown(21),
                    last: token_usage_breakdown(8),
                    model_context_window: Some(4096),
                    model_usage: None,
                },
            }),
        )
        .expect("model usage event");

        assert_eq!(approval.event_type, "approval.requested");
        assert_eq!(tool.event_type, "tool.completed");
        assert_eq!(usage.event_type, "model.usage");
        assert_eq!(
            approval
                .policy
                .as_ref()
                .and_then(|policy| policy.approval_ref.as_deref()),
            Some("codex.app_server.approval:7")
        );
        assert_eq!(tool.action.tool_call_id.as_deref(), Some("item-tool"));
        assert_eq!(
            usage.model_usage.as_ref().map(|usage| usage.input_tokens),
            Some(10)
        );
        assert_eq!(approval.action.action_kind, "approval");
        assert_eq!(tool.action.action_kind, "command");
        assert_eq!(usage.action.action_kind, "usage");
        assert!(tool.action.safe_args_hash.starts_with("sha256:"));
        assert!(
            tool.evidence
                .source_event_ref
                .contains("safe_args_hash=sha256:")
        );
        assert!(tool.evidence.source_event_ref.contains("safe_ref_count=1"));
        assert_eq!(tool.evidence.refs.len(), 1);
        let payload = serde_json::to_string(&vec![approval, tool, usage]).expect("serialize");
        assert!(!payload.contains("RAW_REASON"));
        assert!(!payload.contains("RAW_COMMAND"));
        assert!(!payload.contains("RAW_OUTPUT"));
    }

    fn token_usage_breakdown(total_tokens: i64) -> TokenUsageBreakdown {
        TokenUsageBreakdown {
            input_tokens: total_tokens / 2,
            cached_input_tokens: 1,
            output_tokens: total_tokens / 2,
            reasoning_output_tokens: 2,
            total_tokens,
        }
    }
}
