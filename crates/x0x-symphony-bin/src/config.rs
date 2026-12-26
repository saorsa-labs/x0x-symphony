//! `WORKFLOW.md` frontmatter parsing and validation.

use std::{
    collections::BTreeMap,
    env,
    path::{Path, PathBuf},
    time::Duration,
};

use serde_json::{Map, Value};
use thiserror::Error;
use x0x_symphony_core::{
    shard, AgentId, IssueState, LifecycleHooks, SymphonyError, WorkflowDefinition,
};
use x0x_symphony_orchestrator::{
    Config as OrchestratorConfig, NetworkDispatchPolicy, PromptTemplate, RetentionPolicy,
    RetryPolicy, TrustLevel,
};
use x0x_symphony_signing::SigningPolicy;

const LEGACY_CODEX_BLOCK_REMOVAL: &str = "`codex:` top-level block was removed in XSY-0031 and is no longer supported; use `runner: {kind: shell, preset: codex}` instead. See docs/symphony/operator.md#migrating-from-the-legacy-codex-block.";
const DEFAULT_PROOFS_DAYS: u32 = 30;
const DEFAULT_REAP_INTERVAL_SECS: u64 = 3_600;

/// Result alias for workflow configuration operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors raised while loading or validating workflow configuration.
#[derive(Debug, Error)]
pub enum Error {
    /// The workflow file could not be read.
    #[error("failed to read workflow file {path}: {source}")]
    Io {
        /// Path that failed.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// The markdown document did not contain YAML frontmatter delimited by `---`.
    #[error("WORKFLOW.md must start with YAML frontmatter delimited by ---")]
    MissingFrontmatter,
    /// The YAML frontmatter could not be decoded.
    #[error("invalid workflow YAML: {source}")]
    Yaml {
        /// Underlying YAML decoder error.
        #[source]
        source: serde_yaml::Error,
    },
    /// The parsed YAML could not be converted to JSON values.
    #[error("failed to normalize workflow config: {source}")]
    Json {
        /// Underlying JSON conversion or formatting error.
        #[source]
        source: serde_json::Error,
    },
    /// Required keys were missing or invalid.
    #[error("workflow config validation failed")]
    Invalid {
        /// One-line validation problems suitable for `config check` output.
        problems: Vec<String>,
    },
    /// A path using `~` could not be expanded.
    #[error("cannot expand ~ in {field}: no home directory is available")]
    NoHomeDirectory {
        /// Config field being expanded.
        field: &'static str,
    },
    /// A core domain type rejected a configured value.
    #[error(transparent)]
    Core(#[from] SymphonyError),
}

/// Fully validated workflow configuration used by daemon startup.
#[derive(Clone, Debug)]
pub struct WorkflowConfig {
    /// Core workflow definition: raw JSON config plus prompt template body.
    pub definition: WorkflowDefinition,
    /// What agents are told, from the text below the YAML.
    pub prompt: PromptTemplate,
    /// Tracker settings.
    pub tracker: TrackerConfig,
    /// Polling settings.
    pub polling: PollingConfig,
    /// Workspace settings.
    pub workspace: WorkspaceConfig,
    /// Lifecycle hook settings.
    pub hooks: HooksConfig,
    /// Validation commands to run before writing successful handoffs.
    pub validation: Vec<String>,
    /// Agent and orchestrator settings.
    pub agent: AgentConfig,
    /// Security policy for dispatch gates.
    pub security: SecurityConfig,
    /// Proof artefact retention settings.
    pub retention: RetentionConfig,
    /// Signing settings for claim and handoff payloads.
    pub signing: SigningConfig,
    /// Shard assignment settings.
    pub sharding: ShardingConfig,
    /// Worker gossip advertisement settings.
    pub workers: WorkersConfig,
    /// Raw runner block used by [`crate::runner::ConfiguredRunner`].
    pub runner: Value,
    /// Non-fatal configuration warnings surfaced by `config check`.
    pub warnings: Vec<String>,
}

/// Tracker configuration parsed from the `tracker:` block.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrackerConfig {
    /// Tracker kind. M3 accepts `x0x_crdt` (aliases: `crdt`, `x0x`).
    pub kind: String,
    /// x0xd `TaskList` id used by the CRDT tracker.
    pub list_id: String,
    /// The private x0xd group that shares this project.
    pub group: Option<String>,
    /// Whether anyone may read this project. Without it, a private `group` is
    /// required.
    pub public: bool,
    /// Active states configured for dispatch.
    pub active_states: Vec<String>,
    /// Terminal states used for blocker resolution.
    pub terminal_states: Vec<String>,
    /// v2 event-store policy for `symphony2:` lists: `append_only`
    /// (default, requires x0x >= 0.33.0) or `signed` (interim fallback,
    /// weaker guarantees). Ignored for v1 lists.
    pub v2_store_policy: Option<String>,
}

/// Poll-loop configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PollingConfig {
    /// Poll interval in milliseconds.
    pub interval_ms: u64,
}

/// Workspace configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkspaceConfig {
    /// Expanded workspace root path.
    pub root: PathBuf,
    /// Project in the owner's `agents.yaml` that every job starts from a copy of.
    pub project: Option<String>,
}

/// Lifecycle hook configuration parsed from the workflow file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HooksConfig {
    /// Hook timeout in milliseconds.
    pub timeout_ms: u32,
    /// Script configured for `after_create`; absent or empty means no-op.
    pub after_create: Option<String>,
    /// Script configured for `before_run`; absent or empty means no-op.
    pub before_run: Option<String>,
    /// Script configured for `after_run`; absent or empty means no-op.
    pub after_run: Option<String>,
    /// Script configured for `before_remove`; absent or empty means no-op.
    pub before_remove: Option<String>,
}

impl HooksConfig {
    /// Convert bin-level workflow hooks into core dispatch hook settings.
    #[must_use]
    pub fn to_lifecycle_hooks(&self) -> LifecycleHooks {
        LifecycleHooks {
            timeout_ms: self.timeout_ms,
            after_create: self.after_create.clone(),
            before_run: self.before_run.clone(),
            after_run: self.after_run.clone(),
            before_remove: self.before_remove.clone(),
        }
    }
}

/// Agent and orchestrator configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentConfig {
    /// Global maximum number of concurrent agents.
    pub max_concurrent_agents: usize,
    /// Per-state concurrency caps.
    pub max_concurrent_agents_by_state: BTreeMap<String, usize>,
    /// Maximum turns/attempts before retry exhaustion.
    pub max_turns: u32,
    /// Maximum retry backoff in milliseconds.
    pub max_retry_backoff_ms: u64,
}

/// Security configuration parsed from the optional `security:` block.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SecurityConfig {
    /// Minimum trust level for network-sourced issue dispatch.
    pub required_trust: TrustLevel,
    /// Policy for network-sourced dispatch after source classification.
    pub network_dispatch: NetworkDispatchPolicy,
    /// Time approval records remain valid once the approval lifecycle lands.
    pub approval_ttl: Duration,
    /// Optional fire-and-forget webhook for approval requests.
    pub approval_webhook_url: Option<String>,
}

/// Proof artefact retention configuration parsed from the optional `retention:` block.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RetentionConfig {
    /// Delete proof run directories older than this many days.
    pub proofs_days: u32,
    /// Seconds between background proof reaper scans.
    pub reap_interval_secs: u64,
}

/// Signing configuration parsed from the optional `signing:` block.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SigningConfig {
    /// Signing policy for local JSONL claim/handoff records.
    pub policy: SigningPolicy,
    /// x0xd base URL used for `/agent/sign` and `/agent/verify`.
    pub x0xd_url: String,
}

/// Sharding configuration parsed from the optional `sharding:` block.
///
/// `workers` remains parsed for backward compatibility but is deprecated; live
/// `WorkerView` snapshots are the source of truth for new shard assignment.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShardingConfig {
    /// Deprecated static trusted-worker roster.
    pub workers: Vec<AgentId>,
    /// Total shard owner count: one primary plus `replication_factor - 1` backups.
    pub replication_factor: usize,
}

/// Worker gossip advertisement configuration parsed from the optional `workers:` block.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkersConfig {
    /// Whether this daemon publishes its own signed worker card.
    pub publish_enabled: bool,
    /// Worker-card TTL in seconds.
    pub ttl_seconds: u64,
    /// Free-form worker capability tags to advertise.
    pub capabilities: Vec<String>,
    /// Sandbox levels or profiles this worker can run.
    pub sandbox_levels: Vec<String>,
    /// Runner preset names this worker advertises.
    pub runner_presets: Vec<String>,
}

impl WorkflowConfig {
    /// Load and validate a workflow file from disk.
    ///
    /// # Errors
    ///
    /// Returns [`enum@Error`] when the file cannot be read, parsed, or validated.
    pub fn load(path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path).map_err(|source| Error::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_markdown(&content)
    }

    /// Parse and validate a workflow markdown document.
    ///
    /// # Errors
    ///
    /// Returns [`enum@Error`] when frontmatter is missing, malformed, or invalid.
    pub fn from_markdown(content: &str) -> Result<Self> {
        let (yaml, prompt) = split_frontmatter(content)?;
        let yaml_value = serde_yaml::from_str::<serde_yaml::Value>(yaml)
            .map_err(|source| Error::Yaml { source })?;
        let raw = serde_json::to_value(yaml_value).map_err(|source| Error::Json { source })?;
        Self::from_raw(raw, prompt.to_owned())
    }

    /// Build a workflow config from already-normalized JSON and a prompt body.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] when required keys are missing or invalid.
    pub fn from_raw(raw: Value, prompt_template: String) -> Result<Self> {
        let mut problems = Vec::new();
        let mut warnings = Vec::new();
        let Some(root) = raw.as_object() else {
            return Err(Error::Invalid {
                problems: vec!["workflow frontmatter must be a mapping".to_owned()],
            });
        };

        reject_legacy_codex_block(root, &mut problems);

        let tracker = parse_tracker(root, &mut problems);
        let polling = parse_polling(root, &mut problems);
        let workspace = parse_workspace(root, &mut problems);
        let hooks = parse_hooks(root, &mut problems);
        let validation = parse_validation(root, &mut problems);
        let agent = parse_agent(root, &mut problems);
        let security = parse_security(root, &mut problems);
        let retention = parse_retention(root, &mut problems);
        let signing = parse_signing(root, &mut problems);
        if let (Some(security), Some(signing)) = (&security, &signing) {
            validate_dispatch_signing_pairing(
                security,
                signing,
                root.contains_key("security"),
                &mut problems,
                &mut warnings,
            );
        }
        let sharding = parse_sharding(root, &mut problems);
        let workers = parse_workers(root, &mut problems);
        let runner = parse_runner(root, &raw, &mut problems);
        let prompt = PromptTemplate::parse(&prompt_template)
            .map_err(|problem| problems.push(problem))
            .ok();

        if problems.is_empty() {
            if let Err(error) = crate::runner::check_block(&raw) {
                problems.push(format!("runner block does not resolve: {error}"));
            }
        }

        if !problems.is_empty() {
            return Err(Error::Invalid { problems });
        }

        let definition = WorkflowDefinition::new(raw, prompt_template);
        Ok(Self {
            definition,
            prompt: prompt.ok_or_else(internal_validation_gap)?,
            tracker: tracker.ok_or_else(internal_validation_gap)?,
            polling: polling.ok_or_else(internal_validation_gap)?,
            workspace: workspace.ok_or_else(internal_validation_gap)?,
            hooks: hooks.ok_or_else(internal_validation_gap)?,
            validation: validation.ok_or_else(internal_validation_gap)?,
            agent: agent.ok_or_else(internal_validation_gap)?,
            security: security.ok_or_else(internal_validation_gap)?,
            retention: retention.ok_or_else(internal_validation_gap)?,
            signing: signing.ok_or_else(internal_validation_gap)?,
            sharding: sharding.ok_or_else(internal_validation_gap)?,
            workers: workers.ok_or_else(internal_validation_gap)?,
            runner: runner.ok_or_else(internal_validation_gap)?,
            warnings,
        })
    }

    /// Pretty-print the normalized frontmatter as deterministic JSON.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Json`] if serialization fails.
    pub fn pretty_config_json(&self) -> Result<String> {
        let sorted = sort_json_value(&self.definition.config);
        serde_json::to_string_pretty(&sorted).map_err(|source| Error::Json { source })
    }

    /// Convert validated config into orchestrator configuration.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Core`] if a configured state or agent id is invalid.
    pub fn to_orchestrator_config(&self, agent_id: AgentId) -> Result<OrchestratorConfig> {
        let active_states = states_from_strings(&self.tracker.active_states)?;
        let terminal_states = states_from_strings(&self.tracker.terminal_states)?;
        let per_state = self
            .agent
            .max_concurrent_agents_by_state
            .iter()
            .map(|(state, cap)| Ok((IssueState::new(state.clone())?, *cap)))
            .collect::<std::result::Result<BTreeMap<_, _>, SymphonyError>>()?;
        let retry = RetryPolicy::new(
            Duration::from_secs(5),
            Duration::from_millis(self.agent.max_retry_backoff_ms),
            self.agent.max_turns,
        );
        Ok(OrchestratorConfig::builder(agent_id)
            .active_states(active_states)
            .terminal_states(terminal_states)
            .polling_interval(Duration::from_millis(self.polling.interval_ms))
            .global_concurrency(self.agent.max_concurrent_agents)
            .per_state_concurrency(per_state)
            .retry(retry)
            .hooks(self.hooks.to_lifecycle_hooks())
            .validation_commands(self.validation.clone())
            .prompt(self.prompt.clone())
            .required_trust(self.security.required_trust)
            .network_dispatch(self.security.network_dispatch)
            .retention(RetentionPolicy {
                proofs_days: self.retention.proofs_days,
                reap_interval: Duration::from_secs(self.retention.reap_interval_secs),
            })
            .approval_ttl(self.security.approval_ttl)
            .approval_webhook_url(self.security.approval_webhook_url.clone())
            .build())
    }
}

/// Expand a path that may start with `~` using the current user's home directory.
///
/// # Errors
///
/// Returns [`Error::NoHomeDirectory`] when `~` expansion is requested and no
/// home directory environment variable is available.
pub fn expand_tilde_path(input: &str, field: &'static str) -> Result<PathBuf> {
    if input == "~" {
        return home_dir().ok_or(Error::NoHomeDirectory { field });
    }
    if let Some(rest) = input.strip_prefix("~/") {
        let home = home_dir().ok_or(Error::NoHomeDirectory { field })?;
        return Ok(home.join(rest));
    }
    Ok(PathBuf::from(input))
}

fn split_frontmatter(content: &str) -> Result<(&str, &str)> {
    let Some(after_open) = content.strip_prefix("---\n") else {
        return Err(Error::MissingFrontmatter);
    };
    after_open
        .split_once("\n---\n")
        // Without a prompt, the file may end right after the closing `---`.
        .or_else(|| after_open.strip_suffix("\n---").map(|yaml| (yaml, "")))
        .ok_or(Error::MissingFrontmatter)
}

fn reject_legacy_codex_block(root: &Map<String, Value>, problems: &mut Vec<String>) {
    if root.contains_key("codex") {
        problems.push(LEGACY_CODEX_BLOCK_REMOVAL.to_owned());
    }
}

fn parse_tracker(root: &Map<String, Value>, problems: &mut Vec<String>) -> Option<TrackerConfig> {
    let tracker = required_object(root, "tracker", problems)?;
    let raw_kind = required_string(tracker, "tracker.kind", problems)?;
    let Some(kind) = normalize_tracker_kind(&raw_kind) else {
        if raw_kind == "git_issues" || raw_kind == "git_jsonl" {
            problems.push("tracker.kind `git_issues` was removed in M3; use `x0x_crdt`".to_owned());
        } else {
            problems.push("tracker.kind must be `x0x_crdt` (aliases: `crdt`, `x0x`)".to_owned());
        }
        return None;
    };
    let list_id =
        if let Some(list_id) = optional_non_empty_string(tracker, "tracker.list_id", problems) {
            Some(list_id)
        } else {
            let legacy = optional_non_empty_string(tracker, "tracker.path", problems);
            if legacy.is_some() {
                problems.push("tracker.path is deprecated for M3; use tracker.list_id".to_owned());
            }
            legacy
        };
    let group = optional_non_empty_string(tracker, "tracker.group", problems);
    let public = optional_bool(tracker, "tracker.public", problems).unwrap_or(false);
    let is_v2 = list_id
        .as_deref()
        .is_some_and(x0x_symphony_tracker_x0x_crdt::v2::V2ListRef::is_v2_namespace);
    if is_v2 && (group.is_some() || !public) {
        problems.push(
            "`symphony2:` lists are not encrypted yet: remove `tracker.group`, and set \
             `tracker.public: true` if anyone on the network may read this project"
                .to_owned(),
        );
    } else if group.is_none() && !public {
        problems.push(
            "without `tracker.group`, anyone on the network could read this project; name a \
             private x0x group, or set `tracker.public: true` if that is fine"
                .to_owned(),
        );
    }
    let active_states = match optional_string_list(tracker, "tracker.active_states") {
        Some(states) => states,
        None => vec!["todo".to_owned()],
    };
    let terminal_states = match optional_string_list(tracker, "tracker.terminal_states") {
        Some(states) => states,
        None => vec![
            "done".to_owned(),
            "cancelled".to_owned(),
            "duplicate".to_owned(),
        ],
    };
    if list_id.is_none() {
        problems.push("missing required key `tracker.list_id`".to_owned());
    }
    let v2_store_policy = optional_non_empty_string(tracker, "tracker.v2_store_policy", problems);
    if let Some(policy) = &v2_store_policy {
        if !matches!(policy.as_str(), "append_only" | "signed") {
            problems.push(format!(
                "tracker.v2_store_policy must be `append_only` or `signed` (got `{policy}`)"
            ));
        }
    }
    Some(TrackerConfig {
        kind,
        list_id: list_id?,
        group,
        public,
        active_states,
        terminal_states,
        v2_store_policy,
    })
}

fn normalize_tracker_kind(value: &str) -> Option<String> {
    match value {
        "x0x_crdt" | "crdt" | "x0x" => Some("x0x_crdt".to_owned()),
        _ => None,
    }
}

fn parse_polling(root: &Map<String, Value>, problems: &mut Vec<String>) -> Option<PollingConfig> {
    let polling = required_object(root, "polling", problems)?;
    let interval_ms = required_u64(polling, "polling.interval_ms", problems, 1)?;
    Some(PollingConfig { interval_ms })
}

fn parse_workspace(
    root: &Map<String, Value>,
    problems: &mut Vec<String>,
) -> Option<WorkspaceConfig> {
    let workspace = required_object(root, "workspace", problems)?;
    let root_value = required_string(workspace, "workspace.root", problems)?;
    let root = match expand_tilde_path(&root_value, "workspace.root") {
        Ok(path) => path,
        Err(error) => {
            problems.push(error.to_string());
            return None;
        }
    };
    let project = optional_string(workspace, "workspace.project", problems);
    Some(WorkspaceConfig { root, project })
}

fn parse_hooks(root: &Map<String, Value>, problems: &mut Vec<String>) -> Option<HooksConfig> {
    let hooks = required_object(root, "hooks", problems)?;
    let timeout_ms = required_u32(hooks, "hooks.timeout_ms", problems, 1)?;
    Some(HooksConfig {
        timeout_ms,
        after_create: optional_string(hooks, "hooks.after_create", problems),
        before_run: optional_string(hooks, "hooks.before_run", problems),
        after_run: optional_string(hooks, "hooks.after_run", problems),
        before_remove: optional_string(hooks, "hooks.before_remove", problems),
    })
}

fn parse_validation(root: &Map<String, Value>, problems: &mut Vec<String>) -> Option<Vec<String>> {
    optional_root_string_list(root, "validation", problems)
}

fn parse_agent(root: &Map<String, Value>, problems: &mut Vec<String>) -> Option<AgentConfig> {
    let agent = required_object(root, "agent", problems)?;
    let max_concurrent_agents = required_usize(agent, "agent.max_concurrent_agents", problems, 1)?;
    let max_concurrent_agents_by_state =
        required_usize_map(agent, "agent.max_concurrent_agents_by_state", problems, 1)?;
    let max_turns = required_u32(agent, "agent.max_turns", problems, 1)?;
    let max_retry_backoff_ms = required_u64(agent, "agent.max_retry_backoff_ms", problems, 1)?;
    Some(AgentConfig {
        max_concurrent_agents,
        max_concurrent_agents_by_state,
        max_turns,
        max_retry_backoff_ms,
    })
}

fn parse_security(root: &Map<String, Value>, problems: &mut Vec<String>) -> Option<SecurityConfig> {
    let Some(value) = root.get("security") else {
        return Some(SecurityConfig {
            required_trust: TrustLevel::Trusted,
            network_dispatch: NetworkDispatchPolicy::Off,
            approval_ttl: default_approval_ttl(),
            approval_webhook_url: None,
        });
    };
    let Some(security) = value.as_object() else {
        problems.push("security must be a mapping".to_owned());
        return None;
    };
    let required_trust = match optional_string(security, "security.required_trust", problems) {
        Some(raw) => match raw.parse::<TrustLevel>() {
            Ok(level) => level,
            Err(error) => {
                problems.push(format!("security.required_trust {error}"));
                return None;
            }
        },
        None => TrustLevel::Trusted,
    };
    let network_dispatch = parse_network_dispatch_policy(security, problems)?;
    if network_dispatch == NetworkDispatchPolicy::Auto
        && optional_bool(security, "security.network_dispatch_auto_ack", problems) != Some(true)
    {
        problems.push(
            "security.network_dispatch=auto requires network_dispatch_auto_ack=true".to_owned(),
        );
        return None;
    }
    let approval_ttl = parse_optional_duration(
        security,
        "security.approval_ttl",
        default_approval_ttl(),
        problems,
    )?;
    let approval_webhook_url = optional_string(security, "security.approval_webhook_url", problems);
    Some(SecurityConfig {
        required_trust,
        network_dispatch,
        approval_ttl,
        approval_webhook_url,
    })
}

/// Cross-validate `security.network_dispatch` against `signing.policy`.
///
/// Locally created issues only carry verified self-signed provenance when the
/// tracker signs them (`signing.policy: required`). Without it, every local
/// issue is reconstructed with no provenance and refused by the dispatch gate:
///
/// - under `approve` nothing can ever carry provenance or be approved, so the
///   configuration is an unrecoverable trap — hard failure;
/// - under `off` local issues can never dispatch either — loud warning, but
///   only when a `security:` block was written (mirror/read-only deployments
///   that never configure security keep a quiet default).
fn validate_dispatch_signing_pairing(
    security: &SecurityConfig,
    signing: &SigningConfig,
    explicit_security: bool,
    problems: &mut Vec<String>,
    warnings: &mut Vec<String>,
) {
    if signing.policy == SigningPolicy::Required {
        return;
    }
    match security.network_dispatch {
        NetworkDispatchPolicy::Approve => problems.push(
            "security.network_dispatch=approve requires signing.policy=required: without tracker \
             signing no issue can carry verified provenance, so nothing could ever be approved or \
             dispatched"
                .to_owned(),
        ),
        NetworkDispatchPolicy::Off if explicit_security => warnings.push(
            "security.network_dispatch=off with signing.policy!=required: locally created issues \
             carry no verified self-signed provenance and will be refused by the dispatch gate; \
             set signing.policy=required to dispatch local issues"
                .to_owned(),
        ),
        NetworkDispatchPolicy::Off | NetworkDispatchPolicy::Auto => {}
    }
}

fn parse_network_dispatch_policy(
    security: &Map<String, Value>,
    problems: &mut Vec<String>,
) -> Option<NetworkDispatchPolicy> {
    if security.contains_key("network_dispatch") {
        let raw = optional_string(security, "security.network_dispatch", problems)?;
        return match raw.parse::<NetworkDispatchPolicy>() {
            Ok(policy) => Some(policy),
            Err(error) => {
                problems.push(format!("security.network_dispatch {error}"));
                None
            }
        };
    }
    if security.contains_key("network_dispatch_enabled") {
        let enabled = optional_bool(security, "security.network_dispatch_enabled", problems)?;
        if enabled {
            tracing::warn!(
                "security.network_dispatch_enabled is deprecated; use security.network_dispatch=approve"
            );
            Some(NetworkDispatchPolicy::Approve)
        } else {
            Some(NetworkDispatchPolicy::Off)
        }
    } else {
        Some(NetworkDispatchPolicy::Off)
    }
}

fn parse_optional_duration(
    map: &Map<String, Value>,
    path: &'static str,
    default: Duration,
    problems: &mut Vec<String>,
) -> Option<Duration> {
    let key = leaf_key(path);
    if !map.contains_key(key) {
        return Some(default);
    }
    let raw = optional_string(map, path, problems)?;
    match parse_duration_literal(&raw) {
        Ok(duration) => Some(duration),
        Err(message) => {
            problems.push(format!("{path} {message}"));
            None
        }
    }
}

fn parse_duration_literal(raw: &str) -> std::result::Result<Duration, String> {
    let value = raw.trim();
    if value.is_empty() {
        return Err("must not be empty".to_owned());
    }
    for (suffix, multiplier_ms) in [
        ("ms", 1_u64),
        ("s", 1_000),
        ("m", 60_000),
        ("h", 3_600_000),
        ("d", 86_400_000),
    ] {
        if let Some(number) = value.strip_suffix(suffix) {
            if number.is_empty() || !number.chars().all(|ch| ch.is_ascii_digit()) {
                return Err("must be a duration string like `24h`".to_owned());
            }
            let count = number
                .parse::<u64>()
                .map_err(|_error| "must fit in u64".to_owned())?;
            if count == 0 {
                return Err("must be greater than zero".to_owned());
            }
            let millis = count
                .checked_mul(multiplier_ms)
                .ok_or_else(|| "is too large".to_owned())?;
            return Ok(Duration::from_millis(millis));
        }
    }
    Err("must be a duration string like `24h`".to_owned())
}

const fn default_approval_ttl() -> Duration {
    Duration::from_hours(24)
}

fn parse_retention(
    root: &Map<String, Value>,
    problems: &mut Vec<String>,
) -> Option<RetentionConfig> {
    let Some(value) = root.get("retention") else {
        return Some(RetentionConfig {
            proofs_days: DEFAULT_PROOFS_DAYS,
            reap_interval_secs: DEFAULT_REAP_INTERVAL_SECS,
        });
    };
    let Some(retention) = value.as_object() else {
        problems.push("retention must be a mapping".to_owned());
        return None;
    };
    let proofs_days = optional_u32(retention, "retention.proofs_days", problems, 1)
        .unwrap_or(DEFAULT_PROOFS_DAYS);
    let reap_interval_secs = optional_u64(retention, "retention.reap_interval_secs", problems, 60)
        .unwrap_or(DEFAULT_REAP_INTERVAL_SECS);
    Some(RetentionConfig {
        proofs_days,
        reap_interval_secs,
    })
}

fn parse_signing(root: &Map<String, Value>, problems: &mut Vec<String>) -> Option<SigningConfig> {
    let Some(value) = root.get("signing") else {
        return Some(SigningConfig {
            policy: SigningPolicy::Disabled,
            x0xd_url: "http://127.0.0.1:12700".to_owned(),
        });
    };
    let Some(signing) = value.as_object() else {
        problems.push("signing must be a mapping".to_owned());
        return None;
    };
    let policy = match optional_string(signing, "signing.policy", problems) {
        Some(raw) => {
            if let Some(policy) = SigningPolicy::from_config_value(&raw) {
                policy
            } else {
                problems.push("signing.policy must be `disabled` or `required`".to_owned());
                return None;
            }
        }
        None => SigningPolicy::Disabled,
    };
    let x0xd_url = match optional_string(signing, "signing.x0xd_url", problems) {
        Some(url) if !url.trim().is_empty() => url,
        Some(_) => {
            problems.push("signing.x0xd_url must not be empty".to_owned());
            return None;
        }
        None => "http://127.0.0.1:12700".to_owned(),
    };
    Some(SigningConfig { policy, x0xd_url })
}

fn parse_sharding(root: &Map<String, Value>, problems: &mut Vec<String>) -> Option<ShardingConfig> {
    let Some(value) = root.get("sharding") else {
        return Some(ShardingConfig {
            workers: Vec::new(),
            replication_factor: shard::DEFAULT_REPLICATION_FACTOR,
        });
    };
    let Some(sharding) = value.as_object() else {
        problems.push("sharding must be a mapping".to_owned());
        return None;
    };
    let workers = optional_agent_list(sharding, "sharding.workers", problems)?;
    if !workers.is_empty() {
        tracing::warn!(
            "sharding.workers is deprecated and no longer used for shard assignment; live WorkerView is the source of truth"
        );
    }
    let replication_factor = optional_usize(sharding, "sharding.replication_factor", problems, 1)
        .unwrap_or(shard::DEFAULT_REPLICATION_FACTOR);
    Some(ShardingConfig {
        workers,
        replication_factor,
    })
}

fn parse_workers(root: &Map<String, Value>, problems: &mut Vec<String>) -> Option<WorkersConfig> {
    let Some(value) = root.get("workers") else {
        return Some(WorkersConfig {
            publish_enabled: true,
            ttl_seconds: 60,
            capabilities: Vec::new(),
            sandbox_levels: Vec::new(),
            runner_presets: Vec::new(),
        });
    };
    let Some(workers) = value.as_object() else {
        problems.push("workers must be a mapping".to_owned());
        return None;
    };
    let publish_enabled =
        optional_bool(workers, "workers.publish_enabled", problems).unwrap_or(true);
    let ttl_seconds = optional_u64(workers, "workers.ttl_seconds", problems, 1).unwrap_or(60);
    let capabilities = optional_string_list_checked(workers, "workers.capabilities", problems)?;
    let sandbox_levels = optional_string_list_checked(workers, "workers.sandbox_levels", problems)?;
    let runner_presets = optional_string_list_checked(workers, "workers.runner_presets", problems)?;
    Some(WorkersConfig {
        publish_enabled,
        ttl_seconds,
        capabilities,
        sandbox_levels,
        runner_presets,
    })
}

fn parse_runner(
    root: &Map<String, Value>,
    raw: &Value,
    problems: &mut Vec<String>,
) -> Option<Value> {
    let runner = required_object(root, "runner", problems)?;
    let kind = required_string(runner, "runner.kind", problems);
    if let Some(value) = &kind {
        if value != "shell" && value != "agent" {
            problems.push("runner.kind must be `shell` or `agent`".to_owned());
        }
    }
    let _ = kind?;
    raw.get("runner").cloned()
}

fn required_object<'a>(
    root: &'a Map<String, Value>,
    key: &'static str,
    problems: &mut Vec<String>,
) -> Option<&'a Map<String, Value>> {
    match root.get(key) {
        Some(Value::Object(map)) => Some(map),
        Some(_) => {
            problems.push(format!("{key} must be a mapping"));
            None
        }
        None => {
            problems.push(format!("missing required key `{key}`"));
            None
        }
    }
}

fn required_string(
    map: &Map<String, Value>,
    path: &'static str,
    problems: &mut Vec<String>,
) -> Option<String> {
    let key = leaf_key(path);
    match map.get(key) {
        Some(Value::String(value)) if !value.trim().is_empty() => Some(value.clone()),
        Some(Value::String(_)) => {
            problems.push(format!("{path} must not be empty"));
            None
        }
        Some(_) => {
            problems.push(format!("{path} must be a string"));
            None
        }
        None => {
            problems.push(format!("missing required key `{path}`"));
            None
        }
    }
}

fn optional_string(
    map: &Map<String, Value>,
    path: &'static str,
    problems: &mut Vec<String>,
) -> Option<String> {
    let key = leaf_key(path);
    match map.get(key) {
        Some(Value::String(value)) => Some(value.clone()),
        Some(_) => {
            problems.push(format!("{path} must be a string"));
            None
        }
        None => None,
    }
}

fn optional_non_empty_string(
    map: &Map<String, Value>,
    path: &'static str,
    problems: &mut Vec<String>,
) -> Option<String> {
    optional_string(map, path, problems).and_then(|value| {
        if value.trim().is_empty() {
            problems.push(format!("{path} must not be empty"));
            None
        } else {
            Some(value)
        }
    })
}

fn optional_bool(
    map: &Map<String, Value>,
    path: &'static str,
    problems: &mut Vec<String>,
) -> Option<bool> {
    let key = leaf_key(path);
    match map.get(key) {
        Some(Value::Bool(value)) => Some(*value),
        Some(_) => {
            problems.push(format!("{path} must be a boolean"));
            None
        }
        None => None,
    }
}

fn required_u64(
    map: &Map<String, Value>,
    path: &'static str,
    problems: &mut Vec<String>,
    min: u64,
) -> Option<u64> {
    let key = leaf_key(path);
    match map.get(key).and_then(Value::as_u64) {
        Some(value) if value >= min => Some(value),
        Some(_) => {
            problems.push(format!("{path} must be >= {min}"));
            None
        }
        None if map.contains_key(key) => {
            problems.push(format!("{path} must be an unsigned integer"));
            None
        }
        None => {
            problems.push(format!("missing required key `{path}`"));
            None
        }
    }
}

fn required_u32(
    map: &Map<String, Value>,
    path: &'static str,
    problems: &mut Vec<String>,
    min: u32,
) -> Option<u32> {
    let value = required_u64(map, path, problems, u64::from(min))?;
    if let Ok(converted) = u32::try_from(value) {
        Some(converted)
    } else {
        problems.push(format!("{path} must fit in u32"));
        None
    }
}

fn required_usize(
    map: &Map<String, Value>,
    path: &'static str,
    problems: &mut Vec<String>,
    min: u64,
) -> Option<usize> {
    let value = required_u64(map, path, problems, min)?;
    if let Ok(converted) = usize::try_from(value) {
        Some(converted)
    } else {
        problems.push(format!("{path} must fit in usize"));
        None
    }
}

fn required_usize_map(
    map: &Map<String, Value>,
    path: &'static str,
    problems: &mut Vec<String>,
    min: u64,
) -> Option<BTreeMap<String, usize>> {
    let key = leaf_key(path);
    let Some(value) = map.get(key) else {
        problems.push(format!("missing required key `{path}`"));
        return None;
    };
    let Some(object) = value.as_object() else {
        problems.push(format!("{path} must be a mapping"));
        return None;
    };
    let mut result = BTreeMap::new();
    for (entry_key, entry_value) in object {
        if entry_key.trim().is_empty() {
            problems.push(format!("{path} keys must not be empty"));
            continue;
        }
        if let Some(raw) = entry_value.as_u64() {
            if raw < min {
                problems.push(format!("{path}.{entry_key} must be >= {min}"));
            } else if let Ok(value) = usize::try_from(raw) {
                result.insert(entry_key.clone(), value);
            } else {
                problems.push(format!("{path}.{entry_key} must fit in usize"));
            }
        } else {
            problems.push(format!("{path}.{entry_key} must be an unsigned integer"));
        }
    }
    Some(result)
}

fn optional_string_list(map: &Map<String, Value>, path: &'static str) -> Option<Vec<String>> {
    let key = leaf_key(path);
    let Some(Value::Array(values)) = map.get(key) else {
        return None;
    };
    let strings = values
        .iter()
        .filter_map(Value::as_str)
        .map(ToOwned::to_owned)
        .collect::<Vec<_>>();
    if strings.is_empty() {
        None
    } else {
        Some(strings)
    }
}

fn optional_string_list_checked(
    map: &Map<String, Value>,
    path: &'static str,
    problems: &mut Vec<String>,
) -> Option<Vec<String>> {
    let key = leaf_key(path);
    let Some(value) = map.get(key) else {
        return Some(Vec::new());
    };
    let Some(values) = value.as_array() else {
        problems.push(format!("{path} must be a list of strings"));
        return None;
    };
    let mut strings = Vec::with_capacity(values.len());
    for (index, value) in values.iter().enumerate() {
        let Some(raw) = value.as_str() else {
            problems.push(format!("{path}[{index}] must be a string"));
            continue;
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            problems.push(format!("{path}[{index}] must not be empty"));
        } else {
            strings.push(trimmed.to_owned());
        }
    }
    Some(strings)
}

fn optional_root_string_list(
    root: &Map<String, Value>,
    path: &'static str,
    problems: &mut Vec<String>,
) -> Option<Vec<String>> {
    let Some(value) = root.get(path) else {
        return Some(Vec::new());
    };
    let Some(values) = value.as_array() else {
        problems.push(format!("{path} must be a list of strings"));
        return None;
    };
    let mut strings = Vec::with_capacity(values.len());
    for (index, value) in values.iter().enumerate() {
        let Some(raw) = value.as_str() else {
            problems.push(format!("{path}[{index}] must be a string"));
            continue;
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            problems.push(format!("{path}[{index}] must not be empty"));
        } else {
            strings.push(trimmed.to_owned());
        }
    }
    Some(strings)
}

fn optional_agent_list(
    map: &Map<String, Value>,
    path: &'static str,
    problems: &mut Vec<String>,
) -> Option<Vec<AgentId>> {
    let key = leaf_key(path);
    let Some(value) = map.get(key) else {
        return Some(Vec::new());
    };
    let Some(values) = value.as_array() else {
        problems.push(format!("{path} must be a list of agent id strings"));
        return None;
    };
    let mut agents = Vec::with_capacity(values.len());
    for (index, value) in values.iter().enumerate() {
        let Some(raw) = value.as_str() else {
            problems.push(format!("{path}[{index}] must be a string"));
            continue;
        };
        match AgentId::new(raw.to_owned()) {
            Ok(agent) => agents.push(agent),
            Err(error) => problems.push(format!("{path}[{index}] {error}")),
        }
    }
    Some(agents)
}

fn optional_u64(
    map: &Map<String, Value>,
    path: &'static str,
    problems: &mut Vec<String>,
    min: u64,
) -> Option<u64> {
    let key = leaf_key(path);
    match map.get(key).and_then(Value::as_u64) {
        Some(value) if value >= min => Some(value),
        Some(_) => {
            problems.push(format!("{path} must be >= {min}"));
            None
        }
        None if map.contains_key(key) => {
            problems.push(format!("{path} must be an unsigned integer"));
            None
        }
        None => None,
    }
}

fn optional_u32(
    map: &Map<String, Value>,
    path: &'static str,
    problems: &mut Vec<String>,
    min: u64,
) -> Option<u32> {
    let value = optional_u64(map, path, problems, min)?;
    if let Ok(converted) = u32::try_from(value) {
        Some(converted)
    } else {
        problems.push(format!("{path} must fit in u32"));
        None
    }
}

fn optional_usize(
    map: &Map<String, Value>,
    path: &'static str,
    problems: &mut Vec<String>,
    min: u64,
) -> Option<usize> {
    let key = leaf_key(path);
    match map.get(key).and_then(Value::as_u64) {
        Some(value) if value >= min => {
            if let Ok(converted) = usize::try_from(value) {
                Some(converted)
            } else {
                problems.push(format!("{path} must fit in usize"));
                None
            }
        }
        Some(_) => {
            problems.push(format!("{path} must be >= {min}"));
            None
        }
        None if map.contains_key(key) => {
            problems.push(format!("{path} must be an unsigned integer"));
            None
        }
        None => None,
    }
}

fn leaf_key(path: &str) -> &str {
    path.rsplit_once('.').map_or(path, |(_, leaf)| leaf)
}

fn internal_validation_gap() -> Error {
    Error::Invalid {
        problems: vec!["internal validation gap while building workflow config".to_owned()],
    }
}

fn states_from_strings(values: &[String]) -> std::result::Result<Vec<IssueState>, SymphonyError> {
    values
        .iter()
        .map(|value| IssueState::new(value.clone()))
        .collect()
}

fn sort_json_value(value: &Value) -> Value {
    match value {
        Value::Array(values) => Value::Array(values.iter().map(sort_json_value).collect()),
        Value::Object(map) => {
            let mut sorted = Map::new();
            let mut keys = map.keys().collect::<Vec<_>>();
            keys.sort();
            for key in keys {
                if let Some(child) = map.get(key) {
                    sorted.insert(key.clone(), sort_json_value(child));
                }
            }
            Value::Object(sorted)
        }
        other => other.clone(),
    }
}

fn home_dir() -> Option<PathBuf> {
    env::var_os("HOME")
        .map(PathBuf::from)
        .or_else(|| env::var_os("USERPROFILE").map(PathBuf::from))
}
