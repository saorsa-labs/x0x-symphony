//! Agent definitions.
//!
//! There are two sources with different trust. The owner's `agents.yaml` says
//! what an agent is: its program, folders, hosts and sign-in. A workflow file
//! may come with a repository somebody else wrote, so it can only pick an agent
//! by name and tighten its limits.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Component, Path, PathBuf},
    time::Duration,
};

use serde::Deserialize;
use serde_json::Value;

use crate::{api::Api, credential::SignIn, output::OutputSpec, Error, Result};

const BUILT_IN: &str = include_str!("agents.yaml");

/// Name of the owner's file inside the runner's data folder.
pub const AGENTS_FILE: &str = "agents.yaml";
const LARGEST_FILE: u64 = 1024 * 1024;
/// Stands for a model's name in `allow`.
pub(crate) const MODEL_IN_PATH: &str = "{model}";

/// Every agent and discovery hint the owner has configured.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentsConfig {
    /// Agents by name.
    pub agents: BTreeMap<String, AgentSpec>,
    /// Folders with ordinary tools, readable by every agent when they exist.
    #[serde(default)]
    pub tool_folders: Vec<PathBuf>,
    /// Projects that jobs may start from, by name. A workflow can only name one.
    #[serde(default)]
    pub projects: BTreeMap<String, ProjectSpec>,
    /// Whether a workflow's hooks may run. They run outside the sandbox, with
    /// everything the owner's account can do.
    #[serde(default)]
    pub allow_workflow_hooks: bool,
    /// Where to look for local model servers.
    #[serde(default)]
    pub model_servers: Vec<String>,
}

/// A folder on this machine that jobs start from a copy of.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectSpec {
    /// The top folder of a git repository.
    pub folder: PathBuf,
    /// How many of the last commits the copy gets. 0 leaves the history out,
    /// for a repository with old secrets in it.
    #[serde(default = "default_history")]
    pub history: u32,
    /// Borrowed models that jobs on this project may use, by the names that
    /// `x0x-symphony borrow` gave them. Their lenders can read the project.
    #[serde(default)]
    pub loans: BTreeSet<String>,
    /// Passwords and keys in the project that are not real, such as those in
    /// tests. A borrowed model may see them. Any other stops the job.
    #[serde(default)]
    pub made_up_keys: BTreeSet<String>,
}

const fn default_history() -> u32 {
    50
}

/// How to talk to an agent.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    /// Agent Client Protocol over standard input and output, one long session.
    Acp,
    /// One command per turn: prompt on standard input, lines out.
    Lines,
}

/// Whether an agent may open ports of its own while it works.
///
/// macOS cannot refuse the callers, nor hold the agent to this machine. So
/// others on the same network can connect, and an agent that is misled could
/// hand them the project.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Listen {
    /// It may not.
    #[default]
    Never,
    /// It does not work without, so it does not start until the owner allows it.
    Ask,
    /// It may.
    Allow,
}

/// The model an agent uses: either `loan`, or `url`, `id` and the rest.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelSpec {
    /// A borrowed model, by the name that `x0x-symphony borrow` gave it.
    #[serde(default)]
    pub loan: Option<String>,
    /// Base URL. Plain `http` is accepted only for this machine.
    #[serde(default)]
    pub url: String,
    /// The API it speaks. Decides where the key goes.
    #[serde(default)]
    pub api: Api,
    /// Model name to ask for.
    #[serde(default)]
    pub id: String,
    /// Other models that the agent may ask the same server for. Requests for
    /// any model but these and `id` are refused.
    #[serde(default)]
    pub also: BTreeSet<String>,
    /// Whether the agent may have the provider search the web, open links or
    /// run code for it. It can send the project anywhere that way.
    #[serde(default)]
    pub hosted_tools: bool,
    /// The project's `made_up_keys`, which a borrowed model may see.
    #[serde(skip)]
    pub(crate) made_up_keys: BTreeSet<String>,
    /// Sign-in added by the gateway, outside the sandbox.
    #[serde(default)]
    pub sign_in: SignIn,
}

/// What one job may use, over all its attempts.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct JobLimits {
    /// Time that the agent may run.
    pub minutes: u32,
    /// Requests to the model, failed ones too.
    pub model_calls: u32,
    /// Tokens, as the model server states them. The last answer may go over it.
    pub tokens: Option<u64>,
}

impl Default for JobLimits {
    fn default() -> Self {
        Self {
            minutes: 60,
            model_calls: 150,
            tokens: None,
        }
    }
}

impl JobLimits {
    fn narrow(&mut self, wish: &WorkflowJob) -> Result<()> {
        if let Some(wish) = wish.minutes {
            self.minutes = within("minutes", wish, self.minutes)?;
        }
        if let Some(wish) = wish.model_calls {
            self.model_calls = within("model_calls", wish, self.model_calls)?;
        }
        if let Some(wish) = wish.tokens {
            self.tokens = Some(within("tokens", wish, self.tokens.unwrap_or(u64::MAX))?);
        }
        Ok(())
    }
}

/// A limit that a workflow wishes for, if the owner's allows it.
fn within<T>(key: &str, wish: T, limit: T) -> Result<T>
where
    T: Copy + PartialOrd + From<u8> + std::fmt::Display,
{
    if wish >= T::from(1) && wish <= limit {
        return Ok(wish);
    }
    Err(Error::config(
        format!("runner.job.{key}"),
        format!("must be between 1 and the owner's limit, {limit}"),
    ))
}

/// One agent.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentSpec {
    /// Name to show people.
    #[serde(default)]
    pub title: Option<String>,
    /// Program names, or absolute paths, in order of preference.
    pub programs: Vec<String>,
    /// Folders to look in besides `PATH`.
    #[serde(default)]
    pub search: Vec<PathBuf>,
    /// Arguments.
    #[serde(default)]
    pub args: Vec<String>,
    /// More arguments for the turns after one that went well, for
    /// [`Protocol::Lines`]. This is how an agent goes on where it was.
    #[serde(default)]
    pub later_args: Vec<String>,
    /// How to talk to it.
    pub protocol: Protocol,
    /// How to read its output, for [`Protocol::Lines`].
    #[serde(default)]
    pub output: OutputSpec,
    /// Files to write in its private home before it starts.
    #[serde(default)]
    pub home_files: BTreeMap<PathBuf, String>,
    /// Extra environment variables. Never put a secret here.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Extra folders it may read.
    #[serde(default)]
    pub read_only: Vec<PathBuf>,
    /// Hosts it may reach directly, `name` or `name:port`.
    #[serde(default)]
    pub hosts: BTreeSet<String>,
    /// Whether it may open ports of its own.
    #[serde(default)]
    pub listen: Listen,
    /// Whether to ask it for `model.id` when a session opens, for
    /// [`Protocol::Acp`]. Some agents take their model from no setting.
    #[serde(default)]
    pub choose_model: bool,
    /// The model it uses.
    #[serde(default)]
    pub model: Option<ModelSpec>,
    /// What the gateway forwards, as `METHOD /path`. A query has to match too,
    /// and `{model}` stands for one of the owner's models.
    #[serde(default)]
    pub allow: BTreeSet<String>,
    /// Extra request headers the gateway forwards. A final `*` matches the rest.
    #[serde(default)]
    pub forward_headers: BTreeSet<String>,
    /// Kinds of permission request that are answered with yes.
    #[serde(default)]
    pub permissions: BTreeSet<String>,
    /// Longest time for one turn.
    #[serde(default = "default_turn_timeout_ms")]
    pub turn_timeout_ms: u64,
    /// What one job may use.
    #[serde(default)]
    pub job: JobLimits,
}

const fn default_turn_timeout_ms() -> u64 {
    3_600_000
}

impl AgentsConfig {
    /// The agents that come with the runner.
    ///
    /// # Errors
    ///
    /// Returns an error when the embedded file is malformed.
    pub fn built_in() -> Result<Self> {
        Self::from_owner_yaml("")
    }

    /// The built-in agents with the owner's file from `data_dir` on top. A
    /// missing file is fine.
    ///
    /// # Errors
    ///
    /// Returns an error when the file is unreadable, can be changed by other
    /// users, or does not parse.
    pub fn load(data_dir: &Path) -> Result<Self> {
        let path = data_dir.join(AGENTS_FILE);
        match read_owned_file(&path) {
            Ok(text) => Self::from_owner_yaml(&text),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Self::built_in(),
            Err(source) if source.kind() == std::io::ErrorKind::InvalidData => Err(Error::config(
                path.display().to_string(),
                source.to_string(),
            )),
            Err(source) => Err(Error::io(path, source)),
        }
    }

    /// Merge owner YAML over the built-in agents: mappings merge, anything else
    /// replaces, `null` removes. A sign-in is only ever replaced whole, and a
    /// new model address does not inherit the old one's sign-in.
    ///
    /// # Errors
    ///
    /// Returns an error when the YAML does not parse or an agent is not valid.
    pub fn from_owner_yaml(text: &str) -> Result<Self> {
        let parse = |text: &str| -> Result<Value> {
            serde_yaml::from_str(text)
                .map_err(|error| Error::config(AGENTS_FILE, error.to_string()))
        };
        let mut merged = parse(BUILT_IN)?;
        let owner = parse(text)?;
        if !owner.is_null() {
            drop_replaced(&mut merged, &owner);
            merge(&mut merged, owner);
        }
        let mut config: Self = serde_json::from_value(merged)
            .map_err(|error| Error::config(AGENTS_FILE, error.to_string()))?;
        for (name, agent) in &mut config.agents {
            agent.prepare(name)?;
        }
        for (name, project) in &mut config.projects {
            project.folder = expand(&project.folder);
            if !project.folder.is_absolute() {
                return Err(Error::config(
                    format!("projects.{name}.folder"),
                    "must be a full path",
                ));
            }
        }
        expand_all(&mut config.tool_folders);
        Ok(config)
    }

    /// The project that a workflow names.
    ///
    /// # Errors
    ///
    /// Returns an error when the owner has not added it.
    pub fn project(&self, name: &str) -> Result<&ProjectSpec> {
        self.projects.get(name).ok_or_else(|| {
            let known: Vec<&str> = self.projects.keys().map(String::as_str).collect();
            Error::config(
                "workspace.project",
                format!(
                    "no project is called {name:?} in {AGENTS_FILE}; known: {}",
                    known.join(", ")
                ),
            )
        })
    }

    /// The project that an agent with the borrowed model `loan` works on, if it
    /// may.
    ///
    /// # Errors
    ///
    /// Returns an error when the owner has not allowed it, or there is no
    /// project.
    pub fn check_loan(&self, loan: &str, project: Option<&str>) -> Result<&ProjectSpec> {
        let Some(project) = project else {
            return Err(Error::config(
                "workspace.project",
                format!(
                    "this agent uses the borrowed model {loan}, whose lender can read the job. \
                     So name a project here, and list {loan} in its loans in {AGENTS_FILE}"
                ),
            ));
        };
        let spec = self.project(project)?;
        if spec.loans.contains(loan) {
            return Ok(spec);
        }
        Err(Error::config(
            format!("projects.{project}.loans"),
            format!(
                "does not list {loan}, which this agent borrows. Its lender can read everything \
                 that a job reads. If that is fine for this project, add {loan} in {AGENTS_FILE}"
            ),
        ))
    }

    /// Check the shape of a workflow's `runner:` block, without knowing which
    /// agents exist.
    ///
    /// # Errors
    ///
    /// Returns an error when it sets anything that only the owner may set.
    pub fn check_workflow_block(runner: &Value) -> Result<()> {
        WorkflowAgent::read(runner).map(drop)
    }

    /// The agent named by a workflow's `runner:` block, with its tighter
    /// limits applied.
    ///
    /// # Errors
    ///
    /// Returns an error when the agent is unknown or the workflow tries to set
    /// anything that only the owner may set.
    pub fn for_workflow(&self, runner: &Value) -> Result<(String, AgentSpec)> {
        let wish = WorkflowAgent::read(runner)?;
        let mut agent = self.agents.get(&wish.agent).cloned().ok_or_else(|| {
            let known: Vec<&str> = self.agents.keys().map(String::as_str).collect();
            Error::config(
                "runner.agent",
                format!(
                    "no agent is called {:?}; known: {}",
                    wish.agent,
                    known.join(", ")
                ),
            )
        })?;
        if let Some(limit) = wish.turn_timeout_ms {
            if limit == 0 || limit > agent.turn_timeout_ms {
                return Err(Error::config(
                    "runner.turn_timeout_ms",
                    format!(
                        "must be between 1 and the owner's limit, {}",
                        agent.turn_timeout_ms
                    ),
                ));
            }
            agent.turn_timeout_ms = limit;
        }
        if let Some(kinds) = wish.permissions {
            if let Some(extra) = kinds.difference(&agent.permissions).next() {
                return Err(Error::config(
                    "runner.permissions",
                    format!("{extra:?} is not allowed by the owner"),
                ));
            }
            agent.permissions = kinds;
        }
        agent.job.narrow(&wish.job)?;
        Ok((wish.agent, agent))
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkflowAgent {
    #[serde(rename = "kind")]
    _kind: String,
    agent: String,
    #[serde(default)]
    turn_timeout_ms: Option<u64>,
    #[serde(default)]
    permissions: Option<BTreeSet<String>>,
    #[serde(default)]
    job: WorkflowJob,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct WorkflowJob {
    minutes: Option<u32>,
    model_calls: Option<u32>,
    tokens: Option<u64>,
}

impl WorkflowAgent {
    fn read(runner: &Value) -> Result<Self> {
        serde_json::from_value(runner.clone()).map_err(|error| {
            Error::config(
                "runner",
                format!("{error}. A workflow can only name an agent and tighten its limits; define agents in {AGENTS_FILE}"),
            )
        })
    }
}

impl AgentSpec {
    /// Longest time for one turn.
    #[must_use]
    pub const fn turn_timeout(&self) -> Duration {
        Duration::from_millis(self.turn_timeout_ms)
    }

    /// Whether the owner still has to choose a model for it.
    #[must_use]
    pub fn needs_model(&self) -> bool {
        self.model.is_none() && !self.allow.is_empty()
    }

    /// What the owner still has to do before this agent can start, apart from
    /// installing it and choosing a model.
    ///
    /// # Errors
    ///
    /// Says what that is.
    pub fn check_allowed(&self, name: &str) -> Result<()> {
        let key = self
            .model
            .as_ref()
            .and_then(|model| model.sign_in.check_key().err());
        if self.listen == Listen::Ask {
            let also = key.map(|key| format!(". Also, {key}")).unwrap_or_default();
            return Err(Error::config(
                format!("agents.{name}.listen"),
                format!(
                    "this program only works if it may open a port. While a job runs, others on \
                     your network could then connect to it, and a misled agent could give them the \
                     project. If you accept that, set agents.{name}.listen to allow in {AGENTS_FILE}{also}"
                ),
            ));
        }
        key.map_or(Ok(()), Err)
    }

    /// The name of the borrowed model it uses, if it does.
    #[must_use]
    pub fn loan(&self) -> Option<&str> {
        self.model.as_ref()?.loan.as_deref()
    }

    /// A lender steers the agent, as every model does. So nothing but the model
    /// may be within its reach.
    fn check_can_borrow(&self) -> std::result::Result<(), (&'static str, &'static str)> {
        let Some(model) = &self.model else {
            return Ok(());
        };
        let alone = model.url.is_empty()
            && model.id.is_empty()
            && model.also.is_empty()
            && !model.hosted_tools
            && model.api == Api::Openai
            && matches!(model.sign_in, SignIn::None);
        if !alone {
            return Err(("model", "takes either `loan`, or `url`, `id` and the rest"));
        }
        let chat = "POST /chat/completions";
        if !self.allow.contains(chat) || self.allow.iter().any(|entry| entry != chat) {
            return Err((
                "model.loan",
                "this agent cannot use a borrowed model: those speak only the OpenAI chat API",
            ));
        }
        if !self.hosts.is_empty() || self.listen != Listen::Never {
            return Err((
                "model.loan",
                "the lender of a model could send the project elsewhere, so an agent with \
                 `hosts` or `listen` cannot use one",
            ));
        }
        Ok(())
    }

    fn prepare(&mut self, name: &str) -> Result<()> {
        let bad =
            |key: &str, message: &str| Err(Error::config(format!("agents.{name}.{key}"), message));
        if self.programs.is_empty()
            || self
                .programs
                .iter()
                .any(|program| program.trim().is_empty())
        {
            return bad("programs", "needs at least one program name");
        }
        if !self.later_args.is_empty() && self.protocol != Protocol::Lines {
            return bad("later_args", "needs `protocol: lines`");
        }
        if self.choose_model && self.protocol != Protocol::Acp {
            return bad("choose_model", "needs `protocol: acp`");
        }
        if self.turn_timeout_ms == 0 {
            return bad("turn_timeout_ms", "must be more than 0");
        }
        if self.job.minutes == 0 || self.job.model_calls == 0 || self.job.tokens == Some(0) {
            return bad("job", "every limit must be more than 0");
        }
        for path in self.home_files.keys() {
            let plain = path
                .components()
                .all(|part| matches!(part, Component::Normal(_)));
            if !plain || path.as_os_str().is_empty() {
                return bad("home_files", "paths must be relative, without '..'");
            }
        }
        for key in self.env.keys() {
            if !is_safe_env_name(key) {
                return bad(
                    "env",
                    "has a name that is empty, malformed, reserved or changes how programs load",
                );
            }
        }
        for entry in &self.allow {
            let ok = entry.split_once(' ').is_some_and(|(method, path)| {
                method.bytes().all(|byte| byte.is_ascii_uppercase())
                    && !method.is_empty()
                    && is_plain_target(path)
            });
            if !ok {
                return bad("allow", "entries look like `POST /chat/completions`");
            }
        }
        if self.loan().is_some() {
            self.check_can_borrow()
                .or_else(|(key, message)| bad(key, message))?;
            // A lender gets nothing but the request itself.
            self.forward_headers.clear();
        } else if let Some(model) = &self.model {
            let plain = |id: &String| !id.is_empty() && !id.contains([' ', '\n', '\t']);
            if !std::iter::once(&model.id).chain(&model.also).all(plain) {
                return bad("model.id", "must be a model's name, without spaces");
            }
            check_model_url(&model.url).or_else(|message| bad("model.url", &message))?;
        }
        expand_all(&mut self.search);
        expand_all(&mut self.read_only);
        if let Some(model) = &mut self.model {
            model.sign_in.expand();
            let whole = |path: &std::path::Path| {
                path.is_absolute()
                    && !path
                        .components()
                        .any(|part| part == std::path::Component::ParentDir)
            };
            if !model.sign_in.file().is_none_or(whole) {
                return bad(
                    "model.sign_in",
                    "path must be absolute or start with `~/`, without '..'",
                );
            }
        }
        Ok(())
    }
}

/// A path in `allow`, with perhaps one `{model}` and a query.
fn is_plain_target(target: &str) -> bool {
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (target, None),
    };
    is_plain_path(&path.replacen(MODEL_IN_PATH, "m", 1)) && query.is_none_or(is_plain_query)
}

fn is_plain_query(query: &str) -> bool {
    !query.is_empty()
        && query
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"=&-_.".contains(&byte))
}

/// A path the gateway can compare byte for byte.
pub(crate) fn is_plain_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.contains("//")
        && !path.split('/').any(|part| part == "." || part == "..")
        && path
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/-_.:".contains(&byte))
}

fn is_safe_env_name(name: &str) -> bool {
    let reserved = [
        "HOME",
        "TMPDIR",
        "PATH",
        "IFS",
        "ENV",
        "BASH_ENV",
        "SHELLOPTS",
        "BASHOPTS",
    ];
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        && !name.starts_with("DYLD_")
        && !name.starts_with("LD_")
        && !reserved.contains(&name)
}

pub(crate) fn check_model_url(url: &str) -> std::result::Result<(), String> {
    let parsed = reqwest::Url::parse(url).map_err(|error| error.to_string())?;
    if parsed.query().is_some()
        || parsed.fragment().is_some()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err("must not contain a query, a fragment or a sign-in".to_owned());
    }
    match parsed.scheme() {
        "https" => Ok(()),
        "http" if is_loopback(&parsed) => Ok(()),
        _ => Err("must use https, or http on this machine".to_owned()),
    }
}

pub(crate) fn is_loopback(url: &reqwest::Url) -> bool {
    url.host_str().is_some_and(|host| {
        host.trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback())
    })
}

/// A sign-in belongs to one address, and nothing of another model belongs to a
/// borrowed one.
fn drop_replaced(base: &mut Value, owner: &Value) {
    let Some(agents) = owner.get("agents").and_then(Value::as_object) else {
        return;
    };
    for (name, agent) in agents {
        let given = |key: &str| agent.get("model").and_then(|model| model.get(key));
        let old = base
            .get_mut("agents")
            .and_then(|agents| agents.get_mut(name)?.get_mut("model")?.as_object_mut());
        let Some(old) = old else { continue };
        if given("loan").is_some_and(|loan| !loan.is_null()) {
            old.clear();
            continue;
        }
        let moved = given("url").is_some_and(|url| old.get("url") != Some(url));
        if moved || given("sign_in").is_some() {
            old.remove("sign_in");
        }
    }
}

fn merge(base: &mut Value, over: Value) {
    match (base, over) {
        (Value::Object(base), Value::Object(over)) => {
            for (key, value) in over {
                if value.is_null() {
                    base.remove(&key);
                } else {
                    merge(base.entry(key).or_insert(Value::Null), value);
                }
            }
        }
        (base, over) => *base = over,
    }
}

pub(crate) fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

pub(crate) fn expand(path: &Path) -> PathBuf {
    match (path.strip_prefix("~"), home_dir()) {
        (Ok(rest), Some(home)) => home.join(rest),
        _ => path.to_path_buf(),
    }
}

fn expand_all(paths: &mut [PathBuf]) {
    for path in paths {
        *path = expand(path);
    }
}

/// Read a file after checking, on the open file, that only its owner can
/// change it.
fn read_owned_file(path: &Path) -> std::io::Result<String> {
    use std::io::Read;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(nix::fcntl::OFlag::O_NONBLOCK.bits());
    }
    let file = options.open(path)?;
    let about = file.metadata()?;
    #[cfg(unix)]
    let only_mine = {
        use std::os::unix::fs::MetadataExt;
        about.uid() == nix::unistd::geteuid().as_raw() && about.mode() & 0o022 == 0
    };
    #[cfg(not(unix))]
    let only_mine = true;
    if !about.is_file() || about.len() > LARGEST_FILE || !only_mine {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "must be an ordinary file that belongs to you and that nobody else can change",
        ));
    }
    let mut text = String::new();
    file.take(LARGEST_FILE).read_to_string(&mut text)?;
    Ok(text)
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use serde_json::json;

    fn message<T: std::fmt::Debug>(result: Result<T>) -> String {
        result.expect_err("should be refused").to_string()
    }

    #[test]
    fn built_in_agents_are_valid() {
        let config = AgentsConfig::built_in().expect("built-in agents");
        assert!(config.agents.contains_key("grok"));
        assert!(
            config.agents["pi"].model.is_none(),
            "no model may be assumed"
        );
    }

    #[test]
    fn a_project_needs_a_full_path() {
        let read = |project: &str| {
            AgentsConfig::from_owner_yaml(&format!("projects: {{app: {{{project}}}}}"))
        };
        let config = read("folder: /code/app").expect("owner file");
        assert_eq!(config.project("app").expect("app").history, 50);
        for wrong in ["folder: code/app", "history: 5", "folder: /a, hooks: true"] {
            assert!(read(wrong).is_err(), "{wrong}");
        }
    }

    #[test]
    fn a_borrowed_model_replaces_all_of_another() {
        let read = |agent: &str, more: &str| {
            AgentsConfig::from_owner_yaml(&format!(
                "agents: {{{agent}: {{model: {{loan: kestrel{more}}}}}}}"
            ))
        };
        for name in ["pi", "grok"] {
            let config = read(name, "").expect("owner file");
            let agent = &config.agents[name];
            assert_eq!(agent.loan(), Some("kestrel"));
            assert!(agent.forward_headers.is_empty());
            let model = agent.model.as_ref().expect("model");
            assert!(model.url.is_empty() && model.sign_in.file().is_none());
        }
        for more in [
            ", id: m",
            ", url: 'http://127.0.0.1:1'",
            ", hosted_tools: true",
        ] {
            assert!(
                message(read("pi", more)).contains("either `loan`"),
                "{more}"
            );
        }
        // Its lender steers the agent, and could send the project elsewhere.
        for other in ["claude", "agy"] {
            assert!(message(read(other, "")).contains("cannot use a borrowed model"));
        }
        for way_out in ["hosts: [example.com]", "listen: allow", "listen: ask"] {
            let yaml = format!("agents: {{pi: {{{way_out}, model: {{loan: kestrel}}}}}}");
            let refused = message(AgentsConfig::from_owner_yaml(&yaml));
            assert!(refused.contains("cannot use one"), "{refused}");
        }
    }

    #[test]
    fn a_project_has_to_allow_a_loan() {
        let yaml = "projects: {app: {folder: /code/app, loans: [kestrel], made_up_keys: [abc]}, own: {folder: /own}}";
        let config = AgentsConfig::from_owner_yaml(yaml).expect("owner file");
        let project = config.check_loan("kestrel", Some("app")).expect("allowed");
        assert!(project.made_up_keys.contains("abc"));
        for (loan, project, wanted) in [
            ("osprey", Some("app"), "projects.app.loans"),
            ("kestrel", Some("own"), "projects.own.loans"),
            ("kestrel", Some("other"), "no project is called"),
            ("kestrel", None, "name a project"),
        ] {
            let refused = message(config.check_loan(loan, project).map(drop));
            assert!(refused.contains(wanted), "{refused}");
        }
    }

    #[test]
    fn an_owner_can_change_add_and_remove_agents() {
        let config = AgentsConfig::from_owner_yaml(
            "agents:\n  pi: {model: {url: 'http://127.0.0.1:9/v1', id: tiny}}\n  grok: null\n  mine: {programs: [mine], protocol: acp}\n",
        )
        .expect("owner file");
        assert_eq!(
            config.agents["pi"]
                .model
                .as_ref()
                .map(|model| model.id.as_str()),
            Some("tiny")
        );
        assert_eq!(config.agents["pi"].programs, ["pi"]);
        assert!(!config.agents.contains_key("grok"));
        assert!(config.agents["mine"].permissions.is_empty());
    }

    #[test]
    fn a_sign_in_never_follows_a_new_address() {
        let sign_in = |model: &str| {
            let yaml = format!("agents: {{grok: {{model: {{{model}}}}}}}");
            let config = AgentsConfig::from_owner_yaml(&yaml).expect("owner file");
            config.agents["grok"].model.clone().expect("model").sign_in
        };
        assert!(sign_in("id: other").file().is_some(), "same address");
        assert!(sign_in("url: 'https://other.example/v1'").file().is_none());
        assert!(sign_in("sign_in: {from: none}").file().is_none());
        let own = sign_in(
            "url: 'https://other.example/v1', sign_in: {from: json_file, path: /k, field: f}",
        );
        assert_eq!(own.file(), Some(Path::new("/k")));
    }

    #[test]
    fn a_workflow_can_only_choose_and_tighten() {
        let config = AgentsConfig::built_in().expect("built-in agents");
        let (name, agent) = config
            .for_workflow(&json!({"kind": "agent", "agent": "grok", "turn_timeout_ms": 5, "permissions": ["read"]}))
            .expect("tighter limits");
        assert_eq!(
            (
                name.as_str(),
                agent.turn_timeout_ms,
                agent.permissions.len()
            ),
            ("grok", 5, 1)
        );
        assert_eq!(agent.job, JobLimits::default());
        let job = json!({"minutes": 5, "tokens": 9});
        let (_, agent) = config
            .for_workflow(&json!({"kind": "agent", "agent": "grok", "job": job}))
            .expect("tighter job");
        let tighter = JobLimits {
            minutes: 5,
            tokens: Some(9),
            ..JobLimits::default()
        };
        assert_eq!(agent.job, tighter);
        for (key, value) in [
            ("job", json!({"minutes": 61})),
            ("job", json!({"minutes": 0})),
            ("job", json!({"model_calls": 151})),
            ("job", json!({"model_calls": 0})),
            ("job", json!({"tokens": 0})),
            ("job", json!({"hours": 1})),
            ("command", json!("/bin/sh")),
            ("args", json!([])),
            ("hosts", json!(["example.com"])),
            ("read_only", json!(["/tmp/x"])),
            ("model", json!({"url": "https://example.com", "id": "x"})),
            ("env", json!({"A": "b"})),
            ("home_files", json!({})),
            ("turn_timeout_ms", json!(99_999_999)),
            ("turn_timeout_ms", json!(0)),
            ("permissions", json!(["read", "anything"])),
        ] {
            let mut runner = json!({"kind": "agent", "agent": "grok"});
            runner[key] = value;
            assert!(
                config.for_workflow(&runner).is_err(),
                "a workflow set {key}"
            );
        }
        assert!(
            message(config.for_workflow(&json!({"kind": "agent", "agent": "nope"})))
                .contains("known: agy, claude, grok, pi")
        );
    }

    #[test]
    fn the_owners_token_limit_holds_for_every_workflow() {
        let config = AgentsConfig::from_owner_yaml("agents: {grok: {job: {tokens: 100}}}")
            .expect("owner's limit");
        let limits = |tokens: u64| {
            let runner = json!({"kind": "agent", "agent": "grok", "job": {"tokens": tokens}});
            config.for_workflow(&runner).map(|(_, agent)| agent.job)
        };
        assert_eq!(limits(100).expect("the same").tokens, Some(100));
        assert_eq!(limits(100).expect("the same").minutes, 60);
        assert!(limits(101).is_err());
    }

    #[test]
    fn unsafe_owner_settings_are_refused() {
        for bad in [
            "job: {minutes: 0}",
            "job: {model_calls: 0}",
            "job: {tokens: 0}",
            "job: {dollars: 1}",
            "home_files: {../x: y}",
            "model: {url: 'https://x.example/v1', id: m, sign_in: {from: json_file, path: k, field: f}}",
            "model: {url: 'https://x.example/v1', id: m, sign_in: {from: json_file, path: /a/../k, field: f}}",
            "home_files: {/etc/x: y}",
            "env: {DYLD_INSERT_LIBRARIES: x}",
            "env: {LD_PRELOAD: x}",
            "env: {HOME: /x}",
            "allow: ['POST /a/../b']",
            "allow: ['POST /a%2fb']",
            "allow: ['/a']",
            "model: {url: 'http://example.com', id: x}",
            "model: {url: 'https://me:pass@example.com', id: x}",
            "programs: []",
            "turn_timeout_ms: 0",
            "unknown_key: 1",
        ] {
            let yaml = format!("agents:\n  grok: {{{bad}}}\n");
            assert!(
                AgentsConfig::from_owner_yaml(&yaml).is_err(),
                "accepted {bad}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_file_others_can_change_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(
            AgentsConfig::load(dir.path()).is_ok(),
            "a missing file is fine"
        );
        let file = dir.path().join(AGENTS_FILE);
        std::fs::write(&file, "agents: {}").expect("write");
        for (mode, ok) in [(0o600, true), (0o644, true), (0o664, false), (0o666, false)] {
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).expect("chmod");
            assert_eq!(AgentsConfig::load(dir.path()).is_ok(), ok, "{mode:o}");
        }
    }

    #[test]
    fn requests_can_name_a_model_and_a_query() {
        let with = |entry: &str| {
            let entry = json!(entry);
            AgentsConfig::from_owner_yaml(&format!("agents: {{grok: {{allow: [{entry}]}}}}"))
        };
        for good in [
            "POST /m?beta=true",
            "POST /v1/{model}:x?alt=sse",
            "GET /{model}",
        ] {
            assert!(with(good).is_ok(), "{good}");
        }
        for bad in [
            "POST /m?",
            "POST /m?a=%2f",
            "POST /m?a?b",
            "POST /{model}/{model}",
            "POST /{other}",
            "POST /m?a={model}",
        ] {
            assert!(with(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_commands_have_later_arguments() {
        let error = AgentsConfig::from_owner_yaml("agents: {grok: {later_args: [-c]}}");
        assert!(error.expect_err("acp").to_string().contains("later_args"));
    }

    #[test]
    fn a_key_for_another_address_is_not_kept() {
        let yaml = "agents: {claude: {model: {url: 'http://127.0.0.1:1', id: x}}}";
        let config = AgentsConfig::from_owner_yaml(yaml).expect("config");
        let model = config.agents["claude"].model.as_ref().expect("model");
        assert!(model.sign_in.file().is_none() && model.api == Api::Anthropic);

        let yaml = "agents: {claude: {model: {url: 'https://api.anthropic.com', id: x}}}";
        let config = AgentsConfig::from_owner_yaml(yaml).expect("config");
        let model = config.agents["claude"].model.as_ref().expect("model");
        assert!(model.sign_in.file().is_some(), "the address is the same");
    }

    #[test]
    fn all_that_is_missing_is_said_at_once() {
        let yaml =
            "agents: {agy: {model: {sign_in: {from: file, path: /no/such/key, renew: make one}}}}";
        let config = AgentsConfig::from_owner_yaml(yaml).expect("config");
        let why = config.agents["agy"]
            .check_allowed("agy")
            .expect_err("not yet")
            .to_string();
        for part in [
            "open a port",
            "agents.agy.listen to allow",
            "/no/such/key: there is no key yet",
            "make one",
        ] {
            assert!(why.contains(part), "{why}");
        }
    }

    #[test]
    fn a_models_name_has_no_spaces() {
        for id in ["''", "'a b'"] {
            assert!(AgentsConfig::from_owner_yaml(&format!(
                "agents: {{agy: {{model: {{id: {id}}}}}}}"
            ))
            .is_err());
        }
    }
}
