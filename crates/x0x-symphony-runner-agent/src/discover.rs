//! Finding agents and local model servers on whatever machine this is.

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    time::Duration,
};

use futures_util::{future::join_all, StreamExt};
use saorsa_sandbox::StrictPolicy;
use serde::Serialize;
use serde_json::Value;

use crate::{
    config::{expand, home_dir, is_loopback, AgentSpec, AgentsConfig},
    Error, Result,
};

const SERVER_LIMIT: Duration = Duration::from_millis(300);
const LARGEST_LIST: usize = 1024 * 1024;
/// Some servers use the path of a file as the name.
const LONGEST_NAME: usize = 1024;
/// Prefixes that hold far more than one program.
const SHARED_PREFIXES: &[&str] = &["/usr", "/usr/local", "/opt/homebrew", "/opt", "/"];

/// A program and what it needs to be readable.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Program {
    /// The file to run, with links resolved.
    pub path: PathBuf,
    /// Files and folders it needs, itself included.
    pub reads: BTreeSet<PathBuf>,
    /// Folders for `PATH`.
    pub path_folders: Vec<PathBuf>,
}

/// Find an agent's program. Nothing is run.
///
/// # Errors
///
/// Returns [`Error::NotInstalled`] when it is not on this machine.
pub fn find_program(name: &str, agent: &AgentSpec) -> Result<Program> {
    let from_path = std::env::var_os("PATH").unwrap_or_default();
    let folders: Vec<PathBuf> = std::env::split_paths(&from_path)
        .chain(agent.search.iter().cloned())
        .collect();
    agent
        .programs
        .iter()
        .find_map(|program| {
            if program.contains('/') {
                return describe(&expand(Path::new(program)), &folders);
            }
            folders
                .iter()
                .filter(|folder| folder.is_absolute())
                .find_map(|folder| describe(&folder.join(program), &folders))
        })
        .ok_or_else(|| Error::NotInstalled {
            agent: name.to_owned(),
            looked_for: format!(
                "{} on PATH and in {:?}",
                agent.programs.join(", "),
                agent.search
            ),
        })
}

fn describe(path: &Path, folders: &[PathBuf]) -> Option<Program> {
    let real = runnable(path)?;
    let mut reads = BTreeSet::from([real.clone()]);
    let mut path_folders = vec![real.parent()?.to_path_buf()];
    if let Some(interpreter) = interpreter_of(&real) {
        reads.insert(package_of(&real));
        let found = if interpreter.is_absolute() {
            interpreter
        } else {
            folders
                .iter()
                .map(|folder| folder.join(&interpreter))
                .find(|candidate| runnable(candidate).is_some())?
        };
        let real_interpreter = runnable(&found)?;
        path_folders.extend(real_interpreter.parent().map(Path::to_path_buf));
        reads.insert(prefix_of(&real_interpreter).unwrap_or(real_interpreter));
    }
    Some(Program {
        path: real,
        reads,
        path_folders,
    })
}

fn runnable(path: &Path) -> Option<PathBuf> {
    let real = std::fs::canonicalize(path).ok()?;
    let about = std::fs::metadata(&real).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if about.permissions().mode() & 0o111 == 0 {
            return None;
        }
    }
    about.is_file().then_some(real)
}

/// The program named in a script's first line, if it is a script.
fn interpreter_of(script: &Path) -> Option<PathBuf> {
    use std::io::Read;
    let mut start = Vec::new();
    std::fs::File::open(script)
        .ok()?
        .take(256)
        .read_to_end(&mut start)
        .ok()?;
    let line = start
        .strip_prefix(b"#!")?
        .split(|byte| *byte == b'\n')
        .next()?;
    let line = std::str::from_utf8(line).ok()?;
    let mut words = line.split_whitespace();
    let first = Path::new(words.next()?);
    if first.file_name()? == "env" {
        return words
            .find(|word| !word.starts_with('-') && !word.contains('='))
            .map(PathBuf::from);
    }
    Some(first.to_path_buf())
}

/// The folder a script's own code lives in.
fn package_of(script: &Path) -> PathBuf {
    let modules = script
        .ancestors()
        .filter(|folder| {
            folder
                .file_name()
                .is_some_and(|name| name == "node_modules")
        })
        .last();
    modules
        .or_else(|| script.parent())
        .unwrap_or(script)
        .to_path_buf()
}

/// `/some/python` for `/some/python/bin/python3`, when that is a folder of its
/// own and safe to open.
fn prefix_of(program: &Path) -> Option<PathBuf> {
    let bin = program.parent()?;
    let prefix = bin.parent()?;
    // `~/.local` and its like hold far more than a program.
    let shared_home = prefix.parent().map(Path::to_path_buf)
        == home_dir().and_then(|home| std::fs::canonicalize(home).ok());
    let own = !shared_home
        && bin.file_name()? == "bin"
        && !SHARED_PREFIXES
            .iter()
            .any(|shared| prefix == Path::new(shared));
    (own && StrictPolicy::new().read_only(prefix).is_ok()).then(|| prefix.to_path_buf())
}

/// One agent and whether it can be used here.
#[derive(Clone, Debug, Serialize)]
pub struct FoundAgent {
    /// Name to use in a workflow.
    pub name: String,
    /// Name to show people.
    pub title: String,
    /// Where its program is, if it is installed.
    pub program: Option<PathBuf>,
    /// The model it is set up with, if any.
    pub model: Option<String>,
    /// Whether the owner still has to choose a model.
    pub needs_model: bool,
    /// What else the owner has to do before it can start.
    pub to_do: Option<String>,
}

/// A model server on this machine.
#[derive(Clone, Debug, Serialize)]
pub struct FoundServer {
    /// Base URL to put in `agents.yaml`.
    pub url: String,
    /// Model names it offers. Untrusted text from the server.
    pub models: Vec<String>,
}

/// Which configured agents are installed.
#[must_use]
pub fn installed_agents(config: &AgentsConfig) -> Vec<FoundAgent> {
    config
        .agents
        .iter()
        .map(|(name, agent)| FoundAgent {
            name: name.clone(),
            title: agent.title.clone().unwrap_or_else(|| name.clone()),
            program: find_program(name, agent).ok().map(|program| program.path),
            model: agent.model.as_ref().map(|model| match &model.loan {
                Some(loan) => format!("{loan}, borrowed"),
                None => model.id.clone(),
            }),
            needs_model: agent.needs_model(),
            to_do: agent.check_allowed(name).err().map(|why| why.to_string()),
        })
        .collect()
}

/// Which model servers answer on this machine. Asks each configured address
/// for its model list and nothing else; addresses elsewhere are skipped.
pub async fn local_model_servers(config: &AgentsConfig) -> Vec<FoundServer> {
    let Ok(client) = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(SERVER_LIMIT)
        .build()
    else {
        return Vec::new();
    };
    join_all(
        config
            .model_servers
            .iter()
            .map(|url| ask_server(&client, url)),
    )
    .await
    .into_iter()
    .flatten()
    .collect()
}

async fn ask_server(client: &reqwest::Client, url: &str) -> Option<FoundServer> {
    let url = url.trim_end_matches('/');
    if !is_loopback(&reqwest::Url::parse(url).ok()?) {
        return None;
    }
    Some(FoundServer {
        url: url.to_owned(),
        models: read_models(client.get(format!("{url}/models"))).await?,
    })
}

/// The model names in the answer to `request`, if it is a list of models.
pub(crate) async fn read_models(request: reqwest::RequestBuilder) -> Option<Vec<String>> {
    let answer = request.send().await.ok()?;
    if !answer.status().is_success() {
        return None;
    }
    let mut text = Vec::new();
    let mut parts = answer.bytes_stream();
    while let Some(part) = parts.next().await {
        text.extend_from_slice(&part.ok()?);
        if text.len() > LARGEST_LIST {
            return None;
        }
    }
    let list: Value = serde_json::from_slice(&text).ok()?;
    let models = list
        .get("data")
        .or_else(|| list.get("models"))?
        .as_array()?
        .iter()
        .filter_map(|model| {
            let name = model.get("id").or_else(|| model.get("name"))?.as_str()?;
            Some(name.strip_prefix("models/").unwrap_or(name))
        })
        .map(|id| id.chars().filter(|c| !c.is_control()).collect::<String>())
        .filter(|id| id.len() <= LONGEST_NAME)
        .collect();
    Some(models)
}

#[cfg(all(test, unix))]
#[allow(clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn program(path: &Path, text: &str) {
        std::fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
        std::fs::write(path, text).expect("write");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }

    fn agent(yaml: &str) -> AgentSpec {
        let config =
            AgentsConfig::from_owner_yaml(&format!("agents: {{t: {{protocol: lines, {yaml}}}}}"))
                .expect("config");
        config.agents["t"].clone()
    }

    #[test]
    fn a_script_brings_its_package_and_interpreter() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().canonicalize().expect("real");
        program(&root.join("rt/bin/fakenode"), "binary");
        program(
            &root.join("app/node_modules/@x/tool/cli.js"),
            "#!/usr/bin/env -S fakenode --flag\n",
        );
        std::fs::create_dir_all(root.join("links")).expect("dir");
        std::os::unix::fs::symlink(
            root.join("app/node_modules/@x/tool/cli.js"),
            root.join("links/tool"),
        )
        .expect("link");
        let spec = agent(&format!(
            "programs: [tool], search: ['{0}/links', '{0}/rt/bin']",
            root.display()
        ));
        let found = find_program("t", &spec).expect("found");
        assert_eq!(found.path, root.join("app/node_modules/@x/tool/cli.js"));
        assert!(found.reads.contains(&root.join("app/node_modules")));
        assert!(found.reads.contains(&root.join("rt")));
        assert!(!found.reads.contains(&root.join("app")));
        assert!(found.path_folders.contains(&root.join("rt/bin")));
    }

    #[test]
    fn a_missing_program_is_named() {
        let error =
            find_program("t", &agent("programs: [no-such-program-here]")).expect_err("missing");
        assert!(error.to_string().contains("no-such-program-here"));
    }

    #[tokio::test]
    async fn only_this_machine_is_asked() {
        let config = AgentsConfig::from_owner_yaml("model_servers: ['http://192.0.2.1/v1', 'http://localhost.example/v1', 'http://127.0.0.1:1/v1']").expect("config");
        assert!(local_model_servers(&config).await.is_empty());
    }
}
