//! Agents that answer with a borrowed model. x0x wakes them like any other.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use clap::Subcommand;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use x0x_symphony_runner_agent::files::save;

use crate::place::{private_folder, run as run_program, Place};

/// Our name for x0x's settings, followed by the agent's.
const PROFILE: &str = "lent-";

#[derive(Subcommand)]
pub(crate) enum What {
    /// Make one.
    Make {
        /// Its name.
        name: String,
        /// The borrowed model, as it is called here.
        #[arg(long)]
        loan: String,
        /// The `x0x` program.
        #[arg(long, value_name = "FILE")]
        x0x_program: PathBuf,
    },
    /// Remove one, with all it remembers.
    Remove {
        /// Its name.
        name: String,
        /// The `x0x` program.
        #[arg(long, value_name = "FILE")]
        x0x_program: PathBuf,
    },
}

/// An agent, in a file with its name.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Made {
    /// What the borrowed model is called here.
    pub(crate) loan: String,
}

pub(crate) fn folder(place: &Place) -> PathBuf {
    place.data.join("agents")
}

pub(crate) async fn run(place: &Place, what: What) -> Result<Value> {
    match what {
        What::Make {
            name,
            loan,
            x0x_program,
        } => make(place, &name, loan, &x0x_program).await,
        What::Remove { name, x0x_program } => {
            read(place, &name)?;
            place.check_x0x_is_usual()?;
            // Its owner may have removed it there, and made another one.
            let known = x0x(&x0x_program, &["--json", "harness", "list"]).await?;
            if adapter_of(&known, &name)?.is_some_and(|adapter| adapter == adapter_for(&name)) {
                x0x(&x0x_program, &["harness", "remove", &name]).await?;
            }
            forget(place, &name);
            Ok(json!({"removed": name}))
        }
    }
}

/// The agents, and which borrowed model each uses.
pub(crate) fn list(place: &Place) -> Result<Value> {
    let mut agents = serde_json::Map::new();
    if let Ok(files) = std::fs::read_dir(folder(place)) {
        for file in files {
            let file = file?.path();
            if file.extension().is_some_and(|kind| kind == "json") {
                if let Some(name) = file.file_stem().and_then(|name| name.to_str()) {
                    agents.insert(name.to_owned(), json!(read(place, name)?.loan));
                }
            }
        }
    }
    Ok(Value::Object(agents))
}

pub(crate) fn read(place: &Place, name: &str) -> Result<Made> {
    check_name(name)?;
    let text = std::fs::read(file(place, name)).context("there is no such agent")?;
    serde_json::from_slice(&text).context("the agent's settings cannot be read")
}

async fn make(place: &Place, name: &str, loan: String, x0x_program: &Path) -> Result<Value> {
    check_name(name)?;
    place.check_x0x_is_usual()?;
    let borrowed = crate::borrowing(place).await?.list().await?.borrowed;
    if !borrowed.iter().any(|one| one.name == loan) {
        bail!("nothing is borrowed under the name {loan}");
    }
    private_folder(&folder(place))?;
    let made = Made { loan };
    if file(place, name).exists() || profile(place, name).exists() {
        bail!("there is an agent called {name} already");
    }
    let known = x0x(x0x_program, &["--json", "harness", "list"]).await?;
    if adapter_of(&known, name)?.is_some() {
        bail!("x0x has an agent called {name} already");
    }
    let me = std::env::current_exe()?;
    let profiles = place.x0x.join("harness-profiles");
    private_folder(&profiles)?;
    let set_up = async {
        save(&file(place, name), &made)?;
        write_private(&profile(place, name), &settings(place, name, &me)?)?;
        let adapter = adapter_for(name);
        let enrol = [
            "harness",
            "enrol",
            name,
            "--adapter",
            &adapter,
            "--accept-unverified",
            "--no-foreign-wake",
        ];
        x0x(x0x_program, &enrol).await
    };
    if let Err(error) = set_up.await {
        forget(place, name);
        return Err(error);
    }
    Ok(json!({"made": name, "loan": made.loan}))
}

/// What x0x has to know to run it. Nothing in it is taken from a friend.
fn settings(place: &Place, name: &str, me: &Path) -> Result<String> {
    let bin = me.file_name().and_then(|name| name.to_str());
    let (bin, me) = (bin.context("a program has a name")?, plain(me)?);
    let (data, x0x) = (plain(&place.data)?, plain(&place.x0x)?);
    Ok(format!(
        "# Written by x0x-lend. This agent answers with a model that a friend lends you.\n\
         schema_version = 1\n\
         name = \"{PROFILE}{name}\"\n\
         bin = \"{bin}\"\n\
         bin_path = \"{me}\"\n\
         pre_args = [\"--data\", \"{data}\", \"--x0x\", \"{x0x}\", \"talk\", \"{name}\"]\n\n\
         [prompt]\nkind = \"stdin\"\n\n\
         [reply]\nkind = \"stdout\"\n"
    ))
}

/// A path that means the same between two quotes.
fn plain(path: &Path) -> Result<&str> {
    let text = path.to_str();
    let odd = |c: char| c.is_control() || matches!(c, '"' | '\\');
    text.filter(|text| !text.contains(odd))
        .with_context(|| format!("x0x cannot be told of {}", path.display()))
}

fn forget(place: &Place, name: &str) {
    let mut files = vec![file(place, name), profile(place, name)];
    for kind in ["talk", "lock"] {
        files.push(folder(place).join(format!("{name}.{kind}")));
    }
    for file in files {
        let _ = std::fs::remove_file(file);
    }
}

fn file(place: &Place, name: &str) -> PathBuf {
    folder(place).join(format!("{name}.json"))
}

fn profile(place: &Place, name: &str) -> PathBuf {
    let profiles = place.x0x.join("harness-profiles");
    profiles.join(format!("{PROFILE}{name}.toml"))
}

/// x0x wants the same, and allows a few more letters than fit after ours.
fn check_name(name: &str) -> Result<()> {
    let fine = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-';
    let long = (1..=24).contains(&name.len());
    if long && name.bytes().all(fine) && !name.starts_with('-') {
        return Ok(());
    }
    bail!("a name has at most 24 small letters, digits and '-', and does not begin with '-'")
}

fn adapter_for(name: &str) -> String {
    format!("{PROFILE}{name}")
}

/// How x0x starts the agent with this name, if it has one.
fn adapter_of(list: &str, name: &str) -> Result<Option<String>> {
    let list: Value = serde_json::from_str(list).context("x0x gave an odd answer")?;
    let agents = list["harnesses"].as_array();
    let agents = agents.context("x0x gave an odd list of agents")?;
    let ours = agents.iter().find(|agent| agent["label"] == name);
    Ok(ours.map(|agent| agent["adapter"].as_str().unwrap_or_default().to_owned()))
}

/// x0x runs what this names, so nobody else may change it.
fn write_private(file: &Path, text: &str) -> Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let new = options.open(file);
    let mut new = new.with_context(|| format!("cannot write {}", file.display()))?;
    std::io::Write::write_all(&mut new, text.as_bytes())?;
    Ok(())
}

async fn x0x(program: &Path, args: &[&str]) -> Result<String> {
    if !program.is_absolute() {
        bail!("the x0x program has to be named with its whole path");
    }
    run_program(program, args).await
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn names_are_plain() {
        for name in ["wren", "wren-2", "7"] {
            assert!(check_name(name).is_ok(), "{name}");
        }
        for name in ["", "-wren", "Wren", "../wren", "wren rose", "a\"b"] {
            assert!(check_name(name).is_err(), "{name}");
        }
        assert!(check_name(&"a".repeat(25)).is_err());
    }

    #[test]
    fn nothing_in_the_settings_can_break_out_of_its_quotes() {
        let place = |data: &str| Place {
            data: data.into(),
            x0x: "/home/fern/x0x".into(),
        };
        let me = Path::new("/opt/x0x-lend");
        let text = settings(&place("/home/fern/my data"), "wren", me).expect("settings");
        assert!(text.contains("bin = \"x0x-lend\""));
        assert!(text.contains("\"--data\", \"/home/fern/my data\", "));
        assert!(settings(&place("/home/a\"b"), "wren", me).is_err());
    }

    #[test]
    fn an_agent_that_x0x_knows_is_found() {
        let list = r#"{"harnesses":[{"label":"heron"},{"label":"wren","adapter":"lent-wren"}]}"#;
        let adapter = |name| adapter_of(list, name).expect("a list");
        assert_eq!(adapter("wren"), Some(adapter_for("wren")));
        assert_eq!(adapter("heron"), Some(String::new()));
        assert_eq!(adapter("osprey"), None);
        assert!(adapter_of("{}", "wren").is_err());
    }
}
