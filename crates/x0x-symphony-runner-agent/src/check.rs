//! Commands run on an agent's work afterwards, such as tests.
//!
//! They run what the agent wrote, so they get the agent's limits, minus the
//! network.

use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use saorsa_sandbox::{CommandPlan, ConfinedChild, StopReport};
use tokio::{io::AsyncReadExt, time::timeout};
use x0x_symphony_core::CheckOutcome;

use crate::{
    config::AgentSpec,
    session::{environment, sandbox_for, PrivateHome},
    Error, Result,
};

const MOST_OUTPUT: u64 = 1024 * 1024;

pub(crate) async fn run(
    agent: &AgentSpec,
    tool_folders: &[PathBuf],
    workspace: &Path,
    command: &[String],
    limit: Duration,
    loans: Option<&Path>,
) -> Result<CheckOutcome> {
    let Some(program) = command.first() else {
        return Err(Error::config("check", "is empty"));
    };
    // `env` would take these for itself.
    if program.starts_with('-') || program.contains('=') {
        return Err(Error::config("check", "must start with a program"));
    }
    let workspace =
        std::fs::canonicalize(workspace).map_err(|source| Error::io(workspace, source))?;
    let home = PrivateHome::create()?;
    let mut policy = sandbox_for(agent, None, tool_folders, &workspace, home.path())?;
    if let Some(loans) = loans {
        policy = policy.secret(loans)?;
    }
    let env = environment(None, tool_folders, home.path())?;
    let plan = CommandPlan::new("/usr/bin/env", command.to_vec(), workspace, env);
    let mut child = ConfinedChild::launch(&policy, &plan, home.path()).await?;
    let ended = timeout(limit, read_and_wait(&mut child)).await;
    let report = child.stop().await;
    home.delete().await;
    if let StopReport::NotConfirmed { reason } = report {
        return Err(Error::Protocol(format!(
            "a check may still be running: {reason}"
        )));
    }
    // One that took too long was stopped, which is a result like any other.
    ended.unwrap_or_else(|_elapsed| Ok(CheckOutcome::default()))
}

async fn read_and_wait(child: &mut ConfinedChild) -> Result<CheckOutcome> {
    let streams = child.child();
    drop(streams.stdin.take());
    let (Some(output), Some(mut errors)) = (streams.stdout.take(), streams.stderr.take()) else {
        return Err(Error::Protocol("its streams are missing".to_owned()));
    };
    let mut text = Vec::new();
    let status = {
        let read = async {
            let mut output = output.take(MOST_OUTPUT);
            let _ = output.read_to_end(&mut text).await;
            // Keep the pipe moving, or a talkative command would never end.
            let _ = tokio::io::copy(&mut output.into_inner(), &mut tokio::io::sink()).await;
        };
        let discard = async {
            let _ = tokio::io::copy(&mut errors, &mut tokio::io::sink()).await;
        };
        let both = async { tokio::join!(read, discard) };
        tokio::pin!(both);
        // Something in the background may keep the pipes open, so the end of
        // the command counts, not the end of its output.
        let status = tokio::select! {
            status = streams.wait() => Some(status),
            _ = &mut both => None,
        };
        let status = match status {
            Some(status) => {
                let _ = timeout(crate::session::LAST_WORDS, both).await;
                status
            }
            None => streams.wait().await,
        };
        status.map_err(|source| Error::io("check", source))?
    };
    Ok(CheckOutcome {
        exit_code: status.code(),
        stdout: String::from_utf8_lossy(&text).into_owned(),
    })
}
