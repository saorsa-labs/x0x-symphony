//! `lend`, `loans` and `unlend`.

use std::{
    io::{BufRead, IsTerminal, Write},
    path::PathBuf,
};

use clap::Args;
use x0x_symphony_runner_agent::lending::{DayLimits, Ended, LoanView, NewLoan};

use super::{daemon_output, join_lines, printable, Output, Result};
use crate::{api::LendResponse, client::SymphonyClient};

/// What to lend, and to whom.
#[derive(Args, Clone, Debug)]
pub struct LendArgs {
    /// The model, as `x0x-symphony agents` lists it.
    pub model: String,
    /// Your friend's x0x agent id, or their name in your x0x contacts.
    #[arg(long)]
    pub to: String,
    /// Model server on this machine, if several offer the model.
    #[arg(long, value_name = "URL")]
    pub server: Option<String>,
    /// File with the key that this server wants, if any. Needs `--server`.
    #[arg(long, value_name = "FILE", requires = "server")]
    pub key_file: Option<PathBuf>,
    /// How long the loan lasts, at most 90.
    #[arg(long, default_value_t = 30)]
    pub days: u32,
    /// Requests that your friend may make on one day.
    #[arg(long, value_name = "N")]
    pub requests_per_day: Option<u64>,
    /// Tokens that your friend may use on one day. The last answer may go over.
    #[arg(long, value_name = "N")]
    pub tokens_per_day: Option<u64>,
    /// Do not ask before lending.
    #[arg(long)]
    pub yes: bool,
}

pub(super) async fn lend(client: &SymphonyClient, args: &LendArgs) -> Result<Output> {
    if !args.yes {
        let answer = agreed(&format_terms(args), "Lend it?", "Nothing is lent");
        if let Err(refused) = answer {
            return Ok(refused);
        }
    }
    let wish = NewLoan {
        model: args.model.clone(),
        to: args.to.clone(),
        server: args.server.clone(),
        // The daemon may run in another folder.
        key_file: args
            .key_file
            .as_ref()
            .map(|file| std::path::absolute(file).unwrap_or_else(|_| file.clone())),
        days: args.days,
        limits: DayLimits {
            requests: args.requests_per_day,
            tokens: args.tokens_per_day,
        },
    };
    let lent = client.lend(&wish).await;
    daemon_output(lent.map(|lent| format_lent(&lent)))
}

/// Show the terms and ask. The error is what to print if the answer is not yes.
pub(super) fn agreed(
    terms: &str,
    question: &str,
    nothing: &str,
) -> std::result::Result<(), Output> {
    if !std::io::stdin().is_terminal() {
        let more = format!("{nothing} yet. Add --yes to agree.\n");
        return Err(Output::failure(format!("{terms}{more}")));
    }
    eprint!("{terms}{question} [y/N] ");
    let _ = std::io::stderr().flush();
    // Nobody else needs this thread while we wait.
    let mut answer = String::new();
    let read = std::io::stdin().lock().read_line(&mut answer);
    let yes = read.is_ok() && matches!(answer.trim(), "y" | "Y" | "yes" | "Yes");
    yes.then_some(())
        .ok_or_else(|| Output::failure(format!("{nothing}.\n")))
}

pub(super) async fn loans(client: &SymphonyClient) -> Result<Output> {
    let loans = client.loans().await;
    daemon_output(loans.map(|loans| format_loans(&loans)))
}

pub(super) async fn unlend(client: &SymphonyClient, id: &str) -> Result<Output> {
    let ended = client.unlend(id).await;
    daemon_output(ended.map(|ended| {
        let more = match ended.ended {
            Ended::Everywhere => "",
            Ended::HereFirst => " x0x did not answer, so it will be told later.",
            Ended::OnlyHere => {
                " x0x runs with another agent now, so the grant of the old one stays until it \
                 ends. It leads to a port where nothing listens."
            }
        };
        format!("Taken back. Your friend cannot use it any more.{more}\n")
    }))
}

fn format_terms(args: &LendArgs) -> String {
    let (model, to) = (printable(&args.model, &[]), printable(&args.to, &[]));
    let limits = match (args.requests_per_day, args.tokens_per_day) {
        (None, None) => {
            "as much as they like, with no daily limit (--requests-per-day, --tokens-per-day)"
                .to_owned()
        }
        (Some(requests), None) => format!("at most {requests} requests a day"),
        (None, Some(tokens)) => format!("about {tokens} tokens a day"),
        (Some(requests), Some(tokens)) => {
            format!("at most {requests} requests and about {tokens} tokens a day")
        }
    };
    join_lines(&[
        format!(
            "You are about to lend {model} to {to} for {} days.",
            args.days
        ),
        format!("- They may use {limits}."),
        "- They reach this one model and nothing else on this machine.".to_owned(),
        "- It works on one request at a time, so your own work with it may have to wait."
            .to_owned(),
        "- If your model server passes requests on to a cloud, your account there pays.".to_owned(),
        "- You can take it back at any time with `x0x-symphony unlend`.".to_owned(),
    ])
}

fn format_lent(lent: &LendResponse) -> String {
    let loan = &lent.loan;
    join_lines(&[
        format!(
            "Lent {} to {} until {}. The loan's id is {}.",
            printable(&loan.model, &[]),
            printable(&loan.to, &[]),
            day(loan.ends),
            loan.id
        ),
        "Your friend also has to trust your agent once, on their machine:".to_owned(),
        format!("  x0x trust set {} trusted", printable(&lent.lender, &[])),
    ])
}

fn format_loans(loans: &[LoanView]) -> String {
    if loans.is_empty() {
        return "You lend nothing.\n".to_owned();
    }
    let mut lines = Vec::new();
    for loan in loans {
        let open = if loan.open { "open" } else { "closed" };
        let problem = loan.problem.as_ref();
        let problem = problem.map_or_else(String::new, |why| format!(". {}", printable(why, &[])));
        lines.push(format!(
            "- {} {} to {} until {}, {open}{problem}",
            loan.id,
            printable(&loan.model, &[]),
            printable(&loan.to, &[]),
            day(loan.ends)
        ));
        lines.push(format!(
            "  today: {}, {}",
            share(loan.today.requests, loan.limits.requests, "requests"),
            share(loan.today.tokens, loan.limits.tokens, "tokens")
        ));
    }
    join_lines(&lines)
}

pub(super) fn share(used: u64, most: Option<u64>, what: &str) -> String {
    match most {
        Some(most) => format!("{used} of {most} {what}"),
        None => format!("{used} {what}"),
    }
}

pub(super) fn day(seconds: u64) -> String {
    i64::try_from(seconds)
        .ok()
        .and_then(|seconds| chrono::DateTime::from_timestamp(seconds, 0))
        .map_or_else(
            || "?".to_owned(),
            |time| time.format("%Y-%m-%d").to_string(),
        )
}
