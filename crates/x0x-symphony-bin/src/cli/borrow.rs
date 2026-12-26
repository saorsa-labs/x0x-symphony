//! `borrow` and `return`.

use clap::Args;
use x0x_symphony_runner_agent::borrowing::{
    BorrowedView, Borrowings, NewBorrow, Offer, OfferTerms,
};

use super::{
    daemon_output, join_lines,
    loans::{agreed, day, share},
    printable, Output, Result,
};
use crate::client::SymphonyClient;

/// Which offer to take, and what to call it.
#[derive(Args, Clone, Debug)]
pub struct BorrowArgs {
    /// Id of an offer. Without it, the offers and what you borrow are listed.
    pub offer: Option<String>,
    /// What to call the model in agents.yaml. Normally its own name.
    #[arg(long = "as", value_name = "NAME", requires = "offer")]
    pub name: Option<String>,
    /// Do not ask before borrowing.
    #[arg(long, requires = "offer")]
    pub yes: bool,
}

pub(super) async fn borrow(client: &SymphonyClient, args: &BorrowArgs) -> Result<Output> {
    let Some(offer) = &args.offer else {
        let all = client.borrowed().await;
        return daemon_output(all.map(|all| format_borrowings(&all)));
    };
    let terms = match client.offer(offer).await {
        Ok(terms) => terms,
        Err(error) => return daemon_output(Err(error)),
    };
    if !args.yes {
        let answer = agreed(&format_terms(&terms), "Borrow it?", "Nothing is borrowed");
        if let Err(refused) = answer {
            return Ok(refused);
        }
    }
    let wish = NewBorrow {
        offer: offer.clone(),
        model: terms.model,
        name: args.name.clone(),
    };
    let borrowed = client.borrow_model(&wish).await;
    daemon_output(borrowed.map(|borrowed| format_borrowed(&borrowed)))
}

pub(super) async fn give_back(client: &SymphonyClient, name: &str) -> Result<Output> {
    let returned = client.return_model(name).await;
    daemon_output(
        returned.map(|()| {
            "Given back. Jobs that use it stop now. Its lender is not told.\n".to_owned()
        }),
    )
}

fn lender(name: Option<&str>, agent: &str) -> String {
    printable(name.unwrap_or(agent), &[])
}

fn format_offer(offer: &Offer) -> String {
    let trust = if offer.trusted {
        ""
    } else {
        ", whom x0x does not trust yet"
    };
    format!(
        "- {} from {}{trust}, until {}",
        printable(&offer.id, &[]),
        lender(offer.lender_name.as_deref(), &offer.lender),
        day(offer.ends)
    )
}

fn format_borrowings(all: &Borrowings) -> String {
    let mut lines = Vec::new();
    if let Some(problem) = &all.problem {
        lines.push(printable(problem, &[]));
    }
    if !all.borrowed.is_empty() {
        lines.push("borrowed:".to_owned());
    }
    for loan in &all.borrowed {
        let problem = loan.problem.as_ref();
        let problem = problem.map_or_else(String::new, |why| format!(". {}", printable(why, &[])));
        lines.push(format!(
            "- {}: {} from {} until {}{problem}",
            printable(&loan.name, &[]),
            printable(&loan.model, &[]),
            lender(loan.lender_name.as_deref(), &loan.lender),
            day(loan.ends)
        ));
    }
    if all.offers.is_empty() {
        lines.push("Nobody offers you another model now.".to_owned());
    } else {
        lines.push("on offer:".to_owned());
        lines.extend(all.offers.iter().map(format_offer));
        lines.push("`x0x-symphony borrow ID` asks the lender what it is.".to_owned());
    }
    join_lines(&lines)
}

fn format_terms(terms: &OfferTerms) -> String {
    let who = lender(terms.offer.lender_name.as_deref(), &terms.offer.lender);
    // Anybody can be called that, so the id is there to compare.
    let agent = match terms.offer.lender_name {
        Some(_) => format!(" Their agent is {}.", printable(&terms.offer.lender, &[])),
        None => String::new(),
    };
    let used = [
        share(terms.today.requests, terms.limits.requests, "requests"),
        share(terms.today.tokens, terms.limits.tokens, "tokens"),
    ];
    join_lines(&[
        format!(
            "{who} lends you {} until {}.{agent}",
            printable(&terms.model, &[]),
            day(terms.offer.ends)
        ),
        format!("- Used today: {}.", used.join(", ")),
        format!(
            "- {who} can read everything that a job sends to the model: your files, and what the \
             agent does."
        ),
        "- They also decide what the model answers, so they can steer the agent. It works in the \
         strict sandbox, and only on projects that you allow."
            .to_owned(),
        "- Your project's git history is left out. A job stops before it sends a key or password \
         that is easy to recognize. Others are not noticed."
            .to_owned(),
        "- If they switch their machine off, the job waits. No other model takes over.".to_owned(),
    ])
}

fn format_borrowed(loan: &BorrowedView) -> String {
    let name = printable(&loan.name, &[]);
    join_lines(&[
        format!(
            "Borrowed {} from {} until {}. It is called {name} here.",
            printable(&loan.model, &[]),
            lender(loan.lender_name.as_deref(), &loan.lender),
            day(loan.ends)
        ),
        "To use it, say so in agents.yaml, for an agent and for each project:".to_owned(),
        "  agents:".to_owned(),
        format!("    pi: {{model: {{loan: {name}}}}}"),
        "  projects:".to_owned(),
        format!("    PROJECT: {{folder: FOLDER, loans: [{name}]}}"),
        "Then restart x0x-symphonyd.".to_owned(),
    ])
}
