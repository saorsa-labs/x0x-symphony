//! `x0x-lend`: lends a model on this machine to a friend over x0x, and borrows
//! theirs. Apps run it and read its answers, which are one JSON value each.

mod agent;
mod background;
mod control;
mod place;
mod serve;
mod talk;

use std::{path::PathBuf, process::ExitCode, time::Duration};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use serde_json::{json, Value};
use x0x_symphony_runner_agent::{
    borrowing::{Borrowing, NewBorrow},
    discover::local_model_servers,
    lending::{DayLimits, NewLoan},
    AgentsConfig, Error,
};

use crate::{control::Ask, place::Place};

/// How long to wait for another one of us that is about to finish.
const WAIT: Duration = Duration::from_secs(25);

#[derive(Parser)]
#[command(version, about)]
struct Args {
    /// Where the loans are kept.
    #[arg(long, value_name = "FOLDER")]
    data: Option<PathBuf>,
    /// x0x's data folder, if it is not in its usual place.
    #[arg(long, value_name = "FOLDER")]
    x0x: Option<PathBuf>,
    #[command(subcommand)]
    what: What,
}

#[derive(Subcommand)]
enum What {
    /// List the models that servers on this machine offer.
    Models {
        /// Ask this one, and not those in the usual places.
        #[arg(long, value_name = "URL")]
        server: Option<String>,
    },
    /// Keep the loans open. `lend` and the like need this to run.
    Serve,
    /// Run `serve` whenever you are signed in, or stop that. Then nothing is lent.
    Background {
        #[command(subcommand)]
        turn: Turn,
    },
    /// Lend a model. Whoever runs this has asked the owner.
    Lend {
        /// The model, as `models` lists it.
        #[arg(long)]
        model: String,
        /// Your friend's x0x agent id, or their name in your x0x contacts.
        #[arg(long)]
        to: String,
        /// Model server on this machine, if several offer the model.
        #[arg(long, value_name = "URL")]
        server: Option<String>,
        /// How long the loan lasts, at most 90.
        #[arg(long, default_value_t = 30)]
        days: u32,
        /// Requests that your friend may make on one day.
        #[arg(long, default_value_t = 200)]
        requests: u64,
        /// Tokens that your friend may use on one day. The last answer may go over.
        #[arg(long)]
        tokens: Option<u64>,
    },
    /// List what you lend.
    Loans,
    /// Take a loan back. Your friend is cut off at once.
    Unlend {
        /// Its id, as `loans` lists it.
        id: String,
    },
    /// Answer nothing new until `resume`. The loans stay.
    Pause,
    /// Answer again.
    Resume,
    /// Say whether friends may use your models while this computer runs on its
    /// battery. Normally they may not.
    Battery {
        /// Whether they may.
        #[arg(value_parser = clap::builder::BoolishValueParser::new(), action = clap::ArgAction::Set)]
        allowed: bool,
    },
    /// Let your own other machines use every model here, or stop that. Without a
    /// word, say how it is.
    Home {
        #[command(subcommand)]
        turn: Option<Turn>,
    },
    #[command(flatten)]
    Borrow(Borrow),
    /// Make an agent that answers with a borrowed model, or remove it.
    Agent {
        #[command(subcommand)]
        what: agent::What,
    },
    /// Answer the message on standard input, as one of these agents. x0x runs this.
    Talk {
        /// The agent's name.
        name: String,
    },
}

#[derive(Subcommand)]
enum Borrow {
    /// List what friends offer, and what you borrow.
    Offers,
    /// Ask the lender of an offer for its terms.
    Look {
        /// Its id, as `offers` lists it.
        offer: String,
    },
    /// Borrow what is offered. Whoever runs this has shown the owner the terms.
    Take {
        /// Its id, as `offers` lists it.
        offer: String,
        /// The model that the terms named.
        #[arg(long)]
        model: String,
        /// What to call it here.
        #[arg(long = "as", value_name = "NAME")]
        name: Option<String>,
    },
    /// Give a borrowed model back. Agents that use it cannot answer any more.
    Leave {
        /// What it is called here.
        name: String,
    },
}

#[derive(Subcommand)]
enum Turn {
    /// From now on.
    On,
    /// Not any more.
    Off,
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = Args::parse();
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();
    let is_talk = matches!(args.what, What::Talk { .. });
    match run(args).await {
        Ok(answer) if is_talk => {
            println!("{}", answer.as_str().unwrap_or_default());
            ExitCode::SUCCESS
        }
        Ok(answer) => {
            println!("{answer}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            println!("{}", json!({"error": format!("{error:#}")}));
            ExitCode::FAILURE
        }
    }
}

async fn run(args: Args) -> Result<Value> {
    let place = Place::find(args.data, args.x0x)?;
    match args.what {
        What::Models { server } => {
            let mut config = AgentsConfig::load(&place.data)?;
            if let Some(server) = server {
                config.model_servers = vec![server];
            }
            let servers = local_model_servers(&config).await;
            Ok(json!({"servers": servers}))
        }
        What::Serve => {
            serve::run(&place).await?;
            Ok(json!({"served": true}))
        }
        What::Background { turn } => {
            let on = matches!(turn, Turn::On);
            background::set(&place, on).await?;
            Ok(json!({"background": on}))
        }
        What::Lend {
            model,
            to,
            server,
            days,
            requests,
            tokens,
        } => {
            let limits = DayLimits {
                requests: Some(requests),
                tokens,
            };
            let wish = NewLoan {
                model,
                to,
                server,
                key_file: None,
                days,
                limits,
            };
            control::ask(&place, &Ask::Lend(wish)).await
        }
        What::Loans => control::ask(&place, &Ask::Loans).await,
        What::Unlend { id } => control::ask(&place, &Ask::Unlend(id)).await,
        What::Pause => control::ask(&place, &Ask::Pause(true)).await,
        What::Resume => control::ask(&place, &Ask::Pause(false)).await,
        What::Battery { allowed } => control::ask(&place, &Ask::Battery(allowed)).await,
        What::Home { turn } => {
            let on = turn.map(|turn| matches!(turn, Turn::On));
            control::ask(&place, &Ask::Home(on)).await
        }
        What::Talk { name } => Ok(Value::String(talk::answer(&place, &name).await?)),
        What::Agent { what } => agent::run(&place, what).await,
        What::Borrow(what) => {
            let borrowing = borrowing(&place).await?;
            let answer = borrow(&place, &borrowing, what).await;
            // The way for a question closes after us, unless we wait for it.
            if let Err(error) = borrowing.close().await {
                tracing::warn!(%error, "a way to a lender may still be open");
            }
            answer
        }
    }
}

async fn borrow(place: &Place, borrowing: &Borrowing, what: Borrow) -> Result<Value> {
    Ok(match what {
        Borrow::Offers => {
            let mut all = json!(borrowing.list().await?);
            all["agents"] = json!(agent::list(place)?);
            all
        }
        Borrow::Look { offer } => json!(borrowing.look(&offer).await?),
        Borrow::Take { offer, model, name } => {
            let wish = NewBorrow { offer, model, name };
            json!(borrowing.take(wish).await?)
        }
        Borrow::Leave { name } => {
            borrowing.leave(&name).await?;
            json!({"left": name})
        }
    })
}

/// Only one of us may use the folder at a time, and only for a moment.
async fn borrowing(place: &Place) -> Result<Borrowing> {
    let x0xd = place.x0xd()?;
    let until = tokio::time::Instant::now() + WAIT;
    loop {
        match Borrowing::new(&place.data, &x0xd.url, Some(x0xd.token.clone())) {
            Ok(borrowing) => return Ok(borrowing),
            Err(Error::FolderInUse(_)) if tokio::time::Instant::now() < until => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(error) => return Err(error).context("the borrowed models cannot be read"),
        }
    }
}
