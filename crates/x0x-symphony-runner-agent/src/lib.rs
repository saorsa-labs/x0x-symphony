#![doc = include_str!("../README.md")]
#![deny(missing_docs)]
#![forbid(unsafe_code)]

mod acp;
pub mod api;
pub mod borrowing;
mod check;
pub mod config;
mod credential;
pub mod discover;
mod door;
mod egress;
pub mod error;
pub mod files;
mod gateway;
mod hosted;
pub mod lending;
pub mod output;
pub mod permission;
pub mod reach;
mod runner;
mod secrets;
mod session;
mod terms;
mod usage;
mod x0xd;

pub use config::{AgentSpec, AgentsConfig, JobLimits, ProjectSpec};
pub use credential::SignIn;
pub use error::{Error, Result};
pub use runner::AgentRunner;
pub use saorsa_sandbox::StopReport;
pub use terms::Renewal;
