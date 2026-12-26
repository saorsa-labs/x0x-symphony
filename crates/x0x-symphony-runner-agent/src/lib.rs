#![doc = include_str!("../README.md")]
#![deny(missing_docs)]
#![forbid(unsafe_code)]

mod acp;
mod check;
pub mod config;
mod credential;
pub mod discover;
mod door;
mod egress;
pub mod error;
mod gateway;
pub mod output;
pub mod permission;
mod runner;
mod session;

pub use config::{AgentSpec, AgentsConfig, ProjectSpec};
pub use credential::SignIn;
pub use error::{Error, Result};
pub use runner::AgentRunner;
pub use saorsa_sandbox::StopReport;
