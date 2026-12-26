#![doc = include_str!("../README.md")]
#![deny(missing_docs)]
#![forbid(unsafe_code)]

/// HTTP API routes, DTOs, and authentication middleware.
pub mod api;
/// Bearer-token file handling shared by daemon and CLI.
pub mod auth;
/// Command-line definitions and command dispatch.
pub mod cli;
/// HTTP client used by the CLI binary.
pub mod client;
/// `WORKFLOW.md` frontmatter loading and validation.
pub mod config;
/// The runner a workflow asks for.
pub mod runner;
#[cfg(unix)]
pub mod secrets;
/// Worker gossip advertisement and live-view maintenance.
pub mod workers;
