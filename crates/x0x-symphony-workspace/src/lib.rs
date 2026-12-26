#![doc = include_str!("../README.md")]
#![deny(missing_docs)]
#![forbid(unsafe_code)]

mod branch;
pub mod containment;
pub mod error;
mod manager;
mod project;
mod results;

pub use error::{Error, Result};
pub use manager::{CleanupDecision, Config, Manager};
pub use project::Project;
pub use results::{FileChange, Kept, Results, Review};
