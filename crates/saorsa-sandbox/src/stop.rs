//! The result of a stop, the same on every system.

/// What is known after a stop.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StopReport {
    /// A full check found no process left in the sandbox.
    Confirmed {
        /// About how many processes had to be killed beyond the agent's own
        /// group.
        swept: usize,
    },
    /// Something may still be running.
    NotConfirmed {
        /// Why the check could not finish.
        reason: String,
    },
}

impl StopReport {
    /// Whether nothing is left running.
    #[must_use]
    pub const fn is_confirmed(&self) -> bool {
        matches!(self, Self::Confirmed { .. })
    }
}
