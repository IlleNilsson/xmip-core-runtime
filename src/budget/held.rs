//! A charge held from a [`Budget`], and the state a budget keeps under its
//! lock: what it holds, and the work waiting for room in it
//! (`crate::pressure::Waiters`; ADR-0076 clause 1).

use crate::pressure::Waiters;

use super::Budget;

/// What a [`Budget`] keeps under its lock.
#[derive(Debug, Default)]
pub(super) struct Holding {
    pub(super) held: u64,
    pub(super) waiters: Waiters,
}

/// A charge held from a [`Budget`], let go of when it is dropped.
#[derive(Debug)]
pub struct Held<'a> {
    pub(super) budget: &'a Budget,
    pub(super) charge: u64,
}

impl<'a> Held<'a> {
    /// What it holds.
    #[must_use]
    pub const fn charge(&self) -> u64 {
        self.charge
    }

    /// `charge` of it split off into a hold of its own, at most what it
    /// holds: one arrival's place out of those a receive was given.
    #[must_use]
    pub fn split(&mut self, charge: u64) -> Held<'a> {
        let charge = charge.min(self.charge);
        self.charge -= charge;
        Held {
            budget: self.budget,
            charge,
        }
    }
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        self.budget.release(self.charge);
    }
}
