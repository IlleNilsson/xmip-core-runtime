//! What a node holds at once across its pools, beside each pool's own bound
//! (`runtime-model.md` section 3, *Threads, pools and chunks*; open problem
//! 38): the arrivals its Receive Locations carry, the bytes of Streams
//! those carries hold, and the bytes of Messages its sends hold; and the
//! most of one Message it holds whole ([`Ceiling`]).
//!
//! **A pool bounds threads; a budget bounds what they hold.** Each Receive
//! Location keeps a pool of its own, its isolation, so a node of many
//! Locations had no ceiling of its own; the Send pool admitted a count of
//! Messages, whatever their size. A [`Budget`] is that bound: a carry or a
//! send holds its charge from it while it runs, and one with no room waits
//! for a holder to let go — nothing is dropped or taken from a far end that
//! has no room.
//!
//! **Nothing above the ceiling is held whole** (open problems 38 and 50;
//! the owner, 2026-12-02: *Yes, go ahead*). A step that must hold a Message
//! whole — a bound schema, a path into its content, a transport that
//! gathers its body — takes it only up to the node's [`Ceiling`],
//! `[tuning] whole_chunks`, by default its byte budget, and refuses one
//! above it in words ([`Over`]). A budget answers to a ceiling too: a
//! charge above it is refused, never held, and one up to it that is above
//! the whole budget waits until it is alone. Until 2026-12-02 a charge
//! above the whole budget went alone held as the whole budget, so a Message
//! larger than the budget was held whole and counted as less.
//!
//! Every budget is the node's `[tuning]`, a default only (`crate::tuning`):
//! per hardware thread, as the pools are, and in chunks, as the Ledger
//! writes and reads a Stream.

use std::fmt;
use std::sync::{Mutex, MutexGuard};
use xcore::lock::Locked;

use xcore::wake::Wake;

use crate::tuning::Tuning;

/// The arrivals the node carries at once across all its Receive Locations
/// for each of the machine's hardware threads, where the node's `[tuning]
/// node_receive_threads_per_hardware_thread` does not say: four, twice one
/// Location's pool, so two Locations at their most still carry together —
/// the assistant's drafting, 2026-10-19, for the owner to overrule.
pub const NODE_RECEIVE_THREADS_PER_HARDWARE_THREAD: usize = 4;

/// The chunks of Streams the node's carries hold, for each arrival it
/// carries at once, where `[tuning] receive_chunks_per_thread` does not say:
/// what one carry holds ([`CARRY_CHUNKS`]), so by default the carries bound
/// the bytes, and a node set lower holds fewer bytes than carries.
pub const RECEIVE_CHUNKS_PER_THREAD: usize = CARRY_CHUNKS as usize;

/// The chunks of Messages the node's sends hold, for each thread of the
/// Send pool, where `[tuning] send_chunks_per_thread` does not say: sixteen,
/// about a mebibyte each, so a send that streams ([`STREAM_CHUNKS`]) never
/// waits for bytes before the pool is full, and Messages a transport gathers
/// whole wait for room once they hold that much — the assistant's
/// drafting, 2026-10-19, for the owner to overrule.
pub const SEND_CHUNKS_PER_THREAD: usize = 16;

/// The chunks one carry holds at most: the chunk it writes to the Ledger
/// and the one it reads ahead, and what Xmip Storage encodes and seals of
/// the chunk written — measured 2026-10-19 at seven chunks at most for a
/// Stream of 64 MiB (`tests/ledger/bounded.rs`), counted as eight.
pub const CARRY_CHUNKS: u64 = 8;

/// The chunks one send that streams holds at most, of a Message a chunk or
/// more long: what Xmip Storage reads, opens and decodes of a chunk, the
/// chunk lent to the transport, and the piece it writes on — measured
/// 2026-10-19 at a little over five chunks for a Message of 64 MiB
/// (`tests/ledger/send_streamed.rs`), counted as six.
pub const STREAM_CHUNKS: u64 = 6;

/// What a refusal says a Message above the ceiling is over, after its size
/// and the ceiling (`codec::ceiling`, the one sentence of a size over its
/// ceiling).
const HELD_WHOLE: &str = "bytes a step that holds a Message whole takes ([tuning] whole_chunks)";

/// The most bytes of one Message a step that must hold it whole takes: a
/// node's is `[tuning] whole_chunks` chunks, or where it says nothing the
/// smaller of its two byte budgets, so a Message held whole fits either
/// ([`NodeBudget::of`]). Each Receive Location holds what it receives to its
/// own (`crate::receiving::ReceiveGate::ceiling`), the node's as it starts,
/// which open problem 256 lifts for a Location that takes large Messages;
/// a send whose transport gathers is held to the node's
/// ([`NodeBudget::hold_send`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ceiling(u64);

impl Ceiling {
    /// `bytes`, one at least.
    #[must_use]
    pub const fn of(bytes: u64) -> Self {
        Self(if bytes == 0 { 1 } else { bytes })
    }

    /// The ceiling of a node run by `tuning`, on this machine.
    #[must_use]
    pub fn node(tuning: &Tuning) -> Self {
        NodeBudget::of(tuning).ceiling
    }

    /// The bytes it is.
    #[must_use]
    pub const fn bytes(self) -> u64 {
        self.0
    }

    /// `Ok` where `size` bytes may be held whole.
    ///
    /// # Errors
    /// `size` is above the ceiling: refused in words, never held.
    pub fn admits(self, size: u64) -> Result<(), Over> {
        let wide = |bytes: u64| usize::try_from(bytes).unwrap_or(usize::MAX);
        codec::ceiling::within(wide(size), wide(self.0), HELD_WHOLE)
            .map_err(|refused| Over(refused.message))
    }
}

/// Why a Message was not held whole: its size is above the ceiling, in
/// words — `"70000000 bytes is over the 64240000 bytes a step that holds a
/// Message whole takes ([tuning] whole_chunks)"`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Over(String);

impl fmt::Display for Over {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Over {}

/// A quantity held at once — arrivals carried, bytes in memory — at most
/// `most` of it, and no one charge above its ceiling.
#[derive(Debug)]
pub struct Budget {
    most: u64,
    ceiling: Ceiling,
    held: Mutex<u64>,
    wake: Wake,
}

impl Budget {
    /// At most `most`, one at least, held at once, and no charge above it.
    #[must_use]
    pub fn new(most: u64) -> Self {
        let most = most.max(1);
        Self {
            most,
            ceiling: Ceiling::of(most),
            held: Mutex::new(0),
            wake: Wake::new(),
        }
    }

    /// The same budget answering to `ceiling`: a charge above it refused, one
    /// up to it held, alone where it is above [`Budget::most`].
    #[must_use]
    pub fn answering_to(self, ceiling: Ceiling) -> Self {
        Self { ceiling, ..self }
    }

    /// The most it lets be held at once.
    #[must_use]
    pub const fn most(&self) -> u64 {
        self.most
    }

    /// The most one charge may be.
    #[must_use]
    pub const fn ceiling(&self) -> Ceiling {
        self.ceiling
    }

    /// What is held now.
    #[must_use]
    pub fn held(&self) -> u64 {
        *self.lock()
    }

    /// `charge` held, once there is room for it: at once where there is,
    /// otherwise after holders let go. A charge above [`Budget::most`] waits
    /// until nothing else is held, and holds all it charges.
    ///
    /// # Errors
    /// `charge` is above the ceiling: refused at once, nothing held.
    pub fn hold(&self, charge: u64) -> Result<Held<'_>, Over> {
        self.ceiling.admits(charge)?;
        let mut held = self.lock();
        while *held > 0 && *held + charge > self.most {
            held = self.wake.wait(&self.held, held);
        }
        *held += charge;
        Ok(Held {
            budget: self,
            charge,
        })
    }

    /// As much as there is room for now, up to `wanted`, waiting for room
    /// for one where there is none: what a receive asks before it takes at
    /// most that many arrivals.
    #[must_use]
    pub fn hold_up_to(&self, wanted: u64) -> Held<'_> {
        let wanted = wanted.clamp(1, self.most);
        let mut held = self.lock();
        while *held >= self.most {
            held = self.wake.wait(&self.held, held);
        }
        let charge = wanted.min(self.most - *held);
        *held += charge;
        Held {
            budget: self,
            charge,
        }
    }

    fn lock(&self) -> MutexGuard<'_, u64> {
        self.held.locked()
    }

    fn release(&self, charge: u64) {
        if charge == 0 {
            return;
        }
        let mut held = self.lock();
        *held = held.saturating_sub(charge);
        drop(held);
        self.wake.notify_all();
    }
}

/// A charge held from a [`Budget`], let go of when it is dropped.
#[derive(Debug)]
pub struct Held<'a> {
    budget: &'a Budget,
    charge: u64,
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

/// What a node holds at once, beside each pool's own bound: the arrivals
/// its Receive Locations carry and the bytes those carries hold, and the
/// bytes its sends hold beside the Send pool's count of Messages; and the
/// most of one Message it holds whole.
#[derive(Debug)]
pub struct NodeBudget {
    /// Arrivals carried at once across every Receive Location.
    pub carries: Budget,
    /// Bytes of Streams those carries hold: a carry is never refused, and
    /// one more than the whole budget goes alone.
    pub received: Budget,
    /// Bytes of Messages the sends hold, answering to what a send whose
    /// transport gathers holds of a Message at the ceiling.
    pub sent: Budget,
    /// The chunk a Stream is written to and read from the Ledger in: what
    /// a carry and a send that streams hold a few of at most.
    pub chunk: u64,
    /// The most of one Message a step holds whole on the node.
    pub ceiling: Ceiling,
}

impl NodeBudget {
    /// The budgets `tuning` says, on this machine.
    #[must_use]
    pub fn of(tuning: &Tuning) -> Self {
        let chunk = tuning.chunk() as u64;
        let carries = tuning.node_receive().most as u64;
        let senders = tuning.send().most as u64;
        let received = carries * tuning.receive_chunks_per_thread as u64 * chunk;
        let sent = senders * tuning.send_chunks_per_thread as u64 * chunk;
        let ceiling = Ceiling::of(
            tuning
                .whole_chunks
                .map_or(received.min(sent), |chunks| chunks as u64 * chunk),
        );
        let gathered = Ceiling::of(sending(chunk, ceiling.bytes(), true));
        Self {
            carries: Budget::new(carries),
            received: Budget::new(received)
                .answering_to(Ceiling::of(received.max(CARRY_CHUNKS * chunk))),
            sent: Budget::new(sent).answering_to(gathered),
            chunk,
            ceiling,
        }
    }

    /// What one carry holds of [`NodeBudget::received`]: [`CARRY_CHUNKS`].
    #[must_use]
    pub const fn carry(&self) -> u64 {
        CARRY_CHUNKS * self.chunk
    }

    /// What a send of `length` bytes holds of [`NodeBudget::sent`]: what
    /// reading it holds, [`STREAM_CHUNKS`] of the chunk it reads — of the
    /// Message, where it is shorter than a chunk — and where its transport
    /// gathers the body, the whole of it besides.
    #[must_use]
    pub fn send(&self, length: u64, gathered: bool) -> u64 {
        sending(self.chunk, length, gathered)
    }

    /// What a send of `length` bytes holds of [`NodeBudget::sent`]
    /// ([`NodeBudget::send`]), held once there is room for it.
    ///
    /// # Errors
    /// Its transport gathers a Message above the node's ceiling: refused in
    /// words, nothing held, the send's outcome.
    pub fn hold_send(&self, length: u64, gathered: bool) -> Result<Held<'_>, Over> {
        if gathered {
            self.ceiling.admits(length)?;
        }
        self.sent.hold(self.send(length, gathered))
    }
}

/// What a send of `length` bytes holds, read in chunks of `chunk`
/// ([`NodeBudget::send`]).
fn sending(chunk: u64, length: u64, gathered: bool) -> u64 {
    let reading = STREAM_CHUNKS * length.min(chunk);
    if gathered {
        length.saturating_add(reading)
    } else {
        reading
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    #[test]
    fn a_hold_waits_for_room_and_never_lets_more_be_held_than_the_most() {
        let budget = Budget::new(10);
        let most = AtomicU64::new(0);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    for _ in 0..50 {
                        let held = budget.hold(4).expect("within its ceiling");
                        most.fetch_max(budget.held(), Ordering::Relaxed);
                        std::thread::yield_now();
                        drop(held);
                    }
                });
            }
        });
        assert!(most.load(Ordering::Relaxed) <= 10, "{most:?}");
        assert_eq!(budget.held(), 0, "every hold let go");
    }

    #[test]
    fn a_charge_above_the_whole_budget_within_its_ceiling_goes_alone_holding_all_of_it() {
        let budget = Budget::new(10).answering_to(Ceiling::of(1_000));
        let small = budget.hold(3).expect("within");
        std::thread::scope(|scope| {
            let large = scope.spawn(|| {
                let held = budget.hold(1_000).expect("at its ceiling");
                (held.charge(), budget.held())
            });
            std::thread::sleep(Duration::from_millis(20));
            assert!(!large.is_finished(), "it waits for the small one");
            drop(small);
            assert_eq!(
                large.join().expect("held"),
                (1_000, 1_000),
                "all it charges, alone, never counted as less"
            );
        });
    }

    #[test]
    fn a_charge_above_the_ceiling_is_refused_in_words_and_nothing_above_it_is_ever_held() {
        let budget = Budget::new(10);
        let refused = budget.hold(11).expect_err("above the whole budget");
        assert!(refused.to_string().starts_with("11 bytes is over the 10 "));
        assert!(refused.to_string().contains("[tuning] whole_chunks"));
        assert_eq!(budget.held(), 0, "nothing held");

        let budget = Budget::new(10).answering_to(Ceiling::of(16));
        let most = AtomicU64::new(0);
        let refusals = AtomicU64::new(0);
        std::thread::scope(|scope| {
            for thread in 0..8u64 {
                let (budget, most, refusals) = (&budget, &most, &refusals);
                scope.spawn(move || {
                    for round in 0..50u64 {
                        let charge = (thread * 7 + round * 3) % 20 + 1;
                        match budget.hold(charge) {
                            Ok(held) => {
                                most.fetch_max(budget.held(), Ordering::Relaxed);
                                std::thread::yield_now();
                                drop(held);
                            }
                            Err(_) => {
                                assert!(charge > 16, "{charge} refused");
                                refusals.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                });
            }
        });
        let most = most.load(Ordering::Relaxed);
        assert!(most <= 16, "{most} held at once, the ceiling 16");
        assert!(
            refusals.load(Ordering::Relaxed) > 0,
            "some charges were above it"
        );
        assert_eq!(budget.held(), 0, "every hold let go");
    }

    #[test]
    fn as_much_as_there_is_room_for_is_held_and_split_one_by_one() {
        let budget = Budget::new(5);
        let first = budget.hold(3).expect("within");
        let mut given = budget.hold_up_to(8);
        assert_eq!(given.charge(), 2, "the room there was");
        let one = given.split(1);
        assert_eq!((one.charge(), given.charge(), budget.held()), (1, 1, 5));
        drop(given);
        assert_eq!(budget.held(), 4, "what was not used, let go");
        drop((first, one));
        assert_eq!(budget.held(), 0);
    }

    #[test]
    fn a_node_budget_is_its_tuning_and_a_send_holds_as_its_transport_sends() {
        let tuning = Tuning::default();
        let budget = NodeBudget::of(&tuning);
        let chunk = tuning.chunk() as u64;
        assert_eq!(budget.carries.most(), tuning.node_receive().most as u64);
        assert_eq!(budget.carry(), CARRY_CHUNKS * chunk);
        assert_eq!(
            budget.received.most(),
            budget.carries.most() * budget.carry()
        );
        assert_eq!(
            budget.send(10, false),
            STREAM_CHUNKS * 10,
            "a small Message's reading"
        );
        assert_eq!(
            budget.send(1 << 30, false),
            STREAM_CHUNKS * chunk,
            "streamed: a few chunks, whatever its length"
        );
        assert_eq!(
            budget.send(1 << 30, true),
            (1 << 30) + STREAM_CHUNKS * chunk,
            "gathered: all of it besides"
        );
    }

    #[test]
    fn the_ceiling_is_the_tuning_s_or_the_smaller_byte_budget_and_a_gathering_send_meets_it() {
        let budget = NodeBudget::of(&Tuning::default());
        let ceiling = budget.ceiling.bytes();
        let smaller = budget.received.most().min(budget.sent.most());
        assert_eq!(ceiling, smaller, "where [tuning] says no ceiling");
        assert_eq!(Ceiling::node(&Tuning::default()), budget.ceiling);
        let at = budget.hold_send(ceiling, true).expect("at the ceiling");
        assert_eq!(at.charge(), budget.send(ceiling, true), "all it gathers");
        drop(at);
        let over = budget
            .hold_send(ceiling + 1, true)
            .expect_err("a byte over");
        let said = over.to_string();
        assert!(said.starts_with(&format!("{} bytes is over the {ceiling} ", ceiling + 1)));
        assert!(said.contains("[tuning] whole_chunks"), "{said}");
        assert_eq!(budget.sent.held(), 0, "nothing held for it");
        let streamed = budget.hold_send(u64::MAX / 2, false).expect("streamed");
        assert_eq!(streamed.charge(), STREAM_CHUNKS * budget.chunk);
        drop(streamed);

        let two = Tuning {
            whole_chunks: Some(2),
            ..Tuning::default()
        };
        let budget = NodeBudget::of(&two);
        assert_eq!(budget.ceiling, Ceiling::of(2 * budget.chunk));
        assert!(budget.hold_send(2 * budget.chunk, true).is_ok());
        assert!(budget.hold_send(2 * budget.chunk + 1, true).is_err());
        assert!(budget.ceiling.admits(2 * budget.chunk).is_ok());
    }
}
