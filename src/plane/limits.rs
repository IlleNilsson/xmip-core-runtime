//! What bounds a node's operate listener against a caller that holds it up
//! rather than asks it anything, by default: how many connections it
//! answers at once, how many of them may be in their handshake, and how
//! long a handshake may take in all (`[tuning] operate_connections`,
//! `operate_handshakes` and `operate_handshake`, per cluster and per node;
//! ADR-0031, amendment 2026-10-03). A connection past either count is
//! closed as it is accepted, and the first of a run of them told to the
//! node's audit (`plane::listener`).
//!
//! The mechanics are the estate's one: the counts and the accept that
//! pauses after a failure, `net::accepting`; the handshake bounded in all,
//! `tls::bounded`. Until 2026-12-02 they were here, the operate plane's own
//! (ADR-0031, amendment 2026-12-02).

use net::accepting::Limits;

use crate::secure_listener::HANDSHAKE_WITHIN;

/// How many connections a listener answers at once, by default.
pub const CONNECTIONS: usize = 256;

/// How many of them may be in their handshake at once, by default.
pub const HANDSHAKES: usize = 32;

/// What bounds an operate listener where `[tuning]` says nothing.
pub const OPERATE: Limits = Limits {
    connections: CONNECTIONS,
    handshakes: HANDSHAKES,
    handshake_within: HANDSHAKE_WITHIN,
};
