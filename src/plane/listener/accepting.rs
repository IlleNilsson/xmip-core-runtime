//! How an operate listener accepts its connections (`net::accepting`):
//! each answered on one of its threads (`plane::workers`) within its counts
//! — one past them closed as it is accepted and told to the audit once, the
//! handshake of one taken bounded in all (`tls::bounded`) — and each kept
//! among its connections until it has ended, so a stop ends every one
//! reading.

use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use xcore::lock::Locked;

use net::accepting::{Counts, Refused};

use super::{Serve, WAKE};
use crate::plane::limits::OPERATE;
use crate::plane::local::{Acceptor, Cancel};
use crate::plane::served::{answer, answer_local, noted};
use crate::plane::workers::Workers;

/// A connection being answered, whether it has ended, and what ends a read
/// it waits in.
pub(super) struct Connection {
    done: Arc<AtomicBool>,
    cancel: Option<Cancel>,
}

/// The connections being answered, the threads answering them, and what
/// it takes at once, counted within its limits.
pub(super) struct Served {
    pub(super) connections: Mutex<Vec<Connection>>,
    pub(super) workers: Arc<Workers>,
    pub(super) counts: Counts,
}

impl Default for Served {
    fn default() -> Self {
        Self {
            connections: Mutex::default(),
            workers: Arc::default(),
            counts: Counts::new(OPERATE),
        }
    }
}

/// A connection from `peer` closed for going past a bound, told to the
/// audit where it is the first since one was taken.
fn refused(serve: &Serve, peer: &str, refused: Refused) {
    if refused.first {
        let Refused { bound, most, .. } = refused;
        let said = format!(
            "refused: the listener takes {most} {bound} at once ([tuning] operate_{bound}); \
             every connection past them is closed until one ends"
        );
        noted(serve, peer, &said);
    }
}

pub(super) type Connections = Arc<Served>;

/// A connection ended: a read it waits in cancelled until it has ended — a
/// pipe has no timeout to look between — waiting at most [`WAKE`]; one
/// that has not by then is left to end alone.
pub(super) fn ended(connection: &Connection) {
    let until = Instant::now() + WAKE;
    while !connection.done.load(Ordering::SeqCst) && Instant::now() < until {
        if let Some(cancel) = &connection.cancel {
            cancel.cancel();
        }
        std::thread::sleep(Duration::from_micros(200));
    }
}

/// Each connection accepted answered within the listener's counts: one
/// past them closed as it is accepted, the handshake of one taken bounded
/// in all.
pub(super) fn accept(listener: &TcpListener, serve: &Arc<Serve>, served: &Connections) {
    net::accepting::each(
        // bounded: a listener waits as long as its node runs; a stop wakes it
        || listener.accept(),
        || serve.stopped(),
        |(connection, peer)| match served.counts.take() {
            Ok(taken) => {
                let serve = Arc::clone(serve);
                answered(served, None, move || {
                    answer(connection, peer, &serve, taken);
                });
            }
            Err(refusal) => refused(serve, &peer.to_string(), refusal),
        },
    );
}

pub(super) fn accept_local(acceptor: &Acceptor, serve: &Arc<Serve>, served: &Connections) {
    net::accepting::each(
        || acceptor.accept(),
        || serve.stopped(),
        |stream| match served.counts.take_connection() {
            Ok(counted) => {
                let cancel = stream.cancel();
                let serve = Arc::clone(serve);
                answered(served, Some(cancel), move || {
                    answer_local(stream, &serve);
                    drop(counted);
                });
            }
            Err(refusal) => refused(serve, "the local endpoint", refusal),
        },
    );
}

/// `work` answered on one of the listener's threads (`plane::workers`),
/// and kept among its connections until it has ended.
fn answered(served: &Connections, cancel: Option<Cancel>, work: impl FnOnce() + Send + 'static) {
    let done = Arc::new(AtomicBool::new(false));
    let ending = Arc::clone(&done);
    let mut connections = served.connections.locked();
    connections.retain(|connection| !connection.done.load(Ordering::SeqCst));
    let running = served.workers.run(Box::new(move || {
        work();
        ending.store(true, Ordering::SeqCst);
    }));
    if running {
        connections.push(Connection { done, cancel });
    }
}
