//! What a node refuses to start of a Location or Port that takes large
//! Messages (`allow_large_message`; open problem 256; ADR-0018, amendment
//! 2026-12-03): a large Message is read a chunk at a time and sent a chunk
//! at a time, never whole, so a step there that would hold one whole is
//! refused as the node starts, one sentence each.

use node::Stage;
use route::{Gathering, Subscriber};

use crate::execution_tree::ExecutionTree;
use crate::receiving::ReceiveGate;
use crate::sending::Sends;
use crate::sequence::{Point, PointKind};

/// Each Location or Port that takes large Messages, refused where a
/// Correlation it names keys on a property whose technology holds a
/// Message's content whole to read it — a path into it — one sentence
/// each: a Location or Port that takes large Messages streams every step
/// it configures, and a large Message is read a chunk at a time, never
/// whole, so its key could never be read (open problem 256). What routing
/// reads of a large Message's content is left unread instead, and why
/// (`Gathering::promote_large`); its transport, compiled units and
/// contract are judged for every Location as the node starts.
pub(super) fn keyed_whole(points: &[(String, &Point)], gathering: &Gathering) -> Vec<String> {
    let whole: Vec<(&str, &str)> = gathering.whole().collect();
    points
        .iter()
        .filter_map(|(taker, point)| {
            let read: Vec<String> = point
                .set
                .names()
                .filter_map(|name| whole.iter().find(|(property, _)| *property == name))
                .map(|(property, why)| format!("'{property}' ({why})"))
                .collect();
            (!read.is_empty()).then(|| {
                format!(
                    "{taker} takes large Messages, and the Correlation '{}' it names keys on \
                     {}; a large Message is read a chunk at a time, never whole, so key it on \
                     what the Message carries beside its content, or set {} off",
                    point.set.name,
                    read.join(", "),
                    configure::port::ALLOW_LARGE_MESSAGE
                )
            })
        })
        .collect()
}

/// Each point of a Correlation named by a Location or Port that takes
/// large Messages, with the words naming it: the sequences of each of
/// `gates` in the large lane, and each of `destinations` at a Send Port or
/// Group that takes them (`configure::takes_large`) or a Send Location such
/// a Port leaves by ([`ExecutionTree::lane`]).
pub(super) fn large_points<'a>(
    (gates, destinations): (&'a [ReceiveGate], &'a [Point]),
    tree: &ExecutionTree,
) -> Vec<(String, &'a Point)> {
    let mut points: Vec<(String, &Point)> = gates
        .iter()
        .filter(|gate| gate.lane.large())
        .flat_map(|gate| {
            gate.points
                .iter()
                .map(|point| (format!("the Receive Location '{}'", gate.location), point))
        })
        .collect();
    for point in destinations {
        let to = match point.kind {
            PointKind::SendPort => Subscriber::SendPort(point.name.clone()),
            PointKind::SendPortGroup => Subscriber::SendGroup(point.name.clone()),
            PointKind::SendLocation if tree.lane(Stage::Send, &point.name).large() => {
                points.push((format!("the Send Location '{}'", point.name), point));
                continue;
            }
            _ => continue,
        };
        if configure::takes_large(&to, &tree.designed_send_ports, &tree.send_port_groups) {
            points.push((configure::application::destination_words(&to), point));
        }
    }
    points
}

/// Each Send Port of `sends` that takes large Messages, refused where a
/// Send Location it leaves by on this node gathers each Message whole
/// before it sends — its transport says so (`transport::Sending`) — one
/// sentence each: a large Message is sent a chunk at a time, never whole
/// (open problem 256). A Port this node does not take has no Send Location
/// here, and is judged where it is taken.
pub(super) fn gathering_large(sends: &Sends) -> Vec<String> {
    let mut problems = Vec::new();
    for port in sends.ports.iter().filter(|port| port.allow_large_message) {
        for location in sends.port(&port.name).locations {
            let sending = location.transport.sending();
            if sending.gathered() {
                problems.push(format!(
                    "the Send Port '{}' takes large Messages, and its Send Location '{}' \
                     gathers each Message whole before it sends: {}",
                    port.name,
                    location.configured.name,
                    sending.because()
                ));
            }
        }
    }
    problems
}

#[cfg(test)]
mod tests {
    use path::{Namespaces, PathEngine};
    use path_dot::DotLanguage;
    use route::Source;
    use route_content::ContentSource;

    use super::*;
    use crate::fixture::FarEnd;
    use crate::work_step::ResolvedSet;

    /// A Location or Port that takes large Messages is refused where a
    /// Correlation it names keys on a path into a Message's content, which
    /// holds it whole, and not where one keys on what a Message carries
    /// beside its content (open problem 256).
    #[test]
    fn a_location_taking_large_messages_is_refused_where_its_correlation_keys_on_content() {
        let content = ContentSource::new(
            PathEngine::new(vec![Box::new(DotLanguage)]),
            Namespaces::new(),
        );
        let sources: [&dyn Source; 1] = [&content];
        let keyed = |set: &str, key: &str| Point {
            kind: PointKind::ReceiveLocation,
            name: "Files".to_string(),
            set: ResolvedSet::read(set, &[key.to_string()]).expect("a key"),
            on_failure: configure::OnFailure::Block,
        };
        let (by_order, by_party) = (
            keyed("PerOrder", "content:dot:order.id"),
            keyed("PerParty", "context:Party"),
        );
        let gathering = Gathering::new(&sources, &["content:dot:order.id", "Party"]);
        let files = || "the Receive Location 'Files'".to_string();
        let points = [(files(), &by_order), (files(), &by_party)];

        let refused = keyed_whole(&points, &gathering);
        assert_eq!(
            refused,
            [
                "the Receive Location 'Files' takes large Messages, and the Correlation \
                 'PerOrder' it names keys on 'content:dot:order.id' (a path into the content \
                 parses all of it); a large Message is read a chunk at a time, never whole, so \
                 key it on what the Message carries beside its content, or set \
                 allow_large_message off"
            ]
        );
    }

    /// A Send Port that takes large Messages is refused where a Send
    /// Location it leaves by gathers each Message whole, in its
    /// transport's words; one that takes none is not (open problem 256).
    #[test]
    fn a_send_port_taking_large_messages_is_refused_where_its_location_gathers() {
        let port = |name: &str, large: bool| configure::DesignedSendPort {
            name: name.to_string(),
            send_locations: Vec::new(),
            retry: None,
            failover: None,
            correlation: None,
            prepare: Vec::new(),
            transform: None,
            promote: None,
            demote: None,
            debatch: None,
            requires: Vec::new(),
            allow_large_message: large,
            party: None,
        };
        let far = || FarEnd::answering(Box::new(|_| Ok(()))).0;
        let sends = Sends {
            locations: vec![far().at("Ledger"), far().at("Billing")],
            ports: vec![port("Ledger", true), port("Billing", false)],
            ..Sends::default()
        };
        assert_eq!(
            gathering_large(&sends),
            [
                "the Send Port 'Ledger' takes large Messages, and its Send Location 'Ledger' \
                 gathers each Message whole before it sends: a test's far end keeps every body \
                 it takes whole"
            ]
        );
    }
}
