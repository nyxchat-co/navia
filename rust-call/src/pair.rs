//! The candidate pair a connection ended up on, from its stats.

use livekit::webrtc::stats::{IceCandidateType, RtcStats};

/// Where a candidate came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum CandidateType {
    /// An address of the machine.
    Host,
    /// An address a STUN server saw.
    Srflx,
    /// An address learned from a connectivity check.
    Prflx,
    /// An address on a TURN server.
    Relay,
    /// The stats name no type.
    Unknown,
}

impl From<Option<IceCandidateType>> for CandidateType {
    fn from(kind: Option<IceCandidateType>) -> Self {
        match kind {
            Some(IceCandidateType::Host) => Self::Host,
            Some(IceCandidateType::Srflx) => Self::Srflx,
            Some(IceCandidateType::Prflx) => Self::Prflx,
            Some(IceCandidateType::Relay) => Self::Relay,
            _ => Self::Unknown,
        }
    }
}

/// The pair of candidates a transport sends and receives on. A call is relayed when `local_type` is `Relay` with a
/// `local_relay_protocol`, and `remote_type` is `Relay`, or `Prflx` at an address the peer signalled.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SelectedPair {
    /// Our candidate.
    pub local_type: CandidateType,
    /// How we reach the TURN server of a relay candidate: `udp`, `tcp` or `tls`.
    pub local_relay_protocol: Option<String>,
    /// The address of our candidate.
    pub local_address: String,
    /// The peer's candidate.
    pub remote_type: CandidateType,
    /// The address of the peer's candidate.
    pub remote_address: String,
}

/// The selected pair of each transport in `stats`, `None` for a transport that has not selected one (or whose
/// candidates are not in the report yet).
pub(crate) fn selected_pairs(stats: &[RtcStats]) -> Vec<Option<SelectedPair>> {
    let pair_of = |id: &str| {
        stats.iter().find_map(|s| match s {
            RtcStats::CandidatePair(p) if p.rtc.id == id => Some(p),
            _ => None,
        })
    };
    let local_of = |id: &str| {
        stats.iter().find_map(|s| match s {
            RtcStats::LocalCandidate(c) if c.rtc.id == id => Some(c),
            _ => None,
        })
    };
    let remote_of = |id: &str| {
        stats.iter().find_map(|s| match s {
            RtcStats::RemoteCandidate(c) if c.rtc.id == id => Some(c),
            _ => None,
        })
    };
    stats
        .iter()
        .filter_map(|s| match s {
            RtcStats::Transport(t) => Some(t),
            _ => None,
        })
        .map(|transport| {
            let pair = pair_of(&transport.transport.selected_candidate_pair_id)?;
            let local = &local_of(&pair.candidate_pair.local_candidate_id)?.local_candidate;
            let remote = &remote_of(&pair.candidate_pair.remote_candidate_id)?.remote_candidate;
            Some(SelectedPair {
                local_type: local.candidate_type.into(),
                local_relay_protocol: local
                    .relay_protocol
                    .map(|p| format!("{p:?}").to_ascii_lowercase()),
                local_address: local.address.clone(),
                remote_type: remote.candidate_type.into(),
                remote_address: remote.address.clone(),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use livekit::webrtc::stats::{
        dictionaries, CandidatePairStats, IceServerTransportProtocol, LocalCandidateStats,
        RemoteCandidateStats, TransportStats,
    };

    fn rtc(id: &str) -> dictionaries::RtcStats {
        dictionaries::RtcStats {
            id: id.into(),
            timestamp: 0,
        }
    }

    fn report(
        local: IceCandidateType,
        relay: Option<IceServerTransportProtocol>,
        selected: &str,
    ) -> Vec<RtcStats> {
        vec![
            RtcStats::Transport(TransportStats {
                rtc: rtc("T"),
                transport: dictionaries::TransportStats {
                    selected_candidate_pair_id: selected.into(),
                    ..Default::default()
                },
            }),
            RtcStats::CandidatePair(CandidatePairStats {
                rtc: rtc("P"),
                candidate_pair: dictionaries::CandidatePairStats {
                    local_candidate_id: "L".into(),
                    remote_candidate_id: "R".into(),
                    ..Default::default()
                },
            }),
            RtcStats::LocalCandidate(LocalCandidateStats {
                rtc: rtc("L"),
                local_candidate: dictionaries::IceCandidateStats {
                    candidate_type: Some(local),
                    relay_protocol: relay,
                    address: "192.0.2.1".into(),
                    ..Default::default()
                },
            }),
            RtcStats::RemoteCandidate(RemoteCandidateStats {
                rtc: rtc("R"),
                remote_candidate: dictionaries::IceCandidateStats {
                    candidate_type: Some(IceCandidateType::Relay),
                    address: "192.0.2.2".into(),
                    ..Default::default()
                },
            }),
        ]
    }

    #[test]
    fn the_pair_the_transport_names_is_the_selected_one() {
        let pairs = selected_pairs(&report(
            IceCandidateType::Relay,
            Some(IceServerTransportProtocol::Tls),
            "P",
        ));
        assert_eq!(
            pairs,
            [Some(SelectedPair {
                local_type: CandidateType::Relay,
                local_relay_protocol: Some("tls".into()),
                local_address: "192.0.2.1".into(),
                remote_type: CandidateType::Relay,
                remote_address: "192.0.2.2".into(),
            })]
        );
    }

    #[test]
    fn a_host_candidate_is_reported_as_one() {
        let pairs = selected_pairs(&report(IceCandidateType::Host, None, "P"));
        assert_eq!(
            pairs[0].as_ref().map(|p| p.local_type),
            Some(CandidateType::Host)
        );
    }

    #[test]
    fn a_transport_without_a_selected_pair_is_none() {
        assert_eq!(
            selected_pairs(&report(IceCandidateType::Relay, None, "")),
            [None]
        );
        assert!(selected_pairs(&[]).is_empty());
    }
}
