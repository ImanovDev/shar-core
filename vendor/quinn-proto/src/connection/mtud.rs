use crate::{Duration, Instant, MAX_UDP_PAYLOAD, MtuDiscoveryConfig, packet::SpaceId};
use tracing::trace;

/// Implements Datagram Packetization Layer Path Maximum Transmission Unit Discovery
///
/// See [`MtuDiscoveryConfig`] for details. XRAY-PATCH §18: like quic-go, one search per path, no
/// black hole detection: the discovered MTU never shrinks.
#[derive(Clone)]
pub(crate) struct MtuDiscovery {
    /// Detected MTU for the path
    current_mtu: u16,
    /// The state of the MTU discovery, if enabled
    state: Option<EnabledMtuDiscovery>,
}

impl MtuDiscovery {
    pub(crate) fn new(
        initial_plpmtu: u16,
        min_mtu: u16,
        peer_max_udp_payload_size: Option<u16>,
        config: MtuDiscoveryConfig,
    ) -> Self {
        debug_assert!(
            initial_plpmtu >= min_mtu,
            "initial_max_udp_payload_size must be at least {min_mtu}"
        );

        let mut mtud = Self {
            current_mtu: initial_plpmtu,
            state: Some(EnabledMtuDiscovery::new(config)),
        };

        // We might be migrating an existing connection to a new path, in which case the transport
        // parameters have already been transmitted, and we already know the value of
        // `peer_max_udp_payload_size`
        if let Some(peer_max_udp_payload_size) = peer_max_udp_payload_size {
            mtud.on_peer_max_udp_payload_size_received(peer_max_udp_payload_size);
        }

        mtud
    }

    /// MTU discovery will be disabled and the current MTU will be fixed to the provided value
    pub(crate) fn disabled(plpmtu: u16) -> Self {
        Self {
            current_mtu: plpmtu,
            state: None,
        }
    }

    pub(super) fn reset(&mut self, current_mtu: u16) {
        self.current_mtu = current_mtu;
        if let Some(state) = self.state.take() {
            self.state = Some(EnabledMtuDiscovery::new(state.config));
            self.on_peer_max_udp_payload_size_received(state.peer_max_udp_payload_size);
        }
    }

    /// Returns the current MTU
    pub(crate) fn current_mtu(&self) -> u16 {
        self.current_mtu
    }

    /// Returns the amount of bytes that should be sent as an MTU probe, if any
    pub(crate) fn poll_transmit(
        &mut self,
        now: Instant,
        rtt: Duration,
        next_pn: u64,
    ) -> Option<u16> {
        self.state
            .as_mut()
            .and_then(|state| state.poll_transmit(now, rtt, self.current_mtu, next_pn))
    }

    /// When the search sends its next probe, if one is waiting for its time
    pub(crate) fn next_probe_time(&self, rtt: Duration) -> Option<Instant> {
        match &self.state.as_ref()?.phase {
            Phase::Searching(state) if state.in_flight_probe.is_none() && !state.done() => {
                Some(state.last_probe_time + 5 * rtt)
            }
            _ => None,
        }
    }

    /// Notifies the [`MtuDiscovery`] that the peer's `max_udp_payload_size` transport parameter has
    /// been received
    pub(crate) fn on_peer_max_udp_payload_size_received(&mut self, peer_max_udp_payload_size: u16) {
        self.current_mtu = self.current_mtu.min(peer_max_udp_payload_size);

        if let Some(state) = self.state.as_mut() {
            // We should never send probes before the connection has been fully established and we
            // have received the peer's transport parameters.
            debug_assert!(
                !matches!(state.phase, Phase::Searching(_)),
                "Transport parameters received after MTU probing started"
            );
            state.peer_max_udp_payload_size = peer_max_udp_payload_size;
        }
    }

    /// Notifies the [`MtuDiscovery`] that a packet has been ACKed
    ///
    /// Returns true if the packet was an MTU probe
    pub(crate) fn on_acked(&mut self, space: SpaceId, pn: u64) -> bool {
        // MTU probes are only sent in application data space
        if space != SpaceId::Data {
            return false;
        }

        // Update the state of the MTU search
        if let Some(new_mtu) = self
            .state
            .as_mut()
            .and_then(|state| state.on_probe_acked(pn))
        {
            self.current_mtu = new_mtu;
            trace!(current_mtu = self.current_mtu, "new MTU detected");
            true
        } else {
            false
        }
    }

    /// Returns the packet number of the in-flight MTU probe, if any
    pub(crate) fn in_flight_mtu_probe(&self) -> Option<u64> {
        match &self.state {
            Some(EnabledMtuDiscovery {
                phase: Phase::Searching(search_state),
                ..
            }) => search_state.in_flight_probe,
            _ => None,
        }
    }

    /// Notifies the [`MtuDiscovery`] that the in-flight MTU probe was lost
    pub(crate) fn on_probe_lost(&mut self) {
        if let Some(state) = &mut self.state {
            state.on_probe_lost();
        }
    }
}

/// Additional state for enabled MTU discovery
#[derive(Debug, Clone)]
struct EnabledMtuDiscovery {
    phase: Phase,
    peer_max_udp_payload_size: u16,
    config: MtuDiscoveryConfig,
}

impl EnabledMtuDiscovery {
    fn new(config: MtuDiscoveryConfig) -> Self {
        Self {
            phase: Phase::Initial,
            peer_max_udp_payload_size: MAX_UDP_PAYLOAD,
            config,
        }
    }

    /// Returns the amount of bytes that should be sent as an MTU probe, if any
    fn poll_transmit(
        &mut self,
        now: Instant,
        rtt: Duration,
        current_mtu: u16,
        next_pn: u64,
    ) -> Option<u16> {
        if let Phase::Initial = self.phase {
            self.phase = Phase::Searching(SearchState::new(
                current_mtu,
                self.peer_max_udp_payload_size,
                &self.config,
                now,
            ));
        }

        let Phase::Searching(state) = &mut self.phase else {
            return None;
        };
        if state.in_flight_probe.is_some() {
            return None;
        }
        if state.done() {
            self.phase = Phase::Complete;
            return None;
        }
        let size = state.next_probe(now, rtt)?;
        state.in_flight_probe = Some(next_pn);
        Some(size)
    }

    /// Called when a packet is acknowledged in [`SpaceId::Data`]
    ///
    /// Returns the new `current_mtu` if the packet number corresponds to the in-flight MTU probe
    fn on_probe_acked(&mut self, pn: u64) -> Option<u16> {
        match &mut self.phase {
            Phase::Searching(state) if state.in_flight_probe == Some(pn) => {
                state.in_flight_probe = None;
                Some(state.on_probe_acked())
            }
            _ => None,
        }
    }

    /// Called when the in-flight MTU probe was lost
    fn on_probe_lost(&mut self) {
        if let Phase::Searching(state) = &mut self.phase {
            state.in_flight_probe = None;
            state.on_probe_lost();
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Phase {
    /// We haven't started polling yet
    Initial,
    /// We are currently searching for a higher PMTU
    Searching(SearchState),
    /// Searching has completed, for good (quic-go searches once)
    Complete,
}

/// XRAY-PATCH §17: quic-go's `mtuFinder`. One probe at a time, 5 RTTs after
/// the search started or the last probe went; it halves the gap to the
/// largest lost size kept (to the smallest after a loss) and stops within
/// `minimum_change + 1` bytes.
#[derive(Debug, Clone, Copy)]
struct SearchState {
    /// The largest acknowledged probe size, or the size the search started from
    min: u16,
    /// The smallest lost probe sizes ascending, the upper bound until lost
    /// probes push it out; [`NO_SIZE`] where unused
    lost: [u16; MAX_LOST_PROBES],
    last_probe_was_lost: bool,
    /// When the last probe was sent, or the search started
    last_probe_time: Instant,
    /// The minimum change to stop the current search
    minimum_change: u16,
    /// The UDP payload size we last sent a probe for
    last_probed_mtu: u16,
    /// Packet number of an in-flight probe (if any)
    in_flight_probe: Option<u64>,
}

impl SearchState {
    /// Creates a new search state from `lower_bound` (the upper bound is derived from the config
    /// and the peer's `max_udp_payload_size` transport parameter)
    fn new(
        lower_bound: u16,
        peer_max_udp_payload_size: u16,
        config: &MtuDiscoveryConfig,
        now: Instant,
    ) -> Self {
        let min = lower_bound.min(peer_max_udp_payload_size);
        let upper_bound = config.upper_bound.clamp(min, peer_max_udp_payload_size);
        Self {
            min,
            lost: [upper_bound, NO_SIZE, NO_SIZE],
            last_probe_was_lost: false,
            last_probe_time: now,
            minimum_change: config.minimum_change,
            last_probed_mtu: min,
            in_flight_probe: None,
        }
    }

    /// quic-go `max`: the largest lost size kept
    fn max(&self) -> u16 {
        self.lost
            .iter()
            .copied()
            .take_while(|size| *size != NO_SIZE)
            .last()
            .unwrap_or(self.min)
    }

    fn done(&self) -> bool {
        self.max().saturating_sub(self.min) <= self.minimum_change + 1
    }

    /// The next probe's size, once 5 RTTs passed since the last one
    fn next_probe(&mut self, now: Instant, rtt: Duration) -> Option<u16> {
        if now < self.last_probe_time + 5 * rtt {
            return None;
        }
        let upper = match self.last_probe_was_lost {
            true => self.lost[0],
            false => self.max(),
        };
        self.last_probe_time = now;
        self.last_probed_mtu = ((self.min as u32 + upper as u32) / 2) as u16;
        Some(self.last_probed_mtu)
    }

    fn on_probe_acked(&mut self) -> u16 {
        let size = self.last_probed_mtu;
        self.min = size;
        self.last_probe_was_lost = false;
        let larger = self.lost.iter().position(|lost| size < *lost).unwrap_or(0);
        self.lost.copy_within(larger.., 0);
        self.lost[MAX_LOST_PROBES - larger..].fill(NO_SIZE);
        size
    }

    fn on_probe_lost(&mut self) {
        let size = self.last_probed_mtu;
        self.last_probe_was_lost = true;
        if let Some(at) = self.lost.iter().position(|lost| size < *lost) {
            self.lost.copy_within(at..MAX_LOST_PROBES - 1, at + 1);
            self.lost[at] = size;
        }
    }
}

/// quic-go `maxLostMTUProbes`: the lost probe sizes a search keeps
const MAX_LOST_PROBES: usize = 3;
/// quic-go `InvalidByteCount`: an unused [`SearchState::lost`] slot
const NO_SIZE: u16 = u16::MAX;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Duration;
    use crate::MAX_UDP_PAYLOAD;
    use crate::packet::SpaceId;

    fn default_mtud() -> MtuDiscovery {
        let config = MtuDiscoveryConfig::default();
        MtuDiscovery::new(1_200, 1_200, None, config)
    }

    fn completed(mtud: &MtuDiscovery) -> bool {
        matches!(mtud.state.as_ref().unwrap().phase, Phase::Complete)
    }

    const RTT: Duration = Duration::from_millis(100);

    /// Drives mtud until it reaches `Phase::Completed`, a probe 5 RTTs after the last
    fn drive_to_completion(
        mtud: &mut MtuDiscovery,
        mut now: Instant,
        link_payload_size_limit: u16,
    ) -> Vec<u16> {
        let mut probed_sizes = Vec::new();
        assert_eq!(
            mtud.poll_transmit(now, RTT, 0),
            None,
            "a search starts without a probe"
        );
        for probe_pn in 1..100 {
            now += 5 * RTT;
            let result = mtud.poll_transmit(now, RTT, probe_pn);

            if completed(mtud) {
                break;
            }

            // "Send" next probe
            assert!(result.is_some());
            let probe_size = result.unwrap();
            probed_sizes.push(probe_size);

            if probe_size <= link_payload_size_limit {
                mtud.on_acked(SpaceId::Data, probe_pn);
            } else {
                mtud.on_probe_lost();
            }
        }
        probed_sizes
    }

    #[test]
    fn mtu_discovery_disabled_does_nothing() {
        let mut mtud = MtuDiscovery::disabled(1_200);
        let probe_size = mtud.poll_transmit(Instant::now(), RTT, 0);
        assert_eq!(probe_size, None);
    }

    #[test]
    fn mtu_discovery_with_peer_max_udp_payload_size_clamps_upper_bound() {
        let mut mtud = default_mtud();

        mtud.on_peer_max_udp_payload_size_received(1300);
        let probed_sizes = drive_to_completion(&mut mtud, Instant::now(), 1500);

        assert_eq!(mtud.state.as_ref().unwrap().peer_max_udp_payload_size, 1300);
        assert_eq!(mtud.current_mtu, 1287);
        let expected_probed_sizes = &[1250, 1275, 1287];
        assert_eq!(probed_sizes, expected_probed_sizes);
        assert!(completed(&mtud));
    }

    #[test]
    fn mtu_discovery_with_previous_peer_max_udp_payload_size_clamps_upper_bound() {
        let mut mtud = MtuDiscovery::new(1500, 1_200, Some(1400), MtuDiscoveryConfig::default());

        assert_eq!(mtud.current_mtu, 1400);
        assert_eq!(mtud.state.as_ref().unwrap().peer_max_udp_payload_size, 1400);

        let probed_sizes = drive_to_completion(&mut mtud, Instant::now(), 1500);

        assert_eq!(mtud.current_mtu, 1400);
        assert!(probed_sizes.is_empty());
        assert!(completed(&mtud));
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "Transport parameters received after MTU probing started")]
    fn mtu_discovery_with_peer_max_udp_payload_size_during_search_panics() {
        let mut mtud = default_mtud();
        assert!(mtud.poll_transmit(Instant::now(), RTT, 0).is_none());
        assert!(matches!(
            mtud.state.as_ref().unwrap().phase,
            Phase::Searching(_)
        ));
        mtud.on_peer_max_udp_payload_size_received(1300);
    }

    /// quic-go's search from its 1280-byte packets on a 1500-byte link, and
    /// on a 1300-byte one (sizes from quic-go `mtuFinder`).
    #[test]
    fn mtu_discovery_probes_like_quic_go() {
        for (limit, expected, mtu) in [
            (1500, &[1366, 1409, 1430, 1441][..], 1441),
            (
                1300,
                &[1366, 1323, 1301, 1290, 1328, 1295, 1311, 1298, 1310],
                1298,
            ),
        ] {
            let mut mtud = MtuDiscovery::new(1280, 1280, None, MtuDiscoveryConfig::default());
            assert_eq!(
                drive_to_completion(&mut mtud, Instant::now(), limit),
                expected
            );
            assert_eq!(mtud.current_mtu, mtu);
        }
    }

    /// quic-go sends a probe 5 RTTs after the search started or the last probe.
    #[test]
    fn mtu_discovery_waits_five_rtts_between_probes() {
        let mut mtud = default_mtud();
        let now = Instant::now();
        assert_eq!(mtud.poll_transmit(now, RTT, 1), None);
        assert_eq!(
            mtud.poll_transmit(now + 5 * RTT - Duration::from_millis(1), RTT, 1),
            None
        );
        assert_eq!(mtud.poll_transmit(now + 5 * RTT, RTT, 1), Some(1326));
        mtud.on_acked(SpaceId::Data, 1);
        assert_eq!(mtud.poll_transmit(now + 9 * RTT, RTT, 2), None);
        assert_eq!(mtud.poll_transmit(now + 10 * RTT, RTT, 2), Some(1389));
    }

    #[test]
    fn mtu_discovery_with_1500_limit() {
        let mut mtud = default_mtud();

        let probed_sizes = drive_to_completion(&mut mtud, Instant::now(), 1500);

        let expected_probed_sizes = &[1326, 1389, 1420, 1436];
        assert_eq!(probed_sizes, expected_probed_sizes);
        assert_eq!(mtud.current_mtu, 1436);
        assert!(completed(&mtud));
    }

    #[test]
    fn mtu_discovery_no_lost_probes_finds_maximum_udp_payload() {
        let mut config = MtuDiscoveryConfig::default();
        config.upper_bound(MAX_UDP_PAYLOAD);
        let mut mtud = MtuDiscovery::new(1200, 1200, None, config);

        drive_to_completion(&mut mtud, Instant::now(), u16::MAX);

        assert_eq!(mtud.current_mtu, 65511);
        assert!(completed(&mtud));
    }

    /// XRAY-PATCH §18: quic-go searches once; a finished search never runs again.
    #[test]
    fn mtu_discovery_never_runs_again() {
        let mut mtud = default_mtud();
        let now = Instant::now();
        drive_to_completion(&mut mtud, now, 1_500);
        let later = now + Duration::from_secs(3600);
        assert_eq!(mtud.poll_transmit(later, RTT, 1_000), None);
        assert_eq!(mtud.next_probe_time(RTT), None);
        assert!(completed(&mtud));
    }
}
