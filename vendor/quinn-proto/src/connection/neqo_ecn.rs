//! neqo's ECN validation (quic patch 27, `neqo-transport` `ecn::Info`),
//! which a [`crate::ClientShape::Firefox`] client follows instead of quinn's:
//! no marks until the handshake is confirmed, ECT(0) on the next 10
//! datagrams, then none until an ACK's counts show the path is capable.

use crate::frame::EcnCounts;

/// Datagrams marked to test the path (neqo `TEST_COUNT`)
const PROBES: usize = 10;
/// Marked packets lost, none of them acked, that fail the test (neqo
/// `TEST_COUNT_INITIAL_PHASE`)
const PROBES_LOST: usize = 3;

/// neqo `ValidationState`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum State {
    /// Not marking until the handshake is confirmed
    NotStarted,
    /// Marking the first `PROBES` datagrams
    Testing {
        sent: usize,
        acked: usize,
        lost: usize,
    },
    /// Not marking until an ACK's counts are validated
    Unknown,
    /// Marking
    Capable,
    /// Not marking again
    Failed,
}

#[derive(Debug, Clone)]
pub(super) struct NeqoEcn {
    pub(super) state: State,
    /// The largest packet number newly acked by the last ACK validated
    largest_acked: u64,
    /// That ACK's counts
    baseline: EcnCounts,
}

impl NeqoEcn {
    pub(super) fn new() -> Self {
        Self {
            state: State::NotStarted,
            largest_acked: 0,
            baseline: EcnCounts::ZERO,
        }
    }

    /// The handshake is confirmed (neqo `start`)
    pub(super) fn start(&mut self) {
        if self.state == State::NotStarted {
            self.state = State::Testing {
                sent: 0,
                acked: 0,
                lost: 0,
            };
        }
    }

    /// Whether datagrams are marked ECT(0) (neqo `is_marking`)
    pub(super) fn marking(&self) -> bool {
        matches!(self.state, State::Testing { .. } | State::Capable)
    }

    /// The test's datagrams still to send, so that a GSO batch ends at the last
    pub(super) fn probes_left(&self) -> Option<usize> {
        match self.state {
            State::Testing { sent, .. } => Some(PROBES - sent),
            _ => None,
        }
    }

    /// `n` datagrams were sent (neqo `on_packet_sent`)
    pub(super) fn on_sent(&mut self, n: usize) {
        if let State::Testing { sent, .. } = &mut self.state {
            *sent += n;
            if *sent >= PROBES {
                self.state = State::Unknown;
            }
        }
    }

    /// `n` marked packets were lost (neqo `lost_ecn`)
    pub(super) fn on_lost(&mut self, n: usize) {
        if let State::Testing { acked, lost, .. } = &mut self.state {
            *lost += n;
            if *acked == 0 && *lost >= PROBES_LOST {
                self.state = State::Failed;
            }
        }
    }

    /// An ACK newly acked packets up to `largest`, `marked` of them sent
    /// ECT(0), with `counts` (neqo `acked_ecn`, `on_packets_acked`). Returns
    /// whether it reports new CE marks on a capable path.
    pub(super) fn on_ack(
        &mut self,
        largest: u64,
        marked: usize,
        counts: Option<EcnCounts>,
    ) -> bool {
        if let State::Testing { acked, .. } = &mut self.state {
            *acked += marked;
        }
        // Only an ACK that raises the largest acked is validated, and only
        // once the test is over.
        if largest <= self.largest_acked || !matches!(self.state, State::Unknown | State::Capable) {
            return false;
        }
        let Some(counts) = counts else {
            self.state = State::Failed;
            return false;
        };
        let prev = self.baseline;
        let new_marks = counts.ect0.saturating_sub(prev.ect0) + counts.ce.saturating_sub(prev.ce);
        if new_marks < marked as u64 || counts.ect1 > prev.ect1 {
            self.state = State::Failed;
        } else {
            self.state = State::Capable;
        }
        self.baseline = counts;
        self.largest_acked = largest;
        self.state == State::Capable && counts.ce > prev.ce
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counts(ect0: u64, ce: u64) -> Option<EcnCounts> {
        Some(EcnCounts { ect0, ect1: 0, ce })
    }

    fn tested() -> NeqoEcn {
        let mut ecn = NeqoEcn::new();
        ecn.start();
        ecn.on_sent(PROBES);
        ecn
    }

    #[test]
    fn marks_ten_datagrams_once_confirmed() {
        let mut ecn = NeqoEcn::new();
        ecn.on_sent(5);
        assert!(!ecn.marking());
        ecn.start();
        for left in (1..=10).rev() {
            assert!(ecn.marking());
            assert_eq!(ecn.probes_left(), Some(left));
            ecn.on_sent(1);
        }
        assert_eq!(ecn.state, State::Unknown);
        assert!(!ecn.marking());
        ecn.start();
        assert_eq!(ecn.state, State::Unknown);
    }

    #[test]
    fn an_ack_during_the_test_validates_nothing() {
        let mut ecn = NeqoEcn::new();
        ecn.start();
        ecn.on_sent(3);
        assert!(!ecn.on_ack(2, 3, None));
        ecn.on_sent(PROBES - 3);
        assert_eq!(ecn.state, State::Unknown);
    }

    #[test]
    fn counts_make_the_path_capable_and_none_fail_it() {
        let mut ecn = tested();
        assert!(!ecn.on_ack(5, 4, counts(4, 0)));
        assert_eq!(ecn.state, State::Capable);
        // Not raising the largest acked: ignored.
        assert!(!ecn.on_ack(5, 1, None));
        assert!(ecn.on_ack(9, 2, counts(5, 1)));
        assert_eq!(ecn.state, State::Capable);
        assert!(!ecn.on_ack(12, 1, None));
        assert_eq!(ecn.state, State::Failed);

        // No counts fail it even when no marked packet is newly acked.
        let mut ecn = tested();
        ecn.on_ack(5, 0, None);
        assert_eq!(ecn.state, State::Failed);
        ecn.on_ack(9, 0, counts(9, 0));
        assert_eq!(ecn.state, State::Failed);
    }

    #[test]
    fn bleached_or_ect1_counts_fail_the_path() {
        let mut ecn = tested();
        ecn.on_ack(5, 4, counts(3, 0));
        assert_eq!(ecn.state, State::Failed);

        let mut ecn = tested();
        ecn.on_ack(
            5,
            4,
            Some(EcnCounts {
                ect0: 4,
                ect1: 1,
                ce: 0,
            }),
        );
        assert_eq!(ecn.state, State::Failed);
    }

    #[test]
    fn three_marked_packets_lost_before_one_is_acked_fail_the_test() {
        let mut ecn = NeqoEcn::new();
        ecn.start();
        ecn.on_sent(4);
        ecn.on_lost(2);
        assert!(ecn.marking());
        ecn.on_lost(1);
        assert_eq!(ecn.state, State::Failed);
        assert!(!ecn.marking());

        let mut ecn = NeqoEcn::new();
        ecn.start();
        ecn.on_sent(4);
        ecn.on_ack(1, 1, None);
        ecn.on_lost(3);
        assert!(ecn.marking());
    }
}
