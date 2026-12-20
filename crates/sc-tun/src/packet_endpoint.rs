//! Cross-platform in-memory raw Layer-3 (IPv4 / IPv6) packet bridge (`PacketEndpoint`)
//! with dual packet-count and byte-budget bounds, non-destructive `BufferTooSmall` peek,
//! zero preallocation, and Tokio-safe blocking `Condvar` receive.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use parking_lot::{Condvar, Mutex};
use sc_types::{Result, ScError};
use tokio::sync::Notify;
use tokio::sync::futures::Notified;

/// Default maximum Layer-3 IP packet size accepted by [`PacketEndpoint`].
pub const DEFAULT_MAX_PACKET_SIZE: usize = 65_535;

/// Status code returned by [`PacketEndpoint`] send and receive operations (ABI-stable `i32`).
#[repr(i32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketStatus {
    Ok = 0,
    Empty = 1,
    Full = 2,
    Closed = 3,
    Invalid = 4,
    TooLarge = 5,
    BufferTooSmall = 6,
}

struct BoundedPacketQueue {
    packets: VecDeque<Vec<u8>>,
    queued_bytes: usize,
    closed: bool,
}

impl BoundedPacketQueue {
    fn new() -> Self {
        // Grow on demand without preallocating `max_packets` upfront.
        Self {
            packets: VecDeque::new(),
            queued_bytes: 0,
            closed: false,
        }
    }

    fn clear_and_close(&mut self) {
        self.closed = true;
        self.packets.clear();
        self.packets.shrink_to_fit();
        self.queued_bytes = 0;
    }
}

/// Validate a raw Layer-3 IPv4 or IPv6 packet header and exact length consistency.
pub fn validate_raw_ip_packet(packet: &[u8]) -> bool {
    let Some(&first) = packet.first() else {
        return false;
    };
    let len = packet.len();
    match first >> 4 {
        4 => {
            if len < 20 {
                return false;
            }
            let ihl = (first & 0x0f) as usize;
            if ihl < 5 {
                return false;
            }
            let hdr_len = ihl * 4;
            if hdr_len > len {
                return false;
            }
            let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
            total_len == len
        }
        6 => {
            if len < 40 {
                return false;
            }
            let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
            40usize.checked_add(payload_len) == Some(len)
        }
        _ => false,
    }
}

/// Bidirectional bounded raw Layer-3 packet bridge between a host packet tunnel flow and `sc-tun`.
pub struct PacketEndpoint {
    max_packets: usize,
    max_bytes: usize,
    max_packet_size: usize,
    ingress: Mutex<BoundedPacketQueue>,
    ingress_notify: Notify,
    egress: Mutex<BoundedPacketQueue>,
    egress_cv: Condvar,
    closed: AtomicBool,
    output_dropped: AtomicU64,
}

impl PacketEndpoint {
    /// Create a new [`PacketEndpoint`] enforcing `max_packets`, `max_bytes`, and `max_packet_size`
    /// independently on both ingress (host -> stack) and egress (stack -> host) queues.
    pub fn new(
        max_packets: usize,
        max_bytes: usize,
        max_packet_size: usize,
    ) -> Result<Arc<Self>> {
        if max_packets == 0 || max_bytes == 0 || max_packet_size == 0 {
            return Err(ScError::Config(
                "PacketEndpoint requires max_packets > 0, max_bytes > 0, and max_packet_size > 0"
                    .into(),
            ));
        }
        Ok(Arc::new(Self {
            max_packets,
            max_bytes,
            max_packet_size,
            ingress: Mutex::new(BoundedPacketQueue::new()),
            ingress_notify: Notify::new(),
            egress: Mutex::new(BoundedPacketQueue::new()),
            egress_cv: Condvar::new(),
            closed: AtomicBool::new(false),
            output_dropped: AtomicU64::new(0),
        }))
    }

    #[inline]
    pub fn max_packets(&self) -> usize {
        self.max_packets
    }

    #[inline]
    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    #[inline]
    pub fn max_packet_size(&self) -> usize {
        self.max_packet_size
    }

    #[inline]
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    #[inline]
    pub fn output_dropped(&self) -> u64 {
        self.output_dropped.load(Ordering::Relaxed)
    }

    /// Non-blocking host -> TUN stack ingress enqueue.
    pub fn send_packet(&self, packet: &[u8]) -> PacketStatus {
        let len = packet.len();
        if len == 0 {
            return PacketStatus::Invalid;
        }
        if len > self.max_packet_size || len > self.max_bytes {
            return PacketStatus::TooLarge;
        }
        if !validate_raw_ip_packet(packet) {
            return PacketStatus::Invalid;
        }

        let mut ing = self.ingress.lock();
        if ing.closed {
            return PacketStatus::Closed;
        }
        if ing.packets.len().saturating_add(1) > self.max_packets
            || ing.queued_bytes.saturating_add(len) > self.max_bytes
        {
            return PacketStatus::Full;
        }
        ing.queued_bytes += len;
        ing.packets.push_back(packet.to_vec());
        drop(ing);

        self.ingress_notify.notify_one();
        PacketStatus::Ok
    }

    /// Host <- TUN stack egress dequeue with optional `Condvar` wait and non-destructive
    /// [`PacketStatus::BufferTooSmall`] front-of-queue peek.
    ///
    /// Returns `(PacketStatus::Invalid, 0)` immediately if a non-zero `timeout` is requested
    /// while executing inside an active Tokio runtime context.
    pub fn recv_packet(
        &self,
        buffer: &mut [u8],
        timeout: Option<Duration>,
    ) -> (PacketStatus, usize) {
        if timeout.is_some_and(|d| !d.is_zero()) && tokio::runtime::Handle::try_current().is_ok() {
            return (PacketStatus::Invalid, 0);
        }

        let deadline = timeout
            .filter(|d| !d.is_zero())
            .and_then(|d| Instant::now().checked_add(d));
        let mut eg = self.egress.lock();

        loop {
            if let Some(front) = eg.packets.front() {
                let pkt_len = front.len();
                if pkt_len > buffer.len() {
                    return (PacketStatus::BufferTooSmall, pkt_len);
                }
                if let Some(pkt) = eg.packets.pop_front() {
                    eg.queued_bytes = eg.queued_bytes.saturating_sub(pkt.len());
                    buffer[..pkt.len()].copy_from_slice(&pkt);
                    return (PacketStatus::Ok, pkt.len());
                }
            }

            if eg.closed {
                return (PacketStatus::Closed, 0);
            }

            match deadline {
                None => return (PacketStatus::Empty, 0),
                Some(dl) => {
                    if Instant::now() >= dl {
                        return (PacketStatus::Empty, 0);
                    }
                    let wait_res = self.egress_cv.wait_until(&mut eg, dl);
                    if wait_res.timed_out() && eg.packets.is_empty() {
                        return if eg.closed {
                            (PacketStatus::Closed, 0)
                        } else {
                            (PacketStatus::Empty, 0)
                        };
                    }
                }
            }
        }
    }

    /// Non-blocking stack-side dequeue of the next raw Layer-3 ingress IP packet.
    pub fn stack_try_recv(&self) -> Option<Vec<u8>> {
        let mut ing = self.ingress.lock();
        let pkt = ing.packets.pop_front()?;
        ing.queued_bytes = ing.queued_bytes.saturating_sub(pkt.len());
        Some(pkt)
    }

    /// Future resolved when new ingress packets arrive or the endpoint closes.
    pub fn stack_notified(&self) -> Notified<'_> {
        self.ingress_notify.notified()
    }

    /// Non-blocking stack-side enqueue of an outgoing raw Layer-3 egress IP packet.
    ///
    /// Returns `false` if closed or tail-dropped due to `max_packet_size`, `max_packets`,
    /// or `max_bytes` (incrementing [`Self::output_dropped`] on tail-drop while keeping
    /// already-queued packets intact and ordered).
    pub fn stack_send(&self, pkt: Vec<u8>) -> bool {
        let mut eg = self.egress.lock();
        if eg.closed {
            return false;
        }
        let len = pkt.len();
        if len == 0
            || len > self.max_packet_size
            || eg.packets.len().saturating_add(1) > self.max_packets
            || eg.queued_bytes.saturating_add(len) > self.max_bytes
        {
            self.output_dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        eg.queued_bytes += len;
        eg.packets.push_back(pkt);
        drop(eg);

        self.egress_cv.notify_one();
        true
    }

    /// Idempotently close both queues, release buffered packets, reset byte counters,
    /// and wake all waiting host threads and async TUN tasks.
    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        {
            let mut ing = self.ingress.lock();
            ing.clear_and_close();
        }
        self.ingress_notify.notify_waiters();
        self.ingress_notify.notify_one();

        {
            let mut eg = self.egress.lock();
            eg.clear_and_close();
        }
        self.egress_cv.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utun::build_udp_ip_packet;

    #[test]
    fn test_packet_endpoint_bounds_peek_validation_and_close() {
        assert!(PacketEndpoint::new(0, 1024, 1500).is_err());
        assert!(PacketEndpoint::new(8, 0, 1500).is_err());
        assert!(PacketEndpoint::new(8, 1024, 0).is_err());

        let ep = PacketEndpoint::new(2, 90, 1500).expect("valid endpoint");
        assert_eq!(ep.send_packet(&[]), PacketStatus::Invalid);
        assert_eq!(ep.send_packet(&[0x45; 19]), PacketStatus::Invalid);
        assert_eq!(ep.send_packet(&[0x60; 39]), PacketStatus::Invalid);

        let p40 = build_udp_ip_packet(
            "10.0.0.2:12345".parse().expect("addr"),
            "1.1.1.1:53".parse().expect("addr"),
            &[0xaa; 12],
            1,
        )
        .expect("udp40");
        assert_eq!(p40.len(), 40);

        let p100 = build_udp_ip_packet(
            "10.0.0.2:12345".parse().expect("addr"),
            "1.1.1.1:53".parse().expect("addr"),
            &[0xbb; 72],
            2,
        )
        .expect("udp100");
        assert_eq!(p100.len(), 100);
        assert_eq!(ep.send_packet(&p100), PacketStatus::TooLarge);

        // Enqueue 2 x 40B = 80B <= 90B, 2 <= max_packets(2)
        assert_eq!(ep.send_packet(&p40), PacketStatus::Ok);
        assert_eq!(ep.send_packet(&p40), PacketStatus::Ok);
        // 3rd packet hits max_packets == 2
        let p28 = build_udp_ip_packet(
            "10.0.0.2:12345".parse().expect("addr"),
            "1.1.1.1:53".parse().expect("addr"),
            &[],
            3,
        )
        .expect("udp28");
        assert_eq!(ep.send_packet(&p28), PacketStatus::Full);

        // Pop one (remaining: 1 pkt, 40B), then 60B packet hits max_bytes(90) with Full!
        assert_eq!(ep.stack_try_recv().as_deref(), Some(p40.as_slice()));
        let p60 = build_udp_ip_packet(
            "10.0.0.2:12345".parse().expect("addr"),
            "1.1.1.1:53".parse().expect("addr"),
            &[0xcc; 32],
            4,
        )
        .expect("udp60");
        assert_eq!(ep.send_packet(&p60), PacketStatus::Full);
        assert_eq!(ep.stack_try_recv().as_deref(), Some(p40.as_slice()));
        assert!(ep.stack_try_recv().is_none());

        // Egress non-destructive peek & tail-drop counter
        assert!(ep.stack_send(p40.clone()));
        assert!(ep.stack_send(p28.clone()));
        assert!(!ep.stack_send(p28.clone()));
        assert_eq!(ep.output_dropped(), 1);

        let mut tiny = [0u8; 16];
        assert_eq!(
            ep.recv_packet(&mut tiny, None),
            (PacketStatus::BufferTooSmall, 40)
        );
        let mut full_buf = [0u8; 128];
        let (st1, n1) = ep.recv_packet(&mut full_buf, None);
        assert_eq!((st1, n1), (PacketStatus::Ok, 40));
        assert_eq!(&full_buf[..n1], p40.as_slice());

        let (st2, n2) = ep.recv_packet(&mut full_buf, None);
        assert_eq!((st2, n2), (PacketStatus::Ok, 28));
        assert_eq!(&full_buf[..n2], p28.as_slice());
        assert_eq!(
            ep.recv_packet(&mut full_buf, Some(Duration::from_millis(5))),
            (PacketStatus::Empty, 0)
        );

        ep.close();
        assert!(ep.is_closed());
        assert_eq!(ep.send_packet(&p28), PacketStatus::Closed);
        assert_eq!(ep.recv_packet(&mut full_buf, None), (PacketStatus::Closed, 0));
    }
}
