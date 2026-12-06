//! Routing engine: GeoIP/GeoSite/filter.dat loader, HTTP/TLS/QUIC sniffer, DNS/DoH/SafeSearch, Balancers & Observatory.

pub mod balancer;
pub mod dns;
pub mod geodata;
pub mod router;
pub mod sniffer;

pub use balancer::{Balancer, ObservatoryTable};
pub use dns::RouterDnsResolver;
pub use sc_types::{
    DnsResolver, HostOverride, Result, RouteContext, TargetAddr, TrafficDispatcher,
};
pub use router::RouterEngine;
pub use sniffer::{QuicInitialAssembler, QuicSniffStatus, SniffResult};
