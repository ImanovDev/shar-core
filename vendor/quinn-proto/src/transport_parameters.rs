//! QUIC connection transport parameters
//!
//! The `TransportParameters` type is used to represent the transport parameters
//! negotiated by peers while establishing a QUIC connection. This process
//! occurs as part of the establishment of the TLS session. As such, the types
//! contained in this modules should generally only be referred to by custom
//! implementations of the `crypto::Session` trait.

use std::{
    convert::TryFrom,
    net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6},
};

use bytes::{Buf, BufMut};
use rand::{seq::SliceRandom as _, Rng, RngExt};
use thiserror::Error;

use crate::{
    cid_generator::ConnectionIdGenerator,
    cid_queue::CidQueue,
    coding::{BufExt, BufMutExt, UnexpectedEnd},
    config::{ClientShape, EndpointConfig, ServerConfig, ServerShape, TransportConfig},
    shared::ConnectionId,
    Duration, ResetToken, Side, TransportError, VarInt, LOC_CID_COUNT, MAX_CID_SIZE,
    MAX_STREAM_COUNT, RESET_TOKEN_SIZE, TIMER_GRANULARITY,
};

// Apply a given macro to a list of all the transport parameters having integer types, along with
// their codes and default values. Using this helps us avoid error-prone duplication of the
// contained information across decoding, encoding, and the `Default` impl. Whenever we want to do
// something with transport parameters, we'll handle the bulk of cases by writing a macro that
// takes a list of arguments in this form, then passing it to this macro.
macro_rules! apply_params {
    ($macro:ident) => {
        $macro! {
            // #[doc] name (id) = default,
            /// Milliseconds, disabled if zero
            max_idle_timeout(MaxIdleTimeout) = 0,
            /// Limits the size of UDP payloads that the endpoint is willing to receive
            max_udp_payload_size(MaxUdpPayloadSize) = 65527,

            /// Initial value for the maximum amount of data that can be sent on the connection
            initial_max_data(InitialMaxData) = 0,
            /// Initial flow control limit for locally-initiated bidirectional streams
            initial_max_stream_data_bidi_local(InitialMaxStreamDataBidiLocal) = 0,
            /// Initial flow control limit for peer-initiated bidirectional streams
            initial_max_stream_data_bidi_remote(InitialMaxStreamDataBidiRemote) = 0,
            /// Initial flow control limit for unidirectional streams
            initial_max_stream_data_uni(InitialMaxStreamDataUni) = 0,

            /// Initial maximum number of bidirectional streams the peer may initiate
            initial_max_streams_bidi(InitialMaxStreamsBidi) = 0,
            /// Initial maximum number of unidirectional streams the peer may initiate
            initial_max_streams_uni(InitialMaxStreamsUni) = 0,

            /// Exponent used to decode the ACK Delay field in the ACK frame
            ack_delay_exponent(AckDelayExponent) = 3,
            /// Maximum amount of time in milliseconds by which the endpoint will delay sending
            /// acknowledgments
            max_ack_delay(MaxAckDelay) = 25,
            /// Maximum number of connection IDs from the peer that an endpoint is willing to store
            active_connection_id_limit(ActiveConnectionIdLimit) = 2,
        }
    };
}

macro_rules! make_struct {
    {$($(#[$doc:meta])* $name:ident ($id:ident) = $default:expr,)*} => {
        /// Transport parameters used to negotiate connection-level preferences between peers
        #[derive(Debug, Copy, Clone, Eq, PartialEq)]
        pub struct TransportParameters {
            $($(#[$doc])* pub(crate) $name : VarInt,)*

            /// Does the endpoint support active connection migration
            pub(crate) disable_active_migration: bool,
            /// Maximum size for datagram frames
            pub(crate) max_datagram_frame_size: Option<VarInt>,
            /// The value that the endpoint included in the Source Connection ID field of the first
            /// Initial packet it sends for the connection
            pub(crate) initial_src_cid: Option<ConnectionId>,
            /// The endpoint is willing to receive QUIC packets containing any value for the fixed
            /// bit
            pub(crate) grease_quic_bit: bool,

            /// Minimum amount of time in microseconds by which the endpoint is able to delay
            /// sending acknowledgments
            ///
            /// If a value is provided, it implies that the endpoint supports QUIC Acknowledgement
            /// Frequency
            pub(crate) min_ack_delay: Option<VarInt>,

            // Server-only
            /// The value of the Destination Connection ID field from the first Initial packet sent
            /// by the client
            pub(crate) original_dst_cid: Option<ConnectionId>,
            /// The value that the server included in the Source Connection ID field of a Retry
            /// packet
            pub(crate) retry_src_cid: Option<ConnectionId>,
            /// Token used by the client to verify a stateless reset from the server
            pub(crate) stateless_reset_token: Option<ResetToken>,
            /// The server's preferred address for communication after handshake completion
            pub(crate) preferred_address: Option<PreferredAddress>,
            /// The randomly generated reserved transport parameter to sustain future extensibility
            /// of transport parameter extensions.
            /// When present, it is included during serialization but ignored during deserialization.
            pub(crate) grease_transport_parameter: Option<ReservedTransportParameter>,

            /// Defines the order in which transport parameters are serialized.
            ///
            /// This field is initialized only for outgoing `TransportParameters` instances and
            /// is set to `None` for `TransportParameters` received from a peer.
            pub(crate) write_order: Option<[u8; TransportParameterId::SUPPORTED.len()]>,

            /// Whose encoding a client's parameters take (quic patch 7)
            pub(crate) client_shape: ClientShape,
            /// Whose encoding a server's parameters take (quic patch 23)
            pub(crate) server_shape: ServerShape,
            /// The random parts of a [`ClientShape::Chrome`] encoding
            pub(crate) chrome: Option<ChromeDraw>,
            /// The GREASE version of a [`ClientShape::Firefox`] encoding
            pub(crate) firefox_grease_version: Option<u32>,
        }

        // We deliberately don't implement the `Default` trait, since that would be public, and
        // downstream crates should never construct `TransportParameters` except by decoding those
        // supplied by a peer.
        impl TransportParameters {
            /// Standard defaults, used if the peer does not supply a given parameter.
            pub(crate) fn default() -> Self {
                Self {
                    $($name: VarInt::from_u32($default),)*

                    disable_active_migration: false,
                    max_datagram_frame_size: None,
                    initial_src_cid: None,
                    grease_quic_bit: false,
                    min_ack_delay: None,

                    original_dst_cid: None,
                    retry_src_cid: None,
                    stateless_reset_token: None,
                    preferred_address: None,
                    grease_transport_parameter: None,
                    write_order: None,
                    client_shape: ClientShape::Quinn,
                    server_shape: ServerShape::Quinn,
                    chrome: None,
                    firefox_grease_version: None,
                }
            }
        }
    }
}

apply_params!(make_struct);

impl TransportParameters {
    pub(crate) fn new(
        config: &TransportConfig,
        endpoint_config: &EndpointConfig,
        cid_gen: &dyn ConnectionIdGenerator,
        initial_src_cid: ConnectionId,
        server_config: Option<&ServerConfig>,
        rng: &mut impl Rng,
    ) -> Self {
        let params = Self {
            initial_src_cid: Some(initial_src_cid),
            initial_max_streams_bidi: config.max_concurrent_bidi_streams,
            initial_max_streams_uni: config.max_concurrent_uni_streams,
            initial_max_data: config.receive_window,
            initial_max_stream_data_bidi_local: config.stream_receive_window,
            initial_max_stream_data_bidi_remote: config.stream_receive_window,
            initial_max_stream_data_uni: config.stream_receive_window,
            max_udp_payload_size: endpoint_config.max_udp_payload_size,
            max_idle_timeout: config.max_idle_timeout.unwrap_or(VarInt(0)),
            disable_active_migration: server_config.is_some_and(|c| !c.migration),
            active_connection_id_limit: if cid_gen.cid_len() == 0 {
                2 // i.e. default, i.e. unsent
            } else {
                CidQueue::LEN as u32
            }
            .into(),
            max_datagram_frame_size: config.datagram_receive_buffer_size.map(|x| {
                match config.max_datagram_frame_size {
                    Some(size) => VarInt::from_u64(size).unwrap_or(VarInt::MAX),
                    None => (x.min(u16::MAX.into()) as u16).into(),
                }
            }),
            grease_quic_bit: endpoint_config.grease_quic_bit,
            min_ack_delay: Some(
                VarInt::from_u64(u64::try_from(TIMER_GRANULARITY.as_micros()).unwrap()).unwrap(),
            ),
            grease_transport_parameter: Some(ReservedTransportParameter::random(rng)),
            write_order: Some({
                let mut order = std::array::from_fn(|i| i as u8);
                order.shuffle(rng);
                order
            }),
            ..Self::default()
        };
        let mut params = match server_config {
            None => params.shaped(config, rng),
            Some(_) => params.server_shaped(config),
        };
        // quic patch 40: the connection keeps to these.
        if let Some((delay, exponent)) = config.local_ack_delay {
            params.max_ack_delay = VarInt(delay.as_millis() as u64);
            params.ack_delay_exponent = VarInt(exponent.into());
        }
        params
    }

    /// The values an nginx server advertises (quic patch 23).
    fn server_shaped(mut self, config: &TransportConfig) -> Self {
        if config.server_shape == ServerShape::Nginx {
            self.server_shape = ServerShape::Nginx;
            self.grease_transport_parameter = None;
            self.grease_quic_bit = false;
            self.min_ack_delay = None;
            self.write_order = None;
            self.active_connection_id_limit = VarInt(2);
        }
        self
    }

    /// The values a quic-go or Chrome-parroting client advertises
    /// (`connection.go` and `chrome_parrot.go` of apernet/quic-go); each is
    /// at most what quinn honours.
    fn shaped(mut self, config: &TransportConfig, rng: &mut impl Rng) -> Self {
        self.client_shape = config.client_shape;
        match config.client_shape {
            ClientShape::Quinn => return self,
            ClientShape::QuicGo => {
                // `protocol.MaxPacketBufferSize`, `MaxAckDelayInclGranularity`,
                // `MaxActiveConnectionIDs` and `wire.MaxDatagramSize`.
                self.max_udp_payload_size = VarInt(1452);
                self.max_ack_delay = VarInt(26);
                self.active_connection_id_limit = VarInt(4);
                self.max_datagram_frame_size = (config.datagram_receive_buffer_size.is_some()
                    && !config.omit_max_datagram_frame_size)
                    .then(|| {
                        (config.max_datagram_frame_size).map_or(VarInt(16383), |s| {
                            VarInt::from_u64(s).unwrap_or(VarInt::MAX)
                        })
                    });
                let id = 27 + 31 * u64::from(rng.random::<u8>());
                let len = usize::from(rng.random::<u8>() % 16);
                self.grease_transport_parameter =
                    Some(ReservedTransportParameter::new(id, len, rng));
            }
            ClientShape::Chrome | ClientShape::Chrome120 => {
                self.max_udp_payload_size = VarInt(1472);
                self.max_ack_delay = VarInt(25);
                self.ack_delay_exponent = VarInt(3);
                self.active_connection_id_limit = VarInt(2);
                self.max_datagram_frame_size = Some(VarInt(65536));
                // An id that fills a whole 8-byte varint.
                const N_MIN: u64 = ((1 << 30) - 27 + 30) / 31;
                const N_MAX: u64 = ((1 << 62) - 1 - 27) / 31;
                let id = 31 * rng.random_range(N_MIN..N_MAX) + 27;
                let len = rng.random_range(0..16);
                self.grease_transport_parameter =
                    Some(ReservedTransportParameter::new(id, len, rng));
                let mut order: [u8; CHROME_PARAMS] = std::array::from_fn(|i| i as u8);
                order.shuffle(rng);
                // A reserved `0x?a?a?a?a` version.
                let grease_version = rng.random::<u32>() & 0xf0f0_f0f0 | 0x0a0a_0a0a;
                self.chrome = Some(ChromeDraw {
                    order,
                    grease_version,
                    grease_version_first: rng.random(),
                });
            }
            ClientShape::Firefox | ClientShape::Firefox148 => {
                // neqo's defaults as Firefox 156 sends them (quic patch 22);
                // the connection honours each (`FIREFOX_PEER_STREAM_DATA`,
                // `FIREFOX_MAX_ACK_DELAY`, `FIREFOX_CID_LIMIT`).
                self.initial_max_stream_data_bidi_remote = self
                    .initial_max_stream_data_bidi_remote
                    .min(VarInt(FIREFOX_PEER_STREAM_DATA));
                self.initial_max_stream_data_uni = self
                    .initial_max_stream_data_uni
                    .min(VarInt(FIREFOX_PEER_STREAM_DATA));
                self.max_ack_delay = VarInt(FIREFOX_MAX_ACK_DELAY.as_millis() as u64);
                self.active_connection_id_limit = VarInt(FIREFOX_CID_LIMIT as u64);
                self.max_datagram_frame_size = config
                    .datagram_receive_buffer_size
                    .map(|_| VarInt(u16::MAX.into()));
                self.grease_transport_parameter = None;
                // neqo `set_versions`: a reserved `0x?a?a?a?a` version.
                self.firefox_grease_version = Some(rng.random::<u32>() & 0xf0f0_f0f0 | 0x0a0a_0a0a);
            }
        }
        self.min_ack_delay = None;
        self.grease_quic_bit = false;
        self
    }

    /// Check that these parameters are legal when resuming from
    /// certain cached parameters
    pub(crate) fn validate_resumption_from(&self, cached: &Self) -> Result<(), TransportError> {
        if cached.active_connection_id_limit > self.active_connection_id_limit
            || cached.initial_max_data > self.initial_max_data
            || cached.initial_max_stream_data_bidi_local > self.initial_max_stream_data_bidi_local
            || cached.initial_max_stream_data_bidi_remote > self.initial_max_stream_data_bidi_remote
            || cached.initial_max_stream_data_uni > self.initial_max_stream_data_uni
            || cached.initial_max_streams_bidi > self.initial_max_streams_bidi
            || cached.initial_max_streams_uni > self.initial_max_streams_uni
            || cached.max_datagram_frame_size > self.max_datagram_frame_size
            || cached.grease_quic_bit && !self.grease_quic_bit
        {
            return Err(TransportError::PROTOCOL_VIOLATION(
                "0-RTT accepted with incompatible transport parameters",
            ));
        }
        Ok(())
    }

    /// Maximum number of CIDs to issue to this peer
    ///
    /// Consider both a) the active_connection_id_limit from the other end; and
    /// b) LOC_CID_COUNT used locally
    pub(crate) fn issue_cids_limit(&self) -> u64 {
        self.active_connection_id_limit.0.min(LOC_CID_COUNT)
    }
}

/// The parameters of a [`ClientShape::Chrome`] encoding.
const CHROME_PARAMS: usize = 13;

/// neqo's `initial_max_stream_data_bidi_remote` and `_uni` (1 MiB): the
/// credit a [`ClientShape::Firefox`] client gives each stream its peer opens
/// until it reads from it.
pub(crate) const FIREFOX_PEER_STREAM_DATA: u64 = 1 << 20;
/// neqo's `max_ack_delay`, which a [`ClientShape::Firefox`] client keeps.
pub(crate) const FIREFOX_MAX_ACK_DELAY: Duration = Duration::from_millis(20);
/// neqo's `active_connection_id_limit`: the peer's connection IDs a
/// [`ClientShape::Firefox`] client keeps.
pub(crate) const FIREFOX_CID_LIMIT: usize = 8;

/// The random parts of a [`ClientShape::Chrome`] encoding, drawn per
/// connection
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) struct ChromeDraw {
    order: [u8; CHROME_PARAMS],
    grease_version: u32,
    grease_version_first: bool,
}

fn write_varint_param<W: BufMut>(w: &mut W, id: u64, value: VarInt) {
    w.write_var(id);
    w.write_var(value.size() as u64);
    w.write(value);
}

/// A server's preferred address
///
/// This is communicated as a transport parameter during TLS session establishment.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) struct PreferredAddress {
    pub(crate) address_v4: Option<SocketAddrV4>,
    pub(crate) address_v6: Option<SocketAddrV6>,
    pub(crate) connection_id: ConnectionId,
    pub(crate) stateless_reset_token: ResetToken,
}

impl PreferredAddress {
    fn wire_size(&self) -> u16 {
        4 + 2 + 16 + 2 + 1 + self.connection_id.len() as u16 + 16
    }

    fn write<W: BufMut>(&self, w: &mut W) {
        w.write(self.address_v4.map_or(Ipv4Addr::UNSPECIFIED, |x| *x.ip()));
        w.write::<u16>(self.address_v4.map_or(0, |x| x.port()));
        w.write(self.address_v6.map_or(Ipv6Addr::UNSPECIFIED, |x| *x.ip()));
        w.write::<u16>(self.address_v6.map_or(0, |x| x.port()));
        w.write::<u8>(self.connection_id.len() as u8);
        w.put_slice(&self.connection_id);
        w.put_slice(&self.stateless_reset_token);
    }

    fn read<R: Buf>(r: &mut R) -> Result<Self, Error> {
        let ip_v4 = r.get::<Ipv4Addr>()?;
        let port_v4 = r.get::<u16>()?;
        let ip_v6 = r.get::<Ipv6Addr>()?;
        let port_v6 = r.get::<u16>()?;
        let cid_len = r.get::<u8>()?;
        if r.remaining() < cid_len as usize || cid_len > MAX_CID_SIZE as u8 {
            return Err(Error::Malformed);
        }
        let mut stage = [0; MAX_CID_SIZE];
        r.copy_to_slice(&mut stage[0..cid_len as usize]);
        let cid = ConnectionId::new(&stage[0..cid_len as usize]);
        if r.remaining() < 16 {
            return Err(Error::Malformed);
        }
        let mut token = [0; RESET_TOKEN_SIZE];
        r.copy_to_slice(&mut token);
        let address_v4 = if ip_v4.is_unspecified() && port_v4 == 0 {
            None
        } else {
            Some(SocketAddrV4::new(ip_v4, port_v4))
        };
        let address_v6 = if ip_v6.is_unspecified() && port_v6 == 0 {
            None
        } else {
            Some(SocketAddrV6::new(ip_v6, port_v6, 0, 0))
        };
        if address_v4.is_none() && address_v6.is_none() {
            return Err(Error::IllegalValue);
        }
        Ok(Self {
            address_v4,
            address_v6,
            connection_id: cid,
            stateless_reset_token: token.into(),
        })
    }
}

/// Errors encountered while decoding `TransportParameters`
#[derive(Debug, Copy, Clone, Eq, PartialEq, Error)]
pub enum Error {
    /// Parameters that are semantically invalid
    #[error("parameter had illegal value")]
    IllegalValue,
    /// Catch-all error for problems while decoding transport parameters
    #[error("parameters were malformed")]
    Malformed,
}

impl From<Error> for TransportError {
    fn from(e: Error) -> Self {
        match e {
            Error::IllegalValue => Self::TRANSPORT_PARAMETER_ERROR("illegal value"),
            Error::Malformed => Self::TRANSPORT_PARAMETER_ERROR("malformed"),
        }
    }
}

impl From<UnexpectedEnd> for Error {
    fn from(_: UnexpectedEnd) -> Self {
        Self::Malformed
    }
}

impl TransportParameters {
    /// Encode `TransportParameters` into buffer
    pub fn write<W: BufMut>(&self, w: &mut W) {
        if self.server_shape == ServerShape::Nginx {
            return self.write_nginx(w);
        }
        match self.client_shape {
            ClientShape::Quinn => {}
            ClientShape::QuicGo => return self.write_quic_go(w),
            ClientShape::Chrome | ClientShape::Chrome120 => return self.write_chrome(w),
            ClientShape::Firefox | ClientShape::Firefox148 => return self.write_firefox(w),
        }
        for idx in self
            .write_order
            .as_ref()
            .unwrap_or(&std::array::from_fn(|i| i as u8))
        {
            let id = TransportParameterId::SUPPORTED[*idx as usize];
            match id {
                TransportParameterId::ReservedTransportParameter => {
                    if let Some(param) = self.grease_transport_parameter {
                        param.write(w);
                    }
                }
                TransportParameterId::StatelessResetToken => {
                    if let Some(ref x) = self.stateless_reset_token {
                        w.write_var(id as u64);
                        w.write_var(16);
                        w.put_slice(x);
                    }
                }
                TransportParameterId::DisableActiveMigration => {
                    if self.disable_active_migration {
                        w.write_var(id as u64);
                        w.write_var(0);
                    }
                }
                TransportParameterId::MaxDatagramFrameSize => {
                    if let Some(x) = self.max_datagram_frame_size {
                        w.write_var(id as u64);
                        w.write_var(x.size() as u64);
                        w.write(x);
                    }
                }
                TransportParameterId::PreferredAddress => {
                    if let Some(ref x) = self.preferred_address {
                        w.write_var(id as u64);
                        w.write_var(x.wire_size() as u64);
                        x.write(w);
                    }
                }
                TransportParameterId::OriginalDestinationConnectionId => {
                    if let Some(ref cid) = self.original_dst_cid {
                        w.write_var(id as u64);
                        w.write_var(cid.len() as u64);
                        w.put_slice(cid);
                    }
                }
                TransportParameterId::InitialSourceConnectionId => {
                    if let Some(ref cid) = self.initial_src_cid {
                        w.write_var(id as u64);
                        w.write_var(cid.len() as u64);
                        w.put_slice(cid);
                    }
                }
                TransportParameterId::RetrySourceConnectionId => {
                    if let Some(ref cid) = self.retry_src_cid {
                        w.write_var(id as u64);
                        w.write_var(cid.len() as u64);
                        w.put_slice(cid);
                    }
                }
                TransportParameterId::GreaseQuicBit => {
                    if self.grease_quic_bit {
                        w.write_var(id as u64);
                        w.write_var(0);
                    }
                }
                TransportParameterId::MinAckDelayDraft07 => {
                    if let Some(x) = self.min_ack_delay {
                        w.write_var(id as u64);
                        w.write_var(x.size() as u64);
                        w.write(x);
                    }
                }
                id => {
                    macro_rules! write_params {
                        {$($(#[$doc:meta])* $name:ident ($id:ident) = $default:expr,)*} => {
                            match id {
                                $(TransportParameterId::$id => {
                                    if self.$name.0 != $default {
                                        w.write_var(id as u64);
                                        w.write(VarInt::try_from(self.$name.size()).unwrap());
                                        w.write(self.$name);
                                    }
                                })*,
                                _ => {
                                    unimplemented!("Missing implementation of write for transport parameter with code {id:?}");
                                }
                            }
                        }
                    }
                    apply_params!(write_params);
                }
            }
        }
    }

    /// quic-go `Marshal` for a client: GREASE first, then a fixed order.
    fn write_quic_go<W: BufMut>(&self, w: &mut W) {
        if let Some(grease) = self.grease_transport_parameter {
            grease.write(w);
        }
        for (id, value) in [
            (
                TransportParameterId::InitialMaxStreamDataBidiLocal,
                self.initial_max_stream_data_bidi_local,
            ),
            (
                TransportParameterId::InitialMaxStreamDataBidiRemote,
                self.initial_max_stream_data_bidi_remote,
            ),
            (
                TransportParameterId::InitialMaxStreamDataUni,
                self.initial_max_stream_data_uni,
            ),
            (TransportParameterId::InitialMaxData, self.initial_max_data),
            (
                TransportParameterId::InitialMaxStreamsBidi,
                self.initial_max_streams_bidi,
            ),
            (
                TransportParameterId::InitialMaxStreamsUni,
                self.initial_max_streams_uni,
            ),
            (TransportParameterId::MaxIdleTimeout, self.max_idle_timeout),
        ] {
            write_varint_param(w, id as u64, value);
        }
        if self.max_udp_payload_size.0 > 0 {
            write_varint_param(
                w,
                TransportParameterId::MaxUdpPayloadSize as u64,
                self.max_udp_payload_size,
            );
        }
        if self.max_ack_delay.0 != 25 {
            write_varint_param(
                w,
                TransportParameterId::MaxAckDelay as u64,
                self.max_ack_delay,
            );
        }
        if self.ack_delay_exponent.0 != 3 {
            write_varint_param(
                w,
                TransportParameterId::AckDelayExponent as u64,
                self.ack_delay_exponent,
            );
        }
        if self.disable_active_migration {
            w.write_var(TransportParameterId::DisableActiveMigration as u64);
            w.write_var(0);
        }
        if self.active_connection_id_limit.0 != 2 {
            write_varint_param(
                w,
                TransportParameterId::ActiveConnectionIdLimit as u64,
                self.active_connection_id_limit,
            );
        }
        let cid = self
            .initial_src_cid
            .unwrap_or_else(|| ConnectionId::new(&[]));
        w.write_var(TransportParameterId::InitialSourceConnectionId as u64);
        w.write_var(cid.len() as u64);
        w.put_slice(&cid);
        if let Some(size) = self.max_datagram_frame_size {
            write_varint_param(w, TransportParameterId::MaxDatagramFrameSize as u64, size);
        }
    }

    /// apernet/quic-go `marshalChrome`: Chrome's set, in a random order.
    fn write_chrome<W: BufMut>(&self, w: &mut W) {
        let Some(chrome) = self.chrome else { return };
        for index in chrome.order {
            let varint = |id: TransportParameterId, value| (id as u64, Some(value));
            let (id, value) = match index {
                0 => varint(TransportParameterId::MaxIdleTimeout, self.max_idle_timeout),
                1 => varint(
                    TransportParameterId::MaxUdpPayloadSize,
                    self.max_udp_payload_size,
                ),
                2 => varint(TransportParameterId::InitialMaxData, self.initial_max_data),
                3 => varint(
                    TransportParameterId::InitialMaxStreamDataBidiLocal,
                    self.initial_max_stream_data_bidi_local,
                ),
                4 => varint(
                    TransportParameterId::InitialMaxStreamDataBidiRemote,
                    self.initial_max_stream_data_bidi_remote,
                ),
                5 => varint(
                    TransportParameterId::InitialMaxStreamDataUni,
                    self.initial_max_stream_data_uni,
                ),
                6 => varint(
                    TransportParameterId::InitialMaxStreamsBidi,
                    self.initial_max_streams_bidi,
                ),
                7 => varint(
                    TransportParameterId::InitialMaxStreamsUni,
                    self.initial_max_streams_uni,
                ),
                8 => {
                    let cid = self
                        .initial_src_cid
                        .unwrap_or_else(|| ConnectionId::new(&[]));
                    w.write_var(TransportParameterId::InitialSourceConnectionId as u64);
                    w.write_var(cid.len() as u64);
                    w.put_slice(&cid);
                    continue;
                }
                9 => {
                    // version_information (RFC 9368): version 1 chosen; it
                    // and a GREASE version available.
                    let mut available = [1, chrome.grease_version];
                    if chrome.grease_version_first {
                        available.swap(0, 1);
                    }
                    w.write_var(if self.client_shape == ClientShape::Chrome120 {
                        0xff73db
                    } else {
                        0x11
                    });
                    w.write_var(12);
                    w.put_u32(1);
                    available.iter().for_each(|v| w.put_u32(*v));
                    continue;
                }
                10 => (
                    TransportParameterId::MaxDatagramFrameSize as u64,
                    self.max_datagram_frame_size,
                ),
                11 => {
                    if self.client_shape == ClientShape::Chrome120 {
                        w.write_var(0x4752);
                        w.write_var(4);
                        w.put_u32(1);
                    } else {
                        // google_connection_options: `ORIG`.
                        w.write_var(0x3128);
                        w.write_var(4);
                        w.put_slice(b"ORIG");
                    }
                    continue;
                }
                _ => {
                    if let Some(grease) = self.grease_transport_parameter {
                        grease.write(w);
                    }
                    continue;
                }
            };
            if let Some(value) = value {
                write_varint_param(w, id, value);
            }
        }
    }

    /// neqo's encoding (Firefox 156, quic patch 22): its set in its fixed
    /// order. `version_information` offers a GREASE version, QUIC v2 and
    /// v1; `reset_stream_at` (0x1d) and the draft `min_ack_delay`
    /// (0xff02de1a, 1 ms) are advertised but never used by quinn, and peers
    /// only act on them when asked to.
    /// nginx 1.30's server parameters in its order (captured 2026-11-02:
    /// nginx 1.30.6, OpenSSL 3.0.13 QUIC), then `max_datagram_frame_size`,
    /// which nginx lacks and Hysteria's UDP needs.
    fn write_nginx<W: BufMut>(&self, w: &mut W) {
        use TransportParameterId as Id;
        for (id, value) in [
            (Id::InitialMaxData, self.initial_max_data),
            (Id::InitialMaxStreamsUni, self.initial_max_streams_uni),
            (Id::InitialMaxStreamsBidi, self.initial_max_streams_bidi),
            (
                Id::InitialMaxStreamDataBidiLocal,
                self.initial_max_stream_data_bidi_local,
            ),
            (
                Id::InitialMaxStreamDataBidiRemote,
                self.initial_max_stream_data_bidi_remote,
            ),
            (
                Id::InitialMaxStreamDataUni,
                self.initial_max_stream_data_uni,
            ),
            (Id::MaxIdleTimeout, self.max_idle_timeout),
            // nginx's NGX_QUIC_MAX_UDP_PAYLOAD_SIZE, whatever the socket's.
            (Id::MaxUdpPayloadSize, VarInt(65527)),
            (Id::ActiveConnectionIdLimit, self.active_connection_id_limit),
            (Id::MaxAckDelay, self.max_ack_delay),
            (Id::AckDelayExponent, self.ack_delay_exponent),
        ] {
            write_varint_param(w, id as u64, value);
        }
        for (id, cid) in [
            (Id::OriginalDestinationConnectionId, self.original_dst_cid),
            (Id::InitialSourceConnectionId, self.initial_src_cid),
            (Id::RetrySourceConnectionId, self.retry_src_cid),
        ] {
            if let Some(cid) = cid {
                w.write_var(id as u64);
                w.write_var(cid.len() as u64);
                w.put_slice(&cid);
            }
        }
        if let Some(ref token) = self.stateless_reset_token {
            w.write_var(Id::StatelessResetToken as u64);
            w.write_var(16);
            w.put_slice(token);
        }
        if self.disable_active_migration {
            w.write_var(Id::DisableActiveMigration as u64);
            w.write_var(0);
        }
        if let Some(size) = self.max_datagram_frame_size {
            write_varint_param(w, Id::MaxDatagramFrameSize as u64, size);
        }
    }

    fn write_firefox<W: BufMut>(&self, w: &mut W) {
        use TransportParameterId as Id;
        for (id, value) in [
            (Id::MaxIdleTimeout, self.max_idle_timeout),
            (Id::InitialMaxData, self.initial_max_data),
            (
                Id::InitialMaxStreamDataBidiLocal,
                self.initial_max_stream_data_bidi_local,
            ),
            (
                Id::InitialMaxStreamDataBidiRemote,
                self.initial_max_stream_data_bidi_remote,
            ),
            (
                Id::InitialMaxStreamDataUni,
                self.initial_max_stream_data_uni,
            ),
            (Id::InitialMaxStreamsBidi, self.initial_max_streams_bidi),
            (Id::InitialMaxStreamsUni, self.initial_max_streams_uni),
            (Id::MaxAckDelay, self.max_ack_delay),
            (Id::ActiveConnectionIdLimit, self.active_connection_id_limit),
        ] {
            write_varint_param(w, id as u64, value);
        }
        let cid = self
            .initial_src_cid
            .unwrap_or_else(|| ConnectionId::new(&[]));
        w.write_var(Id::InitialSourceConnectionId as u64);
        w.write_var(cid.len() as u64);
        w.put_slice(&cid);
        // version_information (RFC 9368): v1 chosen; GREASE, v2 and v1
        // available.
        w.write_var(0x11);
        let historical = self.client_shape == ClientShape::Firefox148;
        w.write_var(if historical { 12 } else { 16 });
        w.put_u32(1);
        w.put_u32(self.firefox_grease_version.unwrap_or(0x0a0a_0a0a));
        if !historical {
            w.put_u32(0x6b33_43cf);
        }
        w.put_u32(1);
        if !historical {
            // reset_stream_at: empty.
            w.write_var(0x1d);
            w.write_var(0);
        }
        // min_ack_delay (draft-ietf-quic-ack-frequency's 0xff02de1a): 1000 us.
        write_varint_param(w, 0xff02_de1a, VarInt(1000));
        if let Some(size) = self.max_datagram_frame_size {
            write_varint_param(w, Id::MaxDatagramFrameSize as u64, size);
        }
    }

    /// Decode `TransportParameters` from buffer
    pub fn read<R: Buf>(side: Side, r: &mut R) -> Result<Self, Error> {
        // Initialize to protocol-specified defaults
        let mut params = Self::default();

        // State to check for duplicate transport parameters.
        macro_rules! param_state {
            {$($(#[$doc:meta])* $name:ident ($id:ident) = $default:expr,)*} => {{
                struct ParamState {
                    $($name: bool,)*
                }

                ParamState {
                    $($name: false,)*
                }
            }}
        }
        let mut got = apply_params!(param_state);

        while r.has_remaining() {
            let id = r.get_var()?;
            let len = r.get_var()?;
            if (r.remaining() as u64) < len {
                return Err(Error::Malformed);
            }
            let len = len as usize;
            let Ok(id) = TransportParameterId::try_from(id) else {
                // unknown transport parameters are ignored
                r.advance(len);
                continue;
            };

            let remaining_before = r.remaining();

            match id {
                TransportParameterId::OriginalDestinationConnectionId => {
                    decode_cid(len, &mut params.original_dst_cid, r)?
                }
                TransportParameterId::StatelessResetToken => {
                    if len != 16 || params.stateless_reset_token.is_some() {
                        return Err(Error::Malformed);
                    }
                    let mut tok = [0; RESET_TOKEN_SIZE];
                    r.copy_to_slice(&mut tok);
                    params.stateless_reset_token = Some(tok.into());
                }
                TransportParameterId::DisableActiveMigration => {
                    if len != 0 || params.disable_active_migration {
                        return Err(Error::Malformed);
                    }
                    params.disable_active_migration = true;
                }
                TransportParameterId::PreferredAddress => {
                    if params.preferred_address.is_some() {
                        return Err(Error::Malformed);
                    }
                    params.preferred_address = Some(PreferredAddress::read(&mut r.take(len))?);
                }
                TransportParameterId::InitialSourceConnectionId => {
                    decode_cid(len, &mut params.initial_src_cid, r)?
                }
                TransportParameterId::RetrySourceConnectionId => {
                    decode_cid(len, &mut params.retry_src_cid, r)?
                }
                TransportParameterId::MaxDatagramFrameSize => {
                    if len > 8 || params.max_datagram_frame_size.is_some() {
                        return Err(Error::Malformed);
                    }
                    params.max_datagram_frame_size = Some(r.get()?);
                }
                TransportParameterId::GreaseQuicBit => match len {
                    0 => params.grease_quic_bit = true,
                    _ => return Err(Error::Malformed),
                },
                TransportParameterId::MinAckDelayDraft07 => params.min_ack_delay = Some(r.get()?),
                _ => {
                    macro_rules! parse {
                        {$($(#[$doc:meta])* $name:ident ($id:ident) = $default:expr,)*} => {
                            match id {
                                $(TransportParameterId::$id => {
                                    let value = r.get::<VarInt>()?;
                                    if len != value.size() || got.$name { return Err(Error::Malformed); }
                                    params.$name = value.into();
                                    got.$name = true;
                                })*
                                _ => r.advance(len),
                            }
                        }
                    }
                    apply_params!(parse);
                }
            }

            if remaining_before - r.remaining() != len {
                return Err(Error::Malformed);
            }
        }

        // Semantic validation

        // https://www.rfc-editor.org/rfc/rfc9000.html#section-18.2-4.26.1
        if params.ack_delay_exponent.0 > 20
            // https://www.rfc-editor.org/rfc/rfc9000.html#section-18.2-4.28.1
            || params.max_ack_delay.0 >= 1 << 14
            // https://www.rfc-editor.org/rfc/rfc9000.html#section-18.2-6.2.1
            || params.active_connection_id_limit.0 < 2
            // https://www.rfc-editor.org/rfc/rfc9000.html#section-18.2-4.10.1
            || params.max_udp_payload_size.0 < 1200
            // https://www.rfc-editor.org/rfc/rfc9000.html#section-4.6-2
            || params.initial_max_streams_bidi.0 > MAX_STREAM_COUNT
            || params.initial_max_streams_uni.0 > MAX_STREAM_COUNT
            // https://www.ietf.org/archive/id/draft-ietf-quic-ack-frequency-08.html#section-3-4
            || params.min_ack_delay.is_some_and(|min_ack_delay| {
                // min_ack_delay uses microseconds, whereas max_ack_delay uses milliseconds
                min_ack_delay.0 > params.max_ack_delay.0 * 1_000
            })
            // https://www.rfc-editor.org/rfc/rfc9000.html#section-18.2-8
            || (side.is_server()
                && (params.original_dst_cid.is_some()
                    || params.preferred_address.is_some()
                    || params.retry_src_cid.is_some()
                    || params.stateless_reset_token.is_some()))
            // https://www.rfc-editor.org/rfc/rfc9000.html#section-18.2-4.38.1
            || params
                .preferred_address.is_some_and(|x| x.connection_id.is_empty())
        {
            return Err(Error::IllegalValue);
        }

        Ok(params)
    }
}

/// A reserved transport parameter.
///
/// It has an identifier of the form 31 * N + 27 for the integer value of N.
/// Such identifiers are reserved to exercise the requirement that unknown transport parameters be ignored.
/// The reserved transport parameter has no semantics and can carry arbitrary values.
/// It may be included in transport parameters sent to the peer, and should be ignored when received.
///
/// See spec: <https://www.rfc-editor.org/rfc/rfc9000.html#section-18.1>
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) struct ReservedTransportParameter {
    /// The reserved identifier of the transport parameter
    id: VarInt,

    /// Buffer to store the parameter payload
    payload: [u8; Self::MAX_PAYLOAD_LEN],

    /// The number of bytes to include in the wire format from the `payload` buffer
    payload_len: usize,
}

impl ReservedTransportParameter {
    /// Generates a transport parameter with a random payload and a reserved ID.
    ///
    /// The implementation is inspired by quic-go and quiche:
    /// 1. <https://github.com/quic-go/quic-go/blob/3e0a67b2476e1819752f04d75968de042b197b56/internal/wire/transport_parameters.go#L338-L344>
    /// 2. <https://github.com/google/quiche/blob/cb1090b20c40e2f0815107857324e99acf6ec567/quiche/quic/core/crypto/transport_parameters.cc#L843-L860>
    fn random(rng: &mut impl Rng) -> Self {
        let id = Self::generate_reserved_id(rng);

        let payload_len = rng.random_range(0..Self::MAX_PAYLOAD_LEN);

        let payload = {
            let mut slice = [0u8; Self::MAX_PAYLOAD_LEN];
            rng.fill_bytes(&mut slice[..payload_len]);
            slice
        };

        Self {
            id,
            payload,
            payload_len,
        }
    }

    /// A parameter `id` with `len` random bytes.
    fn new(id: u64, len: usize, rng: &mut impl Rng) -> Self {
        let mut payload = [0u8; Self::MAX_PAYLOAD_LEN];
        rng.fill_bytes(&mut payload[..len]);
        Self {
            id: VarInt::from_u64(id).expect("a reserved id below 2^62"),
            payload,
            payload_len: len,
        }
    }

    fn write(&self, w: &mut impl BufMut) {
        w.write_var(self.id.0);
        w.write_var(self.payload_len as u64);
        w.put_slice(&self.payload[..self.payload_len]);
    }

    /// Generates a random reserved identifier of the form `31 * N + 27`, as required by RFC 9000.
    /// Reserved transport parameter identifiers are used to test compliance with the requirement
    /// that unknown transport parameters must be ignored by peers.
    /// See: <https://www.rfc-editor.org/rfc/rfc9000.html#section-18.1> and <https://www.rfc-editor.org/rfc/rfc9000.html#section-22.3>
    fn generate_reserved_id(rng: &mut impl Rng) -> VarInt {
        let id = {
            let rand = rng.random_range(0u64..(1 << 62) - 27);
            let n = rand / 31;
            31 * n + 27
        };
        debug_assert!(
            id % 31 == 27,
            "generated id does not have the form of 31 * N + 27"
        );
        VarInt::from_u64(id).expect(
            "generated id does fit into range of allowed transport parameter IDs: [0; 2^62)",
        )
    }

    /// The maximum length of the payload to include as the parameter payload.
    /// This value is not a specification-imposed limit but is chosen to match
    /// the limit used by other implementations of QUIC, e.g., quic-go and quiche.
    const MAX_PAYLOAD_LEN: usize = 16;
}

#[repr(u64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TransportParameterId {
    // https://www.rfc-editor.org/rfc/rfc9000.html#iana-tp-table
    OriginalDestinationConnectionId = 0x00,
    MaxIdleTimeout = 0x01,
    StatelessResetToken = 0x02,
    MaxUdpPayloadSize = 0x03,
    InitialMaxData = 0x04,
    InitialMaxStreamDataBidiLocal = 0x05,
    InitialMaxStreamDataBidiRemote = 0x06,
    InitialMaxStreamDataUni = 0x07,
    InitialMaxStreamsBidi = 0x08,
    InitialMaxStreamsUni = 0x09,
    AckDelayExponent = 0x0A,
    MaxAckDelay = 0x0B,
    DisableActiveMigration = 0x0C,
    PreferredAddress = 0x0D,
    ActiveConnectionIdLimit = 0x0E,
    InitialSourceConnectionId = 0x0F,
    RetrySourceConnectionId = 0x10,

    // Smallest possible ID of reserved transport parameter https://datatracker.ietf.org/doc/html/rfc9000#section-22.3
    ReservedTransportParameter = 0x1B,

    // https://www.rfc-editor.org/rfc/rfc9221.html#section-3
    MaxDatagramFrameSize = 0x20,

    // https://www.rfc-editor.org/rfc/rfc9287.html#section-3
    GreaseQuicBit = 0x2AB2,

    // https://datatracker.ietf.org/doc/html/draft-ietf-quic-ack-frequency#section-10.1
    MinAckDelayDraft07 = 0xFF04DE1B,
}

impl TransportParameterId {
    /// Array with all supported transport parameter IDs
    const SUPPORTED: [Self; 21] = [
        Self::MaxIdleTimeout,
        Self::MaxUdpPayloadSize,
        Self::InitialMaxData,
        Self::InitialMaxStreamDataBidiLocal,
        Self::InitialMaxStreamDataBidiRemote,
        Self::InitialMaxStreamDataUni,
        Self::InitialMaxStreamsBidi,
        Self::InitialMaxStreamsUni,
        Self::AckDelayExponent,
        Self::MaxAckDelay,
        Self::ActiveConnectionIdLimit,
        Self::ReservedTransportParameter,
        Self::StatelessResetToken,
        Self::DisableActiveMigration,
        Self::MaxDatagramFrameSize,
        Self::PreferredAddress,
        Self::OriginalDestinationConnectionId,
        Self::InitialSourceConnectionId,
        Self::RetrySourceConnectionId,
        Self::GreaseQuicBit,
        Self::MinAckDelayDraft07,
    ];
}

impl std::cmp::PartialEq<u64> for TransportParameterId {
    fn eq(&self, other: &u64) -> bool {
        *other == (*self as u64)
    }
}

impl TryFrom<u64> for TransportParameterId {
    type Error = ();

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        let param = match value {
            id if Self::MaxIdleTimeout == id => Self::MaxIdleTimeout,
            id if Self::MaxUdpPayloadSize == id => Self::MaxUdpPayloadSize,
            id if Self::InitialMaxData == id => Self::InitialMaxData,
            id if Self::InitialMaxStreamDataBidiLocal == id => Self::InitialMaxStreamDataBidiLocal,
            id if Self::InitialMaxStreamDataBidiRemote == id => {
                Self::InitialMaxStreamDataBidiRemote
            }
            id if Self::InitialMaxStreamDataUni == id => Self::InitialMaxStreamDataUni,
            id if Self::InitialMaxStreamsBidi == id => Self::InitialMaxStreamsBidi,
            id if Self::InitialMaxStreamsUni == id => Self::InitialMaxStreamsUni,
            id if Self::AckDelayExponent == id => Self::AckDelayExponent,
            id if Self::MaxAckDelay == id => Self::MaxAckDelay,
            id if Self::ActiveConnectionIdLimit == id => Self::ActiveConnectionIdLimit,
            id if Self::ReservedTransportParameter == id => Self::ReservedTransportParameter,
            id if Self::StatelessResetToken == id => Self::StatelessResetToken,
            id if Self::DisableActiveMigration == id => Self::DisableActiveMigration,
            id if Self::MaxDatagramFrameSize == id => Self::MaxDatagramFrameSize,
            id if Self::PreferredAddress == id => Self::PreferredAddress,
            id if Self::OriginalDestinationConnectionId == id => {
                Self::OriginalDestinationConnectionId
            }
            id if Self::InitialSourceConnectionId == id => Self::InitialSourceConnectionId,
            id if Self::RetrySourceConnectionId == id => Self::RetrySourceConnectionId,
            id if Self::GreaseQuicBit == id => Self::GreaseQuicBit,
            id if Self::MinAckDelayDraft07 == id => Self::MinAckDelayDraft07,
            _ => return Err(()),
        };
        Ok(param)
    }
}

fn decode_cid(len: usize, value: &mut Option<ConnectionId>, r: &mut impl Buf) -> Result<(), Error> {
    if len > MAX_CID_SIZE || value.is_some() || r.remaining() < len {
        return Err(Error::Malformed);
    }

    *value = Some(ConnectionId::from_buf(r, len));
    Ok(())
}

#[cfg(test)]
mod test {
    use std::convert::Infallible;

    use rand::TryRng;

    use super::*;

    #[test]
    fn coding() {
        let mut buf = Vec::new();
        let params = TransportParameters {
            initial_src_cid: Some(ConnectionId::new(&[])),
            original_dst_cid: Some(ConnectionId::new(&[])),
            initial_max_streams_bidi: 16u32.into(),
            initial_max_streams_uni: 16u32.into(),
            ack_delay_exponent: 2u32.into(),
            max_udp_payload_size: 1200u32.into(),
            preferred_address: Some(PreferredAddress {
                address_v4: Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 42)),
                address_v6: Some(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 24, 0, 0)),
                connection_id: ConnectionId::new(&[0x42]),
                stateless_reset_token: [0xab; RESET_TOKEN_SIZE].into(),
            }),
            grease_quic_bit: true,
            min_ack_delay: Some(2_000u32.into()),
            ..TransportParameters::default()
        };
        params.write(&mut buf);
        assert_eq!(
            TransportParameters::read(Side::Client, &mut buf.as_slice()).unwrap(),
            params
        );
    }

    #[test]
    fn reserved_transport_parameter_generate_reserved_id() {
        let mut rngs = [
            StepRng(0),
            StepRng(1),
            StepRng(27),
            StepRng(31),
            StepRng(u32::MAX as u64),
            StepRng(u32::MAX as u64 - 1),
            StepRng(u32::MAX as u64 + 1),
            StepRng(u32::MAX as u64 - 27),
            StepRng(u32::MAX as u64 + 27),
            StepRng(u32::MAX as u64 - 31),
            StepRng(u32::MAX as u64 + 31),
            StepRng(u64::MAX),
            StepRng(u64::MAX - 1),
            StepRng(u64::MAX - 27),
            StepRng(u64::MAX - 31),
            StepRng(1 << 62),
            StepRng((1 << 62) - 1),
            StepRng((1 << 62) + 1),
            StepRng((1 << 62) - 27),
            StepRng((1 << 62) + 27),
            StepRng((1 << 62) - 31),
            StepRng((1 << 62) + 31),
        ];
        for rng in &mut rngs {
            let id = ReservedTransportParameter::generate_reserved_id(rng);
            assert!(id.0 % 31 == 27)
        }
    }

    struct StepRng(u64);

    impl TryRng for StepRng {
        type Error = Infallible;

        #[inline]
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Ok(self.next_u64() as u32)
        }

        #[inline]
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            let res = self.0;
            self.0 = self.0.wrapping_add(1);
            Ok(res)
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            let mut left = dst;
            while left.len() >= 8 {
                let (l, r) = left.split_at_mut(8);
                left = r;
                l.copy_from_slice(&self.next_u64().to_le_bytes());
            }
            let n = left.len();
            if n > 0 {
                left.copy_from_slice(&self.next_u32().to_le_bytes()[..n]);
            }

            Ok(())
        }
    }

    #[test]
    fn reserved_transport_parameter_ignored_when_read() {
        let mut buf = Vec::new();
        let reserved_parameter = ReservedTransportParameter::random(&mut rand::rng());
        assert!(reserved_parameter.payload_len < ReservedTransportParameter::MAX_PAYLOAD_LEN);
        assert!(reserved_parameter.id.0 % 31 == 27);

        reserved_parameter.write(&mut buf);
        assert!(!buf.is_empty());
        let read_params = TransportParameters::read(Side::Server, &mut buf.as_slice()).unwrap();
        assert_eq!(read_params, TransportParameters::default());
    }

    #[test]
    fn read_semantic_validation() {
        #[allow(clippy::type_complexity)]
        let illegal_params_builders: Vec<Box<dyn FnMut(&mut TransportParameters)>> = vec![
            Box::new(|t| {
                // This min_ack_delay is bigger than max_ack_delay!
                let min_ack_delay = t.max_ack_delay.0 * 1_000 + 1;
                t.min_ack_delay = Some(VarInt::from_u64(min_ack_delay).unwrap())
            }),
            Box::new(|t| {
                // Preferred address can only be sent by senders (and we are reading the transport
                // params as a client)
                t.preferred_address = Some(PreferredAddress {
                    address_v4: Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 42)),
                    address_v6: None,
                    connection_id: ConnectionId::new(&[]),
                    stateless_reset_token: [0xab; RESET_TOKEN_SIZE].into(),
                })
            }),
        ];

        for mut builder in illegal_params_builders {
            let mut buf = Vec::new();
            let mut params = TransportParameters::default();
            builder(&mut params);
            params.write(&mut buf);

            assert_eq!(
                TransportParameters::read(Side::Server, &mut buf.as_slice()),
                Err(Error::IllegalValue)
            );
        }
    }

    #[test]
    fn read_length_mismatch() {
        // `max_datagram_frame_size` claims three bytes of value but encodes a one-byte `VarInt`,
        // so a whole `disable_active_migration` parameter fits inside its declared length.
        let mut buf = Vec::new();
        buf.write_var(TransportParameterId::MaxDatagramFrameSize as u64);
        buf.write_var(3);
        buf.write(VarInt::from_u32(0));
        buf.write_var(TransportParameterId::DisableActiveMigration as u64);
        buf.write_var(0);
        assert_eq!(
            TransportParameters::read(Side::Server, &mut buf.as_slice()),
            Err(Error::Malformed)
        );
    }

    #[test]
    fn read_min_ack_delay_length_mismatch() {
        // `min_ack_delay` claims no value at all, so its `VarInt` starts on the parameter that
        // follows it.
        let mut buf = Vec::new();
        buf.write_var(TransportParameterId::MinAckDelayDraft07 as u64);
        buf.write_var(0);
        buf.write_var(TransportParameterId::InitialMaxData as u64);
        buf.write_var(1);
        buf.write(VarInt::from_u32(7));
        assert_eq!(
            TransportParameters::read(Side::Server, &mut buf.as_slice()),
            Err(Error::Malformed)
        );
    }

    #[test]
    fn read_preferred_address_length_mismatch() {
        // `preferred_address` has a fixed size for a given connection ID length, so bytes past
        // that size are read as a parameter of their own.
        let address = PreferredAddress {
            address_v4: Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 42)),
            address_v6: None,
            connection_id: ConnectionId::new(&[0x42]),
            stateless_reset_token: [0xab; RESET_TOKEN_SIZE].into(),
        };
        let mut value = Vec::new();
        address.write(&mut value);
        value.write_var(TransportParameterId::DisableActiveMigration as u64);
        value.write_var(0);
        let mut buf = Vec::new();
        buf.write_var(TransportParameterId::PreferredAddress as u64);
        buf.write_var(value.len() as u64);
        buf.extend_from_slice(&value);
        assert_eq!(
            TransportParameters::read(Side::Client, &mut buf.as_slice()),
            Err(Error::Malformed)
        );
    }

    #[test]
    fn resumption_params_validation() {
        let high_limit = TransportParameters {
            initial_max_streams_uni: 32u32.into(),
            ..TransportParameters::default()
        };
        let low_limit = TransportParameters {
            initial_max_streams_uni: 16u32.into(),
            ..TransportParameters::default()
        };
        high_limit.validate_resumption_from(&low_limit).unwrap();
        low_limit.validate_resumption_from(&high_limit).unwrap_err();
    }

    fn wire_parameters(params: &TransportParameters) -> Vec<(u64, Vec<u8>)> {
        let mut buf = Vec::new();
        params.write(&mut buf);
        let mut input = buf.as_slice();
        let mut result = Vec::new();
        while input.has_remaining() {
            let id = input.get_var().unwrap();
            let len = input.get_var().unwrap() as usize;
            result.push((id, input[..len].to_vec()));
            input.advance(len);
        }
        result
    }

    #[test]
    fn historical_chrome_parameters_preserve_shuffle_and_values() {
        use rand::{rngs::StdRng, SeedableRng};
        for seed in 0..32 {
            let mut config = TransportConfig::default();
            config.client_shape(ClientShape::Chrome);
            let modern = TransportParameters::new(
                &config,
                &EndpointConfig::default(),
                &crate::RandomConnectionIdGenerator::new(0),
                ConnectionId::new(&[]),
                None,
                &mut StdRng::seed_from_u64(seed),
            );
            config.client_shape(ClientShape::Chrome120);
            let historical = TransportParameters::new(
                &config,
                &EndpointConfig::default(),
                &crate::RandomConnectionIdGenerator::new(0),
                ConnectionId::new(&[]),
                None,
                &mut StdRng::seed_from_u64(seed),
            );
            let mut expected = wire_parameters(&modern);
            assert_eq!(expected.len(), 13);
            for (id, value) in &mut expected {
                match *id {
                    0x11 => {
                        assert_eq!(value.len(), 12);
                        assert_eq!(&value[..4], &1u32.to_be_bytes());
                        let available: Vec<_> = value[4..]
                            .chunks_exact(4)
                            .map(|v| u32::from_be_bytes(v.try_into().unwrap()))
                            .collect();
                        assert!(available.contains(&1));
                        assert!(available.iter().any(|v| v & 0x0f0f_0f0f == 0x0a0a_0a0a));
                        *id = 0xff73db;
                    }
                    0x3128 => {
                        assert_eq!(value, b"ORIG");
                        *id = 0x4752;
                        *value = 1u32.to_be_bytes().to_vec();
                    }
                    _ => {}
                }
            }
            assert_eq!(wire_parameters(&historical), expected);
        }
    }

    #[test]
    fn historical_firefox_parameters_have_exact_order_and_versions() {
        use rand::{rngs::StdRng, SeedableRng};
        for datagrams in [false, true] {
            for seed in 0..32 {
                let mut config = TransportConfig::default();
                config
                    .client_shape(ClientShape::Firefox148)
                    .datagram_receive_buffer_size(datagrams.then_some(256 * 1024));
                let params = TransportParameters::new(
                    &config,
                    &EndpointConfig::default(),
                    &crate::RandomConnectionIdGenerator::new(3),
                    ConnectionId::new(&[1, 2, 3]),
                    None,
                    &mut StdRng::seed_from_u64(seed),
                );
                let wire = wire_parameters(&params);
                let mut ids = vec![1, 4, 5, 6, 7, 8, 9, 11, 14, 15, 17, 0xff02_de1a];
                if datagrams {
                    ids.push(0x20);
                }
                assert_eq!(wire.iter().map(|(id, _)| *id).collect::<Vec<_>>(), ids);
                let versions = &wire[10].1;
                assert_eq!(versions.len(), 12);
                assert_eq!(&versions[..4], &1u32.to_be_bytes());
                assert_eq!(&versions[8..], &1u32.to_be_bytes());
                let grease = u32::from_be_bytes(versions[4..8].try_into().unwrap());
                assert_eq!(grease & 0x0f0f_0f0f, 0x0a0a_0a0a);
                assert_eq!(wire[11].1, vec![0x43, 0xe8]);
                if datagrams {
                    assert_eq!(wire[12].1, vec![0x80, 0x00, 0xff, 0xff]);
                }
                // All other values are identical to modern Firefox's.
                let mut modern = params;
                modern.client_shape = ClientShape::Firefox;
                let mut expected = wire_parameters(&modern);
                expected.retain(|(id, _)| *id != 0x1d);
                expected[10].1 = versions.clone();
                assert_eq!(wire, expected);
            }
        }
    }

    /// XRAY-PATCH §22: Firefox 156's parameters, byte for byte but the
    /// GREASE version (its capture: `results/ff156-quic-reference.txt`).
    #[test]
    fn firefox_parameters_are_firefox_156s() {
        use rand::{rngs::StdRng, SeedableRng};
        let mut config = TransportConfig::default();
        config
            .client_shape(ClientShape::Firefox)
            .max_idle_timeout(Some(VarInt::from_u32(30_000).into()))
            .receive_window(VarInt::from_u32(25_165_824))
            .stream_receive_window(VarInt::from_u32(12_582_912))
            .max_concurrent_bidi_streams(100u32.into())
            .max_concurrent_uni_streams(100u32.into())
            .datagram_receive_buffer_size(Some(256 * 1024));
        let cid_gen = crate::RandomConnectionIdGenerator::new(3);
        let cid = ConnectionId::new(&[0x8c, 0x31, 0x1a]);
        for seed in 0..32 {
            let mut rng = StdRng::seed_from_u64(seed);
            let params = TransportParameters::new(
                &config,
                &EndpointConfig::default(),
                &cid_gen,
                cid,
                None,
                &mut rng,
            );
            let mut buf = Vec::new();
            params.write(&mut buf);
            let head = hex::decode_hex(
                "010480007530 040481800000 050480c00000 060480100000 070480100000 08024064 \
                 09024064 0b0114 0e0108 0f038c311a 111000000001",
            );
            let tail = hex::decode_hex("6b3343cf00000001 1d00 c0000000ff02de1a0243e8 20048000ffff");
            assert_eq!(buf.len(), 86, "Firefox's 86 bytes");
            assert_eq!(buf[..head.len()], head[..]);
            assert_eq!(buf[head.len() + 4..], tail[..]);
            let grease = u32::from_be_bytes(buf[head.len()..head.len() + 4].try_into().unwrap());
            assert_eq!(grease & 0x0f0f_0f0f, 0x0a0a_0a0a, "{grease:08x}");
            // A quinn server reads them as advertised.
            let read = TransportParameters::read(Side::Server, &mut &buf[..]).unwrap();
            assert_eq!(read.initial_max_stream_data_bidi_remote, VarInt(1 << 20));
            assert_eq!(read.max_datagram_frame_size, Some(VarInt(65535)));
            assert_eq!(read.min_ack_delay, None, "the draft-07 id only");
        }
        // Without datagrams the parameter is left out.
        config.datagram_receive_buffer_size(None);
        let params = TransportParameters::new(
            &config,
            &EndpointConfig::default(),
            &cid_gen,
            cid,
            None,
            &mut StdRng::seed_from_u64(1),
        );
        let mut buf = Vec::new();
        params.write(&mut buf);
        assert_eq!(buf.len(), 80);
    }

    /// XRAY-PATCH §23/33: with nginx's default limits (the Hysteria
    /// listener's `NGINX_*`), the parameters up to the connection IDs are
    /// byte for byte nginx 1.30.6's defaults (captured 2026-11-04,
    /// `listen ... quic` and nothing else set).
    #[test]
    fn nginx_default_limits_encode_like_the_capture() {
        use rand::{rngs::StdRng, SeedableRng};
        const CAPTURED: &str = "0404808300000901030802408005048001000006048001000007048001000001\
                                04800124f803048000fff70e01020b01190a0103";
        let mut config = TransportConfig::default();
        config
            .server_shape(ServerShape::Nginx)
            .stream_receive_window(VarInt::from_u32(65_536))
            .receive_window(VarInt::from_u32(65_536 * 131))
            .max_concurrent_bidi_streams(VarInt::from_u32(128))
            .max_concurrent_uni_streams(3u32.into())
            .max_idle_timeout(Some(VarInt::from_u32(75_000).into()))
            .raised_stream_receive_window(Some(VarInt::from_u32(8 << 20)));
        let cid_gen = crate::RandomConnectionIdGenerator::new(20);
        let params = TransportParameters::new(
            &config,
            &EndpointConfig::default(),
            &cid_gen,
            ConnectionId::new(&[7; 20]),
            None,
            &mut StdRng::seed_from_u64(3),
        )
        .server_shaped(&config);
        let mut buf = Vec::new();
        params.write(&mut buf);
        let hex: String = buf.iter().map(|b| format!("{b:02x}")).collect();
        let captured: String = CAPTURED.split_whitespace().collect();
        assert_eq!(hex[..captured.len()], captured);
    }

    /// XRAY-PATCH §23: an nginx-shaped server's parameters in nginx 1.30's
    /// order and values (its capture), `max_datagram_frame_size` last; no
    /// GREASE, `grease_quic_bit` or `min_ack_delay`.
    #[test]
    fn nginx_server_parameters_follow_nginx() {
        use rand::{rngs::StdRng, SeedableRng};
        let mut config = TransportConfig::default();
        config
            .server_shape(ServerShape::Nginx)
            .max_concurrent_uni_streams(3u32.into())
            .datagram_receive_buffer_size(Some(256 * 1024))
            .max_datagram_frame_size(Some(1200));
        let cid_gen = crate::RandomConnectionIdGenerator::new(20);
        let mut params = TransportParameters::new(
            &config,
            &EndpointConfig::default(),
            &cid_gen,
            ConnectionId::new(&[7; 20]),
            None,
            &mut StdRng::seed_from_u64(3),
        )
        .server_shaped(&config);
        params.original_dst_cid = Some(ConnectionId::new(&[9; 8]));
        params.stateless_reset_token = Some([5; 16].into());
        let mut buf = Vec::new();
        params.write(&mut buf);
        let mut ids = Vec::new();
        let mut r = &buf[..];
        while r.has_remaining() {
            let id = r.get_var().unwrap();
            let len = r.get_var().unwrap() as usize;
            ids.push(id);
            r.advance(len);
        }
        assert_eq!(
            ids,
            [
                0x04, 0x09, 0x08, 0x05, 0x06, 0x07, 0x01, 0x03, 0x0e, 0x0b, 0x0a, 0x00, 0x0f, 0x02,
                0x20
            ]
        );
        let read = TransportParameters::read(Side::Client, &mut &buf[..]).unwrap();
        assert_eq!(read.initial_max_streams_uni, VarInt(3));
        assert_eq!(read.max_udp_payload_size, VarInt(65527));
        assert_eq!(read.active_connection_id_limit, VarInt(2));
        assert_eq!(read.max_ack_delay, VarInt(25));
        assert_eq!(read.ack_delay_exponent, VarInt(3));
        assert_eq!(read.max_datagram_frame_size, Some(VarInt(1200)));
        assert!(read.min_ack_delay.is_none() && !read.grease_quic_bit);
        // quinn's own server shape is unchanged: GREASE, grease_quic_bit.
        let quinn = TransportParameters::new(
            &TransportConfig::default(),
            &EndpointConfig::default(),
            &cid_gen,
            ConnectionId::new(&[7; 20]),
            None,
            &mut StdRng::seed_from_u64(3),
        )
        .server_shaped(&TransportConfig::default());
        assert_eq!(quinn.server_shape, ServerShape::Quinn);
        assert!(quinn.grease_transport_parameter.is_some());
    }

    mod hex {
        pub(super) fn decode_hex(s: &str) -> Vec<u8> {
            let s: String = s.split_whitespace().collect();
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        }
    }
}
