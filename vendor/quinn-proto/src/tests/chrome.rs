//! Decrypted wire tests of Chrome's Initial layout and loss recovery.
use super::*;
use crate::packet::SpaceId;

fn config(alpn: Option<Vec<Vec<u8>>>, shape: ClientShape) -> ClientConfig {
    let mut transport = TransportConfig::default();
    transport
        .client_shape(shape)
        .initial_mtu(1250)
        .min_mtu(1250);
    let crypto = alpn.map_or_else(client_crypto, client_crypto_with_alpn);
    let mut config = ClientConfig::new(Arc::new(crypto));
    config.transport_config(Arc::new(transport));
    config
}

struct Initial {
    crypto: Vec<(u64, Bytes)>,
    pings: usize,
    padding: usize,
}

fn decode(datagram: &[u8]) -> Initial {
    let parser = packet::FixedLengthConnectionIdParser::new(0);
    let (partial, rest) = PartialDecode::new(datagram.into(), &parser, &[1], false).unwrap();
    assert!(rest.is_none(), "one Initial per datagram");
    let keys = crypto::ServerConfig::initial_keys(&server_crypto(), 1, partial.dst_cid()).unwrap();
    let mut packet = partial.finish(Some(&*keys.header.remote)).unwrap();
    let packet::Header::Initial(header) = &packet.header else {
        panic!("expected Initial");
    };
    let number = header.number.expand(0);
    keys.packet
        .remote
        .decrypt(number, &packet.header_data, &mut packet.payload)
        .unwrap();
    let mut initial = Initial {
        crypto: Vec::new(),
        pings: 0,
        padding: 0,
    };
    for frame in frame::Iter::new(packet.payload.freeze()).unwrap() {
        match frame.unwrap() {
            Frame::Crypto(c) => initial.crypto.push((c.offset, c.data)),
            Frame::Ping => initial.pings += 1,
            Frame::Padding => initial.padding += 1,
            other => panic!("unexpected first-flight frame: {other:?}"),
        }
    }
    initial
}

fn reassemble(initials: &[Initial]) -> Vec<u8> {
    let len = initials
        .iter()
        .flat_map(|i| &i.crypto)
        .map(|(offset, data)| *offset as usize + data.len())
        .max()
        .unwrap();
    let mut bytes = vec![None; len];
    for (offset, data) in initials.iter().flat_map(|i| &i.crypto) {
        for (at, byte) in data.iter().enumerate() {
            let slot = &mut bytes[*offset as usize + at];
            assert!(slot.replace(*byte).is_none(), "duplicate CRYPTO byte");
        }
    }
    let hello: Vec<_> = bytes
        .into_iter()
        .map(|b| b.expect("missing CRYPTO byte"))
        .collect();
    assert_eq!(hello[0], 1, "ClientHello");
    assert_eq!(
        hello.len(),
        4 + u32::from_be_bytes([0, hello[1], hello[2], hello[3]]) as usize
    );
    hello
}

/// Both a small rustls hello and a post-quantum-sized hello: every CRYPTO
/// byte appears once, padding is inside the packet, and the peer accepts it.
#[test]
fn chrome_first_flight_fragments_and_reassembles() {
    let _guard = subscribe();
    for shape in [ClientShape::Chrome, ClientShape::Chrome120] {
        for large in [false, true] {
            let alpn = large.then(|| {
                let mut alpn: Vec<_> = (0..7u8).map(|i| vec![b'a' + i; 230]).collect();
                alpn.push(b"h3".to_vec());
                alpn
            });
            let server = alpn.clone().map_or_else(server_config, |alpn| {
                ServerConfig::with_crypto(Arc::new(server_crypto_with_alpn(alpn)))
            });
            let mut endpoint = EndpointConfig::default();
            endpoint.rng_seed(Some([34; 32]));
            let mut pair = Pair::new(Arc::new(endpoint), server);
            let (ch, datagrams) = first_flight(&mut pair, config(alpn, shape));
            let initials: Vec<_> = datagrams
                .iter()
                .map(|d| {
                    assert_eq!(d.len(), 1250);
                    decode(d)
                })
                .collect();
            assert_eq!(initials.len(), if large { 2 } else { 1 });
            assert!(initials[0].crypto.len() >= 2, "CRYPTO was split");
            assert!(initials[0].pings >= 2);
            assert!(initials[0].padding > 0);
            let hello = reassemble(&initials);
            if large {
                let first = &initials[0].crypto;
                assert!(
                    first
                        .iter()
                        .any(|(offset, data)| *offset as usize + data.len() == hello.len()),
                    "tail in first packet"
                );
                assert!(
                    initials[1].crypto.iter().all(|(offset, _)| *offset > 0),
                    "middle follows the head"
                );
            }
            let stats = pair.client_conn_mut(ch).stats().frame_tx;
            assert_eq!(
                stats.crypto as usize,
                initials.iter().map(|i| i.crypto.len()).sum::<usize>()
            );
            assert_eq!(
                stats.ping as usize,
                initials.iter().map(|i| i.pings).sum::<usize>()
            );
            pair.drive();
            let server_ch = pair.server.assert_accept();
            pair.finish_connect(ch, server_ch);
        }
    }
}

/// The original CRYPTO ranges remain tracked even when the wire is split
/// and shuffled: a lost first flight is retransmitted and acknowledged.
#[test]
fn chrome_initial_loss_recovers() {
    let _guard = subscribe();
    for large in [false, true] {
        let alpn = large.then(|| {
            let mut alpn: Vec<_> = (0..7u8).map(|i| vec![b'a' + i; 230]).collect();
            alpn.push(b"h3".to_vec());
            alpn
        });
        let server = alpn.clone().map_or_else(server_config, |alpn| {
            ServerConfig::with_crypto(Arc::new(server_crypto_with_alpn(alpn)))
        });
        let mut pair = Pair::new(Default::default(), server);
        let ch = pair.begin_connect(config(alpn, ClientShape::Chrome));
        pair.client.drive(pair.time, pair.server.addr);
        pair.client.outbound.pop_front(); // Drop only the head/tail packet of a large hello.
        pair.drive();
        assert_matches!(
            pair.client_conn_mut(ch).poll(),
            Some(Event::HandshakeDataReady)
        );
        assert_matches!(pair.client_conn_mut(ch).poll(), Some(Event::Connected));
    }
}

#[test]
fn chrome_initial_retry_rebuilds_the_whole_hello() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    pair.server.handle_incoming = Box::new(|incoming| {
        if incoming.remote_address_validated() {
            IncomingConnectionBehavior::Accept
        } else {
            IncomingConnectionBehavior::Retry
        }
    });
    let (client, server) = pair.connect_with(config(None, ClientShape::Chrome));
    assert!(pair.client_conn_mut(client).stats().frame_rx.crypto > 0);
    assert!(pair.server_conn_mut(server).stats().frame_rx.crypto > 1);
}

/// Like Go's `noCoalescing`, the ACK-only Initial answering the server's
/// flight goes padded in a datagram of its own, before the Handshake packet.
#[test]
fn chrome_initial_ack_is_not_coalesced() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    pair.begin_connect(config(None, ClientShape::Chrome));
    pair.drive_client();
    pair.drive_server();
    pair.client.drive(pair.time, pair.server.addr);
    let parser = packet::FixedLengthConnectionIdParser::new(0);
    let headers: Vec<_> = pair
        .client
        .outbound
        .iter()
        .map(|(_, d)| {
            let (partial, rest) = PartialDecode::new(d[..].into(), &parser, &[1], false).unwrap();
            assert!(rest.is_none(), "one packet per datagram");
            (partial.space(), d.len())
        })
        .collect();
    assert_eq!(headers[0], (Some(SpaceId::Initial), 1250));
    assert_eq!(headers[1].0, Some(SpaceId::Handshake));
}

#[test]
fn other_client_shapes_do_not_use_chrome_chaos() {
    let _guard = subscribe();
    for shape in [ClientShape::Quinn, ClientShape::QuicGo] {
        let mut pair = Pair::default();
        let (_, datagrams) = first_flight(&mut pair, config(None, shape));
        let initial = decode(&datagrams[0]);
        assert_eq!(initial.crypto.len(), 1);
        assert_eq!(initial.pings, 0);
        assert!(initial.padding > 0);
    }
}

/// A resumed connection must pad and randomize its Initial before sending
/// 0-RTT. Moving the padding to a coalesced 0-RTT packet would skip chaos.
#[test]
fn chrome_initial_is_padded_with_zero_rtt_queued() {
    let _guard = subscribe();
    let config = config(None, ClientShape::Chrome);
    let mut pair = Pair::default();
    let (ch, _) = pair.connect_with(config.clone());
    let now = pair.time;
    pair.client_conn_mut(ch).close(now, VarInt(0), Bytes::new());
    pair.drive();

    let ch = pair.begin_connect(config);
    assert!(pair.client_conn_mut(ch).has_0rtt());
    let stream = pair.client_streams(ch).open(Dir::Uni).unwrap();
    let message = b"early data";
    assert_eq!(
        pair.client_send(ch, stream).write(message),
        Ok(message.len())
    );
    pair.client_send(ch, stream).finish().unwrap();
    pair.client.drive(pair.time, pair.server.addr);
    let first = &pair.client.outbound.front().unwrap().1;
    assert_eq!(first.len(), 1250);
    let initial = decode(first);
    assert!(initial.crypto.len() >= 2);
    assert!(initial.pings >= 2);
    assert!(initial.padding > 0);

    pair.drive();
    assert!(pair.client_conn_mut(ch).accepted_0rtt());
    let server_ch = pair.server.assert_accept();
    let mut recv = pair.server_recv(server_ch, stream);
    let mut chunks = recv.read(true).unwrap();
    assert_eq!(
        chunks.next(usize::MAX).unwrap().unwrap().bytes,
        &message[..]
    );
    let _ = chunks.finalize();
}
