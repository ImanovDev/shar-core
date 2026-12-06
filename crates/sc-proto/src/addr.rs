//! Wire-level address and QUIC varint codecs shared across VLESS, XUDP, Hysteria2, Trojan, and Shadowsocks.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use bytes::BufMut;
use sc_types::{ScError, Result, TargetAddr};
use tokio::io::{AsyncRead, AsyncReadExt};

/// Encode destination in VLESS / XUDP `PortThenAddress` order:
/// `[port: u16 BE][addr_type: u8][addr: 4B IPv4 | 1B len + domain | 16B IPv6]`.
/// Address types: `0x01` = IPv4, `0x02` = Domain, `0x03` = IPv6.
pub fn encode_vless_port_addr(out: &mut impl BufMut, target: &TargetAddr) -> Result<()> {
    out.put_u16(target.port());
    match target {
        TargetAddr::Ip(SocketAddr::V4(v4)) => {
            out.put_u8(0x01);
            out.put_slice(&v4.ip().octets());
        }
        TargetAddr::Ip(SocketAddr::V6(v6)) => {
            out.put_u8(0x03);
            out.put_slice(&v6.ip().octets());
        }
        TargetAddr::Domain(domain, _) => {
            if let Ok(ip) = domain.parse::<IpAddr>() {
                match ip {
                    IpAddr::V4(v4) => {
                        out.put_u8(0x01);
                        out.put_slice(&v4.octets());
                    }
                    IpAddr::V6(v6) => {
                        out.put_u8(0x03);
                        out.put_slice(&v6.octets());
                    }
                }
            } else {
                let bytes = domain.as_bytes();
                if bytes.is_empty() || bytes.len() > 255 {
                    return Err(ScError::Protocol(format!(
                        "invalid VLESS domain length: {}",
                        bytes.len()
                    )));
                }
                out.put_u8(0x02);
                out.put_u8(bytes.len() as u8);
                out.put_slice(bytes);
            }
        }
    }
    Ok(())
}

/// Decode destination from VLESS / XUDP `PortThenAddress` slice (`[port: u16 BE][addr_type][addr]`).
/// Returns `(TargetAddr, bytes_consumed)`.
pub fn decode_vless_port_addr(data: &[u8]) -> Result<(TargetAddr, usize)> {
    if data.len() < 3 {
        return Err(ScError::Protocol("truncated VLESS/XUDP address".into()));
    }
    let port = u16::from_be_bytes([data[0], data[1]]);
    let atyp = data[2];
    match atyp {
        0x01 => {
            if data.len() < 3 + 4 {
                return Err(ScError::Protocol("truncated VLESS IPv4 address".into()));
            }
            let ip = Ipv4Addr::new(data[3], data[4], data[5], data[6]);
            Ok((TargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port)), 7))
        }
        0x02 => {
            if data.len() < 4 {
                return Err(ScError::Protocol("truncated VLESS domain length".into()));
            }
            let dlen = data[3] as usize;
            if dlen == 0 || data.len() < 4 + dlen {
                return Err(ScError::Protocol("invalid VLESS domain address".into()));
            }
            let domain = std::str::from_utf8(&data[4..4 + dlen])
                .map_err(|_| ScError::Protocol("invalid UTF-8 in VLESS domain".into()))?
                .to_owned();
            Ok((TargetAddr::Domain(domain, port), 4 + dlen))
        }
        0x03 => {
            if data.len() < 3 + 16 {
                return Err(ScError::Protocol("truncated VLESS IPv6 address".into()));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&data[3..19]);
            let ip = Ipv6Addr::from(octets);
            Ok((TargetAddr::Ip(SocketAddr::new(IpAddr::V6(ip), port)), 19))
        }
        other => Err(ScError::Protocol(format!(
            "unknown VLESS/XUDP address type: 0x{other:02x}"
        ))),
    }
}

/// Compute encoded byte length of `encode_socks5_addr_port(target)`.
pub fn socks5_addr_port_len(target: &TargetAddr) -> Result<usize> {
    match target {
        TargetAddr::Ip(SocketAddr::V4(_)) => Ok(1 + 4 + 2),
        TargetAddr::Ip(SocketAddr::V6(_)) => Ok(1 + 16 + 2),
        TargetAddr::Domain(d, _) => {
            if let Ok(ip) = d.parse::<IpAddr>() {
                return Ok(match ip {
                    IpAddr::V4(_) => 1 + 4 + 2,
                    IpAddr::V6(_) => 1 + 16 + 2,
                });
            }
            let len = d.len();
            if len == 0 || len > 255 {
                return Err(ScError::Protocol(format!(
                    "invalid SOCKS5 domain length: {len}"
                )));
            }
            Ok(1 + 1 + len + 2)
        }
    }
}

/// Encode destination in SOCKS5 / Trojan / Shadowsocks `AddressThenPort` order:
/// `[ATYP: u8][addr: 4B IPv4 | 1B len + domain | 16B IPv6][port: u16 BE]`.
/// `ATYP`: `0x01` = IPv4, `0x03` = Domain, `0x04` = IPv6.
pub fn encode_socks5_addr_port(out: &mut impl BufMut, target: &TargetAddr) -> Result<()> {
    match target {
        TargetAddr::Ip(SocketAddr::V4(v4)) => {
            out.put_u8(0x01);
            out.put_slice(&v4.ip().octets());
        }
        TargetAddr::Ip(SocketAddr::V6(v6)) => {
            out.put_u8(0x04);
            out.put_slice(&v6.ip().octets());
        }
        TargetAddr::Domain(domain, _) => {
            if let Ok(ip) = domain.parse::<IpAddr>() {
                match ip {
                    IpAddr::V4(v4) => {
                        out.put_u8(0x01);
                        out.put_slice(&v4.octets());
                    }
                    IpAddr::V6(v6) => {
                        out.put_u8(0x04);
                        out.put_slice(&v6.octets());
                    }
                }
            } else {
                let bytes = domain.as_bytes();
                if bytes.is_empty() || bytes.len() > 255 {
                    return Err(ScError::Protocol(format!(
                        "invalid SOCKS5 domain length: {}",
                        bytes.len()
                    )));
                }
                out.put_u8(0x03);
                out.put_u8(bytes.len() as u8);
                out.put_slice(bytes);
            }
        }
    }
    out.put_u16(target.port());
    Ok(())
}

/// Decode destination from SOCKS5 `AddressThenPort` slice (`ATYP & 0x0F` per Xray parser).
/// Returns `(TargetAddr, bytes_consumed)`.
pub fn decode_socks5_addr_port(data: &[u8]) -> Result<(TargetAddr, usize)> {
    if data.is_empty() {
        return Err(ScError::Protocol("empty SOCKS5 address".into()));
    }
    let atyp = data[0] & 0x0f;
    match atyp {
        0x01 => {
            if data.len() < 7 {
                return Err(ScError::Protocol("truncated SOCKS5 IPv4 address".into()));
            }
            let ip = Ipv4Addr::new(data[1], data[2], data[3], data[4]);
            let port = u16::from_be_bytes([data[5], data[6]]);
            Ok((TargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port)), 7))
        }
        0x03 => {
            if data.len() < 2 {
                return Err(ScError::Protocol("truncated SOCKS5 domain length".into()));
            }
            let dlen = data[1] as usize;
            if dlen == 0 || data.len() < 2 + dlen + 2 {
                return Err(ScError::Protocol("truncated SOCKS5 domain address".into()));
            }
            let domain = std::str::from_utf8(&data[2..2 + dlen])
                .map_err(|_| ScError::Protocol("invalid UTF-8 in SOCKS5 domain".into()))?
                .to_owned();
            let port = u16::from_be_bytes([data[2 + dlen], data[2 + dlen + 1]]);
            Ok((TargetAddr::Domain(domain, port), 4 + dlen))
        }
        0x04 => {
            if data.len() < 19 {
                return Err(ScError::Protocol("truncated SOCKS5 IPv6 address".into()));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&data[1..17]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([data[17], data[18]]);
            Ok((TargetAddr::Ip(SocketAddr::new(IpAddr::V6(ip), port)), 19))
        }
        other => Err(ScError::Protocol(format!(
            "unknown SOCKS5 address type: 0x{other:02x}"
        ))),
    }
}

/// Read SOCKS5 `AddressThenPort` from an async stream (`Trojan` UDP reader).
pub async fn read_socks5_addr_port<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<TargetAddr> {
    let atyp = reader.read_u8().await? & 0x0f;
    match atyp {
        0x01 => {
            let mut buf = [0u8; 6];
            reader.read_exact(&mut buf).await?;
            let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            Ok(TargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port)))
        }
        0x03 => {
            let dlen = reader.read_u8().await? as usize;
            if dlen == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "empty SOCKS5 domain",
                ));
            }
            let mut buf = vec![0u8; dlen + 2];
            reader.read_exact(&mut buf).await?;
            let domain = std::str::from_utf8(&buf[..dlen])
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 domain"))?
                .to_owned();
            let port = u16::from_be_bytes([buf[dlen], buf[dlen + 1]]);
            Ok(TargetAddr::Domain(domain, port))
        }
        0x04 => {
            let mut buf = [0u8; 18];
            reader.read_exact(&mut buf).await?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[..16]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            Ok(TargetAddr::Ip(SocketAddr::new(IpAddr::V6(ip), port)))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unknown SOCKS5 ATYP 0x{other:02x}"),
        )),
    }
}

/// RFC 9000 §16 QUIC variable-length integer encoded byte size.
pub const fn quic_varint_len(v: u64) -> usize {
    if v <= 63 {
        1
    } else if v <= 16_383 {
        2
    } else if v <= 1_073_741_823 {
        4
    } else {
        8
    }
}

/// Encode RFC 9000 §16 QUIC variable-length integer (`v < 2^62`).
pub fn encode_quic_varint(out: &mut impl BufMut, v: u64) -> Result<()> {
    if v <= 63 {
        out.put_u8(v as u8);
    } else if v <= 16_383 {
        out.put_u16((v as u16) | 0x4000);
    } else if v <= 1_073_741_823 {
        out.put_u32((v as u32) | 0x8000_0000);
    } else if v <= 4_611_686_018_427_387_903 {
        out.put_u64(v | 0xc000_0000_0000_0000);
    } else {
        return Err(ScError::Protocol("QUIC varint overflow".into()));
    }
    Ok(())
}

/// Decode RFC 9000 §16 QUIC variable-length integer from a byte slice.
/// Returns `(value, bytes_consumed)`.
pub fn decode_quic_varint_slice(data: &[u8]) -> Result<(u64, usize)> {
    if data.is_empty() {
        return Err(ScError::Protocol("truncated QUIC varint".into()));
    }
    let first = data[0];
    let tag = first >> 6;
    let len = 1usize << tag;
    if data.len() < len {
        return Err(ScError::Protocol("truncated QUIC varint".into()));
    }
    let val = match len {
        1 => (first & 0x3f) as u64,
        2 => (u16::from_be_bytes([first & 0x3f, data[1]])) as u64,
        4 => (u32::from_be_bytes([first & 0x3f, data[1], data[2], data[3]])) as u64,
        8 => u64::from_be_bytes([
            first & 0x3f,
            data[1],
            data[2],
            data[3],
            data[4],
            data[5],
            data[6],
            data[7],
        ]),
        _ => unreachable!(),
    };
    Ok((val, len))
}

/// Read an RFC 9000 §16 QUIC variable-length integer from an async stream.
pub async fn read_quic_varint<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<u64> {
    let first = reader.read_u8().await?;
    let tag = first >> 6;
    let len = 1usize << tag;
    match len {
        1 => Ok((first & 0x3f) as u64),
        2 => {
            let b1 = reader.read_u8().await?;
            Ok(u16::from_be_bytes([first & 0x3f, b1]) as u64)
        }
        4 => {
            let mut rest = [0u8; 3];
            reader.read_exact(&mut rest).await?;
            Ok(u32::from_be_bytes([first & 0x3f, rest[0], rest[1], rest[2]]) as u64)
        }
        8 => {
            let mut rest = [0u8; 7];
            reader.read_exact(&mut rest).await?;
            Ok(u64::from_be_bytes([
                first & 0x3f,
                rest[0],
                rest[1],
                rest[2],
                rest[3],
                rest[4],
                rest[5],
                rest[6],
            ]))
        }
        _ => unreachable!(),
    }
}

/// Format `TargetAddr` as `"host:port"` (bracketing IPv6 literals) for Hysteria2.
pub fn format_host_port(target: &TargetAddr) -> String {
    match target {
        TargetAddr::Ip(sa) => sa.to_string(),
        TargetAddr::Domain(host, port) => {
            if host.contains(':') && !host.starts_with('[') {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            }
        }
    }
}

/// Parse `"host:port"` (or `"[ipv6]:port"`) returned by Hysteria2 `UDPMessage`.
pub fn parse_host_port(s: &str) -> Result<TargetAddr> {
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return Ok(TargetAddr::Ip(sa));
    }
    if let Some(rest) = s.strip_prefix('[') {
        let (host, port_str) = rest
            .split_once("]:")
            .ok_or_else(|| ScError::Protocol(format!("invalid bracketed address: {s}")))?;
        let port: u16 = port_str
            .parse()
            .map_err(|_| ScError::Protocol(format!("invalid port in address: {s}")))?;
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(TargetAddr::Ip(SocketAddr::new(ip, port)));
        }
        return Ok(TargetAddr::Domain(host.to_owned(), port));
    }
    let (host, port_str) = s
        .rsplit_once(':')
        .ok_or_else(|| ScError::Protocol(format!("missing port in address: {s}")))?;
    let port: u16 = port_str
        .parse()
        .map_err(|_| ScError::Protocol(format!("invalid port in address: {s}")))?;
    if host.is_empty() {
        return Err(ScError::Protocol(format!("empty host in address: {s}")));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(TargetAddr::Ip(SocketAddr::new(ip, port)));
    }
    Ok(TargetAddr::Domain(host.to_owned(), port))
}
