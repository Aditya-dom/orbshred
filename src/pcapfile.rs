//! Classic libpcap file reader/writer and UDP payload extraction.
//!
//! Supported: classic pcap, microsecond (0xa1b2c3d4) and nanosecond
//! (0xa1b23c4d) resolution, either byte order. Link types: Ethernet (1),
//! BSD loopback/NULL (0), Linux cooked SLL (113) and SLL2 (276), raw IPv4
//! (101, 228). pcapng is rejected with a conversion hint.
//!
//! The record timestamp is whatever the capturing host wrote: with tcpdump on
//! Linux that is the kernel software receive stamp (`CLOCK_REALTIME`), the
//! same clock `SO_TIMESTAMPNS` uses.

use std::io::{self, Read, Write};
use std::net::Ipv4Addr;

use anyhow::{bail, Result};

pub const LINKTYPE_NULL: u32 = 0;
pub const LINKTYPE_ETHERNET: u32 = 1;
pub const LINKTYPE_RAW: u32 = 101;
pub const LINKTYPE_LINUX_SLL: u32 = 113;
pub const LINKTYPE_IPV4: u32 = 228;
pub const LINKTYPE_LINUX_SLL2: u32 = 276;

pub struct PcapReader<R: Read> {
    r: R,
    swap: bool,
    nanos: bool,
    pub linktype: u32,
    #[allow(dead_code)]
    pub snaplen: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RecordError {
    /// The file ended inside a record header or body.
    TruncatedFile,
}

impl<R: Read> PcapReader<R> {
    pub fn new(mut r: R) -> Result<Self> {
        let mut h = [0u8; 24];
        r.read_exact(&mut h).map_err(|e| anyhow::anyhow!("pcap header: {e}"))?;
        let magic_le = u32::from_le_bytes([h[0], h[1], h[2], h[3]]);
        let (swap, nanos) = match magic_le {
            0xa1b2_c3d4 => (false, false),
            0xa1b2_3c4d => (false, true),
            0xd4c3_b2a1 => (true, false),
            0x4d3c_b2a1 => (true, true),
            0x0a0d_0d0a => bail!("pcapng is not supported; convert with: editcap -F pcap in.pcapng out.pcap (or tcpdump -r in.pcapng -w out.pcap)"),
            m => bail!("not a pcap file (magic {m:#010x})"),
        };
        let rd = |b: &[u8]| -> u32 {
            let v = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
            if swap { v.swap_bytes() } else { v }
        };
        let snaplen = rd(&h[16..20]);
        let linktype = rd(&h[20..24]) & 0x0fff_ffff;
        match linktype {
            LINKTYPE_NULL | LINKTYPE_ETHERNET | LINKTYPE_RAW | LINKTYPE_LINUX_SLL | LINKTYPE_IPV4 | LINKTYPE_LINUX_SLL2 => {}
            l => bail!("unsupported pcap link type {l}"),
        }
        Ok(PcapReader { r, swap, nanos, linktype, snaplen })
    }

    /// Read the next record into `buf`. Returns `Ok(None)` at a clean EOF,
    /// `Ok(Some((ts_ns, orig_len)))` otherwise.
    pub fn next_record(&mut self, buf: &mut Vec<u8>) -> io::Result<std::result::Result<Option<(i64, u32)>, RecordError>> {
        let mut h = [0u8; 16];
        let mut got = 0;
        while got < 16 {
            let n = self.r.read(&mut h[got..])?;
            if n == 0 {
                return Ok(if got == 0 { Ok(None) } else { Err(RecordError::TruncatedFile) });
            }
            got += n;
        }
        let rd = |b: &[u8]| -> u32 {
            let v = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
            if self.swap { v.swap_bytes() } else { v }
        };
        let sec = rd(&h[0..4]) as i64;
        let frac = rd(&h[4..8]) as i64;
        let caplen = rd(&h[8..12]) as usize;
        let origlen = rd(&h[12..16]);
        if caplen > 262_144 {
            return Ok(Err(RecordError::TruncatedFile));
        }
        buf.resize(caplen, 0);
        if let Err(e) = self.r.read_exact(buf) {
            if e.kind() == io::ErrorKind::UnexpectedEof {
                return Ok(Err(RecordError::TruncatedFile));
            }
            return Err(e);
        }
        let ts = sec * 1_000_000_000 + if self.nanos { frac } else { frac * 1_000 };
        Ok(Ok(Some((ts, origlen))))
    }
}

pub struct PcapWriter<W: Write> {
    w: W,
}

impl<W: Write> PcapWriter<W> {
    /// Nanosecond-resolution, little-endian, Ethernet.
    pub fn new(mut w: W) -> io::Result<Self> {
        let mut h = Vec::with_capacity(24);
        h.extend_from_slice(&0xa1b2_3c4du32.to_le_bytes());
        h.extend_from_slice(&2u16.to_le_bytes());
        h.extend_from_slice(&4u16.to_le_bytes());
        h.extend_from_slice(&0i32.to_le_bytes());
        h.extend_from_slice(&0u32.to_le_bytes());
        h.extend_from_slice(&65_535u32.to_le_bytes());
        h.extend_from_slice(&LINKTYPE_ETHERNET.to_le_bytes());
        w.write_all(&h)?;
        Ok(PcapWriter { w })
    }

    pub fn write(&mut self, ts_ns: i64, frame: &[u8]) -> io::Result<()> {
        let sec = ts_ns.div_euclid(1_000_000_000) as u32;
        let ns = ts_ns.rem_euclid(1_000_000_000) as u32;
        let mut h = [0u8; 16];
        h[0..4].copy_from_slice(&sec.to_le_bytes());
        h[4..8].copy_from_slice(&ns.to_le_bytes());
        h[8..12].copy_from_slice(&(frame.len() as u32).to_le_bytes());
        h[12..16].copy_from_slice(&(frame.len() as u32).to_le_bytes());
        self.w.write_all(&h)?;
        self.w.write_all(frame)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn into_inner(self) -> W {
        self.w
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Unsupported {
    NotIpv4,
    NotUdp,
    Fragmented,
    Truncated,
}

impl Unsupported {
    pub fn as_str(&self) -> &'static str {
        match self {
            Unsupported::NotIpv4 => "not_ipv4",
            Unsupported::NotUdp => "not_udp",
            Unsupported::Fragmented => "fragmented",
            Unsupported::Truncated => "truncated_frame",
        }
    }
}

pub struct Udp<'a> {
    pub src_ip: Ipv4Addr,
    pub dst_port: u16,
    pub payload: &'a [u8],
}

/// Offset of the IPv4 header for a frame of `linktype`.
fn ip_offset(linktype: u32, f: &[u8]) -> std::result::Result<usize, Unsupported> {
    match linktype {
        LINKTYPE_ETHERNET => {
            if f.len() < 14 {
                return Err(Unsupported::Truncated);
            }
            match u16::from_be_bytes([f[12], f[13]]) {
                0x0800 => Ok(14),
                0x8100 => {
                    if f.len() < 18 {
                        return Err(Unsupported::Truncated);
                    }
                    if u16::from_be_bytes([f[16], f[17]]) == 0x0800 { Ok(18) } else { Err(Unsupported::NotIpv4) }
                }
                _ => Err(Unsupported::NotIpv4),
            }
        }
        LINKTYPE_NULL => {
            if f.len() < 4 {
                return Err(Unsupported::Truncated);
            }
            let fam_le = u32::from_le_bytes([f[0], f[1], f[2], f[3]]);
            let fam_be = u32::from_be_bytes([f[0], f[1], f[2], f[3]]);
            if fam_le == 2 || fam_be == 2 { Ok(4) } else { Err(Unsupported::NotIpv4) }
        }
        LINKTYPE_LINUX_SLL => {
            if f.len() < 16 {
                return Err(Unsupported::Truncated);
            }
            if u16::from_be_bytes([f[14], f[15]]) == 0x0800 { Ok(16) } else { Err(Unsupported::NotIpv4) }
        }
        LINKTYPE_LINUX_SLL2 => {
            if f.len() < 20 {
                return Err(Unsupported::Truncated);
            }
            if u16::from_be_bytes([f[0], f[1]]) == 0x0800 { Ok(20) } else { Err(Unsupported::NotIpv4) }
        }
        LINKTYPE_RAW | LINKTYPE_IPV4 => Ok(0),
        _ => Err(Unsupported::NotIpv4),
    }
}

/// Extract the UDP payload of an IPv4 frame.
pub fn extract_udp(linktype: u32, f: &[u8]) -> std::result::Result<Udp<'_>, Unsupported> {
    let ip = ip_offset(linktype, f)?;
    if f.len() < ip + 20 {
        return Err(Unsupported::Truncated);
    }
    if f[ip] >> 4 != 4 {
        return Err(Unsupported::NotIpv4);
    }
    let ihl = ((f[ip] & 0x0f) as usize) * 4;
    if ihl < 20 || f.len() < ip + ihl + 8 {
        return Err(Unsupported::Truncated);
    }
    if f[ip + 9] != 17 {
        return Err(Unsupported::NotUdp);
    }
    let frag = u16::from_be_bytes([f[ip + 6], f[ip + 7]]);
    if frag & 0x1fff != 0 || frag & 0x2000 != 0 {
        return Err(Unsupported::Fragmented);
    }
    let src_ip = Ipv4Addr::new(f[ip + 12], f[ip + 13], f[ip + 14], f[ip + 15]);
    let u = ip + ihl;
    let dst_port = u16::from_be_bytes([f[u + 2], f[u + 3]]);
    let udp_len = u16::from_be_bytes([f[u + 4], f[u + 5]]) as usize;
    if udp_len < 8 || u + udp_len > f.len() {
        return Err(Unsupported::Truncated);
    }
    Ok(Udp { src_ip, dst_port, payload: &f[u + 8..u + udp_len] })
}

fn ip_checksum(h: &[u8]) -> u16 {
    let mut sum = 0u32;
    for c in h.chunks(2) {
        sum += u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]) as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Build an Ethernet + IPv4 + UDP frame (IPv4 header checksum filled in,
/// UDP checksum 0 = not computed, which is legal for IPv4).
pub fn build_udp_frame(src_ip: Ipv4Addr, dst_ip: Ipv4Addr, src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(42 + payload.len());
    f.extend_from_slice(&[0x02, 0, 0, 0, 0, 0x02, 0x02, 0, 0, 0, 0, 0x01, 0x08, 0x00]);
    let total = (20 + 8 + payload.len()) as u16;
    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&total.to_be_bytes());
    ip[6] = 0x40; // DF
    ip[8] = 64;
    ip[9] = 17;
    ip[12..16].copy_from_slice(&src_ip.octets());
    ip[16..20].copy_from_slice(&dst_ip.octets());
    let ck = ip_checksum(&ip);
    ip[10..12].copy_from_slice(&ck.to_be_bytes());
    f.extend_from_slice(&ip);
    f.extend_from_slice(&src_port.to_be_bytes());
    f.extend_from_slice(&dst_port.to_be_bytes());
    f.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    f.extend_from_slice(&[0, 0]);
    f.extend_from_slice(payload);
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_then_read_round_trip() {
        let mut w = PcapWriter::new(Vec::new()).unwrap();
        let f1 = build_udp_frame(Ipv4Addr::new(1, 2, 3, 4), Ipv4Addr::new(10, 0, 0, 1), 1000, 8001, b"hello");
        w.write(1_700_000_000_123_456_789, &f1).unwrap();
        w.write(1_700_000_000_123_456_790, &f1).unwrap();
        let bytes = w.into_inner();
        let mut r = PcapReader::new(&bytes[..]).unwrap();
        assert_eq!(r.linktype, LINKTYPE_ETHERNET);
        let mut buf = Vec::new();
        let (ts, len) = r.next_record(&mut buf).unwrap().unwrap().unwrap();
        assert_eq!(ts, 1_700_000_000_123_456_789);
        assert_eq!(len as usize, f1.len());
        let u = extract_udp(r.linktype, &buf).unwrap();
        assert_eq!(u.payload, b"hello");
        assert_eq!(u.dst_port, 8001);
        assert_eq!(u.src_ip, Ipv4Addr::new(1, 2, 3, 4));
        assert!(r.next_record(&mut buf).unwrap().unwrap().is_some());
        assert_eq!(r.next_record(&mut buf).unwrap(), Ok(None));
    }

    #[test]
    fn microsecond_big_endian_header_is_read() {
        let mut h = Vec::new();
        h.extend_from_slice(&0xa1b2_c3d4u32.to_be_bytes());
        h.extend_from_slice(&2u16.to_be_bytes());
        h.extend_from_slice(&4u16.to_be_bytes());
        h.extend_from_slice(&[0; 8]);
        h.extend_from_slice(&65_535u32.to_be_bytes());
        h.extend_from_slice(&LINKTYPE_RAW.to_be_bytes());
        // one record: 5 s + 7 µs, 0 bytes
        h.extend_from_slice(&5u32.to_be_bytes());
        h.extend_from_slice(&7u32.to_be_bytes());
        h.extend_from_slice(&0u32.to_be_bytes());
        h.extend_from_slice(&0u32.to_be_bytes());
        let mut r = PcapReader::new(&h[..]).unwrap();
        let mut buf = Vec::new();
        let (ts, _) = r.next_record(&mut buf).unwrap().unwrap().unwrap();
        assert_eq!(ts, 5_000_007_000);
    }

    #[test]
    fn truncated_record_is_reported_not_panicked() {
        let mut w = PcapWriter::new(Vec::new()).unwrap();
        w.write(1, &[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
        let mut bytes = w.into_inner();
        bytes.truncate(bytes.len() - 3);
        let mut r = PcapReader::new(&bytes[..]).unwrap();
        let mut buf = Vec::new();
        assert_eq!(r.next_record(&mut buf).unwrap(), Err(RecordError::TruncatedFile));
    }

    #[test]
    fn pcapng_is_rejected_with_hint() {
        let mut b = 0x0a0d_0d0au32.to_le_bytes().to_vec();
        b.extend_from_slice(&[0; 20]);
        let e = PcapReader::new(&b[..]).err().unwrap().to_string();
        assert!(e.contains("pcapng"), "{e}");
    }

    #[test]
    fn extract_rejects_tcp_and_fragments() {
        let mut f = build_udp_frame(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, 1, 2, b"x");
        f[14 + 9] = 6;
        assert_eq!(extract_udp(LINKTYPE_ETHERNET, &f).err(), Some(Unsupported::NotUdp));
        let mut f = build_udp_frame(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, 1, 2, b"x");
        f[14 + 6] = 0x20; // MF set
        assert_eq!(extract_udp(LINKTYPE_ETHERNET, &f).err(), Some(Unsupported::Fragmented));
    }

    #[test]
    fn sll_and_null_link_types() {
        let eth = build_udp_frame(Ipv4Addr::new(9, 9, 9, 9), Ipv4Addr::LOCALHOST, 1, 7777, b"pl");
        let ip_part = &eth[14..];
        let mut sll = vec![0u8; 14];
        sll.extend_from_slice(&0x0800u16.to_be_bytes());
        sll.extend_from_slice(ip_part);
        assert_eq!(extract_udp(LINKTYPE_LINUX_SLL, &sll).unwrap().dst_port, 7777);
        let mut null = 2u32.to_le_bytes().to_vec();
        null.extend_from_slice(ip_part);
        assert_eq!(extract_udp(LINKTYPE_NULL, &null).unwrap().payload, b"pl");
        assert_eq!(extract_udp(LINKTYPE_RAW, ip_part).unwrap().src_ip, Ipv4Addr::new(9, 9, 9, 9));
    }
}
