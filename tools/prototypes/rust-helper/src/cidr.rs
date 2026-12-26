use crate::{rows, Result};
use std::{
    fs::File,
    io::{BufReader, Write},
    net::Ipv4Addr,
};

pub type Range = (u32, u32);

pub fn parse(s: &str, firewall: bool) -> Option<Range> {
    let mut first = 0u32;
    let mut bits = 32u8;
    let mut pos = 0;
    let bytes = s.as_bytes();
    for i in 0..4 {
        let start = pos;
        let octet = decimal(bytes, &mut pos)?;
        if firewall && pos - start > 3 {
            return None;
        }
        first = (first << 8) | u32::from(octet);
        if i < 3 {
            if bytes.get(pos) != Some(&b'.') {
                return None;
            }
            pos += 1;
        }
    }
    if bytes.get(pos) == Some(&b'/') {
        pos += 1;
        if firewall && bytes.len() - pos > 1 && bytes[pos] == b'0' {
            return None;
        }
        bits = decimal(bytes, &mut pos)?;
    }
    if pos != bytes.len() || bits > 32 {
        return None;
    }
    let mask = u32::MAX.checked_shr(bits.into()).unwrap_or(0);
    Some((first & !mask, first | mask))
}
fn decimal(bytes: &[u8], pos: &mut usize) -> Option<u8> {
    let start = *pos;
    let mut value = 0u16;
    while let Some(&b @ b'0'..=b'9') = bytes.get(*pos) {
        value = value * 10 + u16::from(b - b'0');
        if value > 255 {
            return None;
        }
        *pos += 1;
    }
    (*pos != start).then_some(value as u8)
}

// The longest IPv4 prefix plus LF fits in 19 bytes.
pub fn address(buf: &mut [u8; 19], ip: Ipv4Addr) -> usize {
    let mut n = 0;
    for b in ip.octets() {
        if n != 0 {
            buf[n] = b'.';
            n += 1
        }
        if b >= 100 {
            buf[n] = b'0' + b / 100;
            n += 1
        }
        if b >= 10 {
            buf[n] = b'0' + b / 10 % 10;
            n += 1
        }
        buf[n] = b'0' + b % 10;
        n += 1;
    }
    n
}
pub fn write_prefix(out: &mut dyn Write, ip: Ipv4Addr, bits: u32) -> Result<()> {
    let mut buf = [0; 19];
    let mut n = address(&mut buf, ip);
    buf[n] = b'/';
    n += 1;
    if bits >= 10 {
        buf[n] = b'0' + bits as u8 / 10;
        n += 1
    }
    buf[n] = b'0' + bits as u8 % 10;
    buf[n + 1] = b'\n';
    Ok(out.write_all(&buf[..n + 2])?)
}

pub fn digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit())
}

pub fn load(path: &str) -> Result<Vec<Range>> {
    let mut data = Vec::new();
    rows(BufReader::new(File::open(path)?), 65536, |s| {
        data.push(parse(s, false).ok_or_else(|| format!("{path}: invalid IPv4 row"))?);
        Ok(())
    })?;
    data.sort_unstable_by_key(|r| r.0);
    let mut n = 0;
    for i in 0..data.len() {
        let r = data[i];
        if n == 0 || data[n - 1].1.saturating_add(1) < r.0 {
            data[n] = r;
            n += 1
        } else {
            data[n - 1].1 = data[n - 1].1.max(r.1)
        }
    }
    data.truncate(n);
    Ok(data)
}

pub fn prefixes((a, b): Range, mut emit: impl FnMut(Ipv4Addr, u32) -> Result<()>) -> Result<()> {
    let (mut low, high) = (u64::from(a), u64::from(b));
    while low <= high {
        let power = low.trailing_zeros().min((high - low + 1).ilog2());
        emit(Ipv4Addr::from(low as u32), 32 - power)?;
        low += 1u64 << power;
    }
    Ok(())
}

pub fn intersect(a: &str, b: &str, out: &mut dyn Write) -> Result<()> {
    let (a, b) = (load(a)?, load(b)?);
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        let range = (a[i].0.max(b[j].0), a[i].1.min(b[j].1));
        prefixes(range, |ip, p| write_prefix(out, ip, p))?;
        if a[i].1 < b[j].1 {
            i += 1
        } else {
            j += 1
        }
    }
    Ok(())
}

#[test]
fn boundaries() {
    assert_eq!(parse("0.1.2.3/0", false), Some((0, u32::MAX)));
    assert_eq!(parse("00001.0.0.0/032", false), Some((1 << 24, 1 << 24)));
    assert_eq!(parse("00001.0.0.0/032", true), None);
    for s in [
        "+1.2.3.4",
        "256.2.3.4",
        "1.2.3.4/33",
        "1.2.3.4/",
        "1.2.3.4.5",
    ] {
        assert_eq!(parse(s, false), None);
    }
    let mut values = Vec::new();
    prefixes((0, u32::MAX), |ip, p| {
        values.push((ip, p));
        Ok(())
    })
    .unwrap();
    assert_eq!(values, [(Ipv4Addr::UNSPECIFIED, 0)]);
}
