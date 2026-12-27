use super::{slice, trim, Range};
use core::net::Ipv4Addr;

#[no_mangle]
pub unsafe extern "C" fn sort_mrs(ptr: *mut [u8; 19], n: usize) {
    slice::from_raw_parts_mut(ptr, n).sort_unstable();
}

// Only accept a strict subset of flat AND. The caller retries the entire
// batch in Go for intersections, lists, noncanonical syntax and bad rows.
fn simple_fields(line: &str) -> Option<(&str, &str, &str)> {
    let body = line.strip_prefix("AND,((")?.strip_suffix("))")?;
    let (mut ip, mut network, mut port) = (None, "*", "");
    for leaf in body.split("),(") {
        match leaf.split_once(',')? {
            ("IP-CIDR", value) if ip.is_none() => {
                let (addr, mask) = value.split_once('/')?;
                addr.parse::<Ipv4Addr>().ok()?;
                if mask.starts_with('+') || (mask.len() > 1 && mask.starts_with('0'))
                    || mask.parse::<u8>().ok()? > 32 {
                    return None;
                }
                ip = Some(value);
            }
            ("NETWORK", value @ ("tcp" | "udp")) if network == "*" => network = value,
            ("DST-PORT", value) if port.is_empty() && !value.is_empty()
                && value.bytes().all(|b| b.is_ascii_digit()) => port = value,
            _ => return None,
        }
    }
    if network == "*" && port.is_empty() { return None; }
    Some((ip?, network, port))
}

#[no_mangle]
pub unsafe extern "C" fn simple_and(src: *const u8, n: usize, dst: *mut u8) -> usize {
    let data = slice::from_raw_parts(src, n);
    let out = slice::from_raw_parts_mut(dst, n + 1);
    let mut used = 0;
    for raw in data.split(|&b| b == b'\n') {
        let line = trim(raw.split(|&b| b == b'#').next().unwrap());
        let line = trim(line.strip_prefix(b"-").unwrap_or(line));
        if !line.starts_with(b"AND,") { continue; }
        let Some((ip, net, port)) = core::str::from_utf8(line).ok().and_then(simple_fields)
            else { return usize::MAX; };
        for part in [ip.as_bytes(), b"|", net.as_bytes(), b"|", port.as_bytes(), b"\n"] {
            out[used..used + part.len()].copy_from_slice(part);
            used += part.len();
        }
    }
    used
}

fn address(out: &mut [u8], mut pos: usize, ip: u32) -> usize {
    for (i, b) in ip.to_be_bytes().into_iter().enumerate() {
        if i != 0 { out[pos] = b'.'; pos += 1; }
        if b >= 100 { out[pos] = b'0' + b / 100; pos += 1; }
        if b >= 10 { out[pos] = b'0' + b / 10 % 10; pos += 1; }
        out[pos] = b'0' + b % 10;
        pos += 1;
    }
    pos
}

// At most two 15-byte addresses, a dash and a two-byte separator.
#[no_mangle]
pub unsafe extern "C" fn nft_ranges(ptr: *const Range, n: usize, dst: *mut u8) -> usize {
    let out = slice::from_raw_parts_mut(dst, 33 * n);
    let mut pos = 0;
    for row in slice::from_raw_parts(ptr, n) {
        if pos != 0 {
            out[pos..pos + 2].copy_from_slice(b", ");
            pos += 2;
        }
        pos = address(out, pos, row.start);
        if row.start != row.end {
            out[pos] = b'-';
            pos = address(out, pos + 1, row.end);
        }
    }
    pos
}
