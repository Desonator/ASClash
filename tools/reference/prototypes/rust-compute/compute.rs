#![no_std]
// The bridge lends non-overlapping slices for one call. No allocator or
// pointers retained across the language boundary.
use core::slice;
mod grouped;

extern "C" {
    fn abort() -> !;
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    unsafe { abort() }
}

fn space(b: &u8) -> bool {
    b.is_ascii_whitespace() || *b == 11
}

fn trim(mut s: &[u8]) -> &[u8] {
    while s.first().is_some_and(space) { s = &s[1..]; }
    while s.last().is_some_and(space) { s = &s[..s.len()-1]; }
    s
}

// Output capacity is input length + 1 (a final LF may be missing).
#[no_mangle]
pub unsafe extern "C" fn provider(src: *const u8, n: usize, dst: *mut u8, classical: i32) -> usize {
    let data = slice::from_raw_parts(src, n);
    if classical != 0 && !data.is_ascii() {
        return usize::MAX;
    }
    let out = slice::from_raw_parts_mut(dst, n+1);
    let mut used = 0;
    for raw in data.split(|&b| b == b'\n') {
        let line = trim(raw.split(|&b| b == b'#').next().unwrap());
        if line.is_empty() { continue; }
        let line = trim(line.strip_prefix(b"-").unwrap_or(line));
        let addr = if classical != 0 {
            if !line.get(..8).is_some_and(|s| s.eq_ignore_ascii_case(b"IP-CIDR,")) { continue; }
            let mut fields = line[8..].split(|&b| b == b',');
            let ip = trim(fields.next().unwrap());
            if ip.is_empty() || !fields.all(|s| trim(s).eq_ignore_ascii_case(b"no-resolve")) { continue; }
            ip
        } else {
            line.split(space).next().unwrap()
        };
        if addr.contains(&b':') { continue; }
        for b in addr {
            if !space(b) { out[used] = *b; used += 1; }
        }
        out[used] = b'\n';
        used += 1;
    }
    used
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Range { start: u32, end: u32 }

#[no_mangle]
pub unsafe extern "C" fn normalize(ptr: *mut Range, n: usize) -> usize {
    let rows = slice::from_raw_parts_mut(ptr, n);
    rows.sort_unstable_by_key(|r| r.start);
    let mut count = 0;
    for i in 0..n {
        let row = rows[i];
        if count == 0 || row.start > rows[count-1].end.saturating_add(1) {
            rows[count] = row;
            count += 1;
        } else {
            rows[count-1].end = rows[count-1].end.max(row.end);
        }
    }
    count
}

// Resume at the first unprocessed pair. Each output interval can be
// decomposed into multiple CIDRs by the existing Go formatter.
#[no_mangle]
pub unsafe extern "C" fn intersections(
    a: *const Range, na: usize, b: *const Range, nb: usize,
    cursor: *mut usize, dst: *mut Range, cap: usize,
) -> usize {
    let left = slice::from_raw_parts(a, na);
    let right = slice::from_raw_parts(b, nb);
    let pos = slice::from_raw_parts_mut(cursor, 2);
    let out = slice::from_raw_parts_mut(dst, cap);
    let mut count = 0;
    while pos[0] < na && pos[1] < nb && count < cap {
        let x = left[pos[0]];
        let y = right[pos[1]];
        let start = x.start.max(y.start);
        let end = x.end.min(y.end);
        if start <= end {
            out[count] = Range { start, end };
            count += 1;
        }
        if x.end <= y.end { pos[0] += 1; }
        if x.end >= y.end { pos[1] += 1; }
    }
    count
}
