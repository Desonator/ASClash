//! Linux nfnetlink for the inet/clash table. One generation-guarded datagram per update.
use crate::{
    cidr::Range,
    nft::{merge, owned},
    Result,
};
use std::{
    io::{self, BufRead},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
};
const NEW: u16 = 0xa0c;
const GET: u16 = 0xa0d;
const DEL: u16 = 0xa0e;
const NEST: u16 = 0x8000;
const UNKNOWN: &str = "nft set transaction unconfirmed";

fn u16n(v: &[u8]) -> u16 {
    u16::from_ne_bytes([v[0], v[1]])
}
fn u32n(v: &[u8]) -> u32 {
    u32::from_ne_bytes(v[..4].try_into().unwrap())
}
fn attr(b: &mut Vec<u8>, key: u16, v: &[u8]) {
    b.extend_from_slice(
        &u16::try_from(4 + v.len())
            .expect("bounded attribute")
            .to_ne_bytes(),
    );
    b.extend_from_slice(&key.to_ne_bytes());
    b.extend_from_slice(v);
    b.resize((b.len() + 3) & !3, 0);
}
fn walk(mut data: &[u8], mut f: impl FnMut(u16, &[u8]) -> Result<()>) -> Result<()> {
    while !data.is_empty() {
        if data.len() < 4 {
            return Err("short attribute".into());
        }
        let n = usize::from(u16n(data));
        let padded = (n + 3) & !3;
        if n < 4 || padded > data.len() {
            return Err("invalid attribute length".into());
        }
        f(u16n(&data[2..]) & 0x3fff, &data[4..n])?;
        data = &data[padded..]
    }
    Ok(())
}
fn message(buf: &mut Vec<u8>, kind: u16, flags: u16, seq: u32, family: u8, attrs: &[u8]) -> usize {
    let start = buf.len();
    buf.extend_from_slice(&((20 + attrs.len()) as u32).to_ne_bytes());
    buf.extend_from_slice(&kind.to_ne_bytes());
    buf.extend_from_slice(&(flags | 1).to_ne_bytes());
    buf.extend_from_slice(&seq.to_ne_bytes());
    buf.extend_from_slice(&[
        0,
        0,
        0,
        0,
        family,
        0,
        0,
        if kind == GET || kind == 0xa10 { 0 } else { 10 },
    ]);
    buf.extend_from_slice(attrs);
    start
}
fn names(name: &str) -> Vec<u8> {
    let mut v = vec![];
    attr(&mut v, 1, b"clash\0");
    attr(&mut v, 2, format!("{name}\0").as_bytes());
    v
}
fn element(out: &mut Vec<u8>, addr: &[u8], end: bool) {
    let mut key = Vec::new();
    attr(&mut key, 1, addr);
    let mut entry = Vec::new();
    attr(&mut entry, NEST | 1, &key);
    if end {
        attr(&mut entry, 3, &1u32.to_be_bytes())
    }
    attr(out, NEST | 1, &entry)
}
fn batch(input: impl BufRead, generation: u32, wan: bool) -> Result<Vec<u8>> {
    if generation == 0 {
        return Err("missing generation".into());
    }
    let mut packet = vec![];
    let mut attrs = vec![];
    let mut elements = vec![];
    attr(&mut attrs, 1, &generation.to_be_bytes());
    message(&mut packet, 16, 0, 1, 0, &attrs);
    let mut last = 0;
    let mut previous = String::new();
    let mut high = None::<u32>;
    let flush = |packet: &mut Vec<u8>, items: &mut Vec<u8>, attrs: &[u8], last: &mut usize| {
        if !items.is_empty() {
            let mut body = attrs.to_vec();
            attr(&mut body, NEST | 3, items);
            *last = message(packet, NEW, 0x400, 1, 1, &body);
            items.clear()
        }
    };
    if wan {
        attrs = names("wan_intercept_exclusions");
        last = message(&mut packet, DEL, 0, 1, 1, &attrs)
    }
    for line in input.lines() {
        let line = line?;
        if wan {
            if matches!(line.as_str(), "" | "lo" | "clash-tun") {
                continue;
            }
            if !super::nft::interface(&line) {
                return Err("invalid interface in WAN exclusions".into());
            }
            let mut name = [0; 16];
            name[..line.len()].copy_from_slice(line.as_bytes());
            element(&mut elements, &name, false)
        } else if let Some(name) = line.strip_prefix("set ") {
            if !owned(name) || name <= previous.as_str() {
                return Err("invalid nft set order".into());
            }
            flush(&mut packet, &mut elements, &attrs, &mut last);
            previous = name.into();
            high = None;
            attrs = names(name);
            last = message(&mut packet, DEL, 0, 1, 1, &attrs)
        } else {
            let (a, b) = line.split_once(' ').ok_or("invalid nft update")?;
            let (a, b) = (a.parse::<u32>()?, b.parse::<u32>()?);
            if previous.is_empty() || a > b || high.is_some_and(|h| a <= h.saturating_add(1)) {
                return Err("invalid nft intervals".into());
            }
            if high.is_none() && a != 0 {
                element(&mut elements, &0u32.to_be_bytes(), true)
            }
            element(&mut elements, &a.to_be_bytes(), false);
            if b != u32::MAX {
                element(&mut elements, &(b + 1).to_be_bytes(), true)
            }
            high = Some(b);
        }
        if elements.len() >= if wan { 16384 } else { 16348 } {
            flush(&mut packet, &mut elements, &attrs, &mut last)
        }
    }
    flush(&mut packet, &mut elements, &attrs, &mut last);
    if last == 0 {
        return Ok(vec![]);
    }
    // Older kernels acknowledge the last mutation, not BATCH_END.
    let flags = u16n(&packet[last + 6..]) | 4;
    packet[last + 6..last + 8].copy_from_slice(&flags.to_ne_bytes());
    packet[last + 8..last + 12].copy_from_slice(&2u32.to_ne_bytes());
    message(&mut packet, 17, 0, 3, 0, &[]);
    Ok(packet)
}
fn checked(code: i32) -> io::Result<i32> {
    if code < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(code)
    }
}
fn socket(request: &[u8], update: bool) -> Result<OwnedFd> {
    // SAFETY: every pointer references an initialized value for the duration of
    // the syscall. The returned socket has one owner and is closed on every exit.
    unsafe {
        let fd = checked(libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_NETFILTER,
        ))?;
        let owner = OwnedFd::from_raw_fd(fd);
        let mut addr: libc::sockaddr_nl = std::mem::zeroed();
        addr.nl_family = libc::AF_NETLINK as _;
        let ptr = (&addr as *const libc::sockaddr_nl).cast();
        let len = std::mem::size_of_val(&addr) as _;
        checked(libc::bind(fd, ptr, len))?;
        let tv = libc::timeval {
            tv_sec: 2,
            tv_usec: 0,
        };
        checked(libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&tv as *const libc::timeval).cast(),
            std::mem::size_of_val(&tv) as _,
        ))?;
        if update {
            let flag = 1i32;
            checked(libc::setsockopt(
                fd,
                270,
                10,
                (&flag as *const i32).cast(),
                4,
            ))?;
            let mut size = 0i32;
            let mut n = 4;
            checked(libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&mut size as *mut i32).cast(),
                &mut n,
            ))?;
            let required = i32::try_from(request.len() + 32)?;
            if required > size {
                checked(libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_SNDBUFFORCE,
                    (&required as *const i32).cast(),
                    4,
                ))?;
            }
        }
        if libc::sendto(fd, request.as_ptr().cast(), request.len(), 0, ptr, len)
            != request.len() as isize
        {
            return Err(io::Error::last_os_error().into());
        }
        Ok(owner)
    }
}
fn receive(fd: &OwnedFd, mut read: impl FnMut(u16, u32, &[u8]) -> Result<bool>) -> Result<()> {
    let mut buf = vec![0u8; 65536];
    loop {
        // SAFETY: recvfrom writes into a live buffer and sockaddr_nl. MSG_TRUNC
        // reports the original datagram length so a partial dump is rejected.
        let n = unsafe {
            let mut addr: libc::sockaddr_nl = std::mem::zeroed();
            let mut len = std::mem::size_of_val(&addr) as _;
            let n = libc::recvfrom(
                fd.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                libc::MSG_TRUNC,
                (&mut addr as *mut libc::sockaddr_nl).cast(),
                &mut len,
            );
            if n < 0 {
                return Err(io::Error::last_os_error().into());
            }
            if n == 0
                || n as usize > buf.len()
                || addr.nl_pid != 0
                || addr.nl_family != libc::AF_NETLINK as u16
            {
                return Err("invalid netlink sender or length".into());
            }
            n as usize
        };
        let mut rem = &buf[..n];
        while !rem.is_empty() {
            if rem.len() < 16 {
                return Err("short message".into());
            }
            let size = u32n(rem) as usize;
            let padded = (size + 3) & !3;
            if size < 16 || padded > rem.len() || u16n(&rem[6..]) & 16 != 0 {
                return Err("incomplete netlink response".into());
            }
            if read(u16n(&rem[4..]), u32n(&rem[8..]), &rem[16..size])? {
                return Ok(());
            }
            rem = &rem[padded..];
        }
    }
}
pub fn apply(input: impl BufRead, generation: u32, wan: bool) -> Result<()> {
    let packet = batch(input, generation, wan)?;
    if packet.is_empty() {
        return Ok(());
    }
    let fd = socket(&packet, true)?;
    let mut status = 0;
    receive(&fd, |kind, seq, data| {
        if kind != 2 || data.len() < 4 {
            return Err(UNKNOWN.into());
        }
        status = u32n(data) as i32;
        Ok(status != 0 || seq == 2)
    })
    .map_err(|_| UNKNOWN)?;
    if status != 0 {
        return Err(format!(
            "nft set transaction rejected: {}",
            io::Error::from_raw_os_error(status.saturating_neg())
        )
        .into());
    }
    Ok(())
}
pub fn generation() -> Result<u32> {
    let mut req = vec![];
    message(&mut req, 0xa10, 0, 1, 0, &[]);
    let mut value = None;
    receive(&socket(&req, false)?, |kind, seq, data| {
        if seq != 1 || kind != 0xa0f || data.len() < 4 {
            return Err("invalid generation response".into());
        }
        walk(&data[4..], |key, v| {
            if key == 1 {
                value = Some(u32::from_be_bytes(v.try_into()?))
            }
            Ok(())
        })?;
        Ok(true)
    })?;
    value.ok_or_else(|| "missing generation".into())
}
#[derive(Default)]
struct Intervals {
    ranges: Vec<Range>,
    edges: Vec<(u32, bool)>,
}
impl Intervals {
    fn add(&mut self, kind: u16, body: &[u8]) -> Result<()> {
        if kind != 1 {
            return Err("invalid set list".into());
        }
        let (mut start, mut end, mut flags) = (None, None, 0);
        walk(body, |key, value| {
            match key {
                1 | 10 => walk(value, |id, bytes| {
                    if id != 1 {
                        return Err("invalid set key".into());
                    }
                    let target = if key == 1 { &mut start } else { &mut end };
                    if target
                        .replace(u32::from_be_bytes(bytes.try_into()?))
                        .is_some()
                    {
                        return Err("duplicate set key".into());
                    }
                    Ok(())
                })?,
                3 => flags = u32::from_be_bytes(value.try_into()?),
                6 | 8 => (),
                _ => return Err("unsupported set element".into()),
            }
            Ok(())
        })?;
        let first = start.ok_or("missing start")?;
        match (flags, end) {
            (0, Some(last)) if first <= last => self.ranges.push((first, last)),
            (0, None) => self.edges.push((first, true)),
            (1, None) if first != 0 => self.edges.push((first, false)),
            (1, None) => (),
            _ => return Err("invalid interval".into()),
        }
        Ok(())
    }
    fn finish(mut self) -> Result<Vec<Range>> {
        self.edges.sort_unstable();
        for chunk in self.edges.chunks(2) {
            let (first, open) = chunk[0];
            if !open {
                return Err("missing interval start".into());
            }
            let last = match chunk.get(1) {
                Some((v, false)) if *v > first => v - 1,
                None => u32::MAX,
                _ => return Err("invalid end".into()),
            };
            self.ranges.push((first, last))
        }
        Ok(merge(self.ranges))
    }
}
pub fn ranges(name: &str) -> Result<Vec<Range>> {
    if name.is_empty() || name.len() > 255 || name.contains('\0') {
        return Err("invalid set name".into());
    }
    let mut req = vec![];
    message(&mut req, GET, 0x300, 1, 1, &names(name));
    let mut items = Intervals::default();
    receive(&socket(&req, false)?, |kind, seq, data| {
        if seq != 1 {
            return Err("unexpected sequence".into());
        }
        if kind == 3 && (data.is_empty() || data.len() >= 4 && u32n(data) == 0) {
            return Ok(true);
        }
        if kind != NEW || data.len() < 4 || data[0] != 1 {
            return Err("invalid live set response".into());
        }
        let (mut table, mut set, mut list) = (false, false, false);
        walk(&data[4..], |id, v| {
            match id {
                1 => table = v == b"clash\0",
                2 => set = v.strip_suffix(&[0]) == Some(name.as_bytes()),
                3 => {
                    if list {
                        return Err("duplicate list".into());
                    }
                    list = true;
                    walk(v, |k, b| items.add(k, b))?
                }
                _ => (),
            }
            Ok(())
        })?;
        if !table || !set || !list {
            return Err("incomplete live set".into());
        }
        Ok(false)
    })?;
    items.finish()
}
#[test]
fn packets() -> Result<()> {
    let buf = batch(
        "set direct_subnets\n0 10\n14 4294967295\n".as_bytes(),
        42,
        false,
    )?;
    assert_eq!(u16n(&buf[4..]), 16);
    assert_eq!(&buf[24..28], &42u32.to_be_bytes());
    let mut i = 0;
    let mut seen = vec![];
    let mut items = Intervals::default();
    while i < buf.len() {
        let p = &buf[i..];
        let n = u32n(p) as usize;
        let kind = u16n(&p[4..]);
        seen.push(kind);
        if kind == NEW {
            assert_eq!(u32n(&p[8..]), 2);
            assert_ne!(u16n(&p[6..]) & 4, 0);
            walk(&p[20..n], |k, v| {
                if k == 3 {
                    walk(v, |t, a| items.add(t, a))?
                }
                Ok(())
            })?
        }
        i += n
    }
    assert_eq!(seen, [16, DEL, NEW, 17]);
    assert_eq!(items.finish()?, [(0, 10), (14, u32::MAX)]);
    assert!(batch("set invalid\n".as_bytes(), 1, false).is_err());
    assert!(batch("set proxy_servers\n1 4\n5 6\n".as_bytes(), 1, false).is_err());
    Ok(())
}
