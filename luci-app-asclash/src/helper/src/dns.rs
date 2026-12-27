use crate::Result;
use serde_yaml_ng::Value;
use std::{
    fs::File,
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket},
    sync::mpsc,
    time::{Duration, Instant},
};

fn port(s: &str) -> Option<u16> {
    if !crate::cidr::digits(s) {
        return None;
    }
    s.parse().ok().filter(|&n| n != 0)
}

fn local(s: &str, args: &[&str]) -> bool {
    let s = s.trim();
    let s = s
        .strip_prefix("udp://")
        .or_else(|| s.strip_prefix("tcp://"))
        .unwrap_or(s);
    let (host, upstream) = s.split_once(':').unwrap_or((s, "53"));
    let Ok(ip) = host.parse::<Ipv4Addr>() else {
        return false;
    };
    let bind = args.get(1).copied().unwrap_or_default();
    let local = args.get(2).copied().unwrap_or_default();
    args.first() == Some(&upstream)
        && (ip.is_loopback() || local.split_whitespace().any(|v| v == host))
        && (bind.trim().is_empty() || bind.split_whitespace().any(|v| v == host || v == "0.0.0.0"))
}

pub(crate) fn reserved(d: &Value) -> bool {
    d["listen"]
        .as_str()
        .and_then(|s| s.trim().rsplit_once(':'))
        .is_some_and(|(_, port)| port.trim_start_matches('0') == "1053")
}

fn config(path: &str, args: &[&str], w: &mut dyn Write) -> Result<()> {
    let mut f =
        File::open(path).map_err(|_| "could not open configuration for the DNS listener check")?;
    let meta = f.metadata()?;
    if !meta.is_file() || meta.len() > 16 << 20 {
        return Err("invalid configuration file for the DNS listener check".into());
    }
    let mut bytes = Vec::new();
    (&mut f).take((16 << 20) + 1).read_to_end(&mut bytes)?;
    if bytes.len() > 16 << 20 {
        return Err("invalid configuration file for the DNS listener check".into());
    }
    let invalid = "could not read DNS listener from YAML";
    let reduced = std::str::from_utf8(&bytes)
        .ok()
        .and_then(crate::native::plain_rules);
    let yaml = reduced
        .as_ref()
        .map_or(bytes.as_slice(), |(short, _)| short.as_bytes());
    let mut doc: Value = serde_yaml_ng::from_slice(yaml).map_err(|e| {
        if e.to_string().contains("more than one document") {
            "expected one YAML document"
        } else {
            invalid
        }
    })?;
    doc.apply_merge().map_err(|_| invalid)?;
    let d = &doc["dns"];
    if !d.is_mapping() && !d.is_null() {
        return Err(invalid.into());
    }
    if args.len() == 3 && reserved(d) {
        writeln!(w, "reserved|1053")?;
        return Ok(());
    }
    let enabled = match &d["enable"] {
        Value::Null => false,
        Value::Bool(v) => *v,
        Value::String(v) if matches!(v.to_lowercase().as_str(), "yes" | "on" | "y") => true,
        Value::String(v) if matches!(v.to_lowercase().as_str(), "no" | "off" | "n") => false,
        _ => return Err(invalid.into()),
    };
    if !enabled {
        return Ok(());
    }
    let (host, p) = d["listen"]
        .as_str()
        .unwrap_or_default()
        .trim()
        .rsplit_once(':')
        .ok_or("enabled DNS requires an IPv4 listen address and port")?;
    let p = port(p).ok_or("invalid DNS listen port")?;
    let bind = match host {
        "" | "*" => Ipv4Addr::UNSPECIFIED,
        "localhost" => Ipv4Addr::LOCALHOST,
        _ => host
            .parse()
            .map_err(|_| "DNS listen address must be IPv4")?,
    };
    let probe = if bind.is_unspecified() {
        Ipv4Addr::LOCALHOST
    } else {
        bind
    };
    let mut other = false;
    for key in ["fallback", "direct-nameserver"] {
        if !d[key].is_null() {
            other |= !d[key].as_sequence().ok_or(invalid)?.is_empty()
        }
    }
    if !d["nameserver-policy"].is_null() {
        other |= !d["nameserver-policy"]
            .as_mapping()
            .ok_or(invalid)?
            .is_empty()
    }
    if !d["nameserver"].is_null() {
        let ns = d["nameserver"].as_sequence().ok_or(invalid)?;
        if !other
            && !ns.is_empty()
            && ns
                .iter()
                .all(|v| v.as_str().is_some_and(|s| local(s, args)))
        {
            write!(w, "loop|")?
        }
    }
    writeln!(w, "{bind}|{probe}|{p}")?;
    Ok(())
}

fn target(host: &str, p: &str) -> Option<SocketAddr> {
    Some(SocketAddr::from((host.parse::<Ipv4Addr>().ok()?, port(p)?)))
}

fn query(name: &str, kind: u16, recursive: bool, fresh: bool) -> Result<Vec<u8>> {
    let mut nonce = [0u8; 10];
    File::open("/dev/urandom")?.read_exact(&mut nonce)?;
    let mut q = vec![
        nonce[0],
        nonce[1],
        u8::from(recursive),
        0,
        0,
        1,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    if fresh {
        let tag = format!(
            "asclash-check-{:016x}",
            u64::from_be_bytes(nonce[2..].try_into()?)
        );
        q.push(tag.len() as u8);
        q.extend_from_slice(tag.as_bytes());
    }
    if name.len() > 253 {
        return Err("invalid local DNS name".into());
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("invalid local DNS label".into());
        }
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&kind.to_be_bytes());
    q.extend_from_slice(&[0, 1]);
    Ok(q)
}

fn exchange(addr: SocketAddr, tcp: bool, q: &[u8], deadline: Instant) -> io::Result<Vec<u8>> {
    let remaining = || {
        deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))
    };
    if tcp {
        let mut s = TcpStream::connect_timeout(&addr, remaining()?.min(Duration::from_secs(1)))?;
        s.set_write_timeout(Some(remaining()?))?;
        let mut frame = (q.len() as u16).to_be_bytes().to_vec();
        frame.extend_from_slice(q);
        s.write_all(&frame)?;
        let mut size = [0; 2];
        s.set_read_timeout(Some(remaining()?))?;
        s.read_exact(&mut size)?;
        let n = u16::from_be_bytes(size) as usize;
        if !(12..=4096).contains(&n) {
            return Ok(vec![]);
        }
        let mut answer = vec![0; n];
        let mut rest = &mut answer[..];
        while !rest.is_empty() {
            s.set_read_timeout(Some(remaining()?))?;
            let n = s.read(rest)?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            rest = &mut rest[n..];
        }
        Ok(answer)
    } else {
        let s = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        s.connect(addr)?;
        s.set_write_timeout(Some(remaining()?))?;
        s.send(q)?;
        let mut buf = vec![0; 4096];
        s.set_read_timeout(Some(remaining()?))?;
        let n = s.recv(&mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }
}

fn matches(q: &[u8], a: &[u8]) -> bool {
    a.len() >= q.len()
        && a[..2] == q[..2]
        && a[2] & 0xf8 == 0x80
        && a[4..6] == [0, 1]
        && a[12..q.len()].eq_ignore_ascii_case(&q[12..])
}
fn number(a: &[u8], i: usize) -> usize {
    u16::from_be_bytes([a[i], a[i + 1]]) as usize
}

// Validate the name and record bounds without following compression pointers.
fn record(a: &[u8], mut off: usize) -> Option<(usize, usize, usize, usize)> {
    loop {
        let n = *a.get(off)? as usize;
        match n {
            0 => {
                off += 1;
                break;
            }
            1..=63 => off += n + 1,
            192..=255 if off + 1 < a.len() && (number(a, off) & 0x3fff) < off => {
                off += 2;
                break;
            }
            _ => return None,
        }
    }
    if off + 10 > a.len() {
        return None;
    }
    let size = number(a, off + 8);
    let end = off + 10 + size;
    (end <= a.len()).then(|| (number(a, off), number(a, off + 2), size, end))
}

#[derive(PartialEq, Eq, PartialOrd, Ord, Clone, Copy, Debug)]
enum Health {
    Failed,
    Unknown,
    Healthy,
}
use Health::*;

fn assess(q: &[u8], a: &[u8], kind: usize, authority: bool) -> Health {
    if !matches(q, a) || a[2] & 2 != 0 {
        return Unknown;
    }
    let code = a[3] & 15;
    if code == 2 {
        return Failed;
    }
    if !matches!(code, 0 | 3) {
        return Unknown;
    }
    let answers = number(a, 6);
    let mut off = q.len();
    let mut ok = false;
    for i in 0..answers + number(a, 8) {
        let Some((ty, class, size, end)) = record(a, off) else {
            return Unknown;
        };
        off = end;
        if class == 1
            && ((i < answers
                && code == 0
                && ty == kind
                && match kind {
                    1 => size == 4,
                    6 => size >= 22,
                    16 => size > 0,
                    _ => false,
                })
                || (authority && i >= answers && ty == 6 && size >= 22))
        {
            ok = true
        }
    }
    if ok {
        Healthy
    } else {
        Unknown
    }
}

fn check(addr: SocketAddr, tcp: bool, zone: &str, kind: u16) -> Health {
    let Ok(q) = query(zone, kind, true, true) else {
        return Unknown;
    };
    let end = Instant::now() + Duration::from_secs(2);
    let Ok(reply) = exchange(addr, tcp, &q, end) else {
        return Failed;
    };
    if !tcp && matches(&q, &reply) && reply[2] & 2 != 0 {
        return match exchange(addr, true, &q, end) {
            Ok(a) if assess(&q, &a, kind as usize, true) == Healthy => Healthy,
            _ => Unknown,
        };
    }
    assess(&q, &reply, kind as usize, true)
}

fn health(addr: SocketAddr) -> Health {
    let (tx, rx) = mpsc::channel();
    let mut best = [Failed; 2];
    for transport in 0..2 {
        for (zone, kind) in [
            ("cloudflare.com", 16),
            ("google.com", 16),
            ("example.net", 6),
        ] {
            let tx = tx.clone();
            if std::thread::Builder::new()
                .stack_size(128 << 10)
                .spawn(move || {
                    let _ = tx.send((transport, check(addr, transport == 1, zone, kind)));
                })
                .is_err()
            {
                best[transport] = Unknown
            }
        }
    }
    drop(tx);
    for (i, v) in rx {
        best[i] = best[i].max(v);
        if best == [Healthy, Healthy] {
            break;
        }
    }
    best[0].min(best[1])
}

fn probe(addr: SocketAddr, name: &str, kind: u16, fresh: bool, timeout: u64) -> bool {
    let Ok(q) = query(name, kind, true, fresh) else {
        return false;
    };
    let end = Instant::now() + Duration::from_secs(timeout);
    let Ok(mut a) = exchange(addr, fresh, &q, end) else {
        return false;
    };
    if !fresh && matches(&q, &a) && a[2] & 2 != 0 {
        let Ok(tcp) = exchange(addr, true, &q, end) else {
            return false;
        };
        a = tcp;
    }
    assess(&q, &a, kind as usize, fresh) == Healthy
}

fn ready(host: &str, p: &str, zone: Option<&str>) -> Result<()> {
    let addr = target(host, p).ok_or("invalid local DNS listener")?;
    let name = zone
        .map(|z| format!("asclash-local-check.{}", z.strip_suffix('.').unwrap_or(z)))
        .unwrap_or_else(|| "localhost".into());
    let q = query(&name, 1, false, false)?;
    for tcp in [false, true] {
        let a = exchange(addr, tcp, &q, Instant::now() + Duration::from_millis(200))
            .unwrap_or_default();
        let valid = if zone.is_some() {
            matches(&q, &a) && a[2] & 2 == 0 && matches!(a[3] & 15, 0 | 3)
        } else {
            a.len() >= 12 && a[..2] == q[..2] && a[2] & 0xf8 == 0x80
        };
        if !valid {
            return Err(if tcp {
                "local DNS listener did not answer over TCP"
            } else {
                "local DNS listener did not answer over UDP"
            }
            .into());
        }
    }
    Ok(())
}

// Keep diagnostic traffic on the router. Use the kernel local IPv4 table
// without resolving user-supplied host names.
fn diagnostic_target(raw: &str) -> Option<SocketAddr> {
    let addr = raw.parse::<std::net::SocketAddrV4>().ok()?;
    if addr.port() == 0 || addr.ip().is_unspecified() {
        return None;
    }
    if addr.ip().is_loopback() {
        return Some(addr.into());
    }
    let table = std::fs::read_to_string("/proc/net/fib_trie").ok()?;
    let mut prev = None;
    for line in table.lines() {
        if line.trim() == "/32 host LOCAL" && prev == Some(*addr.ip()) {
            return Some(addr.into());
        }
        prev = line
            .split_whitespace()
            .last()
            .and_then(|s| s.parse::<Ipv4Addr>().ok());
    }
    None
}

fn diagnostics(raw: &str, name: &str, w: &mut dyn Write) -> Result<()> {
    let Some(addr) = diagnostic_target(raw) else {
        let state = if raw == "disabled" {
            "disabled"
        } else {
            "unavailable"
        };
        writeln!(w, "target|{name}|{state}")?;
        return Ok(());
    };
    writeln!(w, "target|{name}|{raw}")?;
    for proto in ["udp", "tcp"] {
        let q = query("example.com", 1, true, false)?;
        let start = Instant::now();
        let a =
            exchange(addr, proto == "tcp", &q, start + Duration::from_secs(1)).unwrap_or_default();
        let state = if a.is_empty() {
            "no-reply".into()
        } else if !matches(&q, &a) {
            "invalid".into()
        } else if a[2] & 2 != 0 {
            "truncated".into()
        } else if a[3] & 15 != 0 {
            format!("rcode-{}", a[3] & 15)
        } else if number(&a, 6) == 0 {
            "empty".into()
        } else if record(&a, q.len()).is_none() {
            "invalid".into()
        } else {
            "answer".to_string()
        };
        writeln!(
            w,
            "probe|{name}|{proto}|{state}|{}",
            start.elapsed().as_millis()
        )?;
    }
    Ok(())
}

pub fn run(args: &[&str], w: &mut dyn Write) -> Result<()> {
    match args {
        ["dns-listener", "diagnostics", main, core, wan] => {
            for (name, target) in [("main", main), ("core", core), ("wan", wan)] {
                diagnostics(target, name, w)?
            }
        }
        ["dns-listener", "config", path, extra @ ..] if extra.len() <= 3 => config(path, extra, w)?,
        ["dns-listener", "probe", proto, host, p] => {
            let addr = target(host, p).ok_or("invalid DNS bind probe")?;
            match *proto {
                "udp" => drop(UdpSocket::bind(addr)?),
                "tcp" => drop(TcpListener::bind(addr)?),
                _ => return Err("invalid DNS bind probe".into()),
            }
        }
        ["dns-listener", "ready", p, hosts @ ..] if !hosts.is_empty() => {
            for host in hosts {
                ready(host, p, None)?
            }
        }
        ["dns-listener", "local-zone", host, p, zone] => ready(host, p, Some(zone))?,
        ["dns-listener", op @ ("upstream-health" | "upstream" | "upstream-fresh"), host, p] => {
            let addr = target(host, p).ok_or("invalid Mihomo DNS listener")?;
            if *op == "upstream-health" {
                writeln!(
                    w,
                    "{}",
                    match health(addr) {
                        Healthy => "healthy",
                        Unknown => "inconclusive",
                        Failed => "failed",
                    }
                )?
            } else {
                let fresh = *op == "upstream-fresh";
                if !["cloudflare.com", "google.com"]
                    .iter()
                    .any(|zone| probe(addr, zone, 16, fresh, 1))
                {
                    if fresh {
                        return Err("Mihomo DNS returned no fresh upstream answer".into());
                    }
                    if health(addr) != Healthy {
                        return Err("Mihomo DNS returned no verified upstream answer".into());
                    }
                }
            }
        }
        ["wan-dns-probe", p] => {
            let n = port(p)
                .filter(|&n| n > 53)
                .ok_or_else(|| format!("invalid WAN DNS port: {p:?}"))?;
            if !probe((Ipv4Addr::LOCALHOST, n).into(), "example.com", 1, false, 4) {
                return Err("WAN DNS did not return an IPv4 address".into());
            }
        }
        ["proxy-dns-ipv4", host, range] => {
            let guard = if range.is_empty() {
                None
            } else {
                Some(
                    crate::cidr::parse(range, true)
                        .filter(|_| range.contains('/'))
                        .ok_or("invalid Fake-IP prefix")?,
                )
            };
            let mut v4 = false;
            let mut v6 = false;
            let mut wrote = false;
            for addr in (*host, 0).to_socket_addrs()? {
                if let std::net::IpAddr::V4(ip) = addr.ip().to_canonical() {
                    v4 = true;
                    if !guard.is_some_and(|(a, b)| (a..=b).contains(&u32::from(ip))) {
                        writeln!(w, "{ip}")?;
                        wrote = true;
                    }
                } else {
                    v6 = true
                }
            }
            if !wrote && (v4 || !v6) {
                return Err("A lookup returned no usable IPv4 addresses".into());
            }
        }
        _ => return Err("unsupported DNS command".into()),
    }
    Ok(())
}

#[test]
fn replies() {
    let q = query("example.net", 16, true, true).unwrap();
    let mut a = q.clone();
    a[2] = 0x81;
    a[3] = 3;
    assert_eq!(assess(&q, &a, 16, true), Unknown);
    a[3] = 2;
    assert_eq!(assess(&q, &a, 16, true), Failed);
    a[3] = 0;
    a[7] = 1;
    a.extend_from_slice(&[192, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 198, 18, 0, 1]);
    assert_eq!(assess(&q, &a, 16, true), Unknown);
    let i = q.len();
    a[i + 3] = 16;
    assert_eq!(assess(&q, &a, 16, true), Healthy);
    for n in 0..a.len() {
        assert_ne!(assess(&q, &a[..n], 16, true), Healthy)
    }
}
