use crate::{
    cidr::{self, digits},
    rows, Result,
};
use std::{
    collections::HashMap,
    fs::{self, File},
    io::{BufReader, Write},
    net::Ipv4Addr,
    path::Path,
};

pub fn valid_ports(s: &str) -> bool {
    s.split(',').all(|port| match port.split_once('-') {
        Some((a, b)) => digits(a) && digits(b),
        None => digits(port),
    })
}

// Only flat AND conditions with a nonempty IPv4 intersection are eligible.
pub fn condition(line: &str) -> Option<(&str, &str, &str, cidr::Range, bool)> {
    let mut body = line
        .strip_prefix("AND,")?
        .trim()
        .strip_prefix('(')?
        .strip_suffix(')')?;
    let (mut ip, mut network, mut ports) = ("", "*", "");
    let (mut a, mut b) = (0, u32::MAX);
    let mut multiple = false;
    loop {
        let (leaf, rest) = body.strip_prefix('(')?.split_once(')')?;
        let (key, value) = leaf.trim_end_matches(crate::space).split_once(',')?;
        match key {
            "IP-CIDR" => {
                let (lo, hi) = cidr::parse(value, true)?;
                a = a.max(lo);
                b = b.min(hi);
                multiple = !ip.is_empty();
                ip = value;
            }
            "NETWORK" if network == "*" && value.eq_ignore_ascii_case("tcp") => network = "tcp",
            "NETWORK" if network == "*" && value.eq_ignore_ascii_case("udp") => network = "udp",
            "DST-PORT" if ports.is_empty() && valid_ports(value) => ports = value,
            _ => return None,
        }
        if rest.is_empty() {
            break;
        }
        body = rest
            .trim_start_matches(crate::space)
            .strip_prefix(',')?
            .trim_start_matches(crate::space);
    }
    if ip.is_empty() || a > b || (network == "*" && ports.is_empty()) {
        return None;
    }
    Some((ip, network, ports, (a, b), multiple))
}

pub fn render(dir: &str, tcp: &str, udp: &str, w: &mut dyn Write) -> Result<()> {
    let mut entries = fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|e| e.file_name());
    let mut names = HashMap::new();
    for entry in entries {
        let file = entry
            .file_name()
            .into_string()
            .map_err(|_| "non-UTF8 filename")?;
        let Some(key) = file
            .strip_prefix("fakeip_port_group_set_")
            .and_then(|s| s.strip_suffix(".cidr"))
        else {
            continue;
        };
        if !entry.file_type()?.is_file() {
            return Err(format!("CIDR artifact is not a regular file: {file}").into());
        }
        if entry.metadata()?.len() == 0 {
            continue;
        }
        let short = key
            .get(..12)
            .ok_or_else(|| format!("invalid CIDR set key: {key}"))?;
        let name = format!("fp_{short}");
        let ranges = cidr::load(entry.path().to_str().ok_or("invalid path")?)?;
        writeln!(
            w,
            "add set inet clash {name} {{ type ipv4_addr; flags interval; auto-merge; }}"
        )?;
        for chunk in ranges.chunks(28000) {
            write!(w, "add element inet clash {name} {{ ")?;
            for (i, &(a, b)) in chunk.iter().enumerate() {
                if i != 0 {
                    w.write_all(b", ")?
                }
                let mut buf = [0; 19];
                let n = cidr::address(&mut buf, Ipv4Addr::from(a));
                w.write_all(&buf[..n])?;
                if a != b {
                    w.write_all(b"-")?;
                    let n = cidr::address(&mut buf, Ipv4Addr::from(b));
                    w.write_all(&buf[..n])?;
                }
            }
            writeln!(w, " }}")?;
        }
        names.insert(format!("set_{key}"), name);
    }
    let file = File::open(Path::new(dir).join("fakeip_port_groups"))?;
    rows(BufReader::new(file), 65536, |line| {
        if line.is_empty() {
            return Ok(());
        }
        let fields: Vec<_> = line.splitn(4, '|').collect();
        let &[key, network, ports, policy] = fields.as_slice() else {
            return Err(format!("invalid grouped metadata row: {line:?}").into());
        };
        let Some(name) = names.get(key) else {
            return Ok(());
        };
        let single = matches!(network, "tcp" | "udp");
        if ports.is_empty() && !single {
            return Err(
                format!("missing protocol for unrestricted grouped ports: {line:?}").into(),
            );
        }
        for (proto, mark) in [("tcp", tcp), ("udp", udp)] {
            if single && proto != network {
                continue;
            }
            let action = if policy == "reject" {
                "reject".into()
            } else {
                format!("meta mark set {mark}")
            };
            let matcher = if ports.is_empty() {
                format!("meta l4proto {proto}")
            } else if ports.contains(',') {
                format!("{proto} dport {{ {ports} }}")
            } else {
                format!("{proto} dport {ports}")
            };
            writeln!(
                w,
                "add rule inet clash CLASH_MARK ip daddr @{name} {matcher} counter {action}"
            )?;
        }
        Ok(())
    })
}
