use crate::{atomic, cidr, Result};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{self, Read, Write},
    net::Ipv4Addr,
    path::Path,
};

fn settings(path: &str) -> Result<String> {
    match fs::read_to_string(path) {
        Ok(data) => Ok(data),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(e.into()),
    }
}
pub fn ports(path: &str) -> Result<BTreeSet<String>> {
    let data = settings(path)?;
    let mut lines = data
        .lines()
        .filter_map(|s| s.strip_prefix("DIRECT_SOURCE_PORTS="));
    let raw = lines.next().unwrap_or("").trim();
    if lines.next().is_some() {
        return Err("duplicate DIRECT_SOURCE_PORTS setting".into());
    }
    let mut rows = BTreeSet::new();
    if !raw.is_empty() {
        for item in raw.split(',') {
            let invalid = || format!("invalid DIRECT_SOURCE_PORTS entry: {item:?}");
            let (proto, port) = item.split_once(':').ok_or_else(invalid)?;
            let n = port.parse::<u16>().map_err(|_| invalid())?;
            if n == 0 || port != n.to_string() || !matches!(proto, "tcp" | "udp" | "both") {
                return Err(invalid().into());
            }
            for name in ["tcp", "udp"] {
                if proto == name || proto == "both" {
                    rows.insert(format!("{name}|{port}"));
                }
            }
        }
    }
    Ok(rows)
}
pub fn policy(path: &str, range: &str, w: &mut dyn Write) -> Result<()> {
    let guard = if range.is_empty() {
        "real".into()
    } else {
        range.replace('/', "-")
    };
    for entry in ports(path)? {
        writeln!(w, "asclash-src-port-{}-{guard}", entry.replace('|', "-"))?
    }
    Ok(())
}

// Only canonicalize source identifiers for local cache lookup. No downloads.
fn source(url: &str) -> Result<String> {
    let invalid = "expected a public GitHub file URL";
    let (host, path) = url
        .strip_prefix("https://")
        .and_then(|s| s.split_once('/'))
        .ok_or(invalid)?;
    if path.contains(['?', '#', '\\']) || path.chars().any(char::is_control) {
        return Err(invalid.into());
    }
    let path = decode(path).ok_or(invalid)?;
    let mut parts: Vec<_> = path.split('/').collect();
    match host {
        "raw.githubusercontent.com" => (),
        "github.com" if parts.len() >= 5 && matches!(parts[2], "blob" | "raw") => {
            parts.remove(2);
        }
        "cdn.jsdelivr.net" if parts.len() >= 4 && parts[0] == "gh" => {
            parts.remove(0);
            if let Some((repo, branch)) = parts[1].split_once('@') {
                parts[1] = repo;
                parts.insert(2, branch);
            }
        }
        _ => return Err(invalid.into()),
    }
    if parts.len() < 4 {
        return Err(invalid.into());
    }
    if parts.iter().any(|s| matches!(*s, "" | "." | "..")) {
        return Err("invalid GitHub file path".into());
    }
    let mut result = String::from("https://raw.githubusercontent.com/");
    for byte in parts.join("/").bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.~$&+,/:;=@".contains(&byte) {
            result.push(byte as char);
        } else {
            result.push_str(&format!("%{byte:02X}"));
        }
    }
    Ok(result)
}

#[derive(Default, Deserialize, serde::Serialize)]
#[serde(default)]
struct Cache {
    source: String,
    updated: i64,
    rows: Option<Vec<String>>,
    #[serde(skip_serializing_if = "String::is_empty")]
    digest: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    sources: Vec<Cache>,
}

impl Cache {
    fn entries(&self) -> &[String] {
        self.rows.as_deref().unwrap_or_default()
    }
}

fn find<'a>(all: &'a [Cache], name: &str) -> Option<&'a Cache> {
    all.iter()
        .find(|c| c.source == name && c.entries().len() <= 65536)
}

pub fn status(args: &[&str], w: &mut dyn Write) -> Result<()> {
    match args {
        ["combine-direct-subnet-caches", paths @ ..] if !paths.is_empty() => {
            let mut combined = Cache::default();
            for path in paths {
                let mut entries = caches(Path::new(path));
                if entries.len() != 1
                    || entries[0].source.is_empty()
                    || entries[0].entries().len() > 65536
                {
                    return Err(format!("invalid GitHub subnet cache: {path}").into());
                }
                combined.sources.push(entries.remove(0));
                if combined.sources.len() > 4 {
                    return Err("too many GitHub subnet sources".into());
                }
            }
            writeln!(w, "{}", serde_json::to_string(&combined)?)?;
        }
        ["select-direct-subnet-cache", path, url] => {
            let all = caches(Path::new(path));
            let entry = source(url)
                .ok()
                .and_then(|s| find(&all, &s))
                .ok_or("no cached GitHub subnet list")?;
            writeln!(w, "{}", serde_json::to_string(entry)?)?;
        }
        ["direct-subnets-cache-status", path, url, view @ ..] => {
            let all = caches(Path::new(path));
            let empty = Cache::default();
            let entry = source(url)
                .ok()
                .and_then(|s| find(&all, &s))
                .unwrap_or(&empty);
            let rows = entry.entries();
            let show = match view {
                [] => &rows[..0],
                ["show"] => rows,
                ["page", n] => {
                    let page = n
                        .parse::<usize>()
                        .ok()
                        .filter(|&p| p <= 65536 / 250)
                        .ok_or("invalid GitHub subnet cache page")?;
                    &rows[(250 * page).min(rows.len())..(250 * page + 250).min(rows.len())]
                }
                _ => return Err("invalid cache status command".into()),
            };
            writeln!(w, "{}|{}", rows.len(), entry.updated)?;
            for row in show {
                writeln!(w, "{row}")?
            }
        }
        [command @ ("direct-subnet-sources-status" | "direct-subnet-refresh-timestamp"), path, selected, extra @ ..] =>
        {
            let timestamp = *command == "direct-subnet-refresh-timestamp";
            if selected.split_whitespace().count() > 4 {
                return Err("too many GitHub subnet sources".into());
            }
            let now = match extra {
                [] => std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)?
                    .as_secs() as i64,
                [n] if timestamp => n.parse::<i64>()?,
                _ => return Err("invalid source status command".into()),
            };
            let all = caches(Path::new(path));
            let mut unique = BTreeSet::new();
            let mut rows = vec![];
            let mut oldest = None;
            let empty = Cache::default();
            for link in selected.split_whitespace() {
                let entry = find(&all, &source(link)?).unwrap_or(&empty);
                let time = if timestamp && !(1..=now).contains(&entry.updated) {
                    0
                } else {
                    entry.updated
                };
                oldest = Some(time.min(oldest.unwrap_or(time)));
                if !timestamp {
                    unique.extend(entry.entries().iter());
                    rows.push(format!("{}|{}", entry.entries().len(), time));
                }
            }
            let oldest = oldest.unwrap_or(0);
            if timestamp {
                writeln!(w, "{oldest}")?
            } else {
                writeln!(w, "{}|{oldest}\n{}", unique.len(), rows.join("\n"))?
            }
        }
        _ => return Err("unsupported DIRECT cache command".into()),
    }
    Ok(())
}
fn caches(path: &Path) -> Vec<Cache> {
    let mut data = Vec::new();
    let Ok(f) = File::open(path) else {
        return vec![];
    };
    if f.take((8 << 20) + 1).read_to_end(&mut data).is_err() || data.len() > 8 << 20 {
        return vec![];
    }
    let Ok(cache) = serde_json::from_slice::<Cache>(&data) else {
        return vec![];
    };
    if cache.sources.len() > 4 {
        return vec![];
    }
    if cache.source.is_empty() {
        cache.sources
    } else {
        vec![cache]
    }
}

fn subnet(entry: &str) -> Option<(cidr::Range, &str)> {
    let value = entry.trim();
    let (addr, prefix) = value.split_once('/')?;
    addr.parse::<Ipv4Addr>().ok()?;
    Some((cidr::parse(value, true)?, prefix))
}
fn subnets(path: &str, range: &str, remote: &Path) -> Result<Vec<u8>> {
    let data = settings(path)?;
    let (local, links) = selection(&data);
    let all = caches(remote);
    merged(local, links, range, &all)
}
fn selection(data: &str) -> (&str, &str) {
    let mut local = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16,100.64.0.0/10";
    let mut links = "";
    for line in data.lines() {
        if let Some(s) = line.strip_prefix("DIRECT_SUBNETS=") {
            local = s.trim()
        }
        if let Some(s) = line.strip_prefix("DIRECT_SUBNETS_URL=") {
            links = s.trim()
        }
    }
    (local, links)
}
fn merged(local: &str, links: &str, range: &str, all: &[Cache]) -> Result<Vec<u8>> {
    let guard = if range.is_empty() {
        None
    } else {
        Some(subnet(range).ok_or("invalid Fake-IP prefix")?.0)
    };
    let mut rows = BTreeSet::new();
    let mut add = |entry: &str| -> Result<()> {
        let ((lo, hi), prefix) = subnet(entry)
            .filter(|(_, p)| *p != "0")
            .ok_or_else(|| format!("invalid DIRECT subnet: {entry:?}"))?;
        let canonical = format!("{}/{prefix}", Ipv4Addr::from(lo));
        if guard.is_some_and(|(a, b)| lo <= b && hi >= a) {
            return Err(format!("DIRECT subnet {canonical} overlaps Fake-IP range {range}").into());
        }
        rows.insert(canonical);
        Ok(())
    };
    if !local.is_empty() {
        for entry in local.split(',') {
            add(entry)?
        }
    }
    if !links.is_empty() {
        if links.split_whitespace().count() > 4 {
            return Err("too many GitHub subnet sources".into());
        }

        for link in links.split_whitespace() {
            let name = source(link)?;
            if let Some(found) = find(all, &name) {
                for item in found.rows.iter().flatten() {
                    add(item)?
                }
            }
        }
    }
    Ok(rows.into_iter().collect::<Vec<_>>().join("\n").into_bytes())
}

fn key(path: &str, cache: &Path, range: &str) -> io::Result<String> {
    let mut h = Sha256::new();
    h.update(format!("direct-subnet-snapshot-v1\n{range}\n"));
    for name in [Path::new(path), cache] {
        match File::open(name) {
            Ok(mut f) => {
                let mut digest = Sha256::new();
                io::copy(&mut f, &mut digest)?;
                h.update([1]);
                h.update(digest.finalize());
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => h.update([0]),
            Err(e) => return Err(e),
        }
    }
    Ok(format!("{:x}\n", h.finalize()))
}
fn reuse(path: &str, header: &str) -> Option<Vec<u8>> {
    let f = File::open(path).ok()?;
    let mut data = Vec::new();
    f.take((8 << 20) + 1).read_to_end(&mut data).ok()?;
    if data.len() > 8 << 20
        || !data.starts_with(header.as_bytes())
        || data.len() < header.len() + 32
    {
        return None;
    }
    let (hash, rows) = data[header.len()..].split_at(32);
    if Sha256::digest(rows)[..] != *hash {
        return None;
    }
    data.drain(..header.len() + 32);
    Some(data)
}

pub fn snapshot(dir: &Path, range: &str, args: &[&str]) -> Result<()> {
    let path = args[0];
    let remote = match args.get(1) {
        Some(p) if !p.is_empty() || args.len() == 2 => Path::new(p).to_owned(),
        _ => Path::new(path).with_file_name("direct-subnets-cache.json"),
    };
    let prepared = args
        .get(2)
        .and_then(|&p| key(path, &remote, range).ok().map(|k| (p, k)));
    let hit = prepared.as_ref().and_then(|(p, k)| reuse(p, k));
    let reused = hit.is_some();
    let data = match hit {
        Some(v) => v,
        None => subnets(path, range, &remote)?,
    };
    let port_rows = ports(path)?;
    let mut out = super::firewall::file(dir, "direct-subnets")?;
    out.write_all(&data)?;
    out.flush()?;
    let mut out = super::firewall::file(dir, "direct-source-ports")?;
    for entry in port_rows {
        writeln!(out, "{entry}|{range}")?
    }
    out.flush()?;
    if let Some((p, k)) = prepared {
        if !reused && !p.is_empty() && key(path, &remote, range).ok().as_ref() == Some(&k) {
            let _ = atomic(p, |f| {
                f.write_all(k.as_bytes())?;
                f.write_all(&Sha256::digest(&data))?;
                f.write_all(&data)?;
                Ok(())
            });
        }
    }
    Ok(())
}

fn now() -> Result<i64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs() as i64)
}

pub fn prepare(args: &[&str], mut input: impl Read, w: &mut dyn Write) -> Result<()> {
    let cache = match args {
        ["direct-subnets-url", link] => return Ok(writeln!(w, "{}", source(link)?)?),
        ["prepare-direct-mrs-cache", link, _] | ["prepare-direct-subnet-cache", link, ..]
            if args.len() <= 3 =>
        {
            let raw = source(link)?;
            let mrs = raw.to_ascii_lowercase().ends_with(".mrs");
            let mut buf = Vec::new();
            if args[0] == "prepare-direct-mrs-cache" {
                if !mrs {
                    return Err("DIRECT MRS cache requires a GitHub MRS source".into());
                }
                crate::mrs::decode(&mut input, &mut buf, 65536)?;
            } else {
                input.take(1048577).read_to_end(&mut buf)?;
                if buf.len() > 1048576 {
                    return Err("expanded GitHub subnet list exceeds 1 MiB".into());
                }
            }
            let mut rows = BTreeSet::new();
            let mut count = 0;
            let mut add = |v: &str| -> Result<()> {
                if mrs {
                    if let Some((ip, bits)) = v.trim_matches(['\'', '"']).split_once('/') {
                        if ip.parse::<std::net::Ipv6Addr>().is_ok()
                            && bits.parse::<u8>().is_ok_and(|b| b <= 128)
                        {
                            return Ok(());
                        }
                    }
                }
                rows.insert(crate::provider::direct(v)?);
                count += 1;
                if args[0] != "prepare-direct-mrs-cache" && count > 32768 {
                    return Err("GitHub subnet list exceeds 32768 IPv4 entries".into());
                }
                Ok(())
            };
            let (mut started, mut payload) = (false, false);
            for line in std::str::from_utf8(&buf)?
                .trim_start_matches('\u{feff}')
                .lines()
            {
                let entry = line.split('#').next().unwrap().trim();
                if entry.is_empty() || !started && entry == "---" {
                    continue;
                }
                if !std::mem::replace(&mut started, true) && !mrs {
                    if let Some(body) = entry.strip_prefix("payload:") {
                        payload = body.trim().is_empty();
                        if !payload {
                            if !body.trim().starts_with('[') {
                                return Err("invalid YAML IPv4 payload".into());
                            }
                            let values: Vec<String> = serde_yaml_ng::from_str(body)?;
                            for v in values {
                                add(&v)?
                            }
                        }
                        continue;
                    }
                }
                add(if payload {
                    entry
                        .strip_prefix("- ")
                        .ok_or("expected a YAML IPv4 payload entry")?
                } else {
                    entry
                })?;
            }
            if rows.is_empty() {
                return Err("GitHub subnet list is empty".into());
            }
            Cache {
                source: raw,
                updated: now()?,
                rows: Some(rows.into_iter().collect()),
                digest: args.get(2).unwrap_or(&"").to_string(),
                ..Default::default()
            }
        }
        ["reuse-direct-subnet-cache", path, link, digest]
        | ["prepare-direct-cache-hit", path, link, digest, _, _, _] => {
            let mut all = caches(Path::new(path));
            let raw = source(link).unwrap_or_default();
            let index = all
                .iter()
                .position(|c| {
                    !raw.is_empty()
                        && c.source == raw
                        && (1..=65536).contains(&c.entries().len())
                        && !digest.is_empty()
                        && c.digest == *digest
                })
                .ok_or("GitHub subnet content changed")?;
            if let [_, _, _, _, settings_path, batch, expected] = args {
                let data = settings(settings_path)?;
                let (local, selected) = selection(&data);
                if selected != *link {
                    return Err("GitHub subnet source changed".into());
                }
                let config = crate::firewall::parse(input, false)?;
                let data = merged(local, selected, &config.fake_ip_range, &all)?;
                let rows = std::str::from_utf8(&data)?.lines().collect::<Vec<_>>();
                if !batch.is_empty() {
                    atomic(batch, |f| {
                        writeln!(f, "flush set inet clash direct_subnets")?;
                        for chunk in rows.chunks(256) {
                            writeln!(
                                f,
                                "add element inet clash direct_subnets {{ {} }}",
                                chunk.join(", ")
                            )?
                        }
                        Ok(())
                    })?
                }
                atomic(expected, |f| {
                    Ok(writeln!(f, "{}", std::str::from_utf8(&data)?)?)
                })?;
            }
            let mut cache = all.swap_remove(index);
            cache.updated = now()?;
            cache
        }
        _ => return Err("invalid DIRECT arguments".into()),
    };
    serde_json::to_writer(&mut *w, &cache)?;
    Ok(writeln!(w)?)
}

fn decode(value: &str) -> Option<String> {
    let mut bytes = value.bytes();
    let mut out = Vec::new();
    while let Some(b) = bytes.next() {
        out.push(if b == b'%' {
            ((bytes.next()? as char).to_digit(16)? * 16 + (bytes.next()? as char).to_digit(16)?)
                as u8
        } else {
            b
        });
    }
    String::from_utf8(out).ok()
}
pub fn export(input: impl Read, w: &mut dyn Write) -> Result<()> {
    let status = |w: &mut dyn Write, s: &str| -> Result<()> {
        Ok(write!(w,"Status: {s}\r\nContent-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\n\r\n{s}\n")?)
    };
    if std::env::var("REQUEST_METHOD").as_deref() != Ok("POST") {
        return status(w, "405 Method Not Allowed");
    }
    let mut body = String::new();
    if input.take(4097).read_to_string(&mut body).is_err()
        || body.len() > 4096
        || body.contains(';')
    {
        return status(w, "400 Bad Request");
    }
    let mut form = std::collections::BTreeMap::new();
    for field in body.replace('+', " ").split('&') {
        let (k, v) = field.split_once('=').unwrap_or((field, ""));
        let (Some(k), Some(v)) = (decode(k), decode(v)) else {
            return status(w, "400 Bad Request");
        };
        form.entry(k).or_insert(v);
    }
    let session = form.get("sessionid").map(String::as_str).unwrap_or("");
    if session.len() != 32
        || !session
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return status(w, "403 Forbidden");
    }
    let request = serde_json::json!({"ubus_rpc_session":session,"scope":"asclash","object":"direct-subnets","function":"download"});
    let allowed = std::process::Command::new("/bin/ubus")
        .args([
            "-t",
            "3",
            "-S",
            "call",
            "session",
            "access",
            &request.to_string(),
        ])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| serde_json::from_slice::<serde_json::Value>(&o.stdout).ok())
        .is_some_and(|v| v["access"] == true);
    if !allowed {
        return status(w, "403 Forbidden");
    }
    let Some(raw) = form.get("source").and_then(|s| source(s).ok()) else {
        return status(w, "400 Bad Request");
    };
    let Ok(data) = settings("/opt/clash/settings") else {
        return status(w, "500 Internal Server Error");
    };
    if !selection(&data)
        .1
        .split_whitespace()
        .any(|link| source(link).ok().as_ref() == Some(&raw))
    {
        return status(w, "404 Not Found");
    }
    let all = caches(Path::new("/opt/clash/direct-subnets-cache.json"));
    let Some(cache) = find(&all, &raw).filter(|c| !c.entries().is_empty()) else {
        return status(w, "404 Not Found");
    };
    let file = raw.rsplit('/').next().unwrap();
    let base = file.rsplit_once('.').map_or(file, |x| x.0);
    let name: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "._-".contains(c) {
                c
            } else {
                '-'
            }
        })
        .collect();
    write!(w,"Content-Type: text/plain; charset=utf-8\r\nContent-Disposition: attachment; filename=\"{name}-cidr.txt\"\r\nCache-Control: no-store\r\n\r\n")?;
    for row in cache.entries() {
        writeln!(w, "{row}")?
    }
    Ok(())
}
