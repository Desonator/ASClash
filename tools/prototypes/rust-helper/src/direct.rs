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
    if path.contains(['?', '#', '%', '\\']) {
        return Err(invalid.into());
    }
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
    Ok(format!(
        "https://raw.githubusercontent.com/{}",
        parts.join("/")
    ))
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
        let all = caches(remote);
        for link in links.split_whitespace() {
            let name = source(link)?;
            if let Some(found) = find(&all, &name) {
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
