use crate::{cidr, grouped, rows, space, Result};
use std::{
    collections::BTreeSet,
    io::{BufRead, BufReader, Read, Write},
    net::Ipv4Addr,
};

pub fn select(
    input: impl BufRead,
    manifest: impl BufRead,
    selected: bool,
    w: &mut dyn Write,
) -> Result<()> {
    let mut order = Vec::new();
    rows(input, 65536, |line| {
        if !line.is_empty() {
            order.push(line.to_owned())
        }
        Ok(())
    })?;
    let mut wanted: std::collections::HashMap<_, Option<String>> =
        order.iter().map(|s| (s.as_str(), None)).collect();
    rows(manifest, 1 << 20, |row| {
        if let Some(first) = wanted.get_mut(row.split('|').next().unwrap()) {
            if !selected {
                writeln!(w, "{row}")?
            } else if first.is_none() {
                *first = Some(row.to_owned())
            }
        }
        Ok(())
    })?;
    if selected {
        for name in &order {
            writeln!(w, "{}", wanted[name.as_str()].as_deref().unwrap_or(name))?;
        }
    }
    Ok(())
}

fn trim_field(s: &str) -> &str {
    let left = s.trim_start_matches(space);
    if left.len() != s.len() {
        left
    } else {
        s.trim_end_matches(space)
    }
}

pub fn filter(input: impl BufRead, unique: bool, w: &mut dyn Write) -> Result<()> {
    let mut seen = BTreeSet::new();
    rows(input, 1 << 20, |line| {
        let text = trim_field(line);
        let addr = text.split('|').next().unwrap();
        let ip = trim_field(addr);
        if cidr::parse(ip, false).is_some() {
            let suffix = &text[addr.len()..];
            if unique {
                seen.insert(format!("{ip}{suffix}"));
            } else {
                writeln!(w, "{ip}{suffix}")?
            }
        }
        Ok(())
    })?;
    for row in seen {
        writeln!(w, "{row}")?
    }
    Ok(())
}

fn header(s: &str) -> bool {
    if s.starts_with(['"', '\'', '{', '%'])
        || s == "---"
        || s.starts_with("--- ")
        || s.starts_with("---\t")
    {
        return true;
    }
    let Some((key, value)) = s.split_once(':') else {
        return false;
    };
    let key = key.trim_end_matches([' ', '\t']);
    key == "payload"
        || ((value.is_empty() || value.starts_with([' ', '\t']))
            && key
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
            && key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b)))
}

// The large-file path is restricted to the same plain block form as Go.
// Validate the whole document before accepting any rows.
fn plain(data: &[u8]) -> Option<Vec<u8>> {
    let mut header = false;
    let mut indent = None;
    let mut text = Vec::new();
    for raw in std::str::from_utf8(data).ok()?.lines() {
        if raw.len() >= 65536 {
            return None;
        }
        let line = match raw.split_once('#') {
            Some((before, _)) if before.is_empty() || before.ends_with(' ') => before,
            Some(_) => return None,
            None => raw,
        }
        .trim_end_matches(' ');
        if line.is_empty() {
            continue;
        }
        if !header {
            if line != "payload:" {
                return None;
            }
            header = true;
            continue;
        }
        let item = line.trim_start_matches(' ');
        let level = line.len() - item.len();
        let value = item.strip_prefix("- ")?.trim_start_matches(' ');
        if *indent.get_or_insert(level) != level
            || value.contains(": ")
            || value.ends_with(':')
            || value.eq_ignore_ascii_case("null")
            || !value.as_bytes().first()?.is_ascii_alphanumeric()
            || !value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b" ._:/,()-".contains(&b))
        {
            return None;
        }
        text.extend_from_slice(value.as_bytes());
        text.push(b'\n');
    }
    indent.map(|_| text)
}

fn yaml(input: impl Read, file: bool) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    let limit = if file { 16 << 20 } else { 2 << 20 };
    input.take(limit + 1).read_to_end(&mut data)?;
    if file && data.len() <= 16 << 20 {
        if let Some(text) = plain(&data) {
            return Ok(text);
        }
    }
    if data.len() > 2 << 20 {
        return Err("structured YAML provider exceeds 2 MiB".into());
    }
    let mut doc: serde_yaml_ng::Value = serde_yaml_ng::from_slice(&data)?;
    doc.apply_merge()?;
    let items = doc["payload"]
        .as_sequence()
        .ok_or("YAML provider lacks a payload sequence")?;
    let mut out = Vec::new();
    for item in items {
        if item.is_null() {
            continue;
        }
        let line = item
            .as_str()
            .ok_or("expected string in YAML provider payload")?;
        if line.contains(['\n', '\r']) || out.len() + line.len() + 1 > 2 << 20 {
            return Err("invalid or oversized YAML provider payload".into());
        }
        out.extend(line.as_bytes());
        out.push(b'\n');
    }
    Ok(out)
}

pub fn parse(input: &mut dyn Read, format: &str, mode: &str, w: &mut dyn Write) -> Result<()> {
    let mut buf = BufReader::with_capacity(65536, input);
    let mut prefix = Vec::new();
    let structured = match format {
        "text" => false,
        "yaml" => true,
        "auto" => loop {
            let start = prefix.len();
            let n = (&mut buf).take(65536).read_until(b'\n', &mut prefix)?;
            if n == 0 {
                break false;
            }
            let line = std::str::from_utf8(&prefix[start..])?
                .trim_start_matches('\u{feff}')
                .trim();
            if !line.is_empty() && !line.starts_with('#') {
                break header(line);
            }
            if prefix.len() >= 65536 {
                return Err("provider header exceeds 64 KiB".into());
            }
        },
        _ => return Err(format!("unsupported list format {format:?}").into()),
    };
    let mut reader = prefix.as_slice().chain(buf);
    if structured {
        let payload = yaml(reader, format == "yaml")?;
        return scan(payload.as_slice(), mode, w);
    }
    if mode == "direct" {
        let mut data = Vec::new();
        reader.take((1 << 20) + 1).read_to_end(&mut data)?;
        if data.len() > 1 << 20 {
            return Err("expanded GitHub subnet list exceeds 1 MiB".into());
        }
        if std::str::from_utf8(&data)?
            .trim_start_matches('\u{feff}')
            .trim_start()
            .starts_with("payload:")
        {
            return scan(yaml(data.as_slice(), false)?.as_slice(), mode, w);
        }
        return scan(data.as_slice(), mode, w);
    }
    scan(BufReader::new(&mut reader), mode, w)
}

pub(crate) fn direct(s: &str) -> Result<String> {
    let s = ['"', '\'']
        .iter()
        .find_map(|&q| s.strip_prefix(q)?.strip_suffix(q))
        .unwrap_or(s)
        .trim();
    let invalid = || format!("invalid DIRECT subnet: {s:?}");
    let (ip, bits) = s.split_once('/').ok_or_else(invalid)?;
    if ip.parse::<Ipv4Addr>().is_err() || bits.starts_with('0') {
        return Err(invalid().into());
    }
    let (first, _) = cidr::parse(s, true).ok_or_else(invalid)?;
    Ok(format!("{}/{bits}", Ipv4Addr::from(first)))
}

fn scan(input: impl BufRead, mode: &str, w: &mut dyn Write) -> Result<()> {
    let mut seen = BTreeSet::new();
    let mut first = true;
    let mut count = 0;
    let mut bytes = 0;
    rows(input, 1 << 20, |raw| {
        let raw = if std::mem::take(&mut first) {
            raw.strip_prefix('\u{feff}').unwrap_or(raw)
        } else {
            raw
        };
        let line = raw.split('#').next().unwrap().trim_matches(space);
        if mode == "direct" {
            bytes += raw.len() + 1;
            if bytes > 1 << 20 {
                return Err("expanded GitHub subnet list exceeds 1 MiB".into());
            }
            if line.is_empty() || count == 0 && line == "---" {
                return Ok(());
            }
            count += 1;
            if count > 32768 {
                return Err("GitHub subnet list exceeds 32768 IPv4 entries".into());
            }
            seen.insert(direct(line)?);
            return Ok(());
        }
        if line.is_empty() {
            return Ok(());
        }
        let line = line
            .strip_prefix('-')
            .unwrap_or(line)
            .trim_start_matches(space);
        if mode == "grouped" {
            if let Some((ip, net, ports, range, multi)) = grouped::condition(line) {
                if multi {
                    cidr::prefixes(range, |a, p| Ok(writeln!(w, "{a}/{p}|{net}|{ports}")?))?
                } else {
                    writeln!(w, "{ip}|{net}|{ports}")?
                }
            }
            return Ok(());
        }
        let clean;
        let addr = if mode.ends_with("classical") {
            if !line
                .get(..8)
                .is_some_and(|s| s.eq_ignore_ascii_case("IP-CIDR,"))
            {
                return Ok(());
            }
            let mut fields = line[8..].split(',');
            let ip = fields.next().unwrap();
            if !fields.all(|s| s.trim().eq_ignore_ascii_case("no-resolve")) {
                return Ok(());
            }
            let ip = if ip.contains(space) {
                clean = ip.replace(space, "");
                &clean
            } else {
                ip
            };
            if ip.is_empty() {
                return Ok(());
            }
            ip
        } else {
            line.split(space).next().unwrap()
        };
        if !addr.contains(':') {
            if mode.starts_with("extract-") {
                writeln!(w, "{addr}")?
            } else if cidr::parse(addr.split('|').next().unwrap(), false).is_some() {
                seen.insert(addr.to_owned());
            }
        }
        Ok(())
    })?;
    if mode == "direct" && seen.is_empty() {
        return Err("GitHub subnet list is empty".into());
    }
    for line in seen {
        writeln!(w, "{line}")?
    }
    Ok(())
}
