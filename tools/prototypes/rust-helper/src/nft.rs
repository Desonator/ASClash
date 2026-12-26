use crate::Result;
pub fn memory(file: &str) -> Result<u64> {
    for line in std::fs::read_to_string(file)?.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        if let ["MemAvailable:", value, "kB"] = fields.as_slice() {
            return Ok(value.parse()?);
        }
    }
    Ok(0)
}

use crate::{
    cidr::{self, Range},
    netlink,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{BufRead, Read, Write},
    net::Ipv4Addr,
};
mod policy;
const MEM: &str = "insufficient memory while staging nftables rebuild";
const DECL: &str = "add set inet clash ";
const SUFFIX: &str = " { type ipv4_addr; flags interval; auto-merge; }";
const ELEMENT: &str = "add element inet clash ";
const WAN: &str = "wan_intercept_exclusions";
type Sets = BTreeMap<String, Vec<Range>>;
pub fn interface(s: &str) -> bool {
    (1..=15).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.:@-".contains(&b))
}
fn grouped(s: &str) -> bool {
    s.strip_prefix("fp_").is_some_and(|h| {
        h.len() == 12
            && h.bytes()
                .all(|v| v.is_ascii_hexdigit() && !v.is_ascii_uppercase())
    })
}
pub fn owned(s: &str) -> bool {
    matches!(s, "direct_subnets" | "proxy_servers" | "fakeip_whitelist") || grouped(s)
}
pub fn merge(mut v: Vec<Range>) -> Vec<Range> {
    v.sort_unstable();
    let mut n = 0;
    for i in 0..v.len() {
        let (lo, hi) = v[i];
        if n > 0 && lo <= v[n - 1].1.saturating_add(1) {
            v[n - 1].1 = v[n - 1].1.max(hi)
        } else {
            v[n] = (lo, hi);
            n += 1
        }
    }
    v.truncate(n);
    v
}
pub fn code(command: &str, message: &str) -> Option<i32> {
    match message {
        MEM => Some(75),
        "nft set transaction unconfirmed" => Some(129),
        s if s.starts_with("unsupported rebuild")
            || s == "duplicate rebuild set declaration"
            || s == "rebuild structure changed" =>
        {
            Some(6)
        }
        s if s.starts_with("policy mismatch:")
            && matches!(
                command,
                "verify-grouped-policy"
                    | "verify-empty-grouped-policy"
                    | "verify-live-grouped-policy"
            ) =>
        {
            Some(5)
        }
        _ => None,
    }
}
fn stage(mut input: impl BufRead, w: &mut dyn Write, path: &str, classify: bool) -> Result<()> {
    let (mut count, mut bytes, mut checked) = (0u64, 0usize, 0u64);
    let (mut continuation, mut active) = (false, false);
    let check = |n: u64| -> Result<()> {
        let required = if classify {
            16384
        } else {
            20480 + (768 * n).div_ceil(1024)
        };
        if memory(path)? < required {
            return Err(MEM.into());
        }
        Ok(())
    };
    check(0)?;
    let mut buf = Vec::with_capacity(32768);
    loop {
        buf.clear();
        let n = (&mut input).take(32768).read_until(b'\n', &mut buf)?;
        if !continuation {
            active = buf
                .strip_prefix(ELEMENT.as_bytes())
                .and_then(|v| {
                    v.windows(2)
                        .position(|p| p == b" {")
                        .map(|i| (&v[..i], v[i + 2..].trim_ascii()))
                })
                .is_some_and(|(s, b)| {
                    owned(std::str::from_utf8(s).unwrap_or_default()) && !b.is_empty() && b != b"}"
                });
            count += active as u64;
        }
        if active {
            count += buf.iter().filter(|&&v| v == b',').count() as u64
        }
        bytes += n;
        continuation = n == 32768 && !buf.ends_with(b"\n");
        if n == 0 || bytes >= 65536 || count - checked >= 1024 {
            check(count)?;
            bytes = 0;
            checked = count
        }
        if n == 0 {
            return Ok(());
        }
        w.write_all(&buf)?;
    }
}
fn compact(mut input: impl BufRead, w: &mut dyn Write) -> Result<()> {
    let (mut decl, mut prefix, mut started) = (String::new(), String::new(), false);
    let mut line = String::new();
    loop {
        line.clear();
        let n = input.read_line(&mut line)?;
        let s = line.trim();
        if !prefix.is_empty() {
            if let Some(body) = s
                .strip_prefix(&prefix)
                .and_then(|r| r.strip_suffix('}'))
                .map(str::trim)
                .filter(|b| !b.is_empty())
            {
                if !started {
                    write!(w, "{}elements = {{ ", decl.trim().trim_end_matches('}'))?;
                    started = true
                } else {
                    write!(w, ", ")?
                }
                write!(w, "{body}")?;
                continue;
            }
            if started {
                writeln!(w, " }}; }}")?
            } else {
                write!(w, "{decl}")?
            }
            prefix.clear();
            started = false;
        }
        if n == 0 {
            return Ok(());
        }
        if let Some(name) = s
            .strip_prefix(DECL)
            .and_then(|v| v.strip_suffix(SUFFIX))
            .filter(|v| owned(v))
        {
            prefix = format!("{ELEMENT}{name} {{");
            decl.clone_from(&line)
        } else {
            write!(w, "{line}")?
        }
    }
}
fn interval(s: &str) -> Result<Range> {
    if let Some((a, b)) = s.split_once('-') {
        let x = u32::from(a.trim().parse::<Ipv4Addr>()?);
        let y = u32::from(b.trim().parse::<Ipv4Addr>()?);
        if x <= y {
            return Ok((x, y));
        }
    }
    cidr::parse(s, false).ok_or_else(|| "invalid IPv4 interval".into())
}
fn shape(input: impl BufRead, keep: bool) -> Result<(String, Sets)> {
    let mut sets = Sets::new();
    let mut hash = Sha256::new();
    for line in input.lines() {
        let s = line?;
        let mut line = s.trim();
        let deleted = |p: &str| {
            line.strip_prefix(p)
                .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        };
        if line.is_empty()
            || line == "delete table inet clash"
            || deleted("delete table inet handle ")
            || deleted("delete rule inet fw4 input handle ")
            || deleted("delete rule inet fw4 forward handle ")
        {
            continue;
        }
        if line == "create table inet clash" {
            line = "add table inet clash"
        }
        if let Some(rest) = line.strip_prefix(DECL) {
            let (name, _) = rest
                .split_once(" {")
                .filter(|(k, v)| {
                    owned(k) && v.trim() == "type ipv4_addr; flags interval; auto-merge; }"
                })
                .ok_or("unsupported rebuild set declaration")?;
            if sets.insert(name.into(), vec![]).is_some() {
                return Err("duplicate rebuild set declaration".into());
            }
        }
        if let Some(rest) = line.strip_prefix(ELEMENT) {
            let (rows, body) = rest
                .strip_suffix('}')
                .and_then(|v| v.split_once(" {"))
                .and_then(|(k, v)| sets.get_mut(k).map(|r| (r, v)))
                .ok_or("unsupported rebuild set elements")?;
            if keep {
                for item in body.split(',').map(str::trim).filter(|v| !v.is_empty()) {
                    rows.push(interval(item).map_err(|_| "unsupported rebuild IPv4 interval")?)
                }
            }
            continue;
        }
        hash.update(line);
        hash.update(b"\n");
    }
    Ok((format!("{:x}", hash.finalize()), sets))
}
fn digest(data: &[Range], prefix: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(prefix);
    for (a, b) in data {
        h.update(a.to_be_bytes());
        h.update(b.to_be_bytes())
    }
    format!("{:x}", h.finalize())
}
fn plan(
    sets: Sets,
    mem: &str,
    cache: &mut BTreeMap<String, String>,
    out: &mut dyn Write,
) -> Result<()> {
    let (mut added, mut old) = (0u64, 0u64);
    let check = |n: u64, p: u64| -> Result<()> {
        if memory(mem)? < 16384 + (768 * n.max(p) + 32 * n).div_ceil(1024) {
            return Err(MEM.into());
        }
        Ok(())
    };
    let mut changes = vec![];
    for (name, rows) in sets {
        check(added, old)?;
        let rows = merge(rows);
        if cache.get(&name) == Some(&digest(&rows, &[])) {
            continue;
        }
        let live = netlink::ranges(&name)?;
        cache.insert(name.clone(), digest(&live, &[]));
        if rows != live {
            added += rows.len() as u64;
            old += live.len() as u64;
            changes.push((name, rows))
        }
    }
    check(added, old)?;
    for (name, rows) in changes {
        writeln!(out, "set {name}")?;
        for (a, b) in rows {
            writeln!(out, "{a} {b}")?
        }
    }
    Ok(())
}
fn clash(v: &Value) -> bool {
    v["family"] == "inet" && v["table"] == "clash"
}
fn rows(doc: &Value) -> Result<&[Value]> {
    Ok(doc["nftables"].as_array().ok_or("missing nftables")?)
}
fn auto(path: &str) -> Result<BTreeMap<String, u64>> {
    let mut out = BTreeMap::new();
    if !path.is_empty() {
        let mut cur = None;
        for line in fs::read_to_string(path)?.lines() {
            match line.split_whitespace().collect::<Vec<_>>().as_slice() {
                ["set", name, "{", "#", "handle", v] => cur = Some((*name, v.parse()?)),
                ["}"] => cur = None,
                ["auto-merge"] => {
                    if let Some((k, v)) = cur {
                        out.insert(k.to_string(), v);
                    }
                }
                _ => (),
            }
        }
    }
    Ok(out)
}
fn metadata<'a>(doc: &'a Value, name: &str, handles: &BTreeMap<String, u64>) -> Result<&'a Value> {
    let mut found = rows(doc)?
        .iter()
        .map(|e| &e["set"])
        .filter(|s| clash(s) && s["name"] == name && s["type"] == "ipv4_addr");
    let set = found.next().ok_or("policy mismatch: set missing")?;
    if found.next().is_some() {
        return Err("duplicate set".into());
    }
    if let Some(size) = set.get("size").filter(|v| *v != 0) {
        return Err(format!(
            "policy mismatch: live {name} set has an unexpected size limit: {size}"
        )
        .into());
    }
    if set["flags"] != json!(["interval"]) {
        return Err(
            format!("policy mismatch: live {name} set must have only the interval flag").into(),
        );
    }
    if set["auto-merge"] != true
        && (!set["auto-merge"].is_null()
            || set["handle"]
                .as_u64()
                .is_none_or(|h| h == 0 || handles.get(name) != Some(&h)))
    {
        return Err(format!("live {name} set does not confirm auto-merge").into());
    }
    Ok(set)
}
fn elements(set: &Value) -> Result<Vec<Range>> {
    let mut out = vec![];
    if !set["elem"].is_null() {
        for v in set["elem"].as_array().ok_or("invalid elements")? {
            out.push(if let Some(s) = v.as_str() {
                interval(s)?
            } else if let Some(pair) = v["range"].as_array().filter(|p| p.len() == 2) {
                interval(&format!(
                    "{}-{}",
                    pair[0].as_str().ok_or("invalid start")?,
                    pair[1].as_str().ok_or("invalid end")?
                ))?
            } else {
                interval(&format!(
                    "{}/{}",
                    v["prefix"]["addr"].as_str().ok_or("invalid prefix")?,
                    v["prefix"]["len"].as_u64().ok_or("invalid length")?
                ))?
            })
        }
    }
    Ok(merge(out))
}
fn verify(
    doc: &Value,
    name: &str,
    handles: &BTreeMap<String, u64>,
    expected: &[Range],
    live: bool,
) -> Result<()> {
    let set = metadata(doc, name, handles)?;
    let actual = if live {
        netlink::ranges(name)?
    } else {
        elements(set)?
    };
    if actual != expected {
        return Err(format!("policy mismatch: {name} membership").into());
    }
    Ok(())
}
fn capture(mut doc: Value, w: &mut dyn Write) -> Result<()> {
    let mut hashes = BTreeMap::new();
    let mut chain = false;
    let mut jumps = 0;
    for entry in rows(&doc)? {
        if entry.get("map").is_some() {
            return Err("unsupported map".into());
        }
        let c = &entry["chain"];
        chain |= clash(c) && c["name"] == "CLASH_GROUPED";
        let r = &entry["rule"];
        if clash(r)
            && r["chain"] == "CLASH_MARK"
            && r["expr"]
                .as_array()
                .is_some_and(|v| v.len() == 1 && v[0]["jump"]["target"] == "CLASH_GROUPED")
        {
            jumps += 1
        }
        if let Some(s) = entry.get("set") {
            let name = s["name"].as_str().ok_or("missing name")?;
            if !clash(s)
                || s["type"] != "ipv4_addr"
                || s["flags"] != json!(["interval"])
                || hashes.contains_key(name)
            {
                return Err("unsupported evidence set".into());
            }
            hashes.insert(name.to_owned(), digest(&netlink::ranges(name)?, &[]));
        }
    }
    if !chain || jumps != 1 {
        return Err("missing grouped chain or jump".into());
    }
    doc["set_digests"] = serde_json::to_value(hashes)?;
    Ok(writeln!(w, "{doc}")?)
}
fn live_digest(set: &Value, ranges: &[Range]) -> Result<String> {
    // Preserve encoding/json struct field order, including the nil elem field.
    let mut json = String::from("{");
    for k in [
        "family",
        "table",
        "name",
        "type",
        "flags",
        "size",
        "handle",
        "auto-merge",
        "elem",
    ] {
        if json.len() > 1 {
            json.push(',')
        }
        let v = match k {
            "elem" => Value::Null,
            "size" | "handle" if set[k].is_null() => 0.into(),
            _ => set[k].clone(),
        };
        json.push_str(&format!("\"{k}\":{v}"));
    }
    json.push_str("}\n");
    Ok(digest(ranges, json.as_bytes()))
}
pub fn run(args: &[&str], input: impl BufRead, w: &mut dyn Write) -> Result<()> {
    match args {
        ["stage-nft-rebuild", path, rest @ ..] if matches!(rest, [] | ["classify"]) => {
            stage(input, w, path, !rest.is_empty())
        }
        ["compact-nft-rebuild"] => compact(input, w),
        ["nft-rebuild-shape"] => Ok(writeln!(w, "{}", shape(input, false)?.0)?),
        [op @ ("nft-generation" | "nft-next-generation")] => {
            let n = netlink::generation()?;
            Ok(writeln!(
                w,
                "{}",
                if *op == "nft-generation" {
                    n
                } else {
                    n.wrapping_add(1).max(1)
                }
            )?)
        }
        [op @ ("apply-nft-set-update" | "apply-nft-wan-exclusions"), generation] => netlink::apply(
            input,
            generation.parse()?,
            *op == "apply-nft-wan-exclusions",
        ),
        ["plan-nft-set-update", expected, dest, mem, path, generation] => {
            let (hash, sets) = shape(input, true)?;
            if hash != *expected || sets.is_empty() {
                return Err("rebuild structure changed".into());
            }
            let mut cache = fs::File::open(path)
                .ok()
                .and_then(|file| serde_json::from_reader::<_, Value>(file.take(262144)).ok())
                .filter(|v| v["Generation"] == *generation)
                .and_then(|v| serde_json::from_value(v["Sets"].clone()).ok())
                .unwrap_or_default();
            crate::atomic(dest, |f| plan(sets, mem, &mut cache, f))?;
            Ok(writeln!(
                w,
                "{}",
                json!({"Generation":generation,"Sets":cache})
            )?)
        }
        ["grouped-refresh-batch", prev, next, live, extra @ ..] if extra.len() <= 1 => {
            policy::refresh(prev, next, live, extra.first().copied(), w)
        }
        _ => {
            let doc: Value = serde_json::from_reader(input)?;
            match args {
                ["capture-live-nft-policy"] => capture(doc, w),
                ["write-nft-rollback-table", path] => rollback(&doc, path, w),
                ["live-nft-set-digest", name, text, expected] => {
                    let set = metadata(&doc, name, &auto(text)?)?;
                    let actual = netlink::ranges(name)?;
                    if !expected.is_empty() && actual != cidr::load(expected)? {
                        return Err("policy mismatch: membership".into());
                    }
                    Ok(writeln!(w, "{}", live_digest(set, &actual)?)?)
                }
                ["plan-nft-ipv4-set-update", name, file, text] if owned(name) => {
                    metadata(&doc, name, &auto(text)?)?;
                    plan(
                        BTreeMap::from([(name.to_string(), cidr::load(file)?)]),
                        "/proc/meminfo",
                        &mut BTreeMap::new(),
                        w,
                    )
                }
                [op @ ("verify-proxy-server-set"
                | "verify-direct-subnet-set"
                | "verify-fakeip-whitelist"
                | "verify-live-fakeip-whitelist"), file, extra @ ..]
                    if extra.len() <= 1 =>
                {
                    let name = match *op {
                        "verify-proxy-server-set" => "proxy_servers",
                        "verify-direct-subnet-set" => "direct_subnets",
                        _ => "fakeip_whitelist",
                    };
                    verify(
                        &doc,
                        name,
                        &auto(extra.first().copied().unwrap_or(""))?,
                        &cidr::load(file)?,
                        op.starts_with("verify-live"),
                    )
                }
                _ => policy::check(args, &doc, w),
            }
        }
    }
}

fn rollback(doc: &Value, path: &str, w: &mut dyn Write) -> Result<()> {
    let handles = auto(path)?;
    let mut pending = BTreeSet::new();
    for obj in rows(doc)? {
        if obj.get("map").is_some() {
            return Err("unsupported map".into());
        }
        let Some(set) = obj.get("set") else { continue };
        let name = set["name"].as_str().ok_or("missing name")?;
        if !clash(set)
            || !pending.insert(name)
            || !set["elem"].is_null() && set["elem"] != json!([])
        {
            return Err("invalid rollback metadata".into());
        }
        if name == WAN {
            if set["type"] != "ifname"
                || !set["flags"].is_null() && set["flags"] != json!([])
                || !set["auto-merge"].is_null()
            {
                return Err("invalid WAN metadata".into());
            }
        } else if owned(name) {
            metadata(doc, name, &handles)?;
        } else {
            return Err("unsupported rollback set".into());
        }
    }
    let mut table = String::new();
    let mut current = None;
    writeln!(w, "add table inet clash")?;
    let raw = fs::read_to_string(path)?;
    for line in raw.lines() {
        let s = line.trim();
        if let Some(name) = current {
            if s == "}" {
                if name == WAN {
                    let out = std::process::Command::new("nft")
                        .args(["-j", "-s", "list", "set", "inet", "clash", WAN])
                        .output()?;
                    if !out.status.success() {
                        return Err("cannot read WAN set".into());
                    }
                    let data = serde_json::from_slice(&out.stdout)?;
                    let mut sets = rows(&data)?.iter().filter_map(|v| v.get("set"));
                    let set = sets.next().ok_or("missing WAN set")?;
                    if sets.next().is_some()
                        || !clash(set)
                        || set["name"] != WAN
                        || set["type"] != "ifname"
                        || !set["flags"].is_null() && set["flags"] != json!([])
                    {
                        return Err("invalid WAN set".into());
                    }
                    if !set["elem"].is_null() {
                        let mut values = vec![];
                        for v in set["elem"].as_array().ok_or("invalid WAN set")? {
                            let item = v
                                .as_str()
                                .filter(|s| interface(s))
                                .ok_or("invalid interface")?;
                            values.push(format!("{item:?}"))
                        }
                        if !values.is_empty() {
                            write!(w, "elements = {{ {} }}; ", values.join(", "))?
                        }
                    }
                } else {
                    let ranges = netlink::ranges(name)?;
                    if !ranges.is_empty() {
                        write!(w, "elements = {{ ")?;
                        for (i, (a, b)) in ranges.into_iter().enumerate() {
                            if i != 0 {
                                write!(w, ", ")?
                            }
                            write!(w, "{}", Ipv4Addr::from(a))?;
                            if a != b {
                                write!(w, "-{}", Ipv4Addr::from(b))?
                            }
                        }
                        write!(w, " }}; ")?
                    }
                }
                writeln!(w, "}}")?;
                current = None;
            } else if s.starts_with("elements") {
                return Err("unexpected elements".into());
            } else if !s.is_empty() {
                write!(w, "{}; ", s.trim_end_matches(';'))?
            }
        } else if let Some(header) = s.strip_prefix("set ") {
            let (name, _) = header
                .split_once(' ')
                .filter(|(k, v)| v.starts_with('{') && pending.remove(k))
                .ok_or("unexpected rollback set")?;
            current = Some(name);
            write!(w, "{DECL}{name} {{ ")?;
        } else {
            table.push_str(line);
            table.push('\n')
        }
    }
    if current.is_some() || !pending.is_empty() || !table.trim().starts_with("table inet clash {") {
        return Err("incomplete rollback table".into());
    }
    Ok(w.write_all(table.as_bytes())?)
}
