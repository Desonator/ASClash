use crate::{space, Result};
use md5::{Digest, Md5};
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    fs,
    io::ErrorKind,
    path::Path,
};

fn key(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

fn optional(path: &Path) -> Result<String> {
    match fs::read_to_string(path) {
        Ok(data) => Ok(data),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(e.into()),
    }
}

fn unique(data: &str) -> BTreeSet<&str> {
    data.split_terminator('\n').collect()
}

fn write_sorted(path: &Path, rows: BTreeSet<String>) -> Result<()> {
    use std::io::{BufWriter, Write};
    let mut w = BufWriter::new(fs::File::create(path)?);
    for row in rows {
        writeln!(w, "{row}")?
    }
    Ok(w.flush()?)
}

// Output is a private staging directory. The caller only publishes it on success.
pub fn prepare(src: &str, dst: &str, finalize: bool, exclude: Option<&str>) -> Result<()> {
    let (src, dst) = (Path::new(src), Path::new(dst));
    let omit = exclude.map(fs::read_to_string).transpose()?;
    let excluded = omit
        .as_deref()
        .map(|s| s.split('\n').collect::<HashSet<_>>())
        .unwrap_or_default();
    if fs::read_dir(dst)?.next().is_some() {
        return Err(format!("{}: grouped output directory must be empty", dst.display()).into());
    }
    let meta = fs::read_to_string(src.join("fakeip_port_groups"))?;
    let sources = fs::read_to_string(src.join("fakeip_port_provider_sources"))?;
    let mut labels = HashMap::<_, Vec<_>>::new();
    for row in unique(&sources) {
        if let Some((k, v)) = row.split_once('|') {
            labels.entry(k).or_default().push(v)
        }
    }
    let mut written = HashSet::new();
    let mut groups = BTreeSet::new();
    let mut ui = String::new();
    for row in unique(&meta) {
        if row.is_empty() {
            continue;
        }
        let fields: Vec<_> = row.splitn(4, '|').collect();
        if fields.len() != 4 || !key(fields[0]) {
            return Err(format!("invalid grouped metadata row {row:?}").into());
        }
        let id = fields[0];
        let raw = optional(&src.join(format!("fakeip_port_group_{id}.cidr")))?;
        if raw.is_empty() {
            continue;
        }
        let mut lines: Vec<_> = raw
            .split_terminator('\n')
            .filter(|s| !excluded.contains(s))
            .collect();
        if lines.is_empty() {
            continue;
        }
        lines.sort_unstable();
        lines.dedup();
        let mut normalized = Vec::with_capacity(raw.len() + 1);
        for line in &lines {
            normalized.extend(line.as_bytes());
            normalized.push(b'\n')
        }
        let set = format!("set_{:x}", Md5::digest(&normalized));
        if written.insert(set.clone()) {
            fs::write(
                dst.join(format!("fakeip_port_group_{set}.cidr")),
                normalized,
            )?
        }
        groups.insert(format!("{set}|{}", fields[1..].join("|")));
        let label = labels.get(id).map(|v| v.join(", ")).unwrap_or_default();
        ui.push_str(&format!(
            "{set}|{label}|{}|{}|{}\n",
            fields[1],
            fields[2],
            lines.len()
        ));
    }
    write_sorted(&dst.join("fakeip_port_groups"), groups)?;
    fs::write(dst.join("fakeip_port_ui_rows"), &ui)?;
    if finalize {
        summary(src, dst, &ui)?
    }
    Ok(())
}

fn summary(src: &Path, dst: &Path, ui: &str) -> Result<()> {
    let providers = fs::read_to_string(src.join("fakeip_port_provider_ui_map"))?;
    let mut counts = HashMap::new();
    let mut last = "";
    let mut ips = HashSet::<String>::new();
    for row in unique(&providers) {
        if row.is_empty() {
            continue;
        }
        let parts: Vec<_> = row.split('|').collect();
        if parts.len() != 3 || parts[0].is_empty() || !key(parts[1]) {
            return Err(format!("invalid grouped provider row {row:?}").into());
        }
        if !matches!(parts[2], "nested" | "inline" | "provider") {
            return Err(format!("invalid grouped provider source {:?}", parts[2]).into());
        }
        if last != parts[0] {
            ips.clear();
            last = parts[0]
        }
        let data =
            optional(&src.join(format!("fakeip_provider_ui_{}_{}.cidr", parts[1], parts[2])))?;
        ips.extend(data.split_terminator('\n').map(str::to_owned));
        if !ips.is_empty() {
            counts.insert(last, ips.len().to_string());
        }
    }
    let mut rows = BTreeSet::new();
    for raw in ui.lines() {
        let fields: Vec<_> = raw.split('|').collect();
        if let &[set, names, network, ports, size] = fields.as_slice() {
            for label in names
                .split([',', '&'])
                .map(|s| s.trim_matches(space))
                .filter(|s| !s.is_empty())
            {
                let count = counts.get(label).map(String::as_str).unwrap_or(size);
                rows.insert(format!("{label}|{network}|{ports}|{count}|{set}|{size}"));
            }
        }
    }
    write_sorted(&dst.join("fakeip-port-summary.txt"), rows)
}
