use crate::{atomic, native, Result};
use serde::{Deserialize, Serialize};
use serde_yaml_ng::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{ErrorKind, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::Path,
    process::{Command, Stdio},
};

const ACTIVE: &str = ".asclash-preload/active.json";
const GEO: [&str; 4] = ["GeoSite.dat", "GeoIP.dat", "geoip.metadb", "ASN.mmdb"];
#[derive(Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Assets {
    #[serde(deserialize_with = "rules")]
    rules: Vec<String>,
    geo: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pending_rules: BTreeMap<String, bool>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    owned_geo: BTreeMap<String, bool>,
}
fn rules<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Vec<String>, D::Error> {
    Ok(Option::<Vec<String>>::deserialize(d)?.unwrap_or_default())
}
fn managed(name: &str, group: &str) -> bool {
    let Some(base) = name.strip_prefix(&format!(".asclash-preload/{group}/")) else {
        return false;
    };
    let h = base.split('.').next().unwrap();
    h.len() == 64
        && h.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        && matches!(&base[64..], "" | ".yaml" | ".txt" | ".mrs")
}
fn manifest(p: &Path) -> Result<Assets> {
    let set: Assets = match fs::read(p) {
        Ok(v) => serde_json::from_slice(&v)?,
        Err(e) if e.kind() == ErrorKind::NotFound && p.ends_with(ACTIVE) => Assets::default(),
        Err(e) => return Err(e.into()),
    };
    if set.rules.iter().any(|k| !managed(k, "rules"))
        || set
            .geo
            .iter()
            .any(|(k, v)| !GEO.contains(&k.as_str()) || !managed(v, "geo"))
    {
        return Err("invalid managed asset path".into());
    }
    Ok(set)
}
fn dir(path: &Path) -> Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)?;
    Ok(())
}
fn available(p: &Path) -> bool {
    p.symlink_metadata()
        .is_ok_and(|m| m.is_file() && m.len() > 0)
}
fn same(a: &Path, b: &Path) -> bool {
    match (a.symlink_metadata(), b.symlink_metadata()) {
        (Ok(l), Ok(r)) => l.is_file() && l.dev() == r.dev() && l.ino() == r.ino(),
        _ => false,
    }
}
fn path(p: &Path) -> Result<&str> {
    p.to_str().ok_or_else(|| "invalid path".into())
}
fn save(p: &Path, data: &[u8]) -> Result<()> {
    atomic(path(p)?, |f| Ok(f.write_all(data)?))
}
fn copy(dst: &Path, src: &Path) -> Result<()> {
    if !available(src) {
        return Err("missing staged asset".into());
    }
    dir(dst.parent().ok_or("missing parent")?)?;
    if same(src, dst) || fs::hard_link(src, dst).is_ok() {
        return Ok(());
    }
    if dst.is_symlink() {
        return Err("unsupported asset symlink".into());
    }
    atomic(path(dst)?, |f| {
        std::io::copy(&mut fs::File::open(src)?, f)?;
        Ok(())
    })
}
fn settings(p: &Path) -> Result<String> {
    match fs::read_to_string(p) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(String::new()),
        v => Ok(v?),
    }
}
fn fetch(
    url: &str,
    headers: &Value,
    dest: &Path,
    geo: bool,
    timeout: u64,
    proxy: Option<&str>,
) -> Result<()> {
    if !url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .is_some_and(|s| !s.is_empty() && !s.starts_with('/'))
    {
        return Err("invalid asset URL".into());
    }
    let quote = |s: &str| -> Result<String> {
        if s.chars().any(char::is_control) {
            return Err("invalid download option".into());
        }
        Ok(s.replace('\\', "\\\\").replace('"', "\\\""))
    };
    let mut options = format!("url = \"{}\"\n", quote(url)?);
    if let Some(h) = headers.as_mapping() {
        for (k, values) in h {
            let key = k.as_str().ok_or("invalid header")?;
            if key.is_empty() || !key.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-') {
                return Err("invalid header name".into());
            }
            for value in values.as_sequence().ok_or("invalid header list")? {
                options.push_str(&format!(
                    "header = \"{key}: {}\"\n",
                    quote(value.as_str().ok_or("invalid header")?)?
                ))
            }
        }
    }
    dir(dest.parent().unwrap())?;
    if let Some(opts) = proxy {
        options.push_str(opts)
    }
    let mut cmd = Command::new("curl");
    if proxy.is_some() {
        cmd.arg("-q").arg("--suppress-connect-headers");
    }
    cmd.args([
        "-q",
        "--globoff",
        "--silent",
        "--fail",
        "--compressed",
        "--noproxy",
        "*",
        "--proto",
        "=http,https",
        "--max-time",
        &timeout.to_string(),
        "--include",
        "--config",
        "-",
    ]);
    if headers.as_mapping().is_none_or(|m| m.is_empty()) {
        cmd.args(["--location", "--proto-redir", "=https", "--max-redirs", "8"]);
    }
    atomic(path(dest)?, |f| {
        let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
        let res = (|| -> Result<()> {
            use std::io::BufRead;
            child.stdin.take().unwrap().write_all(options.as_bytes())?;
            let mut r = std::io::BufReader::new(child.stdout.take().unwrap());
            let mut budget = 65536;
            loop {
                let mut status = 0;
                let mut html = false;
                loop {
                    let mut line = String::new();
                    budget -= (&mut r).take(budget).read_line(&mut line)? as u64;
                    if !line.ends_with('\n') {
                        return Err("asset unavailable".into());
                    }
                    if line.trim().is_empty() {
                        break;
                    }
                    if line.starts_with("HTTP/") {
                        status = line
                            .split_whitespace()
                            .nth(1)
                            .unwrap_or("")
                            .parse::<u16>()?
                    }
                    if line.to_ascii_lowercase().starts_with("content-type:")
                        && line.to_ascii_lowercase().contains("text/html")
                    {
                        html = true
                    }
                }
                if matches!(status, 100 | 102 | 103 | 301 | 302 | 303 | 307 | 308) {
                    continue;
                }
                if status != 200 || html {
                    return Err("asset unavailable".into());
                }
                break;
            }
            let limit = if geo { 64 << 20 } else { 16 << 20 };
            let size = std::io::copy(&mut r.take(limit + 1), f)?;
            if size == 0 {
                return Err("asset unavailable".into());
            }
            if size > limit {
                return Err("invalid asset size".into());
            }
            Ok(())
        })();
        if res.is_err() {
            let _ = child.kill();
        }
        let exit = child.wait()?;
        res?;
        if !exit.success() {
            return Err("asset unavailable".into());
        }
        Ok(())
    })
}
struct Item {
    file: String,
    cache: String,
    url: String,
    headers: Value,
    legacy: String,
}
fn collect(config: &str, original: &str) -> Result<Vec<Item>> {
    let mut doc: Value = serde_yaml_ng::from_str(config)?;
    doc.apply_merge()?;
    let mut items = Vec::new();
    let hints = serde_yaml_ng::to_string(&[&doc["rules"], &doc["dns"]])?.to_ascii_lowercase();
    let binary = doc["geodata-mode"] == true;
    for (needed, field, name, upstream) in [
        (
            hints.contains("geosite,") || hints.contains("geosite:"),
            "geosite",
            "GeoSite.dat",
            "geosite.dat",
        ),
        (
            hints.contains("geoip,") || hints.contains("geoip:"),
            if binary { "geoip" } else { "mmdb" },
            if binary { "GeoIP.dat" } else { "geoip.metadb" },
            if binary { "geoip.dat" } else { "geoip.metadb" },
        ),
        (
            hints.contains("ip-asn,"),
            "asn",
            "ASN.mmdb",
            "GeoLite2-ASN.mmdb",
        ),
    ] {
        if !needed {
            continue;
        }
        let url=doc["geox-url"][field].as_str().filter(|s|!s.is_empty()).map(str::to_owned).unwrap_or_else(||format!("https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/{upstream}"));
        let hash = Sha256::digest(format!("{}:{field}{}:{url}", field.len(), url.len()));
        items.push(Item {
            file: name.into(),
            cache: format!(".asclash-preload/geo/{hash:x}"),
            url,
            headers: Value::Null,
            legacy: String::new(),
        });
    }
    if let Some(providers) = doc["rule-providers"].as_mapping() {
        let mut old: Value = serde_yaml_ng::from_str(original)?;
        old.apply_merge()?;
        for (name, v) in providers {
            if v["type"] != "http" {
                continue;
            }
            let file = v["path"]
                .as_str()
                .unwrap_or("")
                .trim_start_matches("./")
                .to_owned();
            if !managed(&file, "rules") {
                return Err("unmanaged provider".into());
            }
            let legacy = old["rule-providers"][name]["path"]
                .as_str()
                .unwrap_or("")
                .to_string();
            items.push(Item {
                cache: file.clone(),
                file,
                url: v["url"].as_str().unwrap_or("").into(),
                headers: v["header"].clone(),
                legacy,
            });
        }
    }
    Ok(items)
}
fn prepare(
    root: &Path,
    config: &Path,
    mode: &Path,
    stage: Option<&Path>,
    check: bool,
    live: Option<(&Path, &Path)>,
) -> Result<()> {
    native::memory(path(config)?)?;
    let original = fs::read_to_string(config)?;
    let mode_path = mode;
    let mode = settings(mode_path)?;
    let normalized = crate::source::runtime(root, &original, &mode)?;
    let current = manifest(&root.join(ACTIVE))?;
    let mut next = Assets::default();
    if let Some((active, _)) = live {
        let previous: Value = serde_yaml_ng::from_reader(fs::File::open(active)?)?;
        let next: Value = serde_yaml_ng::from_str(&normalized)?;
        for key in [
            "tun",
            "routing-mark",
            "tproxy-port",
            "listeners",
            "external-controller",
            "external-controller-tls",
            "secret",
        ] {
            if previous.get(key) != next.get(key) {
                return Err("managed transport or controller changed".into());
            }
        }
        if previous["dns"]["listen"] != next["dns"]["listen"]
            || previous["dns"]["enable"] != next["dns"]["enable"]
        {
            return Err("DNS listener changed".into());
        }
    }
    let legacy_ok = fs::read(root.join("config.yaml")).is_ok_and(|b| b == original.as_bytes());
    let mut proxy: Option<crate::proxy::Proxy> = None;
    let mut start = None;
    for item in collect(&normalized, &original)? {
        let geo = item.cache != item.file;
        if !geo {
            proxy = None;
        }
        let live = root.join(&item.file);
        let Some(stage) = stage else {
            if !available(&live)
                || if geo {
                    current.geo.get(&item.file) != Some(&item.cache)
                } else {
                    !current.rules.contains(&item.file)
                }
            {
                return Err("configuration needs a new managed asset".into());
            }
            continue;
        };
        if geo {
            next.geo.insert(item.file.clone(), item.cache.clone());
        } else if next.rules.contains(&item.file) {
            continue;
        } else {
            next.rules.push(item.file.clone());
        }
        let staged = stage.join(&item.file);
        let mut cache = root.join(&item.cache);
        if geo
            && available(&live)
            && (current.geo.get(&item.file) == Some(&item.cache)
                || !current.geo.contains_key(&item.file) && !available(&cache))
        {
            cache = live
        }
        if !available(&cache) {
            if geo || check {
                cache = staged.clone()
            }
            let legacy = root.join(&item.legacy);
            if !geo
                && legacy_ok
                && available(&legacy)
                && root.join("ruleset").is_dir()
                && legacy
                    .canonicalize()?
                    .starts_with(root.join("ruleset").canonicalize()?)
            {
                copy(&cache, &legacy)?;
            } else {
                let remaining = if geo {
                    25
                } else {
                    25u64.saturating_sub(
                        start
                            .get_or_insert_with(std::time::Instant::now)
                            .elapsed()
                            .as_secs(),
                    )
                };
                let mut result = if remaining == 0 {
                    Err("asset unavailable".into())
                } else {
                    fetch(&item.url, &item.headers, &cache, geo, remaining, None)
                };
                if geo
                    && result
                        .as_ref()
                        .is_err_and(|e| e.to_string() == "asset unavailable")
                {
                    if proxy.is_none() {
                        proxy = Some(crate::proxy::Proxy::geo(root, stage, &original)?)
                    }
                    let p = proxy.as_mut().unwrap();
                    while p.remaining() > 0 {
                        result = fetch(
                            &item.url,
                            &item.headers,
                            &cache,
                            true,
                            p.remaining().max(1),
                            Some(&p.options),
                        );
                        if !result
                            .as_ref()
                            .is_err_and(|e| e.to_string() == "asset unavailable")
                            || !p.retry()
                        {
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_secs(1));
                    }
                }
                if let Err(e) = result {
                    if geo || e.to_string() != "asset unavailable" {
                        return Err(e);
                    }
                    eprintln!("provider unavailable, leaving download to Mihomo");
                    next.pending_rules.insert(item.file, true);
                    continue;
                }
            }
        }
        if cache != staged {
            copy(&staged, &cache)?
        }
    }
    if let Some((_, out)) = live {
        if fs::read(config)? != original.as_bytes() || settings(mode_path)? != mode {
            return Err("configuration or settings changed".into());
        }
        save(out, normalized.as_bytes())?;
    }
    if let Some(stage) = stage {
        for (file, content) in [
            ("config.yaml", normalized),
            ("original.yaml", original),
            ("settings", mode),
        ] {
            save(&stage.join(file), content.as_bytes())?
        }
        save(&stage.join("assets.json"), &serde_json::to_vec(&next)?)?
    }
    Ok(())
}

fn rollback(root: &Path, stage: &Path) -> Result<()> {
    let backup = stage.join("backup");
    if !backup.try_exists()? {
        return Ok(());
    }
    let mut errors = Vec::new();
    for name in GEO {
        let dst = root.join(name);
        let src = backup.join(name);
        let res = if src.exists() {
            copy(&dst, &src)
        } else if backup.join(format!("{name}.missing")).exists() && same(&dst, &stage.join(name)) {
            fs::remove_file(&dst).map_err(Into::into)
        } else {
            Ok(())
        };
        if let Err(e) = res {
            errors.push(e.to_string())
        }
    }
    // The init transaction owns runtime rollback. The source is read-only.
    if !errors.is_empty() {
        return Err(errors.join(", ").into());
    }
    Ok(())
}
fn activate(root: &Path, stage: &Path, set: &Assets) -> Result<()> {
    let config = root.join("config.yaml").canonicalize()?;
    let original = fs::read(stage.join("original.yaml"))?;
    let settings_file = root.join("settings");
    let unchanged = || -> Result<()> {
        if fs::read(&config)? != original
            || root.join("config.yaml").canonicalize()? != config
            || settings(&settings_file)?.as_bytes() != fs::read(stage.join("settings"))?
        {
            return Err("configuration or settings changed".into());
        }
        Ok(())
    };
    unchanged()?;
    if !available(&stage.join("config.yaml")) {
        return Err("missing validated runtime".into());
    }
    let backup = stage.join("backup");
    fs::DirBuilder::new().mode(0o700).create(&backup)?;
    let outcome = (|| -> Result<()> {
        for rule in &set.rules {
            let dst = root.join(rule);
            if set.pending_rules.get(rule) == Some(&true) {
                dir(dst.parent().unwrap())?
            } else if !available(&dst) {
                copy(&dst, &stage.join(rule))?
            }
        }
        for name in set.geo.keys() {
            let dst = root.join(name);
            let src = stage.join(name);
            if same(&dst, &src) {
                continue;
            }
            if dst.try_exists()? {
                copy(&backup.join(name), &dst)?
            } else {
                save(&backup.join(format!("{name}.missing")), b"")?
            }
            copy(&dst, &src)?;
        }
        unchanged()?;
        // Publication is deferred until all assets are ready.
        Ok(())
    })();
    if outcome.is_err() {
        rollback(root, stage)?
    }
    outcome
}
fn commit(root: &Path, stage: &Path, mut set: Assets) -> Result<()> {
    let path = root.join(ACTIVE);
    let old = manifest(&path)?;
    let backup = stage.join("backup");
    set.owned_geo.clear();
    for name in set.geo.keys() {
        set.owned_geo.insert(
            name.clone(),
            old.owned_geo.get(name) == Some(&true)
                || backup.join(name).is_file()
                || backup.join(format!("{name}.missing")).is_file(),
        );
    }
    dir(path.parent().unwrap())?;
    save(&path, &serde_json::to_vec(&set)?)?;
    for (name, cache) in &old.geo {
        if old.owned_geo.get(name) == Some(&true)
            && !set.geo.contains_key(name)
            && same(&root.join(cache), &root.join(name))
        {
            fs::remove_file(root.join(name))?
        }
    }
    for group in ["rules", "geo"] {
        let folder = root.join(".asclash-preload").join(group);
        if !folder.try_exists()? {
            continue;
        }
        if folder.is_symlink() || !folder.canonicalize()?.starts_with(root.canonicalize()?) {
            return Err("invalid cache directory".into());
        }
        for entry in fs::read_dir(folder)? {
            let entry = entry?;
            let file = entry.path();
            let rel = file.strip_prefix(root)?.to_str().unwrap_or("");
            if entry.file_type()?.is_file()
                && managed(rel, group)
                && [&old, &set]
                    .iter()
                    .all(|s| !s.rules.iter().chain(s.geo.values()).any(|k| k == rel))
            {
                fs::remove_file(file)?
            }
        }
    }
    Ok(())
}
fn private(p: &Path) -> bool {
    p.symlink_metadata().is_ok_and(|m| {
        m.is_dir()
            && m.mode() & 0o777 == 0o700
            && fs::metadata("/proc/self").is_ok_and(|s| m.uid() == s.uid())
    })
}
pub fn run(args: &[&str], w: &mut dyn Write) -> Result<()> {
    match args {
        ["core-assets", "handoff-id", base, folder, bin, rest @ ..]
            if matches!(rest, [] | ["ready"]) =>
        {
            let p = Path::new(folder);
            let suffix = p
                .file_name()
                .and_then(|v| v.to_str())
                .and_then(|v| v.strip_prefix(".core-apply."))
                .ok_or("invalid handoff directory")?;
            if suffix.is_empty()
                || !suffix.bytes().all(|b| b.is_ascii_alphanumeric())
                || p.parent() != Some(Path::new(base))
                || !private(p)
                || !rest.is_empty() && !private(&p.join("ready"))
            {
                return Err("invalid asset handoff directory".into());
            }
            let m = fs::metadata(bin)?;
            if !m.is_file() {
                return Err("invalid core executable".into());
            }
            writeln!(
                w,
                "{}:{}:{}:{}",
                m.dev(),
                m.ino(),
                m.len(),
                i128::from(m.mtime()) * 1_000_000_000 + i128::from(m.mtime_nsec())
            )?;
        }
        [_, "validation-memory", folder] => {
            let stage = Path::new(folder);
            let set = manifest(&stage.join("assets.json"))?;
            if set.geo.is_empty() {
                return Ok(());
            }
            let mut need = 32768u64;
            for name in set.geo.keys() {
                let m = stage.join(name).metadata()?;
                if !m.is_file() || m.len() == 0 {
                    return Err("invalid staged geo database".into());
                }
                need += m.len().div_ceil(1024) * if name == "GeoSite.dat" { 12 } else { 4 }
            }
            let size = stage.join("config.yaml").metadata()?.len();
            if size > 16 << 20 {
                return Err("configuration exceeds 16 MiB".into());
            }
            need = need.max(98304);
            if size >= 256 << 10 {
                need += (size * 40).div_ceil(1024)
            }
            if crate::nft::memory("/proc/meminfo")? < need {
                return Err("not enough available RAM to validate with geo databases".into());
            }
            writeln!(w, "geo")?
        }
        [_, "check-live", root] => {
            let p = Path::new(root);
            prepare(
                p,
                &p.join("config.yaml"),
                &p.join("settings"),
                None,
                true,
                None,
            )?
        }
        [_, "prepare-live", root, active, out] => {
            let p = Path::new(root);
            prepare(
                p,
                &p.join("config.yaml"),
                &p.join("settings"),
                None,
                true,
                Some((Path::new(active), Path::new(out))),
            )?
        }
        [_, op @ ("prepare" | "prepare-check"), root, file, settings, stage] => prepare(
            Path::new(root),
            Path::new(file),
            Path::new(settings),
            Some(Path::new(stage)),
            *op == "prepare-check",
            None,
        )?,
        [_, op, root, stage] => {
            let (base, stage) = (Path::new(root), Path::new(stage));
            if *op == "rollback" {
                return rollback(base, stage);
            }
            let set = manifest(&stage.join("assets.json"))?;
            match *op {
                "activate" => activate(base, stage, &set)?,
                "commit" => commit(base, stage, set)?,
                "cache-validated" => {
                    for (name, cache) in set.geo {
                        let dest = base.join(cache);
                        if !available(&dest) {
                            copy(&dest, &stage.join(name))?
                        }
                    }
                }
                _ => return Err("unknown asset operation".into()),
            }
        }
        _ => return Err("invalid asset arguments".into()),
    }
    Ok(())
}
