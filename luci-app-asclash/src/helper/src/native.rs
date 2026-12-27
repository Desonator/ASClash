use crate::{atomic, Result};
use serde_yaml_ng::{Mapping, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{ErrorKind, Write},
};

fn put(map: &mut Mapping, k: &str, v: impl Into<Value>) {
    map.insert(k.into(), v.into());
}

pub(crate) fn active_runtime(root: &std::path::Path) -> Option<&'static std::path::Path> {
    use std::path::Path;
    let file = Path::new("/tmp/clash/.native-runtime.yaml");
    (root == Path::new("/opt/clash")
        && file.is_file()
        && !Path::new("/tmp/clash/.meow-runtime.yaml").exists())
    .then_some(file)
}

fn provider_paths(root: &mut Value) -> Result<()> {
    let Some(providers) = root
        .get_mut("rule-providers")
        .and_then(Value::as_mapping_mut)
    else {
        return Ok(());
    };
    for (_, p) in providers.iter_mut() {
        if p["type"].as_str() != Some("http") {
            continue;
        }
        let headers: BTreeMap<String, Vec<String>> = match p.get("header") {
            None | Some(Value::Null) => BTreeMap::new(),
            Some(h) => serde_yaml_ng::from_value(h.clone())
                .map_err(|_| "invalid HTTP headers in rule-provider")?,
        };
        let json = serde_json::to_string(&headers)?
            .replace('&', "\\u0026")
            .replace('<', "\\u003c")
            .replace('>', "\\u003e")
            .replace('\u{2028}', "\\u2028")
            .replace('\u{2029}', "\\u2029");
        let field = |key: &str| p[key].as_str().unwrap_or_default();
        let mut hash = Sha256::new();
        for s in [
            field("url"),
            field("behavior"),
            field("format"),
            &json,
            field("proxy"),
        ] {
            write!(hash, "{}:{s}", s.len())?;
        }
        let ext = match field("format") {
            "text" => "txt",
            "mrs" => "mrs",
            _ => "yaml",
        };
        p["path"] = format!("./.asclash-preload/rules/{:x}.{ext}", hash.finalize()).into();
    }
    Ok(())
}

const EMPTY_RULES: &str = "rules: []\n";

// Only detach a full plain, uniformly indented sequence. Unknown syntax,
// aliases, non-ASCII and continuation lines go through the normal YAML parser.
pub fn plain_rules(data: &str) -> Option<(String, &str)> {
    if data.len() < 256 << 10 {
        return None;
    }
    let start = if data.starts_with("rules:\n") {
        0
    } else {
        data.find("\nrules:\n")? + 1
    };
    let mut end = start + "rules:\n".len();
    let mut indent = None;
    for raw in data[end..].split_inclusive('\n') {
        let line = raw.strip_suffix('\n').unwrap_or(raw);
        if !line.is_empty() && !line.starts_with(' ') {
            if line.starts_with(['-', '#', '\t']) {
                return None;
            }
            break;
        }
        let item = line.trim_start_matches(' ');
        if !item.is_empty() {
            let width = line.len() - item.len();
            let rule = item.strip_prefix("- ")?;
            let (kind, _) = rule.split_once(',')?;
            if *indent.get_or_insert(width) != width
                || kind.len() > 64
                || !kind.as_bytes().first()?.is_ascii_uppercase()
                || !kind
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-')
                || rule.bytes().any(|b| !(32..=126).contains(&b) || b == b'#')
                || rule.ends_with(':')
                || rule.contains(": ")
            {
                return None;
            }
        }
        end += raw.len();
    }
    if indent.is_none() || end - start < 128 << 10 {
        return None;
    }
    let reduced = [&data[..start], EMPTY_RULES, &data[end..]].concat();
    Some((reduced, &data[start..end]))
}

pub(crate) fn normalize(data: &str, settings: &str) -> Result<String> {
    if let Some((short, block)) = plain_rules(data) {
        if let Ok(out) = normalize_document(&short, settings) {
            if out == short {
                return Ok(data.to_string());
            }
            let mut matches = out
                .match_indices(EMPTY_RULES)
                .filter(|(i, _)| *i == 0 || out.as_bytes()[i - 1] == b'\n');
            if let (Some((pos, _)), None) = (matches.next(), matches.next()) {
                let tail = &out[pos + EMPTY_RULES.len()..];
                let sep = if !block.ends_with('\n') && !tail.is_empty() {
                    "\n"
                } else {
                    ""
                };
                return Ok([&out[..pos], block, sep, tail].concat());
            }
        }
    }
    normalize_document(data, settings)
}

fn normalize_document(data: &str, settings: &str) -> Result<String> {
    let (mut mode, mut stack) = ("", "system");
    for line in settings.lines() {
        if let Some((key, val)) = line.split_once('=') {
            match (key, val.trim()) {
                ("PROXY_MODE", v) => mode = v,
                ("TUN_STACK", s @ ("system" | "gvisor" | "mixed" | "mips")) => stack = s,
                _ => (),
            }
        }
    }
    if !matches!(
        mode,
        "" | "tun" | "mixed" | "tproxy" | "redirect_tproxy" | "redirect_tun"
    ) {
        return Err("invalid ASClash proxy mode".into());
    }
    let mut root: Value =
        serde_yaml_ng::from_str(data).map_err(|_| "source must return one YAML mapping")?;
    if !root.is_mapping() {
        return Err("source must return one YAML mapping".into());
    }
    root.apply_merge().map_err(|_| "invalid YAML merge")?;
    if crate::dns::reserved(&root["dns"]) {
        return Err(
            "Port 1053 is reserved for WAN/DIRECT DNS. Choose a different dns.listen port.".into(),
        );
    }
    let original = root.clone();
    let redirect = matches!(mode, "redirect_tun" | "redirect_tproxy");
    let map = root.as_mapping_mut().unwrap();
    if !mode.is_empty() {
        put(map, "routing-mark", 2);
        if matches!(mode, "tproxy" | "mixed" | "redirect_tproxy") {
            put(map, "tproxy-port", 7894)
        } else {
            map.remove("tproxy-port");
        }
        if matches!(mode, "tun" | "mixed" | "redirect_tun") {
            let tun = map
                .entry("tun".into())
                .or_insert_with(|| Value::Mapping(Mapping::new()))
                .as_mapping_mut()
                .ok_or("ASClash requires a TUN mapping")?;
            put(tun, "enable", true);
            put(tun, "device", "clash-tun");
            put(tun, "stack", stack);
            for key in ["auto-route", "auto-redirect", "auto-detect-interface"] {
                put(tun, key, false)
            }
        } else {
            map.remove("tun");
        }
        if redirect || map.contains_key("listeners") {
            let entries = map
                .entry("listeners".into())
                .or_insert_with(|| Value::Sequence(vec![]))
                .as_sequence_mut()
                .ok_or("ASClash requires a listeners sequence")?;
            let mut managed = None;
            entries.retain(|item| {
                if item["name"].as_str() != Some("asclash-redir") {
                    return true;
                }
                if managed.is_none() {
                    managed = item.as_mapping().cloned();
                }
                false
            });
            if redirect {
                let mut m = Mapping::new();
                put(&mut m, "name", "asclash-redir");
                if let Some(prior) = managed {
                    for (k, v) in prior {
                        m.insert(k, v);
                    }
                }
                put(&mut m, "type", "redir");
                put(&mut m, "listen", "0.0.0.0");
                put(&mut m, "port", 17893);
                entries.push(Value::Mapping(m));
            }
        }
    }
    provider_paths(&mut root)?;
    let begin = "# ASCLASH:TCP-REDIRECT-BEGIN";
    let end = "# ASCLASH:TCP-REDIRECT-END";
    if original == root
        && (!redirect || (data.matches(begin).count() == 1 && data.matches(end).count() == 1))
    {
        return Ok(data.into());
    }
    let encoded = serde_yaml_ng::to_string(&root)?;
    let mut out = String::new();
    let mut in_list = false;
    let mut marking = false;
    for line in encoded.lines() {
        if !line.starts_with(' ') && !line.starts_with('-') {
            if marking {
                out.push_str(end);
                out.push('\n');
                marking = false
            }
            in_list = line == "listeners:";
        }
        if in_list && line == "- name: asclash-redir" && redirect {
            out.push_str(begin);
            out.push('\n');
            marking = true
        }
        out.push_str(line);
        out.push('\n');
    }
    if marking {
        out.push_str(end);
        out.push('\n')
    }
    if redirect && !out.contains(begin) {
        return Err("could not mark redirect listener".into());
    }
    let checked: Value = serde_yaml_ng::from_str(&out)?;
    if checked != root {
        return Err("configuration serialization changed values".into());
    }
    Ok(out)
}

pub fn memory(path: &str) -> Result<()> {
    let meta = fs::metadata(path)?;
    if !meta.is_file() {
        return Err("configuration must be a regular file".into());
    }
    budget(meta.len())
}
pub(crate) fn budget(size: u64) -> Result<()> {
    if size < 256 << 10 {
        return Ok(());
    }
    if size > 16 << 20 {
        return Err("configuration exceeds the 16 MiB size limit".into());
    }
    let required = (12 << 10) + (size * 40).div_ceil(1024);
    let mem = fs::read_to_string("/proc/meminfo")?;
    let available = mem
        .lines()
        .find_map(|line| {
            line.strip_prefix("MemAvailable:")?
                .trim()
                .strip_suffix("kB")?
                .trim()
                .parse::<u64>()
                .ok()
        })
        .ok_or("could not check available RAM before parsing a large configuration")?;
    if available < required {
        return Err(format!("not enough available RAM for this YAML: {} MiB available, estimated safe minimum {} MiB; use external rule lists or free memory",available/1024,required.div_ceil(1024)).into());
    }
    Ok(())
}

pub fn prepare(config: &str, settings: &str, output: &str) -> Result<()> {
    memory(config)?;
    let input = fs::read_to_string(config)?;
    let settings = match fs::read_to_string(settings) {
        Ok(s) => s,
        Err(e) if e.kind() == ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e.into()),
    };
    let normalized = normalize(&input, &settings)?;
    if output == config {
        return Err("runtime output must differ from the source".into());
    }
    atomic(output, |f| Ok(f.write_all(normalized.as_bytes())?))
}

#[test]
fn modes() {
    let data="x-fork: {custom: [a, b]}\ntun: {mtu: 1400}\nlisteners: [{name: other, port: 1234}, {name: asclash-redir, x-extra: yes}, {name: asclash-redir}]\n";
    for mode in ["tun", "mixed", "redirect_tun", "tproxy", "redirect_tproxy"] {
        let settings = format!("PROXY_MODE={mode}\nTUN_STACK=gvisor");
        let s = normalize(data, &settings).unwrap();
        let v: Value = serde_yaml_ng::from_str(&s).unwrap();
        assert_eq!(v["routing-mark"].as_i64(), Some(2));
        assert_eq!(v["x-fork"]["custom"][1].as_str(), Some("b"));
        assert_eq!(v["listeners"][0]["port"].as_i64(), Some(1234));
        assert_eq!(
            v["listeners"].as_sequence().unwrap().len(),
            if mode.starts_with("redirect") { 2 } else { 1 }
        );
        assert_eq!(
            v.get("tproxy-port").is_some(),
            mode == "mixed" || mode.ends_with("tproxy")
        );
        if mode.ends_with("tun") || mode == "mixed" {
            assert_eq!(v["tun"]["mtu"].as_i64(), Some(1400));
            assert_eq!(v["tun"]["stack"].as_str(), Some("gvisor"));
            for k in ["auto-route", "auto-redirect", "auto-detect-interface"] {
                assert_eq!(v["tun"][k].as_bool(), Some(false))
            }
        } else {
            assert!(v.get("tun").is_none())
        }
        assert_eq!(normalize(&s, &settings).unwrap(), s);
    }
}
