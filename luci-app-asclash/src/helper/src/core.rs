use crate::{atomic, Result};
use serde_json::json;
use serde_yaml_ng::Value;
use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::MetadataExt,
    path::Path,
};

fn limited(input: impl Read) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    input.take(2097153).read_to_end(&mut data)?;
    if data.len() > 2097152 {
        return Err("configuration exceeds preview size limit".into());
    }
    Ok(data)
}
pub fn document(input: impl Read) -> Result<Value> {
    let mut v: Value = serde_yaml_ng::from_slice(&limited(input)?)?;
    v.apply_merge()?;
    Ok(v)
}
fn meow(input: impl Read) -> Result<String> {
    let data = limited(input)?;
    crate::firewall::parse(data.as_slice(), false)?;
    let mut root: Value = serde_yaml_ng::from_slice(&data)?;
    for v in [&root, &root["tun"], &root["dns"]] {
        if !v.is_null() && (!v.is_mapping() || v.get("<<").is_some()) {
            return Err(
                "meow preparation requires explicit configuration, tun and dns mappings".into(),
            );
        }
    }
    let port = root["tproxy-port"]
        .as_u64()
        .filter(|n| (1..=65535).contains(n))
        .ok_or("invalid tproxy-port")?;
    if root["tun"]["enable"] != true || root.get("redir-port").is_some() {
        return Err("meow preview requires ASClash Tproxy (TCP) + Tun (UDP) settings".into());
    }
    if let Some(stack) = root["tun"].get("stack") {
        if !matches!(stack.as_str(), Some("system" | "lwip")) {
            return Err("meow TUN stack must be system or lwip".into());
        }
    }
    let dns = &root["dns"];
    if dns.get("nftset").is_some() {
        return Err("meow dns.nftset needs a separate ASClash policy".into());
    }
    match dns.get("enhanced-mode").map(Value::as_str) {
        None | Some(Some("normal" | "redir-host")) => (),
        Some(Some("fake-ip")) => {
            let mode = dns
                .get("fake-ip-filter-mode")
                .map_or(Some("blacklist"), Value::as_str);
            if !matches!(mode, Some("whitelist" | "blacklist"))
                || dns.get("response-rules").is_some()
            {
                return Err("unsupported meow DNS policy".into());
            }
            if let Some(filter) = dns.get("fake-ip-filter") {
                let mut rules = Vec::new();
                let mut translate = false;
                for item in filter
                    .as_sequence()
                    .ok_or("expected fake-ip-filter sequence")?
                {
                    let pattern = item
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .ok_or("unsupported meow fake-ip-filter entry")?;
                    let value = if let Some(name) = pattern.strip_prefix("RULE-SET:") {
                        if mode != Some("whitelist")
                            || name.is_empty()
                            || name.contains(',')
                            || !matches!(
                                root["rule-providers"][name]["behavior"].as_str(),
                                Some("domain" | "classical")
                            )
                        {
                            return Err("unsupported meow Fake-IP provider".into());
                        }
                        translate = true;
                        format!("rule-set:{name}")
                    } else {
                        if pattern.contains([':', ',']) || pattern == "*" {
                            return Err("unsupported meow Fake-IP pattern".into());
                        }
                        pattern.to_string()
                    };
                    rules.push(json!({"match":value,"action":"fake-ip"}));
                }
                if translate {
                    root["dns"]["response-rules"] = serde_yaml_ng::to_value(rules)?;
                    root["dns"]["fake-ip-filter-mode"] = "blacklist".into();
                    root["dns"]["fake-ip-filter"] = Value::Sequence(vec!["+.*".into()])
                }
            }
        }
        _ => return Err("unsupported meow DNS enhanced-mode".into()),
    }
    if root.get("listeners").is_none() {
        root["listeners"] = Value::Sequence(vec![])
    }
    let listeners = root["listeners"]
        .as_sequence_mut()
        .ok_or("expected listeners sequence")?;
    for v in listeners.iter() {
        if !v.is_mapping()
            || v.get("<<").is_some()
            || v.get("type")
                .is_some_and(|s| matches!(s.as_str(), None | Some("tproxy" | "redir" | "tun")))
            || v.get("name")
                .is_some_and(|s| matches!(s.as_str(), None | Some("asclash-tproxy")))
        {
            return Err("conflicting meow listener".into());
        }
    }
    listeners.push(serde_yaml_ng::to_value(json!({"name":"asclash-tproxy","type":"tproxy","listen":"0.0.0.0","port":port,"firewall":false,"transparent":true,"udp":false}))?);
    root.as_mapping_mut().unwrap().remove("tproxy-port");
    root["routing-mark"] = 2.into();
    let tun = &mut root["tun"];
    tun["device"] = "clash-tun".into();
    tun["auto-route"] = false.into();
    for k in ["auto-redirect", "auto-detect-interface"] {
        tun.as_mapping_mut().unwrap().remove(k);
    }
    if tun.get("stack").is_none() {
        tun["stack"] = "system".into()
    }
    tun["dns-hijack"] = Value::Sequence(vec![]);
    Ok(serde_yaml_ng::to_string(&root)?)
}

fn version(banner: &str) -> &str {
    for (i, c) in banner.char_indices() {
        if !c.is_ascii_digit() {
            continue;
        }
        let mut rem = &banner[i..];
        let mut ok = true;
        for j in 0..3 {
            if j > 0 {
                let Some(t) = rem.strip_prefix('.') else {
                    ok = false;
                    break;
                };
                rem = t
            }
            let t = rem.trim_start_matches(|v: char| v.is_ascii_digit());
            if t == rem {
                ok = false;
                break;
            }
            rem = t;
        }
        if !ok {
            continue;
        }
        for suffix in ['-', '+'] {
            if let Some(t) = rem.strip_prefix(suffix) {
                let r = t.trim_start_matches(|v: char| {
                    v.is_ascii_alphanumeric() || v == '.' || v == '-'
                });
                if t != r {
                    rem = r
                }
            }
        }
        let start = if i > 0 && matches!(banner.as_bytes()[i - 1], b'v' | b'V') {
            i - 1
        } else {
            i
        };
        return &banner[start..banner.len() - rem.len()];
    }
    ""
}
fn repository(path: &str, meta: &str) -> Option<String> {
    use md5::{Digest, Md5};
    let doc: serde_json::Value = serde_json::from_slice(&fs::read(meta).ok()?).ok()?;
    let repo = doc["repo"].as_str()?;
    if repo.split('/').count() != 2
        || repo.split('/').any(|v| {
            v.is_empty()
                || !v
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
        })
    {
        return None;
    }
    let mut hash = Md5::new();
    std::io::copy(&mut fs::File::open(path).ok()?, &mut hash).ok()?;
    (doc["fingerprint"] == format!("{:x}", hash.finalize())).then(|| repo.to_string())
}
pub(crate) fn identity(path: &str, meta: &str) -> Result<serde_json::Value> {
    let mut status =
        json!({"installed":false,"detected":false,"version":"","kind":"","repo":"","size":0});
    let stat = match fs::metadata(path) {
        Ok(v) => v,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(status),
        Err(e) => return Err(e.into()),
    };
    status["installed"] = true.into();
    status["size"] = stat.len().into();
    let (mut r, w) = std::io::pipe()?;
    let Ok(mut child) = std::process::Command::new(path)
        .arg("-v")
        .stdin(std::process::Stdio::null())
        .stdout(w.try_clone()?)
        .stderr(w)
        .spawn()
    else {
        return Ok(status);
    };
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = vec![];
        if (&mut r).take(65536).read_to_end(&mut buf).is_ok() {
            let _ = tx.send(buf);
        }
    });
    let start = std::time::Instant::now();
    loop {
        if let Some(code) = child.try_wait()? {
            if !code.success() {
                return Ok(status);
            }
            break;
        }
        if start.elapsed().as_secs() >= 3 {
            let _ = child.kill();
            let _ = child.wait();
            return Ok(status);
        }
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    let Ok(data) = rx.recv_timeout(std::time::Duration::from_secs(1)) else {
        return Ok(status);
    };
    let banner = String::from_utf8_lossy(&data);
    let repo = repository(path, meta).unwrap_or_default();
    let current = fs::metadata(path)?;
    if stat.ino() != current.ino() || stat.dev() != current.dev() {
        return Err("core changed during detection".into());
    }
    let lower = banner.to_ascii_lowercase();
    let mut kind = "";
    for l in lower.lines() {
        let mut parts = l.split_ascii_whitespace();
        match parts.next() {
            Some("meow" | "meow-rs") => {
                let mut v = parts.next();
                if v == Some("meta") {
                    v = parts.next()
                }
                if v.unwrap_or("")
                    .trim_start_matches('v')
                    .starts_with(|c: char| c.is_ascii_digit())
                {
                    kind = "meow";
                    break;
                }
            }
            Some("prizrak" | "prizrak-core") => kind = "prizrak",
            Some("mihomo") if kind.is_empty() => {
                kind = match repo.to_ascii_lowercase().as_str() {
                    "legiz-ru/prizrak-core" => "prizrak",
                    "metacubex/mihomo" => "mihomo",
                    "" => "mihomo-compatible",
                    _ => "custom",
                }
            }
            _ => (),
        }
    }
    status["detected"] = true.into();
    status["repo"] = repo.into();
    status["kind"] = kind.into();
    status["version"] = version(&banner).into();
    Ok(status)
}
pub fn run(args: &[&str], input: impl Read, w: &mut dyn Write) -> Result<()> {
    match args {
        ["dashboard", "controllers"] => {
            let path = crate::native::active_runtime(Path::new("/opt/clash"))
                .unwrap_or(Path::new("/opt/clash/config.yaml"));
            let doc = document(fs::File::open(path)?)?;
            let field = |key: &str| -> Result<&str> {
                match &doc[key] {
                    Value::Null => Ok(""),
                    Value::String(s) => Ok(s),
                    _ => Err("invalid dashboard settings".into()),
                }
            };
            writeln!(
                w,
                "{}",
                json!({"enabled":!field("external-ui")?.is_empty(),"controller":field("external-controller")?,"tls":field("external-controller-tls")?})
            )?
        }
        ["core-identity"] => writeln!(
            w,
            "{}",
            identity("/opt/clash/bin/clash", "/opt/clash/bin/kernel-origin.json")?
        )?,
        ["preview-meow-config"] => write!(w, "{}", meow(input)?)?,
        ["core-config-prepare", binary, source, target] => {
            let core = identity(binary, "")?;
            if core["kind"] != "meow" {
                return Ok(writeln!(w, "native")?);
            }
            if !matches!(core["version"].as_str(), Some("v0.30.0" | "0.30.0")) {
                return Err("experimental meow integration requires v0.30.0".into());
            }
            let result = meow(fs::File::open(source)?)?;
            atomic(target, |f| Ok(f.write_all(result.as_bytes())?))?;
            writeln!(w, "meow")?
        }
        _ => return Err("invalid core arguments".into()),
    }
    Ok(())
}
