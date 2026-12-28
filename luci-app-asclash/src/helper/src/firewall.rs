use crate::{cidr, direct, space, Result};
use serde::Serialize;
use serde_yaml_ng::Value;
use std::{
    fs::OpenOptions,
    io::{BufWriter, Read, Write},
    net::Ipv6Addr,
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

#[derive(Default, Serialize)]
struct Provider {
    name: String,
    behavior: String,
    #[serde(rename = "type")]
    kind: String,
    path: String,
}

#[derive(Default, Serialize)]
pub struct Config {
    pub fake_ip_range: String,
    pub fake_ip_filter_mode: String,
    providers: Vec<Provider>,
    pub rules: Vec<String>,
    pub plain_cidrs: Vec<String>,
    pub grouped_rules: Vec<String>,
    pub grouped_diagnostics: Vec<String>,
    pub auto_providers: Vec<String>,
    pub proxy_providers: Vec<String>,
    #[serde(skip)]
    subscriptions: Vec<String>,
    #[serde(skip)]
    servers: Option<Vec<String>>,
}

fn scalar(v: &Value) -> Result<String> {
    Ok(match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        _ => return Err("invalid configuration scalar".into()),
    })
}
fn list(v: &Value, key: &str) -> Result<Vec<String>> {
    if v.is_null() {
        return Ok(Vec::new());
    }
    let items = v
        .as_sequence()
        .ok_or_else(|| format!("unsupported inline {key} section"))?;
    items
        .iter()
        .map(|item| {
            let text = scalar(item)?;
            if text.contains(['\r', '\n']) {
                return Err(format!("invalid multiline {key} entry").into());
            }
            Ok(text)
        })
        .collect()
}

pub(crate) fn parse(input: impl Read, subscriptions_only: bool) -> Result<Config> {
    let mut data = String::new();
    input.take((16 << 20) + 1).read_to_string(&mut data)?;
    if data.len() > 16 << 20 {
        return Err("configuration exceeds experimental 16 MiB limit".into());
    }
    let data = data.trim_start_matches('\u{feff}');
    let mut section = "";
    let mut flow = None;
    let mut alias = None;
    let mut started = false;
    for line in data.lines() {
        if line.len() >= 1 << 20 {
            return Err("bufio.Scanner: token too long".into());
        }
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        if line.trim_end() == "---" && started {
            return Err("expected one YAML document".into());
        }
        started = true;
        if !line.starts_with([' ', '\t', '-']) {
            section = line
                .split(':')
                .next()
                .unwrap()
                .trim()
                .trim_matches(['\'', '"']);
        }
        let Some((key, rhs)) = line.split_once(':') else {
            continue;
        };
        let rhs = rhs.trim();
        if rhs.starts_with(['[', '{'])
            && matches!(
                section,
                "dns" | "proxies" | "rule-providers" | "proxy-providers" | "rules"
            )
        {
            flow = Some(if key.starts_with(' ') && section != "proxies" {
                key.trim()
            } else {
                section
            })
        }
        if rhs.starts_with('*') || key.trim() == "<<" {
            alias = Some(section)
        }
        if section == "proxies" && key.trim().trim_start_matches("- ") == "<<" {
            return Err("invalid or unsupported YAML alias in proxies".into());
        }
        if !subscriptions_only
            && matches!(key, "dns" | "rules" | "rule-providers")
            && (rhs.eq_ignore_ascii_case("null") || rhs == "~")
        {
            return Err(format!("unsupported inline {key} section").into());
        }
    }
    let mut root: Value = serde_yaml_ng::from_str(data).map_err(|e| {
        let msg = e.to_string();
        if msg.contains("anchor") || msg.contains("alias") {
            format!(
                "invalid or unsupported YAML alias in {}",
                alias.unwrap_or(section)
            )
        } else if msg.contains("duplicate key") {
            format!(
                "duplicate YAML key {}",
                msg.split("duplicate key ").nth(1).unwrap_or("")
            )
        } else if let Some(s) = flow {
            format!("invalid or unsupported flow YAML in {s}")
        } else {
            "invalid YAML configuration".to_owned()
        }
    })?;
    if !root.is_mapping() && !root.is_null() {
        return Err("expected a YAML mapping".into());
    }
    if root["proxies"]
        .as_sequence()
        .is_some_and(|items| items.iter().any(|item| item.get("<<").is_some()))
    {
        return Err("invalid or unsupported YAML alias in proxies".into());
    }
    root.apply_merge().map_err(|_| {
        format!(
            "invalid or unsupported YAML alias in {}",
            alias.unwrap_or(section)
        )
    })?;
    let mut c = Config::default();
    for key in ["proxy-providers", "rule-providers"] {
        if subscriptions_only && key != "proxy-providers" {
            continue;
        }
        let v = &root[key];
        if v.is_null() || v.as_sequence().is_some_and(|a| a.is_empty()) {
            continue;
        }
        for (name, fields) in v
            .as_mapping()
            .ok_or_else(|| format!("unsupported inline {key} section"))?
        {
            let name = scalar(name)?;
            if !fields.is_null() && !fields.is_mapping() {
                return Err(format!("unsupported inline rule-provider {name:?}").into());
            }
            let path = scalar(&fields["path"])?;
            if key == "proxy-providers" {
                let interval = scalar(&fields["interval"])?;
                if path.is_empty() || interval.is_empty() {
                    continue;
                }
                if [&name, &path, &interval]
                    .iter()
                    .any(|s| s.contains(['|', '\r', '\n']))
                {
                    return Err("invalid proxy-provider field".into());
                }
                c.subscriptions.push(format!("{name}|{path}|{interval}"));
            } else {
                let mut behavior = scalar(&fields["behavior"])?;
                let mut kind = scalar(&fields["type"])?;
                if behavior.is_empty() {
                    behavior = "classical".into()
                }
                if kind.is_empty() {
                    kind = "http".into()
                }
                // The shell provider contract truncates at the first '#',
                // including quoted paths, and drops whitespace before it.
                let legacy = |v: String| v.split('#').next().unwrap().trim_end().to_owned();
                c.providers.push(Provider {
                    name,
                    behavior: legacy(behavior),
                    kind: legacy(kind),
                    path: legacy(path),
                });
            }
        }
    }
    if subscriptions_only {
        return Ok(c);
    }
    if root.get("proxies").is_some() {
        let mut servers = Vec::new();
        let proxies = &root["proxies"];
        if !proxies.is_null() {
            for item in proxies
                .as_sequence()
                .ok_or("invalid or unsupported flow YAML in proxies")?
            {
                if let Some(value) = item.get("server") {
                    let mut s =
                        scalar(value).map_err(|_| "invalid or unsupported flow YAML in proxies")?;
                    if s.is_empty() || s.contains(space) {
                        return Err("invalid or unsupported flow YAML in proxies".into());
                    }
                    let host = s
                        .strip_prefix('[')
                        .and_then(|s| s.strip_suffix(']'))
                        .unwrap_or(&s);
                    if let Ok(ip) = host.parse::<Ipv6Addr>() {
                        let Some(v4) = ip.to_ipv4_mapped() else {
                            continue;
                        };
                        s = v4.to_string();
                    }
                    servers.push(s);
                }
            }
        }
        c.servers = Some(servers);
    }
    let dns = &root["dns"];
    if !dns.is_null() && !dns.is_mapping() {
        return Err("unsupported inline dns section".into());
    }
    let enable = scalar(&dns["enable"])?.to_lowercase();
    let mode = scalar(&dns["enhanced-mode"])?.to_lowercase();
    let filter = scalar(&dns["fake-ip-filter-mode"])?.to_lowercase();
    for (key, val, valid) in [
        (
            "enable",
            &enable,
            matches!(enable.as_str(), "" | "true" | "false"),
        ),
        (
            "enhanced-mode",
            &mode,
            matches!(mode.as_str(), "" | "fake-ip" | "redir-host" | "normal"),
        ),
        (
            "fake-ip-filter-mode",
            &filter,
            matches!(filter.as_str(), "" | "blacklist" | "whitelist" | "rule"),
        ),
    ] {
        if !valid {
            return Err(format!("invalid dns.{key}: {val:?}").into());
        }
    }
    if enable == "true" && mode == "fake-ip" {
        let mut ip = scalar(&dns["fake-ip-range"])?;
        if ip.is_empty() {
            ip = "198.18.0.0/15".into()
        }
        if cidr::parse(&ip, true).is_none() {
            return Err(format!("invalid dns.fake-ip-range: {ip:?}").into());
        }
        c.fake_ip_range = ip;
        c.fake_ip_filter_mode = filter;
    }
    let filters = list(&dns["fake-ip-filter"], "fake-ip-filter")?;
    c.rules = list(&root["rules"], "rules")?;
    drop(root);
    c.derive(filters);
    Ok(c)
}

fn lines<'a>(out: &mut dyn Write, rows: impl IntoIterator<Item = &'a String>) -> Result<()> {
    for row in rows {
        writeln!(out, "{row}")?
    }
    Ok(())
}

pub fn file(dir: &Path, name: &str) -> Result<BufWriter<std::fs::File>> {
    Ok(BufWriter::new(
        OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(dir.join(name))?,
    ))
}

impl Config {
    fn policy(&self) -> String {
        // An empty filter selects full interception, not an empty DNS range.
        if self.fake_ip_range.is_empty() {
            String::new()
        } else {
            format!("{}|{}", self.fake_ip_range, self.fake_ip_filter_mode)
        }
    }
    fn snapshot(&self, args: &[&str]) -> Result<()> {
        let dir = Path::new(args[0]);
        if args.len() > 1 {
            direct::snapshot(dir, &self.fake_ip_range, &args[1..])?
        }
        let policy = self.policy();
        let mut fake = file(dir, "fake-ip")?;
        if !policy.is_empty() {
            writeln!(fake, "{policy}")?
        }
        fake.flush()?;
        let mut providers = file(dir, "providers")?;
        for p in &self.providers {
            writeln!(providers, "{}|{}|{}|{}", p.name, p.behavior, p.kind, p.path)?
        }
        providers.flush()?;
        let and = || {
            self.rules
                .iter()
                .filter(|r| !self.fake_ip_filter_mode.is_empty() && r.starts_with("AND,"))
        };
        if and().map(|s| s.len() + 1).sum::<usize>() <= 16 << 20 {
            let mut f = file(dir, "grouped-inputs")?;
            lines(&mut f, and())?;
            f.flush()?;
        }
        for (name, values) in [
            ("proxy-providers", self.proxy_providers.as_slice()),
            ("auto-providers", &self.auto_providers),
            ("plain-cidrs", &self.plain_cidrs),
            ("subscription-providers", &self.subscriptions),
            ("proxy-servers", self.servers.as_deref().unwrap_or_default()),
            ("grouped-rules", &self.grouped_rules),
            ("grouped-diagnostics", &self.grouped_diagnostics),
        ] {
            let mut f = file(dir, name)?;
            lines(&mut f, values)?;
            f.flush()?;
        }
        Ok(())
    }
}

pub fn run(args: &[&str], input: impl Read, w: &mut dyn Write) -> Result<()> {
    let c = parse(input, args[0] == "read-proxy-providers")?;
    match args {
        ["fake-ip-policy"] => writeln!(w, "{}", c.policy())?,
        ["read-proxy-providers"] => lines(w, &c.subscriptions)?,
        ["read-proxy-servers"] => lines(
            w,
            c.servers
                .as_ref()
                .ok_or("subscription has no proxies section")?
                .iter()
                .filter(|s| *s != "0.0.0.0"),
        )?,
        ["direct-source-port-policy", settings] => direct::policy(settings, &c.fake_ip_range, w)?,
        ["read-firewall-config"] => {
            let json = serde_json::to_string(&c)?
                .replace('&', "\\u0026")
                .replace('<', "\\u003c")
                .replace('>', "\\u003e")
                .replace('\u{2028}', "\\u2028")
                .replace('\u{2029}', "\\u2029");
            writeln!(w, "{json}")?;
        }
        ["read-firewall-config", rest @ ..] if rest.len() <= 4 => c.snapshot(rest)?,
        _ => return Err("invalid configuration command".into()),
    }
    Ok(())
}
