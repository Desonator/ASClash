use crate::{cidr, firewall::Config, grouped::valid_ports, space};
use std::collections::{BTreeMap, BTreeSet};

fn excluded(s: &str) -> bool {
    matches!(
        s.to_ascii_uppercase().as_str(),
        "DIRECT" | "PASS" | "REJECT" | "REJECT-DROP"
    )
}
fn options(s: &[&str]) -> bool {
    s.iter()
        .all(|v| v.trim().eq_ignore_ascii_case("no-resolve"))
}
fn provider(s: &str) -> bool {
    !s.is_empty() && !s.contains(space) && !s.contains([';', '|'])
}

// Do not flatten nested logic. A nested OR or NOT changes destination semantics.
fn leaves(body: &str) -> Option<Vec<&str>> {
    let mut s = body.trim().strip_prefix('(')?.strip_suffix(')')?;
    let mut result = vec![];
    loop {
        let (leaf, tail) = s.strip_prefix('(')?.split_once(')')?;
        if leaf.is_empty() || leaf.contains('(') {
            return None;
        }
        result.push(leaf);
        if tail.is_empty() {
            return Some(result);
        }
        s = tail
            .trim_start_matches(space)
            .strip_prefix(',')?
            .trim_start_matches(space);
    }
}

fn group(rule: &str) -> Result<String, String> {
    const INVALID: &str = "unsupported-and-condition";
    let (body, action) = rule[4..]
        .rsplit_once(',')
        .filter(|(_, a)| !a.is_empty() && !a.contains(['(', ')']))
        .ok_or("malformed-rule-or-missing-action")?;
    let action = action.trim();
    if action.is_empty() {
        return Err("missing-action".into());
    }
    let check = action
        .replace(space, "")
        .replace(['\'', '"'], "")
        .to_ascii_uppercase();
    if excluded(&check) {
        return Err(format!("excluded-action-{check}"));
    }
    let upper = rule.to_ascii_uppercase();
    if upper.contains("SRC-IP-CIDR,") {
        return Err("unsupported-source-cidr".into());
    }
    if upper.contains("SRC-PORT,") {
        return Err("unsupported-source-port".into());
    }
    let mut providers = vec![];
    let mut ips = vec![];
    let mut net = "*";
    let mut ports = "";
    for leaf in leaves(body).ok_or(INVALID)? {
        let (key, rest) = leaf.split_once(',').ok_or(INVALID)?;
        let fields: Vec<_> = rest.split(',').collect();
        let value = fields[0].trim();
        match key.trim() {
            "IP-CIDR" if cidr::parse(value, true).is_some() && options(&fields[1..]) => {
                ips.push(format!("IP-CIDR:{value}"))
            }
            "RULE-SET" if provider(value) && options(&fields[1..]) => {
                providers.push(format!("RULE-SET:{value}"))
            }
            "NETWORK" => {
                net = match (net, fields.len(), value.to_ascii_lowercase().as_str()) {
                    ("*", 1, "udp") => "udp",
                    ("*", 1, "tcp") => "tcp",
                    _ => return Err("unsupported-or-multiple-network".into()),
                }
            }
            "DST-PORT" => {
                if !ports.is_empty() || !valid_ports(rest.trim()) {
                    return Err("missing-or-multiple-dst-port".into());
                }
                ports = rest.trim()
            }
            _ => return Err(INVALID.into()),
        }
    }
    providers.extend(ips);
    if providers.is_empty() {
        return Err("no-supported-ip-cidr-operand".into());
    }
    if net == "*" && ports.is_empty() {
        return Err("missing-network-and-dst-port".into());
    }
    Ok(format!("{}|{net}|{ports}|{action}", providers.join(";")))
}

impl Config {
    pub fn derive(&mut self, filter: Vec<String>) {
        if self.fake_ip_filter_mode.is_empty() {
            return;
        }
        let mut ips = BTreeSet::new();
        let mut names = BTreeSet::new();
        let mut reasons = BTreeMap::new();
        for rule in &self.rules {
            if rule.starts_with("AND,") {
                match group(rule) {
                    Ok(row) => self.grouped_rules.push(row),
                    Err(reason) => {
                        let entry = reasons.entry(reason).or_insert((0, rule.as_str()));
                        entry.0 += 1;
                    }
                }
            } else if rule.starts_with("IP-CIDR,") || rule.starts_with("RULE-SET,") {
                let f: Vec<_> = rule.split(',').collect();
                if f.len() < 3 || !options(&f[3..]) {
                    continue;
                }
                if f[0] == "IP-CIDR" {
                    let addr = f[1].trim().trim_matches(['\'', '"']);
                    let action = f[2].trim().trim_matches(['\'', '"']);
                    if !action.is_empty() && !excluded(action) && cidr::parse(addr, true).is_some()
                    {
                        ips.insert(addr.to_owned());
                    }
                } else if !f[2].is_empty() && !excluded(f[2]) && provider(f[1].trim()) {
                    names.insert(f[1].trim().to_owned());
                }
            } else if rule.starts_with("OR,(") {
                let upper = rule.to_ascii_uppercase();
                if upper.contains("SRC-IP-CIDR,") || upper.contains("SRC-PORT,") {
                    continue;
                }
                let Some((cond, action)) = rule[3..].rsplit_once(")),") else {
                    continue;
                };
                if excluded(&action.split(',').next().unwrap().replace(space, "")) {
                    continue;
                }
                let Some(parts) = leaves(&rule[3..3 + cond.len() + 2]) else {
                    continue;
                };
                for part in parts {
                    let f: Vec<_> = part.split(',').collect();
                    if f.len() >= 2
                        && f[0].trim() == "RULE-SET"
                        && provider(f[1].trim())
                        && options(&f[2..])
                    {
                        names.insert(f[1].trim().to_owned());
                    }
                }
            }
        }
        self.plain_cidrs = ips.into_iter().collect();
        self.grouped_diagnostics
            .push(format!("accepted|{}", self.grouped_rules.len()));
        for (reason, (n, sample)) in reasons {
            let sample = String::from_utf8_lossy(&sample.as_bytes()[..sample.len().min(180)]);
            self.grouped_diagnostics
                .push(format!("skipped|{reason}|{n}|{sample}"));
        }
        self.proxy_providers = names.iter().cloned().collect();
        for line in filter {
            let name = match self.fake_ip_filter_mode.as_str() {
                "whitelist"
                    if line
                        .get(..9)
                        .is_some_and(|s| s.eq_ignore_ascii_case("RULE-SET:")) =>
                {
                    line[9..].trim().trim_matches(['\'', '"'])
                }
                "rule" => {
                    let f: Vec<_> = line.split(',').collect();
                    if f.len() < 3
                        || !f[0].eq_ignore_ascii_case("RULE-SET")
                        || !f.last().unwrap().trim().eq_ignore_ascii_case("fake-ip")
                    {
                        continue;
                    }
                    f[1].trim()
                }
                _ => continue,
            };
            if !name.is_empty() {
                names.insert(name.to_owned());
            }
        }
        self.auto_providers = names.into_iter().collect();
    }
}

#[test]
fn mixed_operands() {
    assert_eq!(
        group("AND,((IP-CIDR,10.0.0.0/8),(RULE-SET,a,no-resolve),(DST-PORT,80,443)),VPN").unwrap(),
        "RULE-SET:a;IP-CIDR:10.0.0.0/8|*|80,443|VPN"
    );
    assert!(group("AND,((RULE-SET,a),(NETWORK,tcp),(NETWORK,udp)),VPN").is_err());
    assert!(leaves("((NOT,((RULE-SET,a))),(RULE-SET,b))").is_none());
}

pub fn preview(
    mode: &str,
    capture: bool,
    input: impl std::io::Read,
    w: &mut dyn std::io::Write,
) -> crate::Result<()> {
    use serde_json::json;
    use serde_yaml_ng::Value;
    if !matches!(mode, "rule" | "whitelist") || capture && mode != "rule" {
        return Err("invalid fake-ip preview mode".into());
    }
    let doc = crate::core::document(input)?;
    let array = |v: &Value| -> crate::Result<Vec<String>> {
        if v.is_null() {
            return Ok(vec![]);
        }
        v.as_sequence()
            .ok_or("expected rule sequence")?
            .iter()
            .map(|s| {
                s.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| "expected rule string".into())
            })
            .collect()
    };
    let rules = array(&doc["rules"])?;
    let current = &doc["dns"]["fake-ip-filter"];
    if !current.is_null() {
        array(current)?;
    }
    let behavior = |name: &str| {
        doc["rule-providers"][name]["behavior"]
            .as_str()
            .unwrap_or("")
    };
    let (mut entries, mut issues, mut seen) = (Vec::<String>::new(), Vec::new(), BTreeSet::new());
    let (mut firewall, mut priority, mut complete, mut matched) = (0, false, true, false);
    for (i, line) in rules.iter().enumerate() {
        let f: Vec<_> = line.split(',').map(str::trim).collect();
        let covered = match f[0] {
            "IP-CIDR" | "RULE-SET"
                if f.len() >= 3 && !f[2].is_empty() && !excluded(f[2]) && options(&f[3..]) =>
            {
                if f[0] == "IP-CIDR" {
                    cidr::parse(f[1], true).is_some()
                } else {
                    provider(f[1]) && behavior(f[1]) == "ipcidr"
                }
            }
            "AND" => group(line).is_ok_and(|row| {
                row.split('|')
                    .next()
                    .unwrap()
                    .split(';')
                    .filter_map(|o| o.strip_prefix("RULE-SET:"))
                    .all(|p| behavior(p) == "ipcidr")
            }),
            _ => false,
        };
        if covered {
            firewall += 1;
            continue;
        }
        let mut issue = |reason: &str| {
            let mut text = line.trim().to_owned();
            if text.len() > 240 {
                text.truncate(text.floor_char_boundary(240));
                text.push('…')
            }
            issues.push(json!({"rule":i+1,"text":text,"reason":reason}));
        };
        let direct = f.last() == Some(&"DIRECT");
        if f.len() == 2 && f[0] == "MATCH" && !f[1].is_empty() {
            matched = true;
            if !direct && !capture {
                complete = false;
                issue("selective-proxy-fallback")
            }
            break;
        }
        let supported = f.len() == 3
            && !f[1].is_empty()
            && !f[2].is_empty()
            && match f[0] {
                "DOMAIN" | "DOMAIN-SUFFIX" => !f[1].contains(['*', '+', ' ', '\t']),
                "RULE-SET" => matches!(behavior(f[1]), "classical" | "domain"),
                _ => false,
            };
        if !supported {
            issue("connection-rule");
            if !direct {
                priority = true;
                complete &= capture
            }
            continue;
        }
        let entry = if mode == "rule" {
            if direct && priority {
                issue("direct-deferred")
            }
            format!(
                "{},{},{}",
                f[0],
                f[1],
                if direct && !priority {
                    "real-ip"
                } else {
                    "fake-ip"
                }
            )
        } else {
            if direct {
                issue("whitelist-direct-priority");
                continue;
            }
            match f[0] {
                "DOMAIN" => f[1].to_string(),
                "DOMAIN-SUFFIX" => format!("+.{}", f[1]),
                _ => format!("RULE-SET:{}", f[1]),
            }
        };
        if seen.insert(entry.clone()) {
            entries.push(entry)
        }
        if f[0] == "RULE-SET" && behavior(f[1]) == "classical" {
            issue("classical-domain-only");
            priority |= mode == "rule" && !direct
        }
    }
    if mode == "rule" {
        entries.push(
            if capture {
                "MATCH,fake-ip"
            } else {
                "MATCH,real-ip"
            }
            .into(),
        )
    } else {
        complete &= matched
    }
    writeln!(
        w,
        "{}",
        json!({"captureRest":capture,"mode":mode,"entries":entries,"issues":issues,"currentMode":doc["dns"]["fake-ip-filter-mode"].as_str().unwrap_or(""),"currentEntries":current,"firewallRules":firewall,"complete":complete})
    )?;
    Ok(())
}
