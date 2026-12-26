use super::*;
const GROUP: &str = "CLASH_GROUPED";
const MARK: &str = "CLASH_MARK";
const BYPASS: [&str; 7] = [
    "mangle",
    "mangle_prerouting",
    "dnat_prerouting",
    "output",
    "output_route",
    "output_redirect",
    "device_bypass",
];
const MISMATCH: &str = "policy mismatch: grouped rules differ";
struct Batch {
    sets: BTreeMap<String, Vec<String>>,
    rules: Vec<String>,
}
fn batch(path: &str) -> Result<Batch> {
    let mut sets = BTreeMap::new();
    let mut rules = Vec::new();
    for line in fs::read_to_string(path)?
        .lines()
        .filter(|s| !s.trim().is_empty())
    {
        if let Some(name) = line
            .strip_prefix(DECL)
            .and_then(|v| v.strip_suffix(SUFFIX))
            .filter(|s| grouped(s))
        {
            if sets.insert(name.to_string(), Vec::new()).is_some() {
                return Err("duplicate grouped set".into());
            }
        } else if let Some((name, body)) = line
            .strip_prefix(ELEMENT)
            .and_then(|v| v.strip_suffix('}'))
            .and_then(|v| v.split_once(" {"))
        {
            for item in body.split(',') {
                interval(item.trim())?;
            }
            sets.get_mut(name)
                .ok_or("missing grouped declaration")?
                .push(body.trim().to_string());
        } else if let Some(rest) = line.strip_prefix("add rule inet clash CLASH_MARK ip daddr @") {
            let rule = format!("add rule inet clash CLASH_GROUPED ip daddr @{rest}");
            expression(&rule)?;
            rules.push(rule)
        } else {
            return Err("unexpected grouped command".into());
        }
    }
    Ok(Batch { sets, rules })
}
fn ports(value: &Value) -> Result<Vec<Range>> {
    let port = |v: &Value| {
        v.as_u64()
            .filter(|&n| n <= 65535)
            .map(|n| n as u32)
            .ok_or("invalid port")
    };
    let mut out = vec![];
    let items = if value.as_object().is_some_and(|m| m.len() == 1) && value["set"].is_array() {
        value["set"].as_array().unwrap().as_slice()
    } else {
        std::slice::from_ref(value)
    };
    for item in items {
        if item.is_number() {
            let p = port(item)?;
            out.push((p, p))
        } else if let Some(r) = item["range"]
            .as_array()
            .filter(|v| v.len() == 2 && item.as_object().unwrap().len() == 1)
        {
            let (a, b) = (port(&r[0])?, port(&r[1])?);
            if a > b {
                return Err("reversed ports".into());
            }
            out.push((a, b))
        } else {
            return Err("invalid port condition".into());
        }
    }
    if out.is_empty() {
        return Err("empty ports".into());
    }
    Ok(merge(out))
}
fn expression(rule: &str) -> Result<Value> {
    let (name, tail) = rule
        .strip_prefix("add rule inet clash CLASH_GROUPED ip daddr @")
        .and_then(|s| s.split_once(' '))
        .filter(|(k, _)| grouped(k))
        .ok_or("unexpected rule")?;
    let (test, action) = tail.split_once(" counter ").ok_or("invalid action")?;
    let cond = |left: Value, right: Value| json!({"match":{"op":"==","left":left,"right":right}});
    let payload = |proto: &str, field: &str| json!({"payload":{"protocol":proto,"field":field}});
    let matcher = if let Some(proto) = test
        .strip_prefix("meta l4proto ")
        .filter(|s| matches!(*s, "tcp" | "udp"))
    {
        cond(json!({"meta":{"key":"l4proto"}}), json!(proto))
    } else {
        let (proto, body) = test
            .split_once(" dport ")
            .filter(|(s, _)| matches!(*s, "tcp" | "udp"))
            .ok_or("invalid dport")?;
        if !body.bytes().all(|b| b" 0123456789,-{}".contains(&b)) {
            return Err("invalid port input".into());
        }
        let mut items = vec![];
        for item in body.trim_matches(['{', '}', ' ']).split(',') {
            if let Some((a, b)) = item.split_once('-') {
                items.push(json!({"range":[a.trim().parse::<u16>()?,b.trim().parse::<u16>()?]}))
            } else {
                items.push(json!(item.trim().parse::<u16>()?))
            }
        }
        cond(
            payload(proto, "dport"),
            json!(ports(&json!({"set":items}))?),
        )
    };
    let verdict = if action == "reject" {
        json!({"reject":null})
    } else {
        let s = action
            .strip_prefix("meta mark set ")
            .ok_or("invalid mark")?;
        let n = if let Some(hex) = s.strip_prefix("0x") {
            u32::from_str_radix(hex, 16)?
        } else {
            s.parse::<u32>()?
        };
        json!({"mangle":{"key":{"meta":{"key":"mark"}},"value":n}})
    };
    Ok(
        json!([cond(payload("ip","daddr"),json!(format!("@{name}"))),matcher,{"counter":null},verdict]),
    )
}
#[derive(Default)]
struct Live {
    chains: BTreeMap<String, Value>,
    rules: BTreeMap<String, Vec<Value>>,
    handles: Vec<u64>,
    jumps: usize,
    unconditional: bool,
}
fn live(doc: &Value) -> Result<Live> {
    let mut out = Live::default();
    let mut seen = BTreeSet::new();
    for obj in rows(doc)? {
        let s = &obj["set"];
        if clash(s)
            && s["type"] == "ipv4_addr"
            && !seen.insert(s["name"].as_str().ok_or("missing set name")?)
        {
            return Err("duplicate nft set".into());
        }
        let c = &obj["chain"];
        if clash(c) {
            let k = c["name"].as_str().ok_or("invalid chain")?;
            if BYPASS.contains(&k) || matches!(k, MARK | GROUP) {
                let mut entry = c.clone();
                entry.as_object_mut().unwrap().remove("handle");
                if out.chains.insert(k.to_string(), entry).is_some() {
                    return Err("duplicate chain".into());
                }
            }
        }
        let r = &obj["rule"];
        if !clash(r) {
            continue;
        }
        let k = r["chain"].as_str().ok_or("invalid chain")?;
        if !BYPASS.contains(&k) && !matches!(k, MARK | GROUP) {
            continue;
        }
        let expr = r["expr"].as_array().ok_or("missing rule expression")?;
        out.rules
            .entry(k.to_string())
            .or_default()
            .push(r["expr"].clone());
        if k == GROUP {
            out.handles.push(r["handle"].as_u64().unwrap_or_default())
        }
        if k == MARK {
            for v in expr {
                if v["jump"]["target"] == GROUP {
                    out.jumps += 1;
                    out.unconditional = expr.len() == 1
                }
                if v["goto"]["target"] == GROUP {
                    out.jumps += 1
                }
            }
        }
    }
    Ok(out)
}
fn verify_rules(expected: &Batch, snapshot: &Live) -> Result<()> {
    let actual = snapshot
        .rules
        .get(GROUP)
        .map(Vec::as_slice)
        .unwrap_or_default();
    if actual.len() != expected.rules.len() {
        return Err(MISMATCH.into());
    }
    for (line, expr) in expected.rules.iter().zip(actual) {
        let wanted = expression(line)?;
        let mut have = expr.clone();
        if have.as_array().is_none_or(|v| v.len() != 4) || !have[1]["match"].is_object() {
            return Err(MISMATCH.into());
        }
        let v = &mut have[1]["match"]["right"];
        if wanted[1]["match"]["right"].is_array() {
            *v = json!(ports(v).map_err(|_| MISMATCH)?)
        } else if *v == 6 {
            *v = "tcp".into()
        } else if *v == 17 {
            *v = "udp".into()
        }
        if have[2].get("counter").is_some() {
            have[2]["counter"] = Value::Null
        }
        if have[3]["reject"] == json!({"type":"icmp","expr":"port-unreachable"}) {
            have[3]["reject"] = Value::Null
        }
        if have != wanted {
            return Err(MISMATCH.into());
        }
    }
    Ok(())
}
pub(super) fn check(args: &[&str], doc: &Value, w: &mut dyn Write) -> Result<()> {
    let snapshot = live(doc)?;
    let (batch_path, whitelist, previous, text, extra, online, confirm) = match args {
        ["verify-empty-grouped-policy"] => {
            if snapshot.jumps != 1
                || !snapshot.unconditional
                || !snapshot.handles.is_empty()
                || rows(doc)?.iter().any(|obj| {
                    clash(&obj["set"]) && obj["set"]["name"].as_str().is_some_and(grouped)
                })
            {
                return Err(MISMATCH.into());
            }
            return Ok(());
        }
        ["verify-grouped-policy", b, list, rest @ ..] if matches!(rest.len(), 0..=2 | 4) => (
            *b,
            *list,
            rest.first().copied().unwrap_or(""),
            rest.get(1).copied().unwrap_or(""),
            rest.get(2..).unwrap_or_default(),
            false,
            false,
        ),
        ["verify-live-grouped-policy", b, list, prev, path] => {
            (*b, *list, *prev, *path, &[][..], true, false)
        }
        ["confirm-grouped-rebuild", b, list, path, extra @ ..] if extra.len() == 2 => {
            (*b, *list, "", *path, extra, true, true)
        }
        _ => return Err("invalid grouped operation".into()),
    };
    let expected = batch(batch_path)?;
    let allowed = cidr::load(whitelist)?;
    if snapshot.jumps != 1 || !snapshot.unconditional {
        return Err(MISMATCH.into());
    }
    if !previous.is_empty() {
        let before: Value = serde_json::from_reader(fs::File::open(previous)?)?;
        let prev = live(&before)?;
        if prev.rules.get(MARK) != snapshot.rules.get(MARK)
            || prev.chains.contains_key("mangle") && prev.chains != snapshot.chains
            || BYPASS.iter().any(|k| prev.rules.contains_key(*k))
                && BYPASS
                    .iter()
                    .any(|k| prev.rules.get(*k) != snapshot.rules.get(*k))
        {
            return Err(MISMATCH.into());
        }
        let sets = |v: &Value| -> Result<BTreeMap<String, Value>> {
            Ok(rows(v)?
                .iter()
                .map(|e| &e["set"])
                .filter(|s| clash(s))
                .filter_map(|s| Some((s["name"].as_str()?.into(), s.clone())))
                .collect())
        };
        let old = sets(&before)?;
        if old.contains_key("fakeip_whitelist") {
            let current = sets(doc)?;
            for k in ["direct_subnets", "proxy_servers"] {
                if old.get(k) != current.get(k)
                    || !before["set_digests"].is_null()
                        && (before["set_digests"][k].as_str().unwrap_or("").is_empty()
                            || before["set_digests"][k] != doc["set_digests"][k])
                {
                    return Err(MISMATCH.into());
                }
            }
        }
    }
    verify_rules(&expected, &snapshot)?;
    let handles = auto(text)?;
    for (k, path) in ["direct_subnets", "proxy_servers"].iter().zip(extra) {
        verify(doc, k, &handles, &cidr::load(path)?, online)?
    }
    verify(doc, "fakeip_whitelist", &handles, &allowed, online)?;
    for (name, parts) in expected.sets {
        let mut wanted = vec![];
        for part in parts {
            for row in part.split(',') {
                wanted.push(interval(row.trim())?)
            }
        }
        verify(doc, &name, &handles, &merge(wanted), online)?
    }
    if confirm {
        let mut items: Vec<_> = snapshot
            .chains
            .into_values()
            .map(|chain| json!({"chain":chain}))
            .collect();
        for (name, exprs) in snapshot.rules {
            if name != GROUP {
                for expr in exprs {
                    items.push(
                        json!({"rule":{"family":"inet","table":"clash","chain":name,"expr":expr}}),
                    )
                }
            }
        }
        writeln!(w, "{}", json!({"nftables":items}))?
    }
    Ok(())
}
pub(super) fn refresh(
    previous: &str,
    next: &str,
    path: &str,
    whitelist: Option<&str>,
    w: &mut dyn Write,
) -> Result<()> {
    let old = batch(previous)?;
    let new = batch(next)?;
    let doc = serde_json::from_reader(fs::File::open(path)?)?;
    let snapshot = live(&doc)?;
    if snapshot
        .chains
        .get(GROUP)
        .is_none_or(|c| !c["hook"].is_null() && c["hook"] != "")
    {
        return Err("missing grouped regular chain".into());
    }
    verify_rules(&old, &snapshot)?;
    let mut seen = BTreeSet::new();
    if snapshot.handles.iter().any(|h| *h == 0 || !seen.insert(h)) {
        return Err("invalid grouped handles".into());
    }
    if let Some(file) = whitelist {
        let data = fs::read_to_string(file)?;
        let rows: Vec<_> = data.lines().filter(|s| !s.trim().is_empty()).collect();
        if rows.iter().any(|s| cidr::parse(s, true).is_none()) {
            return Err("invalid whitelist".into());
        }
        writeln!(w, "flush set inet clash fakeip_whitelist")?;
        for chunk in rows.chunks(500) {
            writeln!(w, "{ELEMENT}fakeip_whitelist {{ {} }}", chunk.join(", "))?
        }
    }
    for h in snapshot.handles {
        writeln!(w, "delete rule inet clash CLASH_GROUPED handle {h}")?
    }
    for (name, lines) in &old.sets {
        if new.sets.get(name) != Some(lines) {
            writeln!(w, "delete set inet clash {name}")?
        }
    }
    for (name, lines) in new.sets {
        if old.sets.get(&name) != Some(&lines) {
            if lines.is_empty() {
                writeln!(w, "{DECL}{name}{SUFFIX}")?
            } else {
                writeln!(
                    w,
                    "{DECL}{name}{}elements = {{ {} }}; }}",
                    SUFFIX.trim_end_matches('}'),
                    lines.join(", ")
                )?
            }
        }
    }
    for rule in new.rules {
        writeln!(w, "{rule}")?
    }
    Ok(())
}
