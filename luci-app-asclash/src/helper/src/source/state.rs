use super::Profile;
use crate::{atomic, core, native, Result};
use serde::{Deserialize, Serialize};
use serde_json::json;
use serde_yaml_ng::Value;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{ErrorKind, Read, Write},
    os::unix::fs::DirBuilderExt,
    path::Path,
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

const ROOT: &str = "/opt/clash";
const STATE: &str = ".config-source.json";
const PROFILE: &str = ".subscription-profile.json";
const REMOTE: &str = ".config-source-url-draft.json";
const MANUAL: &str = ".config-source-manual-draft.yaml";
const BACKUP: &str = ".config-source-manual.yaml";
const ATTEMPT: &str = "/tmp/asclash-config-source-attempt.json";

#[derive(Serialize, Deserialize, Clone)]
struct State {
    mode: String,
    #[serde(default)]
    profile: Profile,
    #[serde(default)]
    updated: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    draft: Option<Profile>,
}
fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}
fn optional(path: &str) -> Result<Option<String>> {
    match fs::read_to_string(path) {
        Ok(s) => Ok(Some(s)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}
fn save(path: &str, data: &[u8]) -> Result<()> {
    atomic(path, |f| Ok(f.write_all(data)?))
}
fn save_json(path: &str, v: &impl Serialize) -> Result<()> {
    atomic(path, |f| {
        serde_json::to_writer(&mut *f, v)?;
        Ok(writeln!(f)?)
    })
}
fn progress(phase: &str) {
    if let Ok(path) = std::env::var("ASCLASH_SOURCE_JOB_STATUS") {
        if let Some(token) = path
            .rsplit('/')
            .next()
            .unwrap()
            .strip_prefix("asclash-config-source.status-")
            .filter(|s| !s.is_empty())
        {
            let _ = save(&path, format!("{token}|queued|{phase}\n").as_bytes());
        }
    }
}
struct Stage(String);
impl Stage {
    fn create(path: &str, dir: bool) -> Result<Self> {
        let path = format!(
            "{path}{}{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
        );
        if dir {
            fs::DirBuilder::new().mode(0o700).create(&path)?
        } else {
            use std::os::unix::fs::OpenOptionsExt;
            fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&path)?;
        }
        Ok(Self(path))
    }
}
impl Drop for Stage {
    fn drop(&mut self) {
        if Path::new(&self.0).is_dir() {
            let _ = fs::remove_dir_all(&self.0);
        } else {
            let _ = fs::remove_file(&self.0);
        }
    }
}
struct Jobs {
    worker: String,
    service: String,
}
impl Jobs {
    fn call(&self, args: &[&str], assets: &str) -> Result<i32> {
        let service = matches!(args[0], "transaction_state" | "restart");
        let status = Command::new(if service { &self.service } else { &self.worker })
            .args(args)
            .env("ASCLASH_APPLY_ASSETS", assets)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        Ok(status.code().unwrap_or(-1))
    }
    fn cron(&self) -> bool {
        matches!(self.call(&["source", "sync-cron"], ""), Ok(0))
    }
    fn running(&self) -> Result<bool> {
        match self.call(&["transaction_state"], "") {
            Ok(0) => Ok(true),
            Ok(3) => Ok(false),
            _ => Err("service-unknown".into()),
        }
    }
    fn commit(
        &self,
        stage: &str,
        old: Option<&str>,
        rev: &str,
        next: &str,
        state: &str,
        assets: &str,
    ) -> Result<()> {
        let changed = rev != next;
        let running = changed && self.running()?;
        if running && old.is_none() {
            return Err("could not replace a missing config while Clash is running".into());
        }
        if changed && self.call(&["commit-config", stage, rev], "")? != 0 {
            return Err("configuration changed before applying source".into());
        }
        let restart = |receiver: &str| {
            matches!(self.call(&["restart"], receiver), Ok(0))
                && matches!(self.call(&["transaction_state", "ready"], ""), Ok(0))
        };
        if running {
            progress("restarting");
        }
        if !running || restart(assets) {
            match self.call(&["commit-source-state", state, next], "") {
                Ok(0) => return Ok(()),
                Ok(3) => return Err("configuration changed during source update".into()),
                _ if !changed => return Err("could not save configuration source state".into()),
                _ => (),
            }
        }
        progress("rolling-back");
        let Some(previous) = old else {
            if self.call(&["rollback-initial-source", next], "")? != 0 {
                return Err("first configuration could not be removed".into());
            }
            return Err("source apply failed; no configuration was activated".into());
        };
        let restore = Stage::create(&format!("{}-restore-", stage), false)?;
        save(&restore.0, previous.as_bytes())?;
        if self.call(&["commit-config", &restore.0, next], "")? != 0 {
            return Err("could not restore previous configuration".into());
        }
        if running && !restart("") {
            return Err("previous YAML restored but restart failed".into());
        }
        Err("previous configuration restored".into())
    }
}
fn revision(path: &Path, data: &str) -> Result<String> {
    let digest = format!("{:x}", Sha256::digest(data));
    if !path.is_symlink() {
        return Ok(digest);
    }
    let mut hash = Sha256::new();
    hash.update(path.canonicalize()?.as_os_str().as_encoded_bytes());
    hash.update([0]);
    hash.update(digest);
    Ok(format!("{:x}", hash.finalize()))
}
fn resolve(mut p: Profile, id: &serde_json::Value) -> Profile {
    if p.device_os.is_empty() {
        p.device_os = "OpenWrt".into()
    }
    if p.os_version.is_empty() {
        p.os_version = fs::read_to_string("/etc/openwrt_release")
            .unwrap_or_default()
            .lines()
            .find_map(|l| l.strip_prefix("DISTRIB_RELEASE="))
            .unwrap_or("")
            .trim_matches(['\'', '"'])
            .into()
    }
    if p.model.is_empty() {
        p.model = fs::read_to_string("/tmp/sysinfo/model")
            .unwrap_or_default()
            .trim()
            .into()
    }
    if (p.send_hwid || p.provider_hwid) && p.hwid.is_empty() {
        let mac = fs::read_to_string("/sys/class/net/eth0/address")
            .unwrap_or_default()
            .trim()
            .replace(':', "");
        if mac.len() == 12 && mac.bytes().all(|b| b.is_ascii_hexdigit()) {
            p.hwid = format!("{:x}", md5::Md5::digest(mac))[..14].into()
        }
    }
    if p.core.is_empty() {
        p.core = match id["kind"].as_str() {
            Some("prizrak") => "prizrak-core",
            Some(s) if !s.is_empty() => s,
            _ => "unknown",
        }
        .into()
    }
    if p.version.is_empty() {
        p.version = id["version"]
            .as_str()
            .filter(|v| !v.is_empty())
            .unwrap_or("unknown")
            .into()
    }
    if p.user_agent.is_empty() {
        p.user_agent = match p.core.to_lowercase().as_str() {
            "unknown" => "clash.meta",
            "mihomo" | "prizrak" | "prizrak-core" | "mihomo-compatible" => {
                if p.version == "unknown" {
                    "clash.meta"
                } else {
                    "clash.meta/{version}"
                }
            }
            _ => "ASClash/{version} ({core})",
        }
        .into()
    }
    p.user_agent = p
        .user_agent
        .replace("{core}", &p.core)
        .replace("{version}", &p.version);
    p
}
fn isolate(source: &mut Value, active: &Value) -> Result<()> {
    use std::collections::BTreeMap;
    fn key(s: &str) -> Result<String> {
        let path = Path::new(ROOT).join(s);
        let mut parts = vec![];
        for x in path.components() {
            match x {
                std::path::Component::Normal(v) => parts.push(v.to_str().ok_or("invalid path")?),
                std::path::Component::ParentDir => {
                    parts.pop();
                }
                _ => (),
            }
        }
        Ok(parts.join("/"))
    }
    let mut known = BTreeMap::new();
    for pass in 0..3 {
        for section in ["proxy-providers", "rule-providers"] {
            let root = if pass == 0 { active } else { &*source };
            let Some(map) = root[section].as_mapping() else {
                continue;
            };
            let mut edits = vec![];
            for (name, v) in map {
                let Some(path) = v["path"].as_str().filter(|s| !s.is_empty()) else {
                    continue;
                };
                let http = v["type"] == "http";
                if pass == 1 && http || pass == 2 && !http {
                    continue;
                }
                let mut hash = Sha256::new();
                hash.update(format!("{section}\n"));
                for field in ["url", "behavior", "format", "header", "proxy"] {
                    if let Some(val) = v.get(field) {
                        hash.update(format!("{field}\n"));
                        hash.update(serde_yaml_ng::to_string(val)?)
                    }
                }
                let id = if http {
                    format!("{:x}", hash.finalize())[..24].to_string()
                } else {
                    String::new()
                };
                let mut k = key(path)?;
                if pass == 2 {
                    let ext = path
                        .rsplit('/')
                        .next()
                        .unwrap()
                        .rfind('.')
                        .map_or("", |i| &path.rsplit('/').next().unwrap()[i..]);
                    let prefix = &path[..path.len() - ext.len()];
                    let scoped = format!("{}.asclash-source-", key(prefix)?);
                    if known.get(&k).is_some_and(|v| v != &id)
                        || known
                            .keys()
                            .any(|s: &String| s.starts_with(&scoped) && s.ends_with(ext))
                    {
                        let new = format!("{prefix}.asclash-source-{id}{ext}");
                        k = key(&new)?;
                        if known.get(&k).is_some_and(|v| v != &id) {
                            return Err("conflicting scoped provider path".into());
                        }
                        edits.push((name.clone(), new));
                    }
                }
                known.insert(k, id);
            }
            for (name, path) in edits {
                source[section][&name]["path"] = path.into()
            }
        }
    }
    Ok(())
}
fn candidate(data: &str, active: &str, remote: bool, settings: &str, meow: bool) -> Result<String> {
    native::budget(data.len() as u64)?;
    let mut doc: Value = serde_yaml_ng::from_str(data)?;
    let current: Value = serde_yaml_ng::from_str(active)?;
    if !doc.is_mapping()
        || !current.is_mapping()
        || doc.get("<<").is_some()
        || current.get("<<").is_some()
    {
        return Err("expected explicit source mapping".into());
    }
    let original = doc.clone();
    for field in ["routing-mark", "tproxy-port", "tun"] {
        if let Some(v) = current.get(field) {
            doc[field] = v.clone()
        } else {
            doc.as_mapping_mut().unwrap().remove(field);
        }
    }
    if doc["dns"]["enable"] == true
        && doc["dns"]["listen"]
            .as_str()
            .unwrap_or("")
            .trim()
            .is_empty()
    {
        doc["dns"]["listen"] = current["dns"]["listen"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("127.0.0.1:7874")
            .into()
    }
    let mut listeners = vec![];
    for (root, managed) in [(&doc, false), (&current, true)] {
        if let Some(list) = root.get("listeners") {
            for item in list.as_sequence().ok_or("invalid listeners")? {
                if !item.is_mapping() {
                    return Err("invalid listener".into());
                }
                if (item["name"] == "asclash-redir") == managed {
                    listeners.push(item.clone())
                }
            }
        }
    }
    if !listeners.is_empty() || doc.get("listeners").is_some() {
        doc["listeners"] = Value::Sequence(listeners)
    }
    if remote {
        isolate(&mut doc, &current)?
    }
    let body = if original == doc {
        data.to_string()
    } else {
        serde_yaml_ng::to_string(&doc)?
    };
    if body.len() > 2097152 {
        return Err("could not prepare source YAML".into());
    }
    if meow {
        Ok(body)
    } else {
        native::normalize(&body, settings)
    }
}

const MARK: &str = "ASCLASH: subscription profile";
fn headers(data: &str, p: &Profile) -> Result<String> {
    if !p.provider_hwid && !data.contains(MARK) {
        return Ok(data.into());
    }
    let mut raw = String::new();
    let mut skip = false;
    for line in data.lines() {
        if skip && line.starts_with("      ") {
            continue;
        }
        skip = line.trim() == format!("header: # {MARK}") && line.starts_with("    header:");
        if !skip {
            raw.push_str(line);
            raw.push('\n')
        }
    }
    if raw.contains(MARK) {
        return Err("ambiguous managed subscription headers".into());
    }
    if !p.provider_hwid {
        return Ok(raw);
    }
    if !(10..=64).contains(&p.hwid.len())
        || !p
            .hwid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"=-".contains(&b))
    {
        return Err("HWID is unavailable or invalid".into());
    }
    let mut doc: Value = serde_yaml_ng::from_str(&raw)?;
    let Some(providers) = doc.get_mut("proxy-providers") else {
        return Ok(raw);
    };
    let mut marker = "asclash-internal-header".to_string();
    while raw.contains(&marker) {
        marker.push('_')
    }
    for (_, v) in providers
        .as_mapping_mut()
        .ok_or("invalid proxy-providers")?
    {
        if v["type"] != "http" || v.get("header").is_some() || v.get("<<").is_some() {
            continue;
        }
        let mut fields = serde_yaml_ng::Mapping::new();
        for (k, s) in [
            ("User-Agent", &p.user_agent),
            ("x-hwid", &p.hwid),
            ("x-device-os", &p.device_os),
            ("x-ver-os", &p.os_version),
            ("x-device-model", &p.model),
        ] {
            if !s.is_empty() {
                fields.insert(k.into(), Value::Sequence(vec![s.clone().into()]));
            }
        }
        v[marker.as_str()] = Value::Mapping(fields);
    }
    Ok(serde_yaml_ng::to_string(&doc)?.replace(
        &format!("\n    {marker}:\n"),
        &format!("\n    header: # {MARK}\n"),
    ))
}
fn source_profile(mut p: Profile, saved: Option<String>, settings: &str) -> Result<Profile> {
    if let Some(raw) = saved {
        p = serde_json::from_str(&raw)?
    } else if !p.send_hwid
        && !p.provider_hwid
        && [
            &p.hwid,
            &p.model,
            &p.core,
            &p.version,
            &p.user_agent,
            &p.device_os,
            &p.os_version,
        ]
        .iter()
        .all(|s| s.is_empty())
    {
        for row in settings.lines() {
            match row.trim().split_once('=') {
                Some(("ENABLE_HWID", v)) => p.provider_hwid = v == "true",
                Some(("HWID_USER_AGENT", v)) => p.user_agent = v.into(),
                Some(("HWID_DEVICE_OS", v)) => p.device_os = v.into(),
                _ => (),
            }
        }
        if !p.provider_hwid {
            p.user_agent.clear();
            p.device_os.clear()
        }
    }
    Ok(p)
}

pub(crate) fn runtime(root: &Path, data: &str, settings: &str) -> Result<String> {
    let read = |name: &str| -> Result<Option<String>> {
        optional(root.join(name).to_str().ok_or("invalid source path")?)
    };
    let prior = match read(STATE)? {
        Some(raw) => serde_json::from_str::<State>(&raw)?.profile,
        None => Profile::default(),
    };
    let mut profile = source_profile(prior, read(PROFILE)?, settings)?;
    if profile.provider_hwid {
        let identity = core::identity("/opt/clash/bin/clash", "/opt/clash/bin/kernel-origin.json")?;
        profile = resolve(profile, &identity);
    }
    let mut body = headers(data, &profile)?;
    // Keep the previous provider cache isolated on a URL change, without
    // recording generated paths in the next editor draft.
    if body.contains("proxy-providers") {
        if let Some(path) = native::active_runtime(root) {
            let active = fs::read_to_string(path)?;
            let mut doc: Value = serde_yaml_ng::from_str(&body)?;
            let current: Value = serde_yaml_ng::from_str(&active)?;
            let original = doc.clone();
            isolate(&mut doc, &current)?;
            if doc != original {
                body = serde_yaml_ng::to_string(&doc)?;
            }
        }
    }
    native::normalize(&body, settings)
}

fn draft(data: &str) -> Result<Profile> {
    let v: serde_json::Value = serde_json::from_str(data)?;
    let p = Profile {
        url: v["url"].as_str().ok_or("invalid URL")?.into(),
        hours: serde_json::from_value(v.get("hours").cloned().unwrap_or(json!(0)))?,
        daily_at: serde_json::from_value(v.get("dailyAt").cloned().unwrap_or(json!("")))?,
        ..Default::default()
    };
    p.validate()?;
    Ok(p)
}
pub fn run(action: &str, input: impl Read, w: &mut dyn Write) -> Result<()> {
    std::env::set_current_dir(ROOT)?;
    let jobs = Jobs {
        worker: format!("{ROOT}/bin/asclash-config-save"),
        service: "/etc/init.d/clash".into(),
    };
    let mut state: State =
        serde_json::from_str(&optional(STATE)?.unwrap_or_else(|| r#"{"mode":"manual"}"#.into()))?;
    let remote = state.mode == "remote";
    if !remote && state.mode != "manual" {
        return Err("invalid configuration source state".into());
    }
    let settings = optional("settings")?.unwrap_or_default();
    let enabled = match optional(".config-source-url-enabled")? {
        Some(v) => v.trim().parse::<bool>()?,
        None => settings
            .lines()
            .rev()
            .find_map(|l| l.trim().strip_prefix("CONFIG_SOURCE_URL_ENABLED="))
            .map_or(remote, |s| s == "true"),
    };
    if action == "tick"
        && (!enabled
            || !remote
            || state.profile.daily_at.is_empty()
                && (state.profile.hours == 0
                    || now().saturating_sub(state.updated) < 3600 * i64::from(state.profile.hours)))
    {
        return Ok(());
    }
    if !enabled && matches!(action, "remote" | "remote-download" | "check") {
        return Err("configuration URL downloads are disabled".into());
    }
    let mut p = source_profile(state.profile.clone(), optional(PROFILE)?, &settings)?;
    let id = || core::identity("/opt/clash/bin/clash", "/opt/clash/bin/kernel-origin.json");
    match action {
        "status" => {
            let mut v = serde_json::to_value(&state)?;
            v["urlEnabled"] = enabled.into();
            if enabled {
                if let Ok(o) = Command::new("date").arg("+%Y-%m-%d %H:%M %Z").output() {
                    v["routerTime"] = String::from_utf8_lossy(&o.stdout).trim().into()
                }
            }
            if remote {
                if let Ok(raw) = fs::read(ATTEMPT) {
                    if let Ok(a) = serde_json::from_slice::<serde_json::Value>(&raw) {
                        if a["started"].as_i64().is_some_and(|s| s > 0) {
                            v["lastAttempt"] = json!({"started":a["started"],"result":a["result"]})
                        }
                    }
                }
            }
            return Ok(writeln!(w, "{v}")?);
        }
        "profile" => {
            p.url.clear();
            p.hours = 0;
            p.daily_at.clear();
            let automatic = resolve(
                Profile {
                    send_hwid: true,
                    ..Default::default()
                },
                &id().unwrap_or_default(),
            );
            return Ok(writeln!(
                w,
                "{}",
                json!({"profile":p,"automatic":automatic})
            )?);
        }
        "manual-draft" => {
            for path in [MANUAL, if remote { BACKUP } else { "config.yaml" }] {
                if let Some(v) = optional(path)? {
                    return Ok(w.write_all(v.as_bytes())?);
                }
            }
            return Err("could not read local YAML".into());
        }
        "profile-save" | "profile-prepare" | "schedule" | "manual" | "manual-save" | "tick"
        | "check" | "remote-download" | "remote" => (),
        _ => return Err("invalid configuration source action".into()),
    }
    let mut data = String::new();
    if action != "tick" {
        input.take(16777217).read_to_string(&mut data)?;
        native::budget(data.len() as u64)?
    }
    if action == "profile-save" {
        let mut profile: Profile = serde_json::from_str(&data)?;
        profile.url = "https://example.invalid/".into();
        profile.hours = 0;
        profile.daily_at.clear();
        profile.validate()?;
        profile.url.clear();
        return save_json(PROFILE, &profile);
    }
    if action == "profile-prepare" {
        if p.provider_hwid {
            p = resolve(p, &id().unwrap_or_default())
        }
        return Ok(w.write_all(headers(&data, &p)?.as_bytes())?);
    }
    let manual = matches!(action, "manual" | "manual-save");
    let apply = matches!(action, "manual" | "remote" | "tick");
    let spec = if manual || action == "tick" {
        state.profile.clone()
    } else {
        draft(&data)?
    };
    if action == "schedule" {
        if !enabled || !remote || spec.url != state.profile.url {
            return Err("activate this URL before saving its schedule".into());
        }
        let previous = state.clone();
        state.profile.hours = spec.hours;
        state.profile.daily_at = spec.daily_at;
        state.profile.validate()?;
        save_json(STATE, &state)?;
        if jobs.cron() {
            return Ok(());
        }
        save_json(STATE, &previous)?;
        return Err(if jobs.cron() {
            "previous schedule restored"
        } else {
            "could not restore schedule"
        }
        .into());
    }
    p.url = spec.url;
    p.hours = spec.hours;
    p.daily_at = spec.daily_at;
    let started = now();
    let mut result = "checking";
    let attempt = |s: &str| {
        if action == "tick" {
            let _ = save_json(ATTEMPT, &json!({"started":started,"result":s}));
        }
    };
    attempt(result);
    let outcome = (|| -> Result<()> {
        let active = Path::new("config.yaml");
        if active.is_symlink() && !active.exists() {
            return Err("could not read active configuration".into());
        }
        let old = optional("config.yaml")?;
        let rev = match &old {
            Some(v) => revision(active, v)?,
            None => "missing".into(),
        };
        let identity = id()?;
        let request = resolve(p.clone(), &identity);
        let stage = Stage::create(&format!("{ROOT}/config.yaml.tmp-source-"), false)?;
        if !manual {
            if identity["detected"] != true {
                return Err("could not determine installed core".into());
            }
            request.validate()?;
            if action == "remote" {
                let saved: serde_json::Value = serde_json::from_str(&fs::read_to_string(REMOTE)?)?;
                if saved["url"] != p.url {
                    return Err("download the URL configuration before activating it".into());
                }
                data = saved["yaml"]
                    .as_str()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or("invalid saved draft")?
                    .into();
                progress("draft-loaded");
            } else {
                progress("fetching");
                result = "download-failed";
                let encoded = serde_json::to_vec(&request)?;
                if let Err(error) = super::download(encoded.as_slice(), &stage.0, None) {
                    if !matches!(
                        error.to_string().as_str(),
                        "source request failed" | "source request timed out"
                    ) {
                        return Err(error);
                    }
                    let Some(proxy) = old.as_deref().and_then(|s| crate::proxy::source(s).ok())
                    else {
                        return Err(error);
                    };
                    super::request(encoded.as_slice(), &stage.0, None, Some(&proxy))?;
                }
                data = fs::read_to_string(&stage.0)?;
                progress("downloaded");
            }
        }
        result = "validation-failed";
        // Keep the exact editor/download bytes for native cores. Validation
        // builds the effective document in the private asset stage.
        let body = if identity["kind"] == "meow" {
            let clean = headers(&data, &Profile::default())?;
            let normalized = candidate(
                &clean,
                old.as_deref().unwrap_or("{}\n"),
                !manual,
                &settings,
                true,
            )?;
            headers(&normalized, &request)?
        } else {
            data
        };
        save(&stage.0, body.as_bytes())?;
        let receiver = if apply {
            Some(Stage::create(&format!("{ROOT}/.core-apply."), true)?)
        } else {
            None
        };
        let assets = receiver.as_ref().map_or("", |v| &v.0);
        match jobs.call(
            &[
                "validate-config",
                &stage.0,
                if apply { "full-apply" } else { "full" },
            ],
            assets,
        )? {
            0 => (),
            21 => return Err("DNS listen port is already in use by another service; current configuration was retained".into()),
            _ => return Err("source rejected by core or firewall validation".into()),
        }
        if matches!(action, "remote" | "remote-download") {
            progress("validated")
        }
        match action {
            "check" => return Ok(()),
            "remote-download" => {
                return save_json(
                    REMOTE,
                    &json!({"url":p.url,"hours":p.hours,"dailyAt":p.daily_at,"yaml":body,"downloaded":now()}),
                )
            }
            "manual-save" => return save(MANUAL, body.as_bytes()),
            _ => (),
        }
        if !remote && !manual {
            if let Some(old) = &old {
                // Check before overwriting the manual backup, then again at commit.
                jobs.running()?;
                save(BACKUP, old.as_bytes())?
            }
        }
        if manual {
            state.mode = "manual".into()
        } else {
            state.mode = "remote".into();
            state.updated = now();
            if action == "remote" {
                state.profile = p;
                state.draft = None
            }
        }
        let next = revision(active, &body)?;
        let pending = Stage::create(&format!("{ROOT}/{STATE}.tmp-"), false)?;
        save_json(&pending.0, &state)?;
        result = "failed";
        jobs.commit(&stage.0, old.as_deref(), &rev, &next, &pending.0, assets)?;
        result = if rev == next { "unchanged" } else { "updated" };
        if action != "tick" {
            if !manual {
                progress("activated")
            }
            let _ = fs::remove_file(ATTEMPT);
            let scheduled = jobs.cron();
            let cleaned = match fs::remove_file(if manual { MANUAL } else { REMOTE }) {
                Ok(()) => true,
                Err(e) => e.kind() == ErrorKind::NotFound,
            };
            match (scheduled, cleaned) {
                (true, true) => (),
                (false, true) => return Err("active-schedule".into()),
                (true, false) => return Err("active-draft".into()),
                (false, false) => return Err("active-both".into()),
            }
        }
        Ok(())
    })();
    attempt(if outcome.is_err() && result == "checking" {
        "failed"
    } else {
        result
    });
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    #[test]
    fn rollback_and_conflict() -> Result<()> {
        let dir = Stage::create("/tmp/asclash-jobs-", true)?;
        let path = |name: &str| format!("{}/{name}", dir.0);
        let jobs = Jobs {
            worker: path("worker"),
            service: path("service"),
        };
        let script = |file: &str, body: &str| -> Result<()> {
            fs::write(file, format!("#!/bin/sh\ncd '{}'\n{body}\n", dir.0))?;
            fs::set_permissions(file, fs::Permissions::from_mode(0o700))?;
            Ok(())
        };
        script(
            &jobs.worker,
            r#"case "$1" in
 commit-config) cp "$2" active ;;
 commit-source-state) if test -f conflict; then echo newer >active; exit 3; fi; cp "$2" state ;;
 rollback-initial-source) rm -f active ;;
 *) exit 1 ;;
 esac"#,
        )?;
        script(
            &jobs.service,
            r#"if test "$1" = restart; then echo "$ASCLASH_APPLY_ASSETS" >>log; if test -f fail && test -n "$ASCLASH_APPLY_ASSETS"; then exit 1; fi; fi; exit 0"#,
        )?;
        let stage = path("config.yaml.tmp-source-test");
        fs::write(&stage, "new")?;
        fs::write(path("pending"), "ok")?;
        let apply = || {
            jobs.commit(
                &stage,
                Some("old"),
                "before",
                "after",
                &path("pending"),
                "candidate",
            )
        };
        fs::write(path("fail"), "")?;
        assert!(apply().is_err());
        assert_eq!(fs::read_to_string(path("active"))?, "old");
        assert_eq!(fs::read_to_string(path("log"))?, "candidate\n\n");
        fs::remove_file(path("fail"))?;
        fs::write(path("conflict"), "")?;
        assert!(apply().is_err());
        assert_eq!(fs::read_to_string(path("active"))?, "newer\n");
        fs::remove_file(path("conflict"))?;
        apply()?;
        assert_eq!(fs::read_to_string(path("active"))?, "new");
        assert_eq!(fs::read_to_string(path("state"))?, "ok");
        Ok(())
    }
    #[test]
    fn source_merge() -> Result<()> {
        let active="tproxy-port: 7893\ndns: {listen: '127.0.0.1:7874'}\nproxy-providers:\n  p: {type: http, url: 'https://example.invalid/a', path: p.yaml}\n";
        let data="dns: {enable: true}\nproxy-providers:\n  p: {type: http, url: 'https://example.invalid/b', path: p.yaml}\n";
        let body = candidate(data, active, true, "", false)?;
        let doc: Value = serde_yaml_ng::from_str(&body)?;
        assert_eq!(doc["dns"]["listen"], "127.0.0.1:7874");
        assert_eq!(doc["tproxy-port"], 7893);
        assert!(doc["proxy-providers"]["p"]["path"]
            .as_str()
            .unwrap()
            .contains(".asclash-source-"));
        let enabled = Profile {
            provider_hwid: true,
            hwid: "example-12345".into(),
            ..Default::default()
        };
        let added = headers(&body, &enabled)?;
        assert!(added.contains(MARK));
        assert_eq!(headers(&added, &enabled)?, added);
        assert!(!headers(&added, &Default::default())?.contains("example-12345"));
        Ok(())
    }
}
