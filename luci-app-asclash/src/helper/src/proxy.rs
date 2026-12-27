//! Local proxy fallback for curl. Keep credentials off argv and stderr.
use crate::Result;
use serde_yaml_ng::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs,
    io::Read,
    os::unix::{
        fs::{DirBuilderExt, OpenOptionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

fn running() -> Result<Option<u32>> {
    let reply = Command::new("ubus")
        .args(["-t", "3", "call", "service", "list", r#"{"name":"clash"}"#])
        .output()?;
    if !reply.status.success() {
        return Err("cannot confirm core state".into());
    }
    let root: serde_json::Value = serde_json::from_slice(&reply.stdout)?;
    if !root.is_object() {
        return Err("invalid service state".into());
    }
    let mut found = None;
    if let Some(service) = root.get("clash") {
        let instances = service["instances"]
            .as_object()
            .ok_or("missing core instances")?;
        for entry in instances.values() {
            if entry["running"] == true {
                let pid = u32::try_from(entry["pid"].as_u64().ok_or("unknown PID")?)?;
                if pid < 2 || found.replace(pid).is_some_and(|v| v != pid) {
                    return Err("ambiguous core PID".into());
                }
            } else if !entry["respawn"].is_null() || entry["running"] != false {
                return Err("unconfirmed core state".into());
            }
        }
    }
    Ok(found)
}
fn owns(pid: u32, port: u16, strict: bool) -> bool {
    if port == 0 {
        return false;
    }
    let root = PathBuf::from(format!("/proc/{pid}"));
    let Ok(files) = fs::read_dir(root.join("fd")) else {
        return false;
    };
    let ids: BTreeSet<_> = files
        .flatten()
        .filter_map(|f| f.path().read_link().ok())
        .collect();
    for name in ["tcp", "tcp6"] {
        let Ok(data) = fs::read_to_string(root.join("net").join(name)) else {
            continue;
        };
        for line in data.lines() {
            let f: Vec<_> = line.split_whitespace().collect();
            if f.len() < 10
                || f[3] != "0A"
                || !ids.contains(Path::new(&format!("socket:[{}]", f[9])))
            {
                continue;
            }
            let Some((host, p)) = f[1].split_once(':') else {
                continue;
            };
            if p == format!("{port:04X}")
                && (host == "0100007F"
                    || !strict && matches!(host, "00000000" | "00000000000000000000000000000000"))
            {
                return true;
            }
        }
    }
    false
}
fn options(port: u16, socks: bool, auth: Option<&str>) -> Result<String> {
    let scheme = if socks { "socks5h" } else { "http" };
    let mut s = format!("proxy = \"{scheme}://127.0.0.1:{port}\"\nnoproxy = \"\"\n");
    if let Some(v) = auth {
        if v.chars().any(char::is_control) {
            return Err("invalid proxy login".into());
        }
        s.push_str(&format!(
            "proxy-user = \"{}\"\n",
            v.replace('\\', "\\\\").replace('"', "\\\"")
        ));
    }
    Ok(s)
}
fn existing(pid: u32, config: &str, legacy: bool) -> Result<String> {
    let doc: Value = serde_yaml_ng::from_str(config)?;
    let port = |v: &Value| {
        v.as_u64()
            .and_then(|p| u16::try_from(p).ok())
            .or_else(|| v.as_str()?.parse::<u16>().ok())
            .unwrap_or(0)
    };
    if let Some(list) = doc["listeners"].as_sequence() {
        let mut matching = list.iter().filter(|v| v["name"] == "asclash-geo-preload");
        if let Some(v) = matching.next() {
            let p = port(&v["port"]);
            if matching.next().is_some()
                || v["listen"] != "127.0.0.1"
                || !matches!(v["type"].as_str(), Some("http" | "mixed" | "socks"))
                || !owns(pid, p, true)
            {
                return Err("unverified preload listener".into());
            }
            let user = &v["users"][0];
            let field = |k: &str| {
                user[k]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .ok_or("missing preload credentials")
            };
            return options(
                p,
                v["type"] == "socks",
                Some(&format!("{}:{}", field("username")?, field("password")?)),
            );
        }
    }
    if legacy {
        for key in ["mixed-port", "port", "socks-port"] {
            let p = port(&doc[key]);
            if owns(pid, p, false) {
                return options(
                    p,
                    key == "socks-port",
                    doc["authentication"][0]
                        .as_str()
                        .filter(|s| s.contains(':')),
                );
            }
        }
    }
    Err("no verified local proxy".into())
}
pub fn source(config: &str) -> Result<String> {
    let active = crate::native::active_runtime(Path::new("/opt/clash"))
        .map(fs::read_to_string)
        .transpose()?;
    existing(
        running()?.ok_or("core unavailable")?,
        active.as_deref().unwrap_or(config),
        false,
    )
}

pub struct Proxy {
    pub options: String,
    home: Option<PathBuf>,
    child: Option<Child>,
    lock: Option<fs::File>,
    start: Instant,
}
impl Drop for Proxy {
    fn drop(&mut self) {
        if let Some(mut proc) = self.child.take() {
            let _ = proc.kill();
            let _ = proc.wait();
        }
        if let Some(home) = self.home.take() {
            let _ = fs::remove_dir_all(home);
        }
    }
}
impl Proxy {
    pub fn remaining(&self) -> u64 {
        60u64.saturating_sub(self.start.elapsed().as_secs()).min(15)
    }
    pub fn retry(&mut self) -> bool {
        self.remaining() > 1
            && self
                .child
                .as_mut()
                .is_some_and(|c| matches!(c.try_wait(), Ok(None)))
    }
    pub fn geo(root: &Path, stage: &Path, config: &str) -> Result<Self> {
        let mut proxy = Self {
            options: String::new(),
            home: None,
            child: None,
            lock: None,
            start: Instant::now(),
        };
        if let Some(pid) = running()? {
            let source = root.join("config.yaml");
            let config = crate::native::active_runtime(root).unwrap_or(&source);
            proxy.options = existing(pid, &fs::read_to_string(config)?, true)?;
            return Ok(proxy);
        }
        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(root.join(".asclash-geo-bootstrap.flock"))?;
        lock.try_lock()?;
        proxy.lock = Some(lock);
        if running()?.is_some() || crate::nft::memory("/proc/meminfo")? < 32768 {
            return Err("cannot start temporary core".into());
        }
        let mut random = [0; 16];
        fs::File::open("/dev/urandom")?.read_exact(&mut random)?;
        let auth = format!("asclash:{:032x}", u128::from_ne_bytes(random));
        let home = stage
            .canonicalize()?
            .join(format!("geo-bootstrap-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&home)?;
        proxy.home = Some(home.clone());
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        let body = bootstrap(root, &home, config, port, &auth)?;
        fs::write(home.join("config.yaml"), body)?;
        let mut cmd = Command::new(root.join("bin/clash"));
        cmd.arg("-d")
            .arg(&home)
            .env("GOMAXPROCS", "1")
            .env("GOGC", "25")
            .env("GOMEMLIMIT", "24MiB")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let parent = std::process::id();
        // SAFETY: only async-signal-safe Linux process operations before exec.
        unsafe {
            cmd.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::getppid() as u32 != parent {
                    return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
                }
                Ok(())
            });
        }
        drop(listener);
        proxy.child = Some(cmd.spawn()?);
        while proxy.remaining() > 0 {
            let child = proxy.child.as_mut().unwrap();
            if child.try_wait()?.is_some() {
                return Err("temporary core exited".into());
            }
            if owns(child.id(), port, false) {
                proxy.options = options(port, false, Some(&auth))?;
                return Ok(proxy);
            }
            std::thread::sleep(Duration::from_millis(200))
        }
        Err("temporary core did not become ready".into())
    }
}
fn bootstrap(root: &Path, home: &Path, data: &str, port: u16, auth: &str) -> Result<String> {
    use serde_json::json;
    let mut doc: Value = serde_yaml_ng::from_str(data)?;
    doc.apply_merge()?;
    let mut group = json!({"name":"ASClash-Geo-Bootstrap","type":"fallback","url":"https://www.gstatic.com/generate_204","interval":300,"lazy":true});
    let names = doc["proxies"]
        .as_sequence()
        .into_iter()
        .flatten()
        .filter_map(|v| v["name"].as_str().filter(|s| !s.is_empty()))
        .collect::<Vec<_>>();
    let mut providers = serde_yaml_ng::Mapping::new();
    let mut uses = vec![];
    let base = root.canonicalize()?;
    if let Some(map) = doc["proxy-providers"].as_mapping() {
        for (key, v) in map {
            let name = key.as_str().ok_or("invalid provider name")?;
            if !matches!(v["type"].as_str(), Some("http" | "file")) {
                continue;
            }
            let file = format!(
                "providers/{:x}.yaml",
                Sha256::digest(format!("{}:{name}", name.len()))
            );
            let dst = home.join(&file);
            if let Some(path) = v["path"]
                .as_str()
                .and_then(|s| base.join(s).canonicalize().ok())
            {
                if ["proxy-providers", "proxy_providers"]
                    .iter()
                    .any(|dir| path.starts_with(base.join(dir)))
                    && path.is_file()
                {
                    fs::create_dir_all(home.join("providers"))?;
                    let n = std::io::copy(
                        &mut fs::File::open(path)?.take(16777217),
                        &mut fs::File::create(&dst)?,
                    )?;
                    if n > 16777216 {
                        return Err("oversized bootstrap cache".into());
                    }
                }
            }
            if v["type"] == "file" && !dst.metadata().is_ok_and(|m| m.len() > 0) {
                continue;
            }
            let mut entry = v.clone();
            entry["path"] = file.into();
            entry["health-check"] = serde_yaml_ng::to_value(json!({"enable":false}))?;
            entry.as_mapping_mut().unwrap().remove("proxy");
            providers.insert(key.clone(), entry);
            uses.push(name);
        }
    }
    if names.is_empty() && uses.is_empty() {
        return Err("no bootstrap providers".into());
    }
    if !names.is_empty() {
        group["proxies"] = json!(names)
    }
    if !uses.is_empty() {
        group["use"] = json!(uses)
    }
    let mut out = serde_yaml_ng::to_value(
        json!({"mode":"rule","mixed-port":port,"allow-lan":false,"bind-address":"127.0.0.1","authentication":[auth],"routing-mark":2,"proxy-groups":[group],"rules":["MATCH,ASClash-Geo-Bootstrap"]}),
    )?;
    out["proxies"] = doc["proxies"].clone();
    out["proxy-providers"] = Value::Mapping(providers);
    Ok(serde_yaml_ng::to_string(&out)?)
}
#[test]
fn verified_loopback() -> Result<()> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let config=format!("listeners:\n  - name: asclash-geo-preload\n    type: http\n    port: {port}\n    listen: 127.0.0.1\n    users: [{{username: fixture, password: fixture}}]\n");
    assert!(existing(std::process::id(), &config, false)?.contains(&format!(":{port}")));
    assert!(existing(
        std::process::id(),
        &config.replace("127.0.0.1", "0.0.0.0"),
        false
    )
    .is_err());
    assert!(existing(std::process::id(), &format!("port: {port}"), false).is_err());
    Ok(())
}
