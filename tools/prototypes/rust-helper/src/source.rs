mod state;
use crate::{atomic, Result};
use serde::Deserialize;
pub use state::run;
use std::io::{Read, Write};
#[cfg(feature = "https")]
use std::time::Duration;
#[cfg(feature = "https")]
use ureq::{
    tls::{Certificate, RootCerts, TlsConfig},
    Agent,
};

#[derive(Clone, Default, Deserialize, serde::Serialize)]
#[serde(default, rename_all = "camelCase")]
struct Profile {
    url: String,
    hours: i32,
    #[serde(skip_serializing_if = "String::is_empty")]
    daily_at: String,
    hwid: String,
    user_agent: String,
    #[serde(rename = "deviceOS")]
    device_os: String,
    os_version: String,
    model: String,
    core: String,
    version: String,
    #[serde(rename = "sendHWID")]
    send_hwid: bool,
    #[serde(rename = "providerHWID")]
    provider_hwid: bool,
}

fn escape(value: &str) -> String {
    let mut out = String::new();
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(b as char)
        } else if b == b' ' {
            out.push('+')
        } else {
            out.push_str(&format!("%{b:02X}"))
        }
    }
    out
}

impl Profile {
    fn validate(&self) -> Result<()> {
        let host = self
            .url
            .strip_prefix("https://")
            .unwrap_or("")
            .split(['/', '?'])
            .next()
            .unwrap_or_default();
        if host.is_empty()
            || host.contains(['@', '{', '}', '\\'])
            || self.url.contains('#')
            || self.url.len() > 4096
            || self
                .url
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
        {
            return Err("invalid HTTPS source".into());
        }
        if !(0..=168).contains(&self.hours) {
            return Err("invalid update interval".into());
        }
        if !self.daily_at.is_empty() {
            let ok = self.daily_at.split_once(':').is_some_and(|(h, m)| {
                h.len() == 2
                    && m.len() == 2
                    && crate::cidr::digits(h)
                    && crate::cidr::digits(m)
                    && h < "24"
                    && m < "60"
            });
            if !ok || self.hours != 0 {
                return Err("invalid daily update time".into());
            }
        }
        if !self.hwid.is_empty()
            && (!(10..=64).contains(&self.hwid.len())
                || !self
                    .hwid
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"=-".contains(&b)))
        {
            return Err("invalid HWID format".into());
        }

        for v in [
            &self.user_agent,
            &self.device_os,
            &self.os_version,
            &self.model,
            &self.core,
            &self.version,
        ] {
            if v.len() > 256 || v.contains(['\r', '\n', '\0']) {
                return Err("invalid device profile value".into());
            }
        }
        Ok(())
    }
}

pub fn download(input: impl Read, path: &str, ca: Option<&str>) -> Result<()> {
    request(input, path, ca, None)
}
fn request(input: impl Read, path: &str, ca: Option<&str>, proxy: Option<&str>) -> Result<()> {
    let mut bytes = Vec::new();
    input.take(16385).read_to_end(&mut bytes)?;
    if bytes.len() > 16384 {
        return Err("oversized profile".into());
    }
    let mut p: Profile = serde_json::from_slice(&bytes).map_err(|_| "invalid source profile")?;
    p.validate()?;
    if p.send_hwid && p.hwid.is_empty() {
        return Err("HWID is unavailable or invalid".into());
    }
    if p.core.is_empty() {
        p.core = "unknown".into()
    }
    if p.version.is_empty() {
        p.version = "unknown".into()
    }
    let url = p
        .url
        .replace("{core}", &escape(&p.core))
        .replace("{version}", &escape(&p.version));
    let mut ua = if p.user_agent.is_empty() {
        match p.core.to_lowercase().as_str() {
            "unknown" => "clash.meta".into(),
            "mihomo" | "prizrak" | "prizrak-core" | "mihomo-compatible"
                if p.version == "unknown" =>
            {
                "clash.meta".into()
            }
            "mihomo" | "prizrak" | "prizrak-core" | "mihomo-compatible" => {
                "clash.meta/{version}".into()
            }
            _ => "ASClash/{version} ({core})".into(),
        }
    } else {
        p.user_agent
    };
    ua = ua
        .replace("{core}", &p.core)
        .replace("{version}", &p.version);
    let mut headers = vec![
        ("User-Agent", ua),
        (
            "Accept",
            "application/x-yaml, application/yaml, text/plain".into(),
        ),
    ];
    if p.send_hwid {
        for (k, v) in [
            ("x-hwid", p.hwid),
            ("x-device-os", p.device_os),
            ("x-ver-os", p.os_version),
            ("x-device-model", p.model),
        ] {
            if !v.is_empty() {
                headers.push((k, v))
            }
        }
    }
    #[cfg(not(feature = "https"))]
    return fetch(&url, &headers, path, ca, proxy);
    #[cfg(feature = "https")]
    {
        if proxy.is_some() {
            return Err("proxy fallback requires curl".into());
        }
        fetch(&url, &headers, path, ca)
    }
}

const DENIED: [&str; 3] = [
    "x-hwid-max-devices-reached",
    "x-hwid-limit",
    "x-hwid-not-supported",
];

#[cfg(not(feature = "https"))]
fn fetch(
    url: &str,
    headers: &[(&str, String)],
    path: &str,
    ca: Option<&str>,
    proxy: Option<&str>,
) -> Result<()> {
    use std::{
        io::{BufRead, BufReader},
        process::{Command, Stdio},
    };
    // Feed profile data over stdin. Never expose URLs or HWID in argv or logs.
    let quote = |v: &str| v.replace('\\', "\\\\").replace('"', "\\\"");
    let mut options = format!("url = \"{}\"\n", quote(url));
    for (key, value) in headers {
        options.push_str(&format!("header = \"{key}: {}\"\n", quote(value)))
    }
    if let Some(opts) = proxy {
        options.push_str(opts)
    }
    let mut curl = Command::new("curl");
    if proxy.is_some() {
        curl.arg("-q").arg("--suppress-connect-headers");
    }
    curl.args([
        "-q",
        "--silent",
        "--globoff",
        "--proto",
        "=https",
        "--noproxy",
        "*",
        "--max-time",
        "25",
        "--compressed",
        "--include",
        "--config",
        "-",
    ]);
    if let Some(file) = ca {
        curl.arg("--cacert").arg(file);
    }
    atomic(path, |out| {
        let mut child = curl
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let result = (|| -> Result<()> {
            child.stdin.take().unwrap().write_all(options.as_bytes())?;
            let mut r = BufReader::new(child.stdout.take().unwrap());
            let mut budget = 65536u64;
            let mut status = None;
            loop {
                let mut line = Vec::new();
                let n = (&mut r).take(budget).read_until(b'\n', &mut line)?;
                if n == 0 || !line.ends_with(b"\n") {
                    return Err("invalid source headers".into());
                }
                budget -= n as u64;
                let text = String::from_utf8_lossy(&line);
                let text = text.trim_end();
                if status.is_none() {
                    let code = text
                        .strip_prefix("HTTP/")
                        .and_then(|s| s.split_whitespace().nth(1))
                        .and_then(|s| s.parse::<u16>().ok())
                        .ok_or("invalid source status")?;
                    status = Some(code);
                } else if text.is_empty() {
                    if matches!(status, Some(100 | 102 | 103)) {
                        status = None;
                        continue;
                    }
                    break;
                } else if let Some((key, value)) = text.split_once(':') {
                    if value.trim().eq_ignore_ascii_case("true") {
                        if let Some(header) =
                            DENIED.iter().find(|name| key.eq_ignore_ascii_case(name))
                        {
                            return Err(format!("Remnawave refused the request ({header})").into());
                        }
                    }
                }
            }
            if status != Some(200) {
                return Err(format!("source HTTP {}", status.unwrap()).into());
            }
            let n = std::io::copy(&mut r.take((2 << 20) + 1), out)?;
            if n == 0 || n > 2 << 20 {
                return Err("invalid source response size".into());
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = child.kill();
        }
        let exit = child.wait()?;
        if matches!(exit.code(), Some(5 | 6 | 7 | 35 | 52 | 55 | 56)) {
            return Err("source request failed".into());
        }
        if exit.code() == Some(28) {
            return Err("source request timed out".into());
        }
        result?;
        if !exit.success() {
            return Err("source request failed".into());
        }
        Ok(())
    })
}

#[cfg(feature = "https")]
fn fetch(url: &str, headers: &[(&str, String)], path: &str, ca: Option<&str>) -> Result<()> {
    let mut config = Agent::config_builder()
        .https_only(true)
        .proxy(None)
        .timeout_global(Some(Duration::from_secs(25)))
        .max_redirects(0)
        .http_status_as_error(false);
    if let Some(ca) = ca {
        let pem = std::fs::read(ca)?;
        let cert = Certificate::from_pem(&pem)
            .map_err(|_| "invalid certificate")?
            .to_owned();
        let roots = RootCerts::Specific(std::sync::Arc::new(vec![cert]));
        config = config.tls_config(TlsConfig::builder().root_certs(roots).build());
    }
    let agent: Agent = config.build().into();
    let mut request = agent.get(url);
    for (key, value) in headers {
        request = request.header(*key, value.as_str());
    }
    let mut response = request.call().map_err(|e| match e {
        ureq::Error::Timeout(_) => "source request timed out",
        _ => "source request failed",
    })?;
    for key in DENIED {
        if response
            .headers()
            .get(key)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.eq_ignore_ascii_case("true"))
        {
            return Err(format!("Remnawave refused the request ({key})").into());
        }
    }
    if response.status().as_u16() != 200 {
        return Err(format!("source HTTP {}", response.status().as_u16()).into());
    }
    atomic(path, |out| {
        let n = std::io::copy(
            &mut response.body_mut().as_reader().take((2 << 20) + 1),
            out,
        )
        .map_err(|_| "invalid source response size")?;
        if n == 0 || n > 2 << 20 {
            return Err("invalid source response size".into());
        }
        out.flush()?;
        Ok(())
    })
}
