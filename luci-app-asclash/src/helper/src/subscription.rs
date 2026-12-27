use crate::{firewall, rows, Result};
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
    Engine,
};
use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Read, Write},
    net::{IpAddr, Ipv6Addr},
};

fn encoded(scheme: &str, payload: &str) -> Option<String> {
    let engine = match (payload.contains(['-', '_']), payload.ends_with('=')) {
        (true, true) => URL_SAFE,
        (true, false) => URL_SAFE_NO_PAD,
        (false, true) => STANDARD,
        (false, false) => STANDARD_NO_PAD,
    };
    let text = String::from_utf8(engine.decode(payload).ok()?).ok()?;
    let (host, port) = if scheme == "vmess" {
        let doc: serde_json::Value = serde_json::from_str(&text).ok()?;
        let port = match &doc["port"] {
            serde_json::Value::String(s) => s.clone(),
            serde_json::Value::Number(n) => n.to_string(),
            _ => return None,
        };
        (doc["add"].as_str()?.to_string(), port)
    } else {
        let (auth, addr) = text.rsplit_once('@')?;
        let (method, password) = auth.split_once(':')?;
        if method.is_empty() || password.is_empty() {
            return None;
        }
        let (host, port) = addr.rsplit_once(':')?;
        (host.to_string(), port.to_string())
    };
    if !crate::cidr::digits(&port) || port.parse::<u16>().ok()? == 0 {
        return None;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    checked(&host)
}

fn checked(host: &str) -> Option<String> {
    if let Some(ip) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return Some(ip.parse::<Ipv6Addr>().ok()?.to_string());
    }
    if host.is_empty()
        || host.contains([':', '@', '/', '?', '#', '[', ']', '\\', '%'])
        || host.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    Some(host.into())
}
fn endpoint(payload: &str) -> Option<String> {
    let (_, addr) = payload.split('/').next()?.rsplit_once('@')?;
    let host = if addr.ends_with(']') {
        addr
    } else if let Some((host, port)) = addr.rsplit_once(':') {
        if !port.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        host
    } else {
        addr
    };
    checked(host)
}

fn urls(input: impl BufRead, out: &mut dyn Write) -> Result<()> {
    let (mut valid, mut skipped, mut written) = (0, 0, 0);
    rows(input, 1 << 20, |line| {
        let line = line.trim_start_matches('\u{feff}').trim();
        if line.is_empty() || line.starts_with('#') {
            return Ok(());
        }
        let (scheme, payload) = line.split_once("://").unwrap_or(("", ""));
        if !matches!(scheme, "ss" | "trojan" | "vmess" | "vless") {
            skipped += 1;
            return Ok(());
        }
        let payload = payload.split(['?', '#']).next().unwrap();
        let host = if matches!(scheme, "vmess" | "ss") && !payload.contains('@') {
            encoded(scheme, payload)
                .ok_or_else(|| format!("invalid encoded {scheme} endpoint in subscription"))?
        } else if let Some(host) = endpoint(payload) {
            host
        } else {
            skipped += 1;
            return Ok(());
        };
        valid += 1;
        let host = if let Ok(ip) = host.parse::<Ipv6Addr>() {
            let Some(v4) = ip.to_ipv4_mapped() else {
                return Ok(());
            };
            v4.to_string()
        } else {
            host
        };
        writeln!(out, "{host}")?;
        written += 1;
        Ok(())
    })?;
    if valid == 0 || (written == 0 && skipped > 0) {
        return Err("subscription has no confirmed IPv4 or IPv6 proxy endpoints".into());
    }
    Ok(())
}

fn alphabet(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"+/-_=".contains(&b)
}
// Normalize wrapping and URL-safe symbols without buffering an entire subscription.
struct Wrapped<R> {
    r: R,
    rem: usize,
    padding: bool,
}
impl<R: BufRead> Read for Wrapped<R> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            let input = self.r.fill_buf()?;
            if input.is_empty() {
                if !self.padding && self.rem >= 2 {
                    let n = (4 - self.rem).min(out.len());
                    out[..n].fill(b'=');
                    self.rem = (self.rem + n) % 4;
                    return Ok(n);
                }
                return Ok(0);
            }
            let mut n = 0;
            let size = input.len().min(out.len());
            for &b in &input[..size] {
                if b.is_ascii_whitespace() {
                    continue;
                }
                if !alphabet(b) || (self.padding && b != b'=') {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "invalid Base64 proxy subscription",
                    ));
                }
                self.padding |= b == b'=';
                out[n] = match b {
                    b'-' => b'+',
                    b'_' => b'/',
                    _ => b,
                };
                n += 1;
            }
            self.r.consume(size);
            self.rem = (self.rem + n) % 4;
            if n > 0 {
                return Ok(n);
            }
        }
    }
}
pub fn read(input: &mut dyn Read, out: &mut dyn Write) -> Result<()> {
    let mut r = BufReader::with_capacity(4096, input);
    let mut prefix = Vec::new();
    loop {
        prefix.clear();
        (&mut r).take(4096).read_until(b'\n', &mut prefix)?;
        if prefix.is_empty() {
            return Err("empty proxy subscription".into());
        }
        let p = prefix.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&prefix);
        let start = p.iter().take_while(|b| b.is_ascii_whitespace()).count();
        if p[start..].starts_with(b"#") {
            if !prefix.ends_with(b"\n") {
                r.skip_until(b'\n')?;
            }
            continue;
        }
        if start == p.len() {
            continue;
        }
        prefix.drain(..prefix.len() - p.len() + start);
        break;
    }
    let first = std::str::from_utf8(&prefix)?.trim();
    let plain = first
        .split_once("://")
        .is_some_and(|(s, _)| !s.is_empty() && !s.contains([' ', '\t', ':', '\r']));
    let stream = BufReader::new(prefix.as_slice().chain(r));
    if plain {
        return urls(stream, out);
    }
    if first == "---"
        || !first
            .bytes()
            .all(|b| b.is_ascii_whitespace() || alphabet(b))
    {
        return firewall::run(&["read-proxy-servers"], stream, out);
    }
    let wrapped = Wrapped {
        r: stream,
        rem: 0,
        padding: false,
    };
    urls(
        BufReader::new(base64::read::DecoderReader::new(wrapped, &STANDARD)),
        out,
    )
}

pub fn paths(input: impl Read, out: &mut dyn Write) -> Result<()> {
    #[derive(serde::Deserialize)]
    struct Providers {
        providers: BTreeMap<String, Provider>,
    }
    #[derive(serde::Deserialize)]
    struct Provider {
        #[serde(default, rename = "vehicleType")]
        kind: String,
    }
    let response: Providers =
        serde_json::from_reader(input).map_err(|_| "invalid provider API response")?;
    for (name, p) in response.providers {
        if name.is_empty() || !p.kind.eq_ignore_ascii_case("http") {
            continue;
        }
        let dots = matches!(name.as_str(), "." | "..");
        for byte in name.bytes() {
            if !dots && (byte.is_ascii_alphanumeric() || b"-_.~$&+:=@".contains(&byte)) {
                out.write_all(&[byte])?
            } else {
                write!(out, "%{byte:02X}")?
            }
        }
        writeln!(out)?;
    }
    Ok(())
}
