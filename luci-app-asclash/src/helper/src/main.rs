mod assets;
mod cidr;
mod core;
mod direct;
mod dns;
mod firewall;
mod grouped;
mod listeners;
mod mrs;
mod native;
mod netlink;
mod nft;
mod provider;
mod proxy;
mod rules;
mod sets;
mod source;
mod subscription;

use md5::Md5;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, BufWriter, Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n' | '\x0b' | '\x0c')
}

fn next(r: &mut dyn BufRead, b: &mut Vec<u8>, limit: usize) -> Result<bool> {
    b.clear();
    let n = r.take(limit as u64).read_until(b'\n', b)?;
    if n == 0 {
        return Ok(false);
    }
    if b.last() == Some(&b'\n') {
        b.pop();
    } else if n == limit {
        return Err("bufio.Scanner: token too long".into());
    }
    if b.last() == Some(&b'\r') {
        b.pop();
    }
    Ok(true)
}
fn rows(mut r: impl BufRead, limit: usize, mut f: impl FnMut(&str) -> Result<()>) -> Result<()> {
    let mut buf = Vec::new();
    while next(&mut r, &mut buf, limit)? {
        f(std::str::from_utf8(&buf)?)?
    }
    Ok(())
}

fn subtract(mut input: impl BufRead, path: &str, w: &mut dyn Write) -> Result<()> {
    let mut skip = BufReader::new(File::open(path)?);
    let (mut a, mut b) = (Vec::new(), Vec::new());
    let mut more = next(&mut skip, &mut b, 65536)?;
    while next(&mut input, &mut a, 65536)? {
        while more && b < a {
            more = next(&mut skip, &mut b, 65536)?
        }
        if !more || a != b {
            w.write_all(&a)?;
            w.write_all(b"\n")?
        }
    }
    while more {
        more = next(&mut skip, &mut b, 65536)?
    }
    Ok(())
}

struct Checked<'a, D> {
    source: &'a mut dyn Read,
    digest: D,
}
impl<D: Digest> Read for Checked<'_, D> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.source.read(buf)?;
        self.digest.update(&buf[..n]);
        Ok(n)
    }
}
fn verified(
    input: &mut dyn Read,
    args: &[&str],
    parse: impl FnOnce(&mut dyn Read) -> Result<()>,
) -> Result<()> {
    let digest = match args {
        [] => return parse(input),
        ["sha256sum", _] => {
            let mut r = Checked {
                source: input,
                digest: Sha256::new(),
            };
            parse(&mut r)?;
            format!("{:x}", r.digest.finalize())
        }
        ["md5sum", _] => {
            let mut r = Checked {
                source: input,
                digest: Md5::new(),
            };
            parse(&mut r)?;
            format!("{:x}", r.digest.finalize())
        }
        [algo, _] => return Err(format!("unsupported provider checksum algorithm {algo:?}").into()),
        _ => return Err("expected HASH DIGEST".into()),
    };
    if digest != args[1] {
        return Err("provider content changed before or during parsing".into());
    }
    Ok(())
}

fn atomic(path: &str, write: impl FnOnce(&mut File) -> Result<()>) -> Result<()> {
    let tmp = Path::new(path).with_file_name(format!(".parse-list-{}", std::process::id()));
    let mut f = OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)?;
    let result = write(&mut f).and_then(|_| {
        f.sync_data()?;
        drop(f);
        fs::rename(&tmp, path)?;
        Ok(())
    });
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

fn run(args: &[&str], w: &mut dyn Write) -> Result<()> {
    let mut input = io::stdin().lock();
    match args {
        ["preview-fakeip-filter", mode] => rules::preview(mode, false, input, w),
        ["preview-fakeip-filter", mode, "capture-rest"] => rules::preview(mode, true, input, w),
        ["core-config-prepare" | "core-identity" | "dashboard" | "preview-meow-config", ..] => {
            core::run(args, input, w)
        }
        ["direct-subnet-export-cgi"] => direct::export(input, w),
        ["direct-subnets-url"
        | "prepare-direct-subnet-cache"
        | "prepare-direct-mrs-cache"
        | "reuse-direct-subnet-cache"
        | "prepare-direct-cache-hit", ..] => direct::prepare(args, input, w),
        ["preview-native", root, config] => {
            native::memory(config)?;
            let base = std::path::Path::new(root);
            let yaml = std::fs::read_to_string(config)?;
            let settings = std::fs::read_to_string(base.join("settings"))?;
            let result = source::runtime(base, &yaml, &settings)?;
            Ok(w.write_all(result.as_bytes())?)
        }
        ["prepare-native-config", config, settings, path] => {
            native::prepare(config, settings, path)
        }
        ["dns-listener" | "wan-dns-probe" | "proxy-dns-ipv4", ..] => dns::run(args, w),
        ["http-provider-paths"] => subscription::paths(input, w),
        ["read-proxy-subscription-servers", check @ ..] => {
            verified(&mut input, check, |r| subscription::read(r, w))
        }
        ["config-memory-check", path] => native::memory(path),
        ["nft-generation"
        | "nft-next-generation"
        | "stage-nft-rebuild"
        | "compact-nft-rebuild"
        | "nft-rebuild-shape"
        | "apply-nft-set-update"
        | "apply-nft-wan-exclusions"
        | "plan-nft-set-update"
        | "plan-nft-ipv4-set-update"
        | "capture-live-nft-policy"
        | "write-nft-rollback-table"
        | "live-nft-set-digest"
        | "verify-fakeip-whitelist"
        | "verify-live-fakeip-whitelist"
        | "verify-direct-subnet-set"
        | "verify-proxy-server-set"
        | "verify-grouped-policy"
        | "verify-live-grouped-policy"
        | "confirm-grouped-rebuild"
        | "verify-empty-grouped-policy"
        | "grouped-refresh-batch", ..] => nft::run(args, input, w),
        ["core-ipv4-listeners", ..] => listeners::run(args, input),
        ["core-assets", ..] => assets::run(args, w),
        ["config-source", action] => source::run(action, input, w),
        ["fetch-source-yaml", path, ca @ ..] if ca.len() <= 1 => {
            source::download(input, path, ca.first().copied())
        }
        ["validate-direct-source-ports", path] => direct::ports(path).map(|_| ()),
        ["combine-direct-subnet-caches"
        | "select-direct-subnet-cache"
        | "direct-subnets-cache-status"
        | "direct-subnet-sources-status"
        | "direct-subnet-refresh-timestamp", ..] => direct::status(args, w),
        ["read-firewall-config"
        | "fake-ip-policy"
        | "read-proxy-providers"
        | "read-proxy-servers"
        | "direct-source-port-policy", ..] => firewall::run(args, input, w),
        [] => provider::parse(&mut input, "auto", "ipcidr", w),
        ["prepare-classical"] => provider::parse(&mut input, "auto", "classical", w),
        ["prepare-classical-and"] => provider::parse(&mut input, "auto", "grouped", w),
        ["prepare-verified-classical-and", algo, digest] => {
            verified(&mut input, &[algo, digest], |r| {
                provider::parse(r, "auto", "grouped", w)?;
                Ok(w.flush()?)
            })
        }
        ["prepare-verified-provider", mode @ ("ipcidr" | "classical"), algo, digest] => {
            let mut data = Vec::new();
            verified(&mut input, &[algo, digest], |r| {
                provider::parse(r, "auto", mode, &mut data)
            })?;
            Ok(w.write_all(&data)?)
        }
        [mode @ ("extract-ipcidr" | "extract-classical"), check @ ..] => {
            verified(&mut input, check, |r| {
                provider::parse(r, "auto", mode, w)?;
                Ok(w.flush()?)
            })
        }
        [mode @ ("filter-cidr" | "filter-cidr-unique")] => {
            provider::filter(input, *mode == "filter-cidr-unique", w)
        }
        ["subtract-sorted-rows", path] => subtract(input, path, w),
        ["select-provider-rows", path, order @ ("manifest" | "selected")] => provider::select(
            input,
            BufReader::new(File::open(path)?),
            *order == "selected",
            w,
        ),
        ["intersect-cidr", a, b] => cidr::intersect(a, b, w),
        ["render-grouped", dir, tcp, udp] => grouped::render(dir, tcp, udp, w),
        ["normalize-grouped-sets", src, dst] => sets::prepare(src, dst, false, None),
        ["finalize-grouped", src, dst, rest @ ..] if rest.len() <= 1 => {
            sets::prepare(src, dst, true, rest.first().copied())
        }
        ["prepare-grouped-mrs", src, path, check @ ..] => atomic(path, |cache| {
            verified(&mut File::open(src)?, check, |r| {
                mrs::grouped(r, cache, w)?;
                Ok(w.flush()?)
            })
        }),
        ["parse-list", format, mode, src, path, check @ ..]
            if (*format == "mrs" || check.is_empty())
                && matches!(*mode, "ipcidr" | "classical" | "direct" | "grouped") =>
        {
            atomic(path, |file| {
                let mut out = BufWriter::new(file);
                verified(&mut File::open(src)?, check, |r| {
                    if *format == "mrs" {
                        mrs::parse(r, mode, &mut out)
                    } else {
                        provider::parse(r, format, mode, &mut out)
                    }
                })?;
                out.flush()?;
                Ok(())
            })
        }
        _ => Err("unsupported experimental helper command".into()),
    }
}

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let mut w = BufWriter::with_capacity(4096, io::stdout().lock());
    let result = run(&args.iter().map(String::as_str).collect::<Vec<_>>(), &mut w);
    if let Err(e) = result.and_then(|_| Ok(w.flush()?)) {
        if args.first().map(String::as_str) == Some("prepare-direct-cache-hit")
            && e.to_string() == "GitHub subnet content changed"
        {
            std::process::exit(4)
        }
        if let Some(code) = args.first().and_then(|op| nft::code(op, &e.to_string())) {
            if !matches!(code, 6 | 75) {
                eprintln!("{e}")
            }
            std::process::exit(code)
        }
        eprintln!("{e}");
        let message = e.to_string();
        std::process::exit(
            if message.starts_with("invalid or unsupported flow YAML in ") {
                2
            } else if message.starts_with("invalid or unsupported YAML alias in ") {
                3
            } else {
                1
            },
        )
    }
}
