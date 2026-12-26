//! Inspect socket options on duplicates of the target's descriptors. Never change them.
use crate::Result;
use std::{
    collections::BTreeSet,
    fs,
    io::{self, BufRead},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    os::unix::fs::MetadataExt,
};

fn option(fd: i32, level: i32, key: i32) -> io::Result<i32> {
    let mut value = 0i32;
    let mut len = 4;
    // SAFETY: getsockopt writes at most len bytes into the local integer.
    if unsafe { libc::getsockopt(fd, level, key, (&mut value as *mut i32).cast(), &mut len) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(value)
}
struct Socket {
    fd: i32,
    kind: i32,
    ip: IpAddr,
    port: u16,
    inode: u64,
}
fn inspect(pid: i32, mut check: impl FnMut(Socket) -> Result<()>) -> Result<()> {
    // SAFETY: these syscalls return a new descriptor on success, owned here.
    let own = |fd: libc::c_long| -> io::Result<OwnedFd> {
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
    };
    let handle = own(unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) })?;
    for e in fs::read_dir(format!("/proc/{pid}/fd"))? {
        let e = e?;
        if !e
            .path()
            .read_link()
            .is_ok_and(|p| p.as_os_str().as_encoded_bytes().starts_with(b"socket:["))
        {
            continue;
        }
        let num = e.file_name().to_string_lossy().parse::<i32>()?;
        let file = match own(unsafe {
            libc::syscall(libc::SYS_pidfd_getfd, handle.as_raw_fd(), num, 0)
        }) {
            Err(e) if e.raw_os_error() == Some(libc::EBADF) => continue,
            r => fs::File::from(r?),
        };
        let fd = file.as_raw_fd();
        let kind = option(fd, libc::SOL_SOCKET, libc::SO_TYPE)?;
        // SAFETY: sockaddr_storage is large enough for either address family and
        // only the returned family is used to interpret the initialized bytes.
        let (ip, port) = unsafe {
            let mut addr: libc::sockaddr_storage = std::mem::zeroed();
            let mut len = std::mem::size_of_val(&addr) as libc::socklen_t;
            let ptr = (&mut addr as *mut libc::sockaddr_storage).cast();
            if kind == libc::SOCK_STREAM {
                if option(fd, libc::SOL_SOCKET, libc::SO_ACCEPTCONN)? != 1 {
                    continue;
                }
            } else if kind == libc::SOCK_DGRAM {
                if libc::getpeername(fd, ptr, &mut len) == 0
                    || io::Error::last_os_error().raw_os_error() != Some(libc::ENOTCONN)
                {
                    continue;
                }
            } else {
                continue;
            }
            len = std::mem::size_of_val(&addr) as _;
            if libc::getsockname(fd, ptr, &mut len) != 0 {
                continue;
            }
            match addr.ss_family as i32 {
                libc::AF_INET => {
                    let a = &*ptr.cast::<libc::sockaddr_in>();
                    (
                        IpAddr::V4(Ipv4Addr::from(a.sin_addr.s_addr.to_ne_bytes())),
                        u16::from_be(a.sin_port),
                    )
                }
                libc::AF_INET6 => {
                    let a = &*ptr.cast::<libc::sockaddr_in6>();
                    (
                        IpAddr::V6(Ipv6Addr::from(a.sin6_addr.s6_addr)),
                        u16::from_be(a.sin6_port),
                    )
                }
                _ => continue,
            }
        };
        check(Socket {
            fd,
            kind,
            port,
            ip,
            inode: file.metadata()?.ino(),
        })?;
    }
    Ok(())
}
fn devices() -> Result<BTreeSet<String>> {
    let output = std::process::Command::new("nft")
        .args(["-j", "-s", "-t", "list", "table", "inet", "clash"])
        .output()?;
    if !output.status.success() {
        return Err("cannot read ingress".into());
    }
    let data: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    let mut names = BTreeSet::new();
    let mut local = false;
    for entry in data["nftables"].as_array().ok_or("missing table")? {
        let rule = &entry["rule"];
        if rule["family"] != "inet" || rule["table"] != "clash" {
            continue;
        }
        let expr = rule["expr"].as_array().ok_or("missing expression")?;
        for v in expr {
            if rule["chain"] == "output"
                && ["mangle", "jump", "goto"]
                    .iter()
                    .any(|k| v.get(*k).is_some())
            {
                local = true
            }
            if rule["chain"] != "mangle"
                || v.get("goto").is_none()
                    && (v.get("jump").is_none() || v["jump"]["target"] == "device_bypass")
            {
                continue;
            }
            let sel = &expr[0]["match"];
            if expr.len() != 2
                || v["jump"]["target"] != "CLASH_MARK"
                || sel["op"] != "=="
                || sel["left"]["meta"]["key"] != "iifname"
            {
                return Err("unconfirmed ingress".into());
            }
            names.insert(
                sel["right"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .ok_or("missing device")?
                    .to_owned(),
            );
        }
    }
    if names.is_empty() {
        return Err("unconfirmed ingress".into());
    }
    if local {
        names.insert("lo".into());
    }
    Ok(names)
}
pub fn run(args: &[&str], input: impl BufRead) -> Result<()> {
    let [_, pid, tcp, udp, mode @ ("none" | "tcp" | "udp" | "both")] = args else {
        return Err("invalid listener parameters".into());
    };
    let pid = pid.parse::<i32>()?;
    let ports = [tcp.parse::<u16>()?, udp.parse::<u16>()?];
    if pid < 2 || ports == [0, 0] {
        return Err("invalid core PID or listener ports".into());
    }
    let transparent = [
        matches!(*mode, "tcp" | "both"),
        matches!(*mode, "udp" | "both"),
    ];
    for line in input.lines() {
        let line = line?;
        let f: Vec<_> = line.split_whitespace().collect();
        if f.len() < 5 {
            continue;
        }
        let i = match f[0] {
            "tcp" | "tcp6" if f.get(5) == Some(&"LISTEN") => 0,
            "udp" | "udp6" if transparent[1] => 1,
            _ => continue,
        };
        let Some((host, port)) = f[3].rsplit_once(':') else {
            continue;
        };
        if ports[i] == 0 || port != ports[i].to_string() {
            continue;
        }
        let owner = f
            .last()
            .unwrap()
            .split('/')
            .next()
            .unwrap()
            .parse::<i32>()
            .unwrap_or_default();
        if owner == pid {
            continue;
        }
        let ip = host
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()?
            .to_canonical();
        if !ip.is_unspecified() && (ip.is_ipv6() || transparent[i] && ip != Ipv4Addr::LOCALHOST) {
            continue;
        }
        if ip.is_ipv4() || owner < 2 {
            return Err("foreign listener".into());
        }
        let mut found = false;
        inspect(owner, |s| {
            if s.ip.is_ipv6()
                && s.ip.is_unspecified()
                && s.port == ports[i]
                && s.kind == [libc::SOCK_STREAM, libc::SOCK_DGRAM][i]
            {
                if option(s.fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY)? != 1 {
                    return Err("foreign dual-stack listener".into());
                }
                found = true
            }
            Ok(())
        })?;
        if !found {
            return Err("foreign IPv6 listener unavailable".into());
        }
    }
    let mut ready = ports.map(|v| v == 0);
    let mut bound = [BTreeSet::new(), BTreeSet::new()];
    let mut inode = None;
    inspect(pid, |s| {
        let i = usize::from(s.kind == libc::SOCK_DGRAM);
        let ip = s.ip.to_canonical();
        if ports[i] == 0
            || ports[i] != s.port
            || ip.is_ipv6() && !ip.is_unspecified()
            || s.ip.is_ipv6() && option(s.fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY)? != 0
        {
            return Ok(());
        }
        if !transparent[i] {
            if i == 1 {
                ready[i] = true;
                return Ok(());
            }
            if inode.replace(s.inode).is_some_and(|old| old != s.inode) {
                return Err("conflicting REDIRECT sockets".into());
            }
            if !ip.is_unspecified() {
                return Ok(());
            }
        }
        if !ip.is_unspecified() && ip != Ipv4Addr::LOCALHOST {
            return Ok(());
        }
        let index = option(s.fd, libc::SOL_SOCKET, libc::SO_BINDTOIFINDEX)?;
        if transparent[i] && option(s.fd, libc::IPPROTO_IP, libc::IP_TRANSPARENT)? != 1 {
            return Err("ordinary listener conflicts with TPROXY".into());
        }
        if index == 0 {
            ready[i] = true
        } else if transparent[i] {
            let mut name = [0; libc::IF_NAMESIZE];
            // SAFETY: if_indextoname writes a terminated name into IF_NAMESIZE bytes.
            unsafe {
                if !libc::if_indextoname(index as u32, name.as_mut_ptr()).is_null() {
                    bound[i].insert(
                        std::ffi::CStr::from_ptr(name.as_ptr())
                            .to_string_lossy()
                            .into_owned(),
                    );
                }
            }
        }
        Ok(())
    })?;
    if ready == [true, true] {
        return Ok(());
    }
    if (0..2).any(|i| !ready[i] && bound[i].is_empty()) {
        return Err("missing core IPv4 listener".into());
    }
    for name in devices()? {
        if (0..2).any(|i| !ready[i] && !bound[i].contains(&name)) {
            return Err("missing ingress listener".into());
        }
    }
    Ok(())
}

#[test]
fn local_listener() -> Result<()> {
    let tcp = std::net::TcpListener::bind("0.0.0.0:0")?;
    let port = tcp.local_addr()?.port().to_string();
    let pid = std::process::id().to_string();
    let args = ["core-ipv4-listeners", &pid, &port, "0", "none"];
    run(&args, &b""[..])?;
    let foreign = format!("tcp 0 0 0.0.0.0:{port} 0.0.0.0:* LISTEN 123456789/other\n");
    assert!(run(&args, foreign.as_bytes()).is_err());
    let mut transparent = args;
    transparent[4] = "tcp";
    assert!(run(&transparent, &b""[..]).is_err());
    drop(tcp);
    assert!(run(&args, &b""[..]).is_err());
    Ok(())
}
