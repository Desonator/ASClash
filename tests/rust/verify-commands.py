#!/usr/bin/env python3
"""Compare standalone helper CLI contracts in tmpfs without router access."""
import ctypes
import ipaddress
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

import yaml

debug, release = map(os.path.abspath, sys.argv[1:])
runner = os.environ.get("RUNNER", "").split()


def dispatch():
    # Inventory only. Actual behaviour is checked against both executables below.
    here = Path(__file__).resolve().parent
    names = set((here / "commands.txt").read_text().splitlines())
    source = here.parents[1] / "luci-app-asclash/src/helper"
    rust = (source / "src/main.rs").read_text().split("fn run(", 1)[1].split("fn main(", 1)[0]
    missing = names - set(re.findall(r'"([a-z0-9-]+)"', rust))
    assert not missing and len(names) >= 69, (len(names), sorted(missing))
    print(f"Found {len(names)} required command names in Rust dispatch")


def run(binary, *args, data=b"", code=0, method="POST"):
    p = subprocess.run([*runner, binary, *args], input=data, capture_output=True,
                       timeout=15, env=dict(os.environ, REQUEST_METHOD=method))
    assert p.returncode == code, (binary, args, p.returncode, p.stderr)
    return p.stdout


def compare(*args, fmt="bytes", **kw):
    def parsed(binary):
        data = run(binary, *args, **kw)
        if fmt == "yaml":
            return yaml.safe_load(data)
        if fmt in ("json", "cache"):
            obj = json.loads(data)
            if fmt == "cache":
                assert obj.pop("updated") > 0
            return obj
        return data
    a, b = map(parsed, (debug, release))
    assert a == b, (args, a, b)
    return a


def mrs():
    addr = lambda v: ipaddress.IPv6Address("::ffff:" + v).packed
    data = b"MRS\x01\x01" + struct.pack(">QQBQ", 1, 0, 1, 1)
    data += addr("192.0.2.0") + addr("192.0.2.255")
    lib = ctypes.CDLL("libzstd.so.1")
    buf = ctypes.create_string_buffer(1024)
    size = lib.ZSTD_compress(buf, 1024, data, len(data), 1)
    assert 0 < size <= 1024
    return buf.raw[:size]


def direct():
    link = "https://github.com/owner/repo/blob/main/list"
    raw = compare("direct-subnets-url", link).decode().strip()
    compare("direct-subnets-url", "https://cdn.jsdelivr.net/gh/owner/repo@main/list")
    compare("direct-subnets-url", link + "/../list", code=1)
    compare("direct-subnets-url", link + "/%2e%2e/list", code=1)
    compare("direct-subnets-url", link + "%20with space.txt")
    compare("prepare-direct-mrs-cache", link + ".mrs", "abc", data=mrs(), fmt="cache")
    compare("prepare-direct-mrs-cache", link + ".mrs", "abc", data=b"bad", code=1)
    for data in (b"payload: [192.0.2.1/24, 192.0.2.2/24]\n",
                 b"---\npayload:\n  - '192.0.2.0/24'\n",
                 b"192.0.2.0/24\n"):
        cache = compare("prepare-direct-subnet-cache", link, "abc", data=data, fmt="cache")
    for data in (b"", b"0.0.0.0/0", b"bad", b"10.0.0.0/8\n" * 32769):
        compare("prepare-direct-subnet-cache", link, data=data, code=1)
    Path("cache").write_text(json.dumps(dict(cache, updated=1)))
    compare("reuse-direct-subnet-cache", "cache", link, "abc", fmt="cache")
    compare("reuse-direct-subnet-cache", "cache", raw, "wrong", code=1)
    Path("settings").write_text("DIRECT_SUBNETS=10.0.0.0/8\nDIRECT_SUBNETS_URL=" + link + "\n")
    def hit(bin, digest, prefix, code):
        return run(bin, "prepare-direct-cache-hit", "cache", link, digest, "settings",
                   "batch", "expected", data=f"dns:\n  enable: true\n  enhanced-mode: fake-ip\n  fake-ip-range: {prefix}\n".encode(), code=code)
    outputs = []
    for binary in (debug, release):
        for path in ("batch", "expected"):
            Path(path).write_text("old")
        hit(binary, "wrong", "198.18.0.1/16", 4)
        hit(binary, "abc", "192.0.2.1/24", 1)
        assert Path("batch").read_text() == Path("expected").read_text() == "old"
        result = json.loads(hit(binary, "abc", "198.18.0.1/16", 0))
        result.pop("updated")
        outputs.append((result, Path("batch").read_bytes(), Path("expected").read_bytes()))
    assert outputs[0] == outputs[1]
    for method, data in (("GET", b""), ("POST", b"sessionid=bad"), ("POST", b"x" * 4097)):
        compare("direct-subnet-export-cgi", method=method, data=data)


def previews():
    config = b"""tproxy-port: 7893
tun: {enable: true, stack: system}
dns:
  enhanced-mode: fake-ip
  fake-ip-filter-mode: whitelist
  fake-ip-filter: ['RULE-SET:sites', '+.example.org']
rule-providers:
  sites: {behavior: domain, type: file, path: ./domains}
rules:
  - IP-CIDR,192.0.2.0/24,Proxy
  - DST-PORT,80,Proxy
  - DOMAIN,a.invalid,DIRECT
  - DOMAIN-SUFFIX,example.org,Proxy
  - RULE-SET,sites,Proxy
  - MATCH,DIRECT
"""
    for args in (["rule"], ["whitelist"], ["rule", "capture-rest"]):
        compare("preview-fakeip-filter", *args, data=config, fmt="json")
    compare("preview-meow-config", data=config, fmt="yaml")
    for bad in (b"redir-port: 7891\n", b"listeners: [{type: tun}]\n"):
        compare("preview-meow-config", data=config + bad, code=1)
    Path("source").write_bytes(config)
    if not runner:
        for banner, code in (("meow v0.30.0", 0), ("meow v0.31.1", 1), ("Mihomo v1.0.1", 0)):
            Path("mock").write_text("#!/bin/sh\necho '" + banner + "' >&2\n")
            Path("mock").chmod(0o700)
            outputs = []
            for binary in (debug, release):
                Path("runtime").write_text("old")
                out = run(binary, "core-config-prepare", "./mock", "source", "runtime", code=code)
                outputs.append((out, yaml.safe_load(Path("runtime").read_bytes())))
            assert outputs[0] == outputs[1], outputs


def assets():
    for variant, binary in (("debug", debug), ("rust", release)):
        root = Path("root-" + variant)
        root.mkdir(mode=0o700)
        stage = root / ".core-apply.test"
        stage.mkdir(mode=0o700)
        compare("core-assets", "handoff-id", root, stage, debug)
        config = root / "config.yaml"
        original = b"rules:\n  - GEOSITE,local,DIRECT\n  - MATCH,DIRECT\n"
        config.write_bytes(original)
        (root / "GeoSite.dat").write_bytes(b"preseeded")
        settings = root / "settings"
        settings.write_text("PROXY_MODE=tproxy\n")
        def call(op, *args, code=0):
            return run(binary, "core-assets", op, *args, code=code)
        call("prepare-check", root, config, settings, stage)
        assert not (root / ".asclash-preload").exists()
        assert call("validation-memory", stage) == b"geo\n"
        call("cache-validated", root, stage)
        config.write_bytes(b"other: value\n")
        call("activate", root, stage, code=1)
        assert config.read_bytes() == b"other: value\n"
        config.write_bytes(original)
        call("activate", root, stage)
        assert config.read_bytes() == original
        call("rollback", root, stage)
        assert config.read_bytes() == original
        second = root / ".core-apply.next"
        second.mkdir(mode=0o700)
        call("prepare", root, config, settings, second)
        call("activate", root, second)
        call("commit", root, second)
        call("check-live", root)
        assert (root / "GeoSite.dat").read_bytes() == b"preseeded"


def separate_runtime():
    lib = Path(__file__).resolve().parents[2] / "luci-app-asclash/rootfs/opt/clash/lib/asclash-core-assets.sh"
    base = Path("separate").resolve()
    base.mkdir(mode=0o700)
    source = base / "config.yaml"
    settings = base / "settings"
    active = base / "runtime.yaml"
    raw = b"""# retained editor comment
defaults: &defaults {udp: true}
listeners:
  - {name: asclash-redir, type: redir, port: 123, custom: keep}
  - {name: Local-Games, type: mixed, port: 7777, <<: *defaults}
tun: {mtu: 1420, enable: false}
dns: {enable: true, listen: '127.0.0.1:7874', nameserver: ['udp://127.0.0.1:1053']}
x-fork: [a, b]
rules: ['MATCH,DIRECT']""".replace(b"\n", b"\r\n")
    source.write_bytes(raw)
    def shell(stage, op):
        subprocess.run(["sh", "-ec", '. "$1"; native_runtime="$2"; "$3" "$4"',
                        "sh", lib, active, "native_runtime_" + op, stage], check=True)
    for mode in ("tproxy", "tun", "mixed", "redirect_tproxy", "redirect_tun"):
        settings.write_text(f"PROXY_MODE={mode}\nTUN_STACK=gvisor\n")
        previous = active.read_bytes() if active.exists() else None
        for attempt in ("rollback", "commit"):
            stage = base / (mode + attempt)
            stage.mkdir(mode=0o700)
            run(release, "core-assets", "prepare-check", base, source, settings, stage)
            assert (stage / "original.yaml").read_bytes() == raw
            run(release, "core-assets", "activate", base, stage)
            shell(stage, "publish")
            doc = yaml.safe_load(active.read_bytes())
            assert active.stat().st_mode & 0o077 == 0
            assert doc["routing-mark"] == 2 and doc["rules"] == ["MATCH,DIRECT"]
            assert doc["x-fork"] == ["a", "b"]
            assert doc.get("tproxy-port") == (7894 if mode.endswith("tproxy") or mode == "mixed" else None)
            if mode.endswith("tun") or mode == "mixed":
                assert doc["tun"] == {"enable": True, "device": "clash-tun", "stack": "gvisor",
                                      "mtu": 1420, "auto-route": False, "auto-redirect": False,
                                      "auto-detect-interface": False}
            else:
                assert "tun" not in doc
            listeners = {x["name"]: x for x in doc["listeners"]}
            assert listeners["Local-Games"]["udp"] and listeners["Local-Games"]["port"] == 7777
            assert ("asclash-redir" in listeners) == mode.startswith("redirect")
            if mode.startswith("redirect"):
                assert listeners["asclash-redir"]["port"] == 17893
                assert listeners["asclash-redir"]["custom"] == "keep"
            if attempt == "rollback":
                shell(stage, "rollback")
                assert (active.read_bytes() if active.exists() else None) == previous
            run(release, "core-assets", attempt, base, stage)
            assert source.read_bytes() == raw
        live = base / "reload.yaml"
        run(release, "core-assets", "prepare-live", base, active, live)
        assert active.read_bytes() == live.read_bytes()
        settings.write_text("PROXY_MODE=" + ("tun" if mode == "tproxy" else "tproxy"))
        run(release, "core-assets", "prepare-live", base, active, live, code=1)
        assert source.read_bytes() == raw and active.read_bytes() == live.read_bytes()
    bad = base / "bad"
    bad.mkdir()
    source.write_bytes(raw.replace(b":7874", b":1053"))
    run(release, "core-assets", "prepare-check", base, source, settings, bad, code=1)
    assert active.read_bytes() == live.read_bytes() and not (bad / "config.yaml").exists()
    print("Five runtime modes, source bytes, rollback, live reload and DNS rejection passed")


def rebuild():
    decl = b"add set inet clash direct_subnets { type ipv4_addr; flags interval; auto-merge; }\n"
    add = b"add element inet clash direct_subnets { 192.0.2.1 }\n"
    commands = decl + add + add + b"add chain inet clash other\n" + add
    compare("compact-nft-rebuild", data=commands)
    compare("nft-rebuild-shape", data=commands)
    compare("nft-rebuild-shape", data=decl * 2, code=6)
    compare("nft-rebuild-shape", data=add, code=6)
    Path("mem").write_text("MemAvailable: 19000 kB\n")
    compare("stage-nft-rebuild", "mem", data=commands, code=75)
    compare("stage-nft-rebuild", "mem", "classify", data=commands)
    Path("mem").write_text("MemAvailable: 22000 kB\n")
    large = b"add element inet clash direct_subnets { " + b"192.0.2.1, " * 11000 + b"192.0.2.2 }\n"
    for binary in (debug, release):
        run(binary, "stage-nft-rebuild", "mem", data=large, code=75)
    compare("stage-nft-rebuild", "mem", "classify", data=large)
    compare("verify-empty-grouped-policy", data=b'{"nftables":[]}', code=5)
    # Invalid inputs always fail before invoking the kernel.
    compare("apply-nft-set-update", "0", data=b"set direct_subnets\n", code=1)
    compare("apply-nft-wan-exclusions", "0", data=b"wan0\n", code=1)


def downloads():
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from threading import Thread

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            self.send_response(200 if self.headers.get("X-Test") == "fixture" else 403)
            self.send_header("Content-Type", "text/html" if self.path == "/html" else "text/plain")
            self.end_headers()
            if self.path != "/empty":
                self.wfile.write(b"192.0.2.0/24\n")

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            for route in ("list", "html", "empty"):
                output = []
                for variant, helper in (("debug", debug), ("rust", release)):
                    base = Path(route + variant)
                    stage = base / "stage"
                    stage.mkdir(parents=True)
                    source = base / "config.yaml"
                    source.write_text("rule-providers:\n  sample:\n    type: http\n"
                                      "    format: text\n    behavior: ipcidr\n"
                                      "    header: {X-Test: [fixture]}\n"
                                      f"    url: http://127.0.0.1:{server.server_port}/{route}\n")
                    run(helper, "core-assets", "prepare-check", base, source, base / "settings", stage)
                    manifest = json.loads((stage / "assets.json").read_text())
                    output.append(manifest)
                    item = stage / manifest["rules"][0]
                    if route == "list":
                        assert item.read_bytes() == b"192.0.2.0/24\n"
                    else:
                        assert not item.exists() and manifest["pendingRules"][manifest["rules"][0]]
                    assert not (base / ".asclash-preload").exists()
                assert output[0] == output[1]
        finally:
            server.shutdown()
            thread.join()


with TemporaryDirectory(dir="/tmp") as tmp:
    dispatch()
    os.chdir(tmp)
    direct()
    previews()
    assets()
    separate_runtime()
    rebuild()
    downloads()
    print("DIRECT, preview, asset and rebuild checks passed")
