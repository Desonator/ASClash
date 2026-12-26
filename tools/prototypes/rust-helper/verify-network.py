"""Local differential fixtures. No router, external DNS or live profile required."""
import base64
import gzip
import hashlib
import http.server
import json
import os
from pathlib import Path
import socket
import socketserver
import ssl
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time

import yaml

GO, RS = map(os.path.abspath, sys.argv[1:])
runner = [os.environ["RUNNER"]] if os.environ.get("RUNNER") else []


def run(helper, *args, data=b"", code=0):
    result = subprocess.run([*runner, helper, *args], input=data, capture_output=True, timeout=15)
    if result.returncode != code:
        raise AssertionError((args, result.returncode, result.stderr[:200]))
    return result.stdout, result.stderr


def compare(*args, **kw):
    ref = run(GO, *args, **kw)
    got = run(RS, *args, **kw)
    assert ref == got, (args, ref, got)
    return ref[0]


def subscriptions():
    compare("http-provider-paths", data=json.dumps({"providers": {
        name: {"vehicleType": "http"} for name in ("A B", "..", "abc/123", "✓", "A&B", "A+B")
    }}).encode())
    compare("http-provider-paths", data=b'{}', code=1)
    vmess = base64.b64encode(b'{"add":"vmess.example","port":"443"}')
    ss = base64.urlsafe_b64encode(b"aes:password@ss.example:8888").rstrip(b"=")
    urls = (b"trojan://dummy@test.example:444#test\nvless://dummy@[::ffff:192.0.2.1]:443\n"
            b"vless://dummy@[2001:db8::1]:443\nvmess://" + vmess + b"\nss://" + ss + b"\n")
    expected = b"test.example\n192.0.2.1\nvmess.example\nss.example\n"
    for data in [urls, base64.encodebytes(urls), base64.urlsafe_b64encode(urls).rstrip(b"=")]:
        assert compare("read-proxy-subscription-servers", "sha256sum",
                       hashlib.sha256(data).hexdigest(), data=data) == expected
    compare("read-proxy-subscription-servers", data=b"proxies: [{server: proxy.example}]\n")
    compare("read-proxy-subscription-servers", data=b"ss://invalid!\n", code=1)
    compare("read-proxy-subscription-servers", data=b"\n# empty\n", code=1)
    compare("read-proxy-subscription-servers", "sha256sum", "invalid", data=urls, code=1)


def native():
    config = Path("source.yaml")
    profile = Path("settings")
    body = b"""# input is private
x-fork: {custom: [one, two]}
tun: {mtu: 1400, auto-route: true}
listeners: [{name: other, port: 8000}, {name: asclash-redir, extra: true}]
rule-providers:
  alpha:
    type: http
    format: mrs
    behavior: ipcidr
    url: https://example.invalid/list
    header: {User-Agent: [test]}
rules:
  - MATCH,DIRECT
"""
    config.write_bytes(body)
    compare("config-memory-check", config)
    with open("oversized", "wb") as f:
        f.truncate((16 << 20) + 1)
    compare("config-memory-check", "oversized", code=1)
    for mode in ["tun", "mixed", "tproxy", "redirect_tun", "redirect_tproxy"]:
        profile.write_text("PROXY_MODE=" + mode + "\nTUN_STACK=gvisor\n")
        for helper, path in [(GO, "go.yml"), (RS, "rs.yml")]:
            run(helper, "prepare-native-config", config, profile, path)
        assert yaml.safe_load(Path("go.yml").read_bytes()) == yaml.safe_load(Path("rs.yml").read_bytes()), mode
        result = Path("rs.yml").read_bytes()
        for marker in [b"TCP-REDIRECT-BEGIN", b"TCP-REDIRECT-END"]:
            assert result.count(marker) == int(mode.startswith("redirect"))
        run(RS, "prepare-native-config", "rs.yml", profile, "second.yml")
        assert Path("second.yml").read_bytes() == result
        Path("staged.yml").write_bytes(body)
        run(RS, "prepare-native-config", "staged.yml", profile, "staged.yml")
        assert Path("staged.yml").read_bytes() == result
        assert config.read_bytes() == body
    profile.write_text("PROXY_MODE=invalid\n")
    compare("prepare-native-config", config, profile, "rs.yml", code=1)
    assert Path("rs.yml").read_bytes() == result


def large_rules():
    rules = b"rules:\n" + b"  - IP-CIDR,192.0.2.0/24,PROXY\n" * 10000
    source = Path("large.yml")
    source.write_bytes(rules + b"dns: {enable: true, listen: '127.0.0.1:1053'}\n")
    compare("dns-listener", "config", source)
    Path("settings").write_text("PROXY_MODE=redirect_tun\n")
    for helper in (GO, RS):
        run(helper, "prepare-native-config", source, "settings", "large.out")
        assert rules in Path("large.out").read_bytes()
    # A mapping in the sequence cannot use the plain-scalar optimization.
    source.write_bytes(rules + b"  - {broken\n")
    run(RS, "prepare-native-config", source, "settings", "large.out", code=1)
    assert rules in Path("large.out").read_bytes()


def response(q):
    # Go's resolver can append an EDNS OPT record after the question.
    end = q.index(b"\0", 12) + 5
    ans = bytearray(q[:end])
    ans[10:12] = b"\0\0"
    ans[2] = 0x81
    if DNS.mode == "fail":
        ans[3] = 2
        return bytes(ans)
    if DNS.mode == "negative":
        ans[3] = 3
        return bytes(ans)
    kind = int.from_bytes(ans[-4:-2], "big")
    if DNS.mode == "fake":
        kind = 1
    data = {1: bytes([198, 18, 0, 1]), 16: b"\x02ok", 6: bytes(22)}[kind]
    ans[7] = 1
    return bytes(ans) + struct.pack("!HHHIH", 0xc00c, kind, 1, 60, len(data)) + data


class DNS(socketserver.BaseRequestHandler):
    mode = "normal"

    def handle(self):
        if isinstance(self.request, tuple):
            q, sock = self.request
            sock.sendto(response(q), self.client_address)
        else:
            size = int.from_bytes(self.request.recv(2, socket.MSG_WAITALL), "big")
            reply = response(self.request.recv(size, socket.MSG_WAITALL))
            self.request.sendall(len(reply).to_bytes(2, "big") + reply)


def serve(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()


def dns():
    for extra, expected in [
        ("", b"loop|0.0.0.0|127.0.0.1|1053\n"),
        (", fallback: [1.1.1.1]", b"0.0.0.0|127.0.0.1|1053\n")
    ]:
        Path("dns.yml").write_text("base: &d {enable: true, listen: ':1053', nameserver: ['tcp://127.0.0.1:53']"
                                   + extra + "}\ndns: *d\n")
        assert compare("dns-listener", "config", "dns.yml", "53") == expected
    for value in ["'[::1]:1053'", "'127.0.0.1:65536'", "bad"]:
        Path("dns.yml").write_text("dns: {enable: true, listen: " + value + "}\n")
        compare("dns-listener", "config", "dns.yml", code=1)
    host = "127.0.0.1"
    compare("proxy-dns-ipv4", host, "198.18.0.0/15")
    compare("proxy-dns-ipv4", "198.18.0.1", "198.18.0.0/15", code=1)
    with socketserver.TCPServer((host, 0), DNS) as tcp, socketserver.UDPServer(tcp.server_address, DNS) as udp:
        serve(udp)
        serve(tcp)
        port = str(tcp.server_address[1])
        compare("dns-listener", "ready", port, host)
        compare("dns-listener", "local-zone", host, port, "lan")
        compare("wan-dns-probe", port)
        for helper in (GO, RS):
            lines = run(helper, "dns-listener", "diagnostics", host + ":" + port,
                        "disabled", "192.0.2.1:53")[0].decode().splitlines()
            assert lines[1].startswith("probe|main|udp|answer|")
            assert lines[2].startswith("probe|main|tcp|answer|")
            assert lines[3:] == ["target|core|disabled", "target|wan|unavailable"]
        compare("dns-listener", "upstream", host, port)
        for state, expected in [("normal", b"healthy\n"), ("fail", b"failed\n"),
                                ("negative", b"inconclusive\n"), ("fake", b"inconclusive\n")]:
            DNS.mode = state
            assert compare("dns-listener", "upstream-health", host, port) == expected
            compare("dns-listener", "upstream-fresh", host, port, code=int(state != "normal"))
        udp.shutdown()
        tcp.shutdown()


class Handler(http.server.BaseHTTPRequestHandler):
    def handle(self):
        try:
            super().handle()
        except ConnectionResetError:
            # Expected when the client rejects the temporary CA or response.
            pass

    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.headers.get("x-hwid") != "demo-id-12345" or self.headers.get("User-Agent") != "clash.meta/v1":
            self.send_error(400)
            return
        body = b"rules: []\n"
        self.send_response(302 if self.path == "/redirect" else 200)
        if self.path == "/redirect":
            self.send_header("Location", "/ok")
        if self.path == "/refused":
            self.send_header("x-hwid-limit", "true")
        if self.path == "/large":
            body = b"x" * ((2 << 20) + 1)
        if self.path == "/empty":
            body = b""
        body = gzip.compress(body)
        self.send_header("Content-Encoding", "gzip")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def https():
    def openssl(*args):
        subprocess.run(["openssl", *args], check=True, capture_output=True)
    openssl("req", "-new", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1",
            "-subj", "/CN=test-root", "-keyout", "ca.key", "-out", "ca.pem")
    openssl("req", "-new", "-nodes", "-newkey", "rsa:2048", "-subj", "/CN=localhost",
            "-keyout", "local.key", "-out", "local.csr")
    Path("ext").write_text("subjectAltName=IP:127.0.0.1\nbasicConstraints=CA:FALSE\n")
    openssl("x509", "-req", "-in", "local.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
            "-days", "1", "-extfile", "ext", "-out", "local.pem")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain("local.pem", "local.key")
    with http.server.HTTPServer(("127.0.0.1", 0), Handler) as server:
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        serve(server)
        for route in ("ok", "refused", "large", "empty", "redirect"):
            data = json.dumps(dict(url=f"https://127.0.0.1:{server.server_port}/{route}",
                                   core="mihomo", version="v1", sendHWID=True, hwid="demo-id-12345")).encode()
            if route == "ok":
                run(RS, "fetch-source-yaml", "candidate", data=data, code=1)
                if not runner:
                    elapsed = []
                    for _ in range(11):
                        start = time.monotonic_ns()
                        run(RS, "fetch-source-yaml", "candidate", "ca.pem", data=data)
                        elapsed.append((time.monotonic_ns() - start) / 1e6)
                    print("Loopback HTTPS median ms", statistics.median(elapsed), flush=True)
            run(RS, "fetch-source-yaml", "candidate", "ca.pem", data=data, code=int(route != "ok"))
            assert Path("candidate").read_bytes() == b"rules: []\n"
        for url in ("http://127.0.0.1/", "https://user:password@example.invalid/", "https://host/#fragment"):
            run(RS, "fetch-source-yaml", "candidate", data=json.dumps({"url": url}).encode(), code=1)
            assert Path("candidate").read_bytes() == b"rules: []\n"
        server.shutdown()


with tempfile.TemporaryDirectory(dir="/tmp") as work:
    os.chdir(work)
    subscriptions()
    native()
    large_rules()
    dns()
    https()
    print("Network fixtures passed")
