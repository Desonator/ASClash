#!/usr/bin/env bash
# Run only on native Linux, optionally under taskset. Compare stdout first.
set -euo pipefail
go_helper=$(realpath -e "$1")
rust_helper=$(realpath -e "$2")
[[ $(stat -f -c %T /tmp) == tmpfs ]]
work=$(mktemp -d /tmp/asclash-bench.XXXXXXXX)
trap 'rm -rf "$work"' EXIT
cd "$work"
export TMPDIR=$work GOMAXPROCS=1
# Fork from a small executable to avoid including the Python parent's RSS.
cc -O2 -x c -o measure - <<'C'
#include <stdio.h>
#include <sys/wait.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>
static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000.0 + t.tv_nsec * 1e-6;
}
int main(int argc, char **argv) {
    struct rusage usage;
    int status;
    double start = now();
    pid_t pid = fork();
    if (pid < 0) return 2;
    if (!pid) {
        execv(argv[1], argv + 1);
        _exit(127);
    }
    if (wait4(pid, &status, 0, &usage) < 0 || status) return 1;
    fprintf(stderr, "%.4f %ld\n", now() - start, usage.ru_maxrss);
}
C
python3 - "$go_helper" "$rust_helper" <<'PY'
import ctypes as ct
import random
import statistics
import struct
import subprocess
import sys
from pathlib import Path

programs = dict(zip(("go", "rust"), sys.argv[1:]))
rng = random.Random(101)
n = 100000
groups = Path("groups")
groups.mkdir()
(groups / "fakeip_port_groups").write_text("set_123456789abc|tcp|443|mark\n")
rows = groups / "fakeip_port_group_set_123456789abc.cidr"
raw = bytearray(struct.pack(">4sBQQBQ", b"MRS\x01", 1, n, 0, 1, n))
with rows.open("w") as f, open("input", "w") as a:
    for i in range(n):
        ip = 0x0a000000 + 4*i
        addr = ".".join(map(str, ip.to_bytes(4, "big")))
        f.write(f"{addr}/31\n")
        a.write(f"AND,((IP-CIDR,{addr}/31),(NETWORK,tcp),(DST-PORT,443))\n")
        for j in (ip, ip+1):
            raw.extend(struct.pack(">10xHI", 65535, j))
zstd = ct.CDLL("libzstd.so.1")
buf = ct.create_string_buffer(2 * len(raw))
size = zstd.ZSTD_compress(buf, len(buf), bytes(raw), len(raw), 3)
if not 0 < size <= len(buf):
    raise RuntimeError("zstd compression failed")
Path("input.mrs").write_bytes(buf.raw[:size])

def measure(label, *args):
    commands = {k: [p, *args] for k, p in programs.items()}
    if label.startswith("snapshot"):
        for k, cmd in commands.items():
            folder = Path(label + "-" + k)
            folder.mkdir()
            cmd.append(folder)
    if label == "mrs":
        for k, cmd in commands.items():
            cmd.append("cache-" + k)
    outputs = []
    for cmd in commands.values():
        with open("input", "rb") as src:
            outputs.append(subprocess.check_output(cmd, stdin=src))
    if outputs[0] != outputs[1]:
        raise RuntimeError(label + " stdout mismatch")
    if label.startswith("snapshot"):
        def files(k):
            return {p.name: p.read_bytes() for p in commands[k][-1].iterdir()}
        if files("go") != files("rust"):
            raise RuntimeError(label + " snapshot mismatch")
    observations = {k: [] for k in commands}
    for _ in range(11):
        order = list(commands)
        rng.shuffle(order)
        for k in order:
            with open("input", "rb") as src:
                res = subprocess.run(["./measure", *commands[k]], stdin=src,
                    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, check=True)
            observations[k].append(tuple(map(float, res.stderr.split())))
    for k, points in observations.items():
        ms, rss = zip(*points)
        print(label, k, "median ms", statistics.median(ms), "median peak KiB",
              statistics.median(rss), "max KiB", max(rss), flush=True)

measure("intersect", "intersect-cidr", rows, rows)
measure("and", "prepare-classical-and")
measure("render", "render-grouped", groups, "0x1", "0x3")
measure("mrs", "prepare-grouped-mrs", "input.mrs")
if Path("cache-go").read_bytes() != Path("cache-rust").read_bytes():
    raise RuntimeError("MRS cache mismatch")
with open("input", "w") as a:
    for i in range(n):
        port = "80,443" if i % 100 == 0 else "443"
        a.write(f"AND,((IP-CIDR,10.0.0.0/8),(NETWORK,tcp),(DST-PORT,{port}))\n")
measure("mixed", "prepare-classical-and")
for count in (100, 10000):
    with open("input", "w") as f:
        f.write("dns:\n  enable: true\n  enhanced-mode: fake-ip\n  fake-ip-filter-mode: rule\nrules:\n")
        for i in range(count):
            addr = f"10.{i // 256}.{i % 256}.0/24"
            if i % 4 == 0:
                f.write(f"  - AND,((IP-CIDR,{addr}),(NETWORK,udp),(DST-PORT,53)),VPN\n")
            else:
                f.write(f"  - IP-CIDR,{addr},VPN\n")
    measure("snapshot-" + str(count), "read-firewall-config")
Path("config.yml").write_text("dns: {enable: true, listen: '0.0.0.0:1053'}\n" + "rules:\n" + Path("input").read_text().split("rules:\n", 1)[1])
Path("settings").write_text("PROXY_MODE=redirect_tun\nTUN_STACK=system\n")
measure("dns-10000", "dns-listener", "config", "config.yml")
measure("native-10000", "prepare-native-config", "config.yml", "settings", "candidate")
with open("input", "w") as f:
    for i in range(10000):
        f.write(f"vless://test@server{i}.example:443#local\n")
measure("subscriptions-10000", "read-proxy-subscription-servers")
with open("input", "w") as f:
    f.write("create table inet clash\n")
    f.write("add set inet clash fakeip_whitelist { type ipv4_addr; flags interval; auto-merge; }\n")
    for i in range(10000):
        f.write(f"add element inet clash fakeip_whitelist {{ 10.{i // 256}.{i % 256}.0/24 }}\n")
measure("shape-10000", "nft-rebuild-shape")
measure("compact-10000", "compact-nft-rebuild")
Path("memory").write_text("MemAvailable: 131072 kB\n")
measure("stage-10000", "stage-nft-rebuild", "memory")
PY
