# ASClash helper

The OpenWrt package builds one short-lived Rust CLI. The binary is installed at
`/opt/clash/lib/asclash-helper`. The old path
`/opt/clash/lib/grouped-go/cidr-intersect` is a relative symlink for scripts
from earlier packages. The package needs curl for HTTPS and includes no second
HTTP client. Rust, Cargo and a separate zstd library are unnecessary on the router.

## Build

Use Rust 1.93.1 on Linux and install the matching standard library with
`rustup target add TARGET`. Run the usual SDK package build. Cargo needs
access to the crates pinned in Cargo.lock or a populated offline cache.
The SDK provides the target C compiler and archiver for bundled zstd.
The Makefile rejects unknown package architectures and dynamic binaries.

| OpenWrt package architecture | Rust target |
| --- | --- |
| aarch64_cortex-a53 | aarch64-unknown-linux-musl |
| arm_cortex-a7_neon-vfpv4 | armv7-unknown-linux-musleabihf |
| x86_64 | x86_64-unknown-linux-musl |

## Pipeline

The editor keeps the source YAML. The helper prepares a separate runtime
configuration for tproxy, tun, mixed, redirect_tproxy or redirect_tun.
The shell validates it with the installed core, then publishes or rolls it
back. Port 1053 is reserved for the WAN resolver.
Provider parsing, grouped CIDRs and DIRECT sets are prepared before submission.
The helper checks the nftables generation during netlink updates. Shell owns
service coordination, locking and recovery.

## Regression tests

From this directory run `cargo test --locked`. The validation job also
builds debug and release executables. It checks the CLI inventory in
`tests/rust/commands.txt`, exercises both builds on local fixtures, and runs
the shell suite against the release binary via ASCLASH_TEST_HELPER.
Network and nftables tests need Linux user and network namespaces.
The live MRS comparison requires a matching external core, source and cache.
