# ASClash — Advanced Simple Clash

**ASClash** is a LuCI application for OpenWrt that manages Mihomo and routes IPv4 traffic through TPROXY and/or TUN. It is a fork of [SSClash by ZeroChaos](https://github.com/zerolabnet/SSClash).

**Language:** [Русский — primary README](README.md) · English.

> ASClash uses Mihomo to process connections. The application creates firewall and policy-routing rules; the final action for traffic that reaches the core is controlled by your Mihomo configuration and rule order.

## What ASClash adds to the fork

ASClash retains the original LuCI project's core capabilities—kernel installation and updates, interface selection, TPROXY/TUN, configuration editing, local rule sets, logs and Mihomo dashboard access—and adds tools focused on rule parsing and diagnostics.

The comparison below is with the LuCI application in the [SSClash repository](https://github.com/zerolabnet/SSClash), not its separate Go edition.

| Area | ASClash additions |
| --- | --- |
| Diagnostics | A separate page checks service and core state, local Mihomo API availability, and consistency between the configured network mode and nftables, `ip rule`, routes and the TUN interface. Checks are read-only. |
| Rule-list status | Shows the latest list-generation cycle, states and counters for plain IP-CIDR and grouped AND lists, parser/provider issues, and whether the previous list was retained while provider files were unavailable. Historical log messages remain separately expandable. |
| Fake-IP IP-CIDR | Builds an IPv4 list from referenced rule providers and supported inline rules. LuCI shows per-provider counts and an FAQ; manual entries outside the generated block are preserved. |
| Forced DNS | Redirects client IPv4 TCP/UDP requests to router port 53 and reports active rules and conntrack-flow counters in Diagnostics. It follows interface-processing scope and exempts DIRECT sources. |
| Grouped AND rules | Supported `AND` rules are translated into IPv4 nftables sets and compact protocol/port rules. Matching sources/sets can be reused while TCP/UDP and port conditions stay separate. |
| Per-device DIRECT | Selecting a permanent IPv4 DHCP reservation bypasses Mihomo and uses a separate DNS listener. |
| Smart groups | An optional Status-page widget displays servers and weights for `type: smart` groups when the selected core exposes the required API. |
| Kernel source | The installer offers official Mihomo or Prizrak-Core. The selection is saved in settings; router architecture is detected automatically. |
| Project updates | The Status tab can check for and install the latest ASClash package without showing release notes. This action does not update the Mihomo core. |
| Service operation | Status notifications report service restarts and rule-list generation/application; the configuration page includes service controls and a dashboard link. |

See [Traffic processing and IP-CIDR lists](#traffic-processing-and-ip-cidr-lists) for behavior and limitations.

## Requirements and compatibility

Packages are built for **OpenWrt 24.10 (.ipk, opkg)** and **25.12 (.apk, apk)**. ASClash requires firewall4/nftables and handles IPv4 traffic. Match the package architecture to `DISTRIB_ARCH` in `/etc/openwrt_release`.

| OpenWrt package architecture | Typical router platform | Mihomo core |
| --- | --- | --- |
| `aarch64_cortex-a53` | MediaTek MT7622, including Redmi AX6S | `arm64` |
| `arm_cortex-a7_neon-vfpv4` | Qualcomm IPQ40xx | `armv7` |
| `mipsel_24kc` | MediaTek MT7621 | `mipsle-softfloat` |
| `x86_64` | x86-64 wired routers | `amd64-v1` or `amd64-compatible` |

Every package includes the statically linked Go helper `cidr-intersect`. It reads firewall settings from the configuration, processes CIDRs and providers, and generates grouped sets and nftables batches. Shell handles service lifecycle, firewall application and rollback, and YAML forms the Go parser cannot read. A Go compiler is unnecessary on the router.

## Installation

### Automatic installation

The installer detects the architecture and package format, then offers official Mihomo or Prizrak-Core. It checks for an exact package in the latest ASClash release and verifies that the selected core runs before updating the package. Dependencies are installed through the OpenWrt package manager. Rerunning the installer offers the saved core source as the default.

```sh
wget -O /tmp/install-asclash.sh https://raw.githubusercontent.com/Desonator/ASClash/main/install-asclash.sh
ash /tmp/install-asclash.sh
```

Without a terminal, set `ASCLASH_KERNEL_SOURCE=official` or `ASCLASH_KERNEL_SOURCE=prizrak` if no source has been saved. The variable also overrides a saved choice. Core availability depends on the builds published by the selected repository.

### Manual installation

1. Download the package with the correct format and architecture suffix from [ASClash Releases](https://github.com/Desonator/ASClash/releases) and copy it to `/tmp`.
2. Refresh the package index and install the file. The examples below use ARM64. Replace the filename with the one you downloaded.

```sh
# OpenWrt 24.10
opkg update
opkg install /tmp/luci-app-asclash_4.8.6.1-r1_aarch64_cortex-a53.ipk

# OpenWrt 25.12
apk update
apk add --allow-untrusted /tmp/luci-app-asclash-4.8.6.1-r1_aarch64_cortex-a53.apk
```

The package manager installs dependencies from the firmware feeds: `luci-base`, `coreutils-base64`, `firewall4`, `kmod-nft-tproxy`, `kmod-tun`, and `curl`. Install the Mihomo core separately through LuCI. Before the first start, review `/opt/clash/config.yaml`, then enable and start the service in LuCI.

The LuCI updater checks the latest stable release for an exact match to the OpenWrt package format and architecture. If that asset is missing, the install button stays hidden. Legacy `all` packages and APK files without an architecture suffix are skipped when updating the current package with its Go component.

## Configuration

Open ASClash in LuCI under **Services → ASClash**.

### Traffic settings

The **interface processing mode** selects which traffic is sent to the core:

- **Exclude:** process all interfaces except those explicitly excluded. Automatic WAN detection can add the WAN interface to the exclusions.
- **Explicit:** process only selected interfaces. Use it when you need precise control over traffic sources.

Available network modes:

- **TPROXY** — transparently intercept TCP and UDP.
- **TUN** — route traffic through the `clash-tun` interface.
- **MIXED** — TCP uses TPROXY; UDP uses TUN.
- **REDIRECT (TCP) + TUN (UDP)** — TCP is redirected to the `asclash-redir` listener; UDP is routed through `clash-tun`.
- **REDIRECT (TCP) + TPROXY (UDP)** — TCP is redirected to the `asclash-redir` listener; UDP uses `tproxy-port`.

Selecting REDIRECT in LuCI adds the `asclash-redir` listener on TCP port `17893`. It accepts IPv4 TCP traffic that ASClash redirects from LAN clients and the router itself. Begin and end comments mark the managed REDIR, TPROXY and TUN blocks. Custom listeners and the global `allow-lan` setting are preserved. Restart the service after changing modes to update firewall rules and routes.

For TUN/MIXED, ASClash configures policy routing and watches for `clash-tun`. Core-supported TUN stacks are `system`, `gvisor`, `mixed` and `mips`; availability depends on the core build. ASClash lets you select each of these options.

ASClash's network mode and Mihomo's top-level `mode` are separate settings. In `rule`, Mihomo applies `rules`; `global` uses the selected GLOBAL group; `direct` sends connections directly. For TUN/MIXED, the `tun` section must be enabled (`tun.enable: true`). ASClash owns policy routing, so keep Mihomo's `tun.auto-route: false`, `tun.auto-redirect: false`, `tun.auto-detect-interface: false` and `tun.device: clash-tun` (the ASClash settings generator sets these values). Enabling the core's automatic routes in parallel can change traffic scope and routing paths; the service warns about conflicting values. In TPROXY/MIXED, the firewall uses the config's `tproxy-port`, defaulting to `7894` when omitted.

Additional settings include QUIC blocking (reject UDP/443), forced client DNS redirection (IPv4 TCP/UDP 53), placing rule sets and proxy providers in RAM (`tmpfs`), adding HWID headers to proxy-provider requests (Remnawave compatibility; header values are configurable), and showing Smart-group weights on the Status page.

### Service restart

During a normal restart, ASClash keeps the loaded firewall rules and CIDR sets when the configuration, provider files and live policy match. The check covers all five network modes. In TUN modes, ASClash restores routes once `clash-tun` appears. It performs a full rebuild if the policy changed, the snapshot is unavailable, per-device bypass with separate DNS is configured, or the fast restart fails.

When the DNS listener address is unchanged, `dnsmasq` stays running. Queries forwarded to Mihomo DNS can still pause briefly while the core restarts. A full `stop` restores the original DNS settings. To force a full rebuild for one restart, run:

```sh
ASCLASH_RESTART_REUSE=false /etc/init.d/clash restart
```

### Kernel management

In Settings, choose a release source:

1. official Mihomo;
2. Prizrak-Core;
3. a custom GitHub repository in `owner/repository` format.

ASClash detects the router architecture and offers a compatible Linux binary from the selected release. Downloads are disabled if the architecture is unknown or the binary is missing. The core is installed as `/opt/clash/bin/clash`. Restart the service after replacing it. The configuration validator uses the installed core. Forks may support additional YAML fields.

### Configuration, lists and logs

- **Configuration** — YAML editor with syntax highlighting, service controls and a dashboard link.
- **Status** — service/core state, IP-CIDR lists, grouped AND rules and, when enabled, Smart-group weights.
- **Diagnostics** — read-only summary of the Mihomo API, configured/active network mode, rule-list cycle and parser/provider messages.
- **Local rule sets** — manage user rule files under `/opt/clash/lst`.
- **Log** — service and core messages.

The Diagnostics “Processing performance” section reports the last cycle: configuration parsing, provider scanning/parsing, both IP-CIDR list generation stages, firewall application and cache hits/misses. Times are milliseconds with approximately 10 ms resolution. Nested stages overlap and must not be added together; zero means below clock resolution. These are processing times, not DNS-request or network latency measurements.

Parsed providers are cached in RAM by content, behavior, format and parser version (up to 64 results and 16 MiB). Successful empty results are cached; failed parses are never published. Large intermediate lists are streamed through files in `/tmp`. These optimizations do not change routing order or DIRECT/Fake-IP behavior.

## Traffic processing and IP-CIDR lists

ASClash installs firewall and policy-routing rules for selected interfaces. Reserved/local networks, proxy-server addresses, service ports and already-marked traffic are excluded to reduce routing loops. The firewall decides which connections reach Mihomo; Mihomo's configuration and rule order decide the final route/action for those connections.

### DIRECT for a selected device

Select a device with a permanent IPv4 DHCP reservation in Settings. ASClash stores this selection independently of Mihomo and bypasses interception on the detected LAN. A separate DNS listener handles the selected devices. If that listener is unavailable, regular network policy applies.

Enable **DNS via WAN** to expose the same listener to the core at `127.0.0.1:1053` (or the existing `DEVICE_BYPASS_DNS_PORT`). With no DIRECT devices selected, it only listens on loopback. After saving and restarting ASClash, you can manually add `- udp://127.0.0.1:1053` to the desired resolver list in `config.yaml`. In `nameserver`, the entry is an additional resolver that can respond while other resolvers are healthy. This option does not switch clients away from Mihomo when the core stops.

The listener selects the first valid IPv4 DNS server reported by the `wan` interface. ASClash reads the address again on WAN connection and interface updates. An explicit `DEVICE_BYPASS_DNS_UPSTREAM` applies to both entry points.

### Fake-IP and real IP addresses

The core's `dns.enhanced-mode` values are `fake-ip`, `redir-host` and `normal`. ASClash recognizes all three; Fake-IP routing is not applied in `normal` mode. `fake-ip-filter-mode` supports `blacklist` (the default), `whitelist` and `rule`. In `whitelist`, Mihomo returns Fake-IP only for matching domains; in `rule`, it checks the list from top to bottom and selects `fake-ip` or `real-ip`. Fake-IP traffic is identified by the configured range.

For a domain resolved to a real IP, the firewall cannot infer the original domain from an arbitrary DNS answer. That traffic reaches Mihomo only if it matches an IP-CIDR set or another interception rule; otherwise it may bypass the core. This is particularly important for domain rules that return `real-ip`.

`redir-host` does not use a Fake-IP range. Interception follows the interface mode and firewall policy; domain rules need domain information available to the core, for example through sniffing.

### Forced DNS redirection

The **Force client DNS through the router** option intercepts new IPv4 TCP and UDP requests to port 53 and redirects them to the router's local DNS resolver (dnsmasq, which must listen on the standard port 53). While the ASClash service is running, dnsmasq uses the upstream configured by ASClash for Mihomo. This also catches requests sent to manually configured resolvers such as `8.8.8.8:53`.

When Mihomo DNS is enabled, ASClash points dnsmasq to `dns.listen` from the config and disables the dnsmasq cache (`cachesize=0`) to avoid maintaining a second DNS cache alongside Mihomo's. With `dns.enable: false`, ASClash leaves dnsmasq upstream settings unchanged.

Load depends on query rate, active clients, caching and upstream configuration. Redirection adds a firewall check for new DNS flows; it is not a separate continuous poll. To estimate overhead on a particular router, compare CPU and free memory during normal use and typical network activity. A universal cost figure without measurements on the device would be misleading.

The redirect follows interface scope: **Explicit** applies only to selected interfaces; **Exclude** applies to all interfaces except excluded ones. WAN ingress, router-originated DNS and the `clash-tun` interface are not redirected. Selected devices in bypass mode use the separate DNS listener.

New port-53 requests are redirected before ordinary firewall redirect rules; already-established conntrack DNAT flows keep their prior destination until the state expires. The option is active only while ASClash is running and **does not block DoT/DoH**. DoT uses a separate port; DoH resembles HTTPS and requires a separate policy. Diagnostics shows active nftables rules and conntrack-flow counters, not a count of every DNS query. If dnsmasq is configured to listen on a non-standard DNS port, ASClash does not apply forced DNS rather than redirecting clients to an unbound port.

> External DNS, browser DoH/DoT and device-specific DNS clients can bypass router DNS settings. Receiving a real IP does not guarantee that Mihomo can apply a domain rule to the connection.

### Plain IP-CIDR list

For `whitelist` and `rule`, ASClash can mark IPv4 traffic to addresses in `/opt/clash/lst/fakeip-whitelist-ipcidr.txt`, allowing known real-IP destinations to reach the core.

The generator extracts suitable `IP-CIDR` entries from referenced rule providers, `RULE-SET` references in `dns.fake-ip-filter`, and supported inline rules. Entries with terminal actions `DIRECT`, `REJECT`, `REJECT-DROP` and `PASS` are excluded from the proxy list. Generated content is bounded by `AUTO-BEGIN` and `AUTO-END`; manual lines outside that block are preserved. To manage the file manually, set in `/opt/clash/settings`:

```sh
AUTO_FAKEIP_WHITELIST="false"
```

LuCI shows total and per-provider counts. Addresses across different providers are intentionally not fully deduplicated, avoiding expensive whole-list optimization on the router.

### Grouped AND IP-CIDR rules (nftables)

The parser supports a subset of `AND` rules containing an IPv4 `IP-CIDR` or `RULE-SET` source, one `NETWORK` condition (`tcp` or `udp`), and `DST-PORT` values/ranges. For example:

```yaml
- AND,((RULE-SET,cloudflare-ip),(NETWORK,udp),(DST-PORT,19200-19500,50000-50100)),Discord
- AND,((RULE-SET,cloudflare-ip),(NETWORK,tcp),(DST-PORT,80,443,2050-2100,8080-8880)),IP-CIDR subnets
- AND,((IP-CIDR,186.157.42.56/32),(NETWORK,tcp),(DST-PORT,80,443)),IP-CIDR subnets
```

Matching CIDR sources are placed in nftables sets and matching traffic is marked for Mihomo. The final action remains a Mihomo rule. ASClash skips source address and port conditions, nested logic, and other AND conditions it cannot preserve in full. Rules ending in `DIRECT`, `REJECT`, `REJECT-DROP` or `PASS` are excluded from grouped sets. Multiple CIDR operands in one AND rule are intersected.

When the same `RULE-SET` appears with different TCP/UDP or port conditions, the CIDR source can be reused while each set of conditions remains separate. Global deduplication of every address across different providers is not performed. Grouped rules apply to eligible forwarded client traffic, not traffic generated by the router itself.

Generation is enabled by default and has group/CIDR limits; exceeding a limit fails generation instead of applying an oversized set. Add this setting to `/opt/clash/settings` and restart the service to generate the batch without applying it:

```sh
GROUPED_FAKEIP_PORT_RULES_DRY_RUN="true"
```

Check the generated file's syntax with:

```sh
nft -c -f /tmp/clash/fakeip_port_groups.nft
```

Supported rules and skip reasons are shown on the Status and Diagnostics pages.

ASClash can update the sets in one nftables transaction when the active policy and routes match the recorded state. A policy change triggers a full rebuild. If a provider is unavailable, ASClash keeps the previous complete set.

### Limitations and safe configuration

- IPv4 only; IPv6 firewall and routing rules are not generated.
- Per-device bypass applies on the detected LAN.
- Automatic fail-open routing when all servers in a Smart group fail is not implemented.
- The AND parser handles a documented subset of rule syntax; operands must match that subset.
- Early firewall rules and IP lists can determine whether a connection reaches the core. Mihomo configuration controls the final route and domain-rule ordering.
- If `external-controller` is enabled, set `secret` and restrict access to trusted networks. Never expose the API/dashboard port to WAN or the Internet.

## Updating and uninstalling

Update from [the latest ASClash release](https://github.com/Desonator/ASClash/releases) or rerun the installer. User data and `config.yaml` live under `/opt/clash`; removing the package does not delete them.

Remove the application:

```sh
# OpenWrt 24.10
opkg remove luci-app-asclash

# OpenWrt 25.12
apk del luci-app-asclash
```

Remove `/opt/clash` separately only if you intend to erase configuration, lists and other user data. Back it up first.

## Project and license

- Fork: [Desonator/ASClash](https://github.com/Desonator/ASClash)
- Upstream: [zerolabnet/SSClash](https://github.com/zerolabnet/SSClash)
- Fork maintainer: [Desonator](https://github.com/Desonator)
- Upstream author: [ZeroChaos](https://zerolab.net/) · [Support](https://zerolab.net/donate/)
- License: GNU GPL v2.
