# ASClash for OpenWrt

[Русский](README.md) · [Releases](https://github.com/Desonator/ASClash/releases) · [Report an issue](https://github.com/Desonator/ASClash/issues)

ASClash is a LuCI application for managing Mihomo and selectively intercepting IPv4 traffic. It configures the router's firewall, routing and DNS. Your `config.yaml` determines what happens to connections that reach Mihomo. Devices and subnets explicitly assigned to ASClash bypass can reach the network directly, without passing through the core.

## Installation

Packages are built for **OpenWrt 24.10.8 (`.ipk`)** and **25.12.6 (`.apk`)**. You need firewall4/nftables, access to the package feeds for your firmware, and enough storage for the app, core and rule lists.

| OpenWrt package architecture | Core architecture |
| --- | --- |
| `aarch64_cortex-a53` | ARM64, including the Redmi AX6S |
| `arm_cortex-a7_neon-vfpv4` | ARMv7 |
| `mipsel_24kc` | Little-endian MIPS, soft-float |
| `x86_64` | AMD64, compatible build |

**Automatic installation over SSH**:

```sh
wget -O /tmp/install-asclash.sh https://raw.githubusercontent.com/Desonator/ASClash/main/install-asclash.sh &&
sh /tmp/install-asclash.sh
```

The script checks the firmware architecture against the package manager and selects an exact asset from the latest stable ASClash release. Choose official Mihomo or Prizrak-Core. The script checks that the downloaded core runs before installing the package. For unattended source selection, run `ASCLASH_KERNEL_SOURCE=official sh /tmp/install-asclash.sh` or replace `official` with `prizrak`. The installer can also reuse a saved source.

After installation, open **LuCI → Services → ASClash → Configuration**, enter your YAML, then save and restart the core. You can also update the app and core separately on the Status tab. Plan for a brief interruption if the installer has to stop Clash to replace a running core.

<details>
<summary>Manual installation and compatibility checks</summary>

```sh
cat /etc/openwrt_release
opkg print-architecture  # OpenWrt 24.10
apk --print-arch         # OpenWrt 25.12
```

Check `DISTRIB_ARCH`, download the matching release asset, and copy it to `/tmp`. Refresh the feeds with `opkg update` or `apk update`. Install the file with `opkg install /tmp/FILE.ipk` or `apk add --allow-untrusted /tmp/FILE.apk`, using the full filename. The APK flag allows installation of the local release asset. After a manual install, download the core from LuCI.

Package dependencies include LuCI, firewall4, `kmod-nft-tproxy`, `kmod-tun`, `coreutils-base64` and `curl`. Availability of a core for your architecture depends on the selected repository. Check firmware builds outside the build matrix separately. A matching package extension alone does not establish compatibility.

</details>

## Using LuCI

| Tab | What it does |
| --- | --- |
| **Status** | Manage the core and updates, check observed interception, and inspect applied CIDR lists and Smart group weights when the core exposes that API. |
| **Configuration** | Edit YAML, open the dashboard, save and reload the configuration, or restart the core. |
| **Settings** | Select interfaces and a proxy mode, configure DNS and device/subnet bypass, and check flow offload. |
| **Diagnostics** | Inspect core, DNS, firewall and routing status, check rule lists, and review processing times. |
| **Log** | Read service and core messages. |

### Proxy modes

| Mode | TCP | UDP |
| --- | --- | --- |
| Tproxy | Tproxy | Tproxy |
| Tproxy + Tun | Tproxy | Tun |
| Redir + Tproxy | Redir | Tproxy |
| Redir + Tun | Redir | Tun |
| Tun | Tun | Tun |

Explicit interface mode processes selected interfaces. Exclusion mode processes eligible interfaces except those you exclude. Automatic detection can select the LAN bridge or exclude WAN. This setting controls the scope of interception. Mihomo's `rule`, `global` and `direct` modes control decisions inside the core.

<details>
<summary>How interception, rule lists and DIRECT work</summary>

- For Tun modes, ASClash manages `clash-tun` and its routes. Mihomo's automatic routing and redirection for that interface are disabled. Redir accepts intercepted TCP connections on a local router listener. Tproxy preserves the original destination.
- Fake-IP and real IPv4 addresses can reach the core via different paths. In `whitelist` and `rule` modes, ASClash extends interception with eligible CIDRs from inline rules and providers. Manual entries outside `AUTO-BEGIN` / `AUTO-END` in `/opt/clash/lst/fakeip-whitelist-ipcidr.txt` are preserved.
- Grouped AND supports IPv4 destinations from `IP-CIDR` or `RULE-SET` with `NETWORK`, `DST-PORT`, or both. Multiple CIDR operands intersect. This parser skips interception rules with `SRC-IP-CIDR`, `SRC-PORT`, or a final action of `DIRECT`, `REJECT`, `REJECT-DROP` or `PASS`.
- **Subnets that bypass the core** are excluded before interception lists are evaluated. The default service subnets include RFC 1918, `169.254.0.0/16` and `100.64.0.0/10`. You can edit or reset them. You can also add multiple public GitHub sources in IPv4 CIDR text/YAML or IP-CIDR MRS format. Domain MRS files are unsuitable. A failed refresh keeps the last successful copy. If a subnet overlaps an interception list, bypass takes precedence.
- **Direct access for devices** uses permanent DHCP reservations selected in LuCI. Selected IPv4 devices on the detected LAN bypass Mihomo and use a separate DNS path. A `DIRECT` rule in YAML takes effect inside Mihomo if the connection reaches the core.

Example `rules` excerpt with protocol-only and destination-port-only conditions. Replace `VPN` with your proxy group name.

```yaml
rules:
  - AND,((IP-CIDR,192.0.2.0/24),(NETWORK,tcp)),VPN
  - AND,((IP-CIDR,198.51.100.0/24),(DST-PORT,443,8443)),VPN
```

</details>

<details>
<summary>DNS, encrypted DNS and flow offload</summary>

When Mihomo DNS is active, the service points dnsmasq at its listener and restores the previous DNS settings on a full stop. **Forced DNS** redirects eligible client IPv4 TCP/UDP requests to router port 53. **Block DoT and DoQ** blocks TCP/UDP 853 for managed LAN clients except direct-access devices. This option leaves HTTPS-based DoH untouched. Android can report a connectivity failure if its Private DNS hostname is configured in strict mode.

**WAN DNS** exposes a shared local listener at `127.0.0.1:1053` using WAN resolvers. The same DNS service is used for direct-access devices. To use it from Mihomo, explicitly add `udp://127.0.0.1:1053` to the appropriate DNS list in your YAML. The list you choose determines which queries it handles.

**Flow offload** controls OpenWrt's software or hardware flow acceleration. The support check validates whether the firewall policy can be prepared. Confirm actual hardware acceleration on a forwarded connection. Confirm a trial change in LuCI before it times out and rolls back.

Advanced settings can block QUIC on UDP/443, keep provider files in `tmpfs`, add HWID headers to proxy-provider requests, and show Smart group weights. Keeping files in RAM reduces storage writes and uses additional memory. Smart group support depends on the core.

</details>

<details>
<summary>What happens during rule refresh and restart</summary>

The Go helper `cidr-intersect` reads the firewall projection of the configuration and prepares lists and nftables batches. It merges adjacent IPv4 intervals within each set in nft output and keeps the source CIDRs for reporting. Shell handles procd, locking and policy application. The router does not need a Go compiler.

The complete `inet clash` policy and required `fw4` hooks are submitted in a single transaction. ASClash can update just the sets when safe and rebuilds the complete policy when necessary. A parse, generation or transaction error stops the update. If a provider is unavailable, ASClash retains the last complete set when present. Diagnostics shows the latest cycle, including cache hits and nested timings. Nested timings should not be added together.

A regular restart can keep the current firewall policy and dnsmasq when the configuration and live state pass reuse checks. A full `stop` restores DNS and removes ASClash rules. To force a full rebuild for one restart, use `ASCLASH_RESTART_REUSE=false /etc/init.d/clash restart`.

</details>

## Updates, backups and removal

Before upgrading, back up `/opt/clash/config.yaml`, `/opt/clash/settings` and custom lists in `/opt/clash/lst/`. The source selected in LuCI applies to the next core download. YAML validation uses the installed core. A custom fork needs a compatible binary and the APIs used by the features you enable.

To uninstall, use `opkg remove luci-app-asclash` or `apk del luci-app-asclash`. The `/opt/clash` directory may retain user data after removal. Back it up before manual cleanup. If you enable Mihomo's external controller, set a `secret` and restrict access to trusted networks.

ASClash is a fork of [SSClash by ZeroChaos](https://github.com/zerolabnet/SSClash), maintained by [Desonator](https://github.com/Desonator). Licensed under GNU GPL v2.
