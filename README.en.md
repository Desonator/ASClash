# ASClash for OpenWrt

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/asclash-compact-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/asclash-compact-light.svg">
  <img src="docs/assets/asclash-compact-light.svg" alt="" width="780" height="110">
</picture>

[![Main branch CI](https://github.com/Desonator/ASClash/actions/workflows/build.yml/badge.svg?branch=main&event=push)](https://github.com/Desonator/ASClash/actions/workflows/build.yml)

**[Download the latest stable release](https://github.com/Desonator/ASClash/releases/latest)** · [All releases](https://github.com/Desonator/ASClash/releases) · [Русский](README.md) · [Report an issue](https://github.com/Desonator/ASClash/issues)

ASClash is a LuCI application for managing Mihomo and selectively intercepting IPv4 traffic. It configures the router's firewall, routing and DNS.

Your `config.yaml` determines what happens to connections that reach Mihomo. Devices and subnets explicitly assigned to ASClash bypass can reach the network directly, without passing through the core.

**Get started:** [Quick start](#quick-start) · [Common tasks](#common-tasks) · [LuCI guide](#luci-guide)

**Explore:** [Features](#what-the-asclash-fork-adds) · [Technical reference](#technical-reference) · [Maintenance](#updates-backups-and-removal)

**By task** · [Interception](#capture) · [Bypass](#bypass) · [DNS](#dns) · [Refresh lists](#refresh) · [Inside OpenWrt](#os)

## Choosing a release

**Branch `main` · Rust starting with 4.10.0.0.** The final Go source is available on [legacy/go](https://github.com/Desonator/ASClash/tree/legacy/go). The installer downloads a package from [Releases](https://github.com/Desonator/ASClash/releases). Branch source code may be newer than the published package.

| OpenWrt architecture | ASClash version |
| --- | --- |
| `aarch64_cortex-a53`, `arm_cortex-a7_neon-vfpv4`, `x86_64` | Latest stable release. This may still be Go until the first stable Rust release is published. |
| `mipsel_24kc` | [4.9.1.5, the final Go release](https://github.com/Desonator/ASClash/releases/tag/v4.9.1.5) |

Check `grep '^DISTRIB_ARCH=' /etc/openwrt_release`. No packages are built for other MIPS variants. The `legacy/go` installer on all architectures and the `main` installer on `mipsel_24kc` require release `v4.9.1.5`. If unavailable, installation stops without switching versions. Never substitute another architecture.

[Release notes for v4.10.0.0](docs/releases/v4.10.0.0.md) · [Final Go packages](https://github.com/Desonator/ASClash/releases/tag/v4.9.1.5)

**Upgrading from Go.** The tested path starts at 4.9.1.5. This release does not become Latest. If you need it, install the matching package from its release page. On supported architectures, once 4.10.0.0 is Latest, use the Status page in LuCI to update the app and keep your installed core. On `mipsel_24kc`, stay on 4.9.1.5. The installer below also installs the core.

## Quick start

> [!NOTE]
> Packages are built for **OpenWrt 24.10.8 (`.ipk`)** and **25.12.6 (`.apk`)**.
>
> You need firewall4/nftables, access to the package feeds for your firmware, and enough storage for the app, core and rule lists.

### 1. Install the app and core

Connect to OpenWrt over SSH and run:

```sh
wget -O /tmp/install-asclash.sh https://raw.githubusercontent.com/Desonator/ASClash/main/install-asclash.sh &&
sh /tmp/install-asclash.sh
```

To install Go 4.9.1.5 on any of the four architectures, use the script from `legacy/go`.

```sh
wget -O /tmp/install-asclash.sh https://raw.githubusercontent.com/Desonator/ASClash/legacy/go/install-asclash.sh &&
sh /tmp/install-asclash.sh
```

The script from `main` checks the architecture against the package manager, selects the release using the table above and validates package metadata. It uses `jsonfilter` to read the GitHub response. Choose official Mihomo or Prizrak-Core. The script checks that the downloaded core runs before installing the package. For unattended source selection, run `ASCLASH_KERNEL_SOURCE=official sh /tmp/install-asclash.sh` or replace `official` with `prizrak`. The installer can also reuse a saved source.

> [!WARNING]
> Plan for a brief interruption if the installer has to stop Clash to replace a running core.
>
> If the router cannot download the script over HTTPS, download it on your computer and copy it to `/tmp`.

### 2. Configure and start ASClash

1. Open **LuCI → Services → ASClash**. Check the installed core on the Status tab. If you installed the app manually, download the core there.
2. Paste your Mihomo YAML on the Configuration tab. Check that it defines the proxies, groups and rules you want to use.
3. In Settings, select your LAN interface and how TCP and UDP should be intercepted. Save the settings.
4. Save the configuration and restart the core from the editor. Check the service and network mode in Diagnostics, then try the sites or apps you use from a LAN client.

> [!TIP]
> **First run:** verify connectivity from a LAN device. If you are choosing a mode, start with the [interception table](#what-traffic-reaches-mihomo).

<details>
<summary><strong>Manual installation and compatibility checks</strong></summary>

<br>

**Package architectures**

| OpenWrt package architecture | Core architecture |
| --- | --- |
| `aarch64_cortex-a53` | ARM64, including the Redmi AX6S |
| `arm_cortex-a7_neon-vfpv4` | ARMv7 |
| `x86_64` | AMD64, compatible build |

**Check your router**

```sh
cat /etc/openwrt_release
opkg print-architecture  # OpenWrt 24.10
apk --print-arch         # OpenWrt 25.12
```

**Install the package**

Check `DISTRIB_ARCH`, download the matching release asset, and copy it to `/tmp`. Refresh the feeds with `opkg update` or `apk update`. Install the file with `opkg install /tmp/FILE.ipk` or `apk add --allow-untrusted /tmp/FILE.apk`, using the full filename. The APK flag allows installation of the local release asset. After a manual install, download the core from LuCI.

Package dependencies include LuCI, firewall4, `kmod-nft-tproxy`, `kmod-tun`, `coreutils-base64`, `curl` and iproute2. OpenWrt can install `ip-tiny` automatically or use an existing `ip-full` installation. Availability of a core for your architecture depends on the selected repository. Check firmware builds outside the build matrix separately. A matching package extension alone does not establish compatibility.

</details>

### ASClash in LuCI

<details>
<summary><strong>Screenshot: Status tab</strong></summary>

<br>

[![ASClash Status tab showing service and core state, and IP-CIDR lists with and without AND conditions](docs/assets/asclash-status.png)](docs/assets/asclash-status.png)

The screenshot shows the service and core state, interception mode, and the applied IP-CIDR lists.

</details>

<details>
<summary><strong>Screenshot: Traffic that bypasses the core</strong></summary>

<br>

The FAQs are expanded for this screenshot. In LuCI, they are collapsed by default.

[![ASClash settings for manual subnets, the GitHub subnet list, and source ports](docs/assets/asclash-bypass.png)](docs/assets/asclash-bypass.png)

</details>

## Common tasks

### What traffic reaches Mihomo

```mermaid
flowchart TD
    A["New LAN flow · IPv4 TCP/UDP"] --> B{"Applicable exception?"}
    B -->|Yes| D["Bypass the core"]
    B -->|No| C{"Interception mode"}
    C -->|General| M["Core evaluates rules"]
    C -->|Selective| F{"Fake-IP or CIDR / AND match?"}
    F -->|Yes| M
    F -->|No| D
    M --> R["DIRECT, proxy or another action"]
    style M fill:#115e59,color:#fff
    style D fill:#334155,color:#fff
```

This diagram covers eligible connections on managed interfaces after system exclusions. Source-port bypass does not apply to Fake-IP destinations.

**DNS and interception.** DNS determines which address the client receives. ASClash separately decides whether to intercept the connection to that address. A connection to a real IPv4 address can reach Mihomo even if the client connects directly by IP without a DNS lookup.

`DIRECT` means the connection reached Mihomo and the core chose a direct route. Bypassed connections never reach the core and do not appear in its connection list.

| DNS settings in YAML | ASClash interception |
| --- | --- |
| `dns.enable: true` + `dns.enhanced-mode: fake-ip` + explicit `fake-ip-filter-mode` (`blacklist`, `whitelist`, or `rule`) | **Selective:** connections to Fake-IP destinations and to real IPv4 addresses that match CIDR or grouped AND interception rules. |
| Other configurations, including `redir-host`, disabled core DNS, and Fake-IP without an explicit `fake-ip-filter-mode` | **General:** eligible forwarded IPv4 TCP/UDP traffic on managed interfaces. Mihomo decides how to route it. |

Exceptions under Traffic that bypasses the core apply in both modes when their conditions match. With core DNS enabled, dnsmasq forwards requests to the core in both modes once the DNS listener is ready. The interception mode does not itself change the DNS path.

### Common scenarios

| Goal | Where to configure it and what to check |
| --- | --- |
| Proxy home network traffic | Select LAN and a proxy mode in Settings. After startup, check network mode in Diagnostics and observed traffic in Status. |
| Give a phone or TV direct access | Create a permanent DHCP reservation in OpenWrt. Add the device under **DNS and device bypass**, save and apply the settings, then verify its DNS and connectivity. |
| Exclude destination networks from interception | Under **Traffic that bypasses the core**, add IPv4 CIDRs or a GitHub list. After refresh, Status shows the downloaded list's CIDR count. |
| Send one service from a shared network to Mihomo | Add a supported AND rule with a CIDR and a protocol or port condition to your YAML. After the refresh, check the source and conditions in the grouped AND table. |
| Manage client DNS | Enable redirection to the router and, if needed, DoT/DoQ blocking in DNS settings. Use Diagnostics to test available DNS listeners over UDP and TCP. |
| Reduce CPU load for direct flows | In selective Fake-IP mode, apply flow offload on a trial basis. Open a new connection from LAN and confirm only if it works as expected. In other modes, choose Disabled. |

## What the ASClash fork adds

ASClash is based on the [SSClash LuCI application by ZeroChaos](https://github.com/zerolabnet/SSClash). It develops selective interception, direct access, DNS controls and diagnostics. The features below describe this fork.

### Network and interception

<a id="capture"></a>

#### Selective interception and rule lists

Choose which interfaces ASClash handles and how it intercepts TCP and UDP. Five combinations of Tproxy, Redir and Tun let you use one method for both protocols or handle them separately.

ASClash automatically builds selective IP-CIDR interception lists from the core configuration, supported `rules` and the `rule-providers` they reference. Plain IP-CIDR rules match the destination address. Supported AND rules can narrow the match by protocol or port. This is useful when several services share a network and only some connections should reach Mihomo. The Status tab shows the applied lists, sources, conditions and entry counts.

> [!IMPORTANT]
> Manage interception rules in the core configuration. Generated lists are internal ASClash data. Use [bypass settings](#bypass) to exclude traffic.

| Mode | TCP | UDP |
| --- | --- | --- |
| Tproxy | Tproxy | Tproxy |
| Tproxy + Tun | Tproxy | Tun |
| Redir + Tproxy | Redir | Tproxy |
| Redir + Tun | Redir | Tun |
| Tun | Tun | Tun |

Explicit interface mode processes selected interfaces. Exclusion mode processes eligible interfaces except those you exclude. Automatic detection can select the LAN bridge or exclude WAN. This setting controls the scope of interception. Mihomo's `rule`, `global` and `direct` modes control decisions inside the core.

<details>
<summary><strong>Choosing a proxy mode and Tun stack</strong></summary>

<br>

- **Tproxy** handles both protocols without a virtual interface. For TCP it preserves the original destination. ASClash reads `tproxy-port` from the configuration and defaults to `7894`.
- **Tproxy + Tun** keeps Tproxy for TCP and gives UDP a separate stack. **Redir + Tproxy** uses a local Redir listener for TCP and Tproxy for UDP without a Tun interface. Redir accepts eligible redirected connections from LAN devices and the router itself.
- **Redir + Tun** combines TCP redirection with Tun for UDP. **Tun** sends both protocols through `clash-tun`. The `system` stack uses the OS network stack, `gvisor` runs in userspace, and `mixed` combines the two. Additional stacks depend on the core.

For Tun, ASClash sets `tun.device: clash-tun` and disables `auto-route`, `auto-redirect` and `auto-detect-interface` so the interface and policy routes follow the same policy. After changes to the proxy mode or listeners, save the configuration and restart the core. Reloading YAML through the API is suitable for changes the running core can apply without replacing listeners.

When applying a Redir mode through LuCI, ASClash adds the `asclash-redir` TCP listener on `0.0.0.0:17893` and creates `listeners:` if needed. Leaving Redir removes the managed block between `ASCLASH:TCP-REDIRECT-BEGIN` and `ASCLASH:TCP-REDIRECT-END`. Custom listeners keep their header, even if ASClash originally created it. Redir accepts an existing block-style YAML list or an empty `listeners: []` list.

<details>
<summary>⚙️ OpenWrt · Tun / Redir</summary>

After switching modes, the [OpenWrt service](luci-app-asclash/rootfs/etc/init.d/clash) needs to start the core with the matching listeners. Use `ip link show clash-tun` to inspect the interface only in Tun modes.

</details>

</details>

<details>
<summary><strong>How ASClash builds CIDR lists</strong></summary>

<br>

- A plain `IP-CIDR` specifies a destination network. `RULE-SET` references a provider by name.
- A port-specific `AND` rule cannot narrow a separate unconditional match for the same network. Check both tables on Status.
- Grouped AND supports IPv4 destinations from `IP-CIDR` or `RULE-SET` with `NETWORK`, `DST-PORT`, or both. Multiple CIDR operands intersect. This parser skips interception rules with `SRC-IP-CIDR`, `SRC-PORT`, or a final action of `DIRECT`, `REJECT`, `REJECT-DROP` or `PASS`.

Example `rules` excerpt with protocol-only and destination-port-only conditions. Replace `VPN` with your proxy group name.

```yaml
rules:
  - AND,((IP-CIDR,192.0.2.0/24),(NETWORK,tcp)),VPN
  - AND,((IP-CIDR,198.51.100.0/24),(DST-PORT,443,8443)),VPN
```

A row on the Status tab can omit the protocol or port when the rule restricts only the other field. When both conditions are present, the destination, protocol and port must all match. Multiple conditions can share a CIDR set. The counters show the source CIDRs used to build the set.

<details>
<summary><strong>⚙️ OpenWrt · from rule to packet</strong></summary>

Consider two hypothetical connections to the same address in the second example on ports 443 and 80. Only the first matches this condition. Other rules may still intercept the second. Status shows set contents. Check packet counters in Diagnostics.

```sh
nft list table inet clash
ip -4 rule show
```

[Set preparation and nftables transaction](luci-app-asclash/src/helper/README.md#pipeline)

</details>

</details>

<details>
<summary><strong>Fake-IP, real addresses and bypass precedence</strong></summary>

<br>

Selective interception and CIDR/AND list generation require `dns.enable: true`, `dns.enhanced-mode: fake-ip`, and an explicit `fake-ip-filter-mode: blacklist`, `whitelist`, or `rule`. When the key is omitted, Mihomo defaults to `blacklist` for DNS while ASClash skips selective CIDR/AND lists and uses general TCP/UDP interception on the managed interfaces.

| `fake-ip-filter-mode` | What Mihomo DNS returns |
| --- | --- |
| `blacklist` | Domains in the filter receive real addresses. Other domains receive Fake-IP. |
| `whitelist` | Domains in the filter receive Fake-IP. Other domains receive real addresses. |
| `rule` | The first matching rule, read from top to bottom, selects `fake-ip` or `real-ip`. A final `MATCH,fake-ip` or `MATCH,real-ip` sets the answer for unmatched domains. |

In `blacklist`, the CIDR interception list comes from supported entries under `rules` and the providers they reference. Domain exclusions in `fake-ip-filter` only determine the DNS answer. In `whitelist` and `rule`, the list builder also considers supported provider references in filter entries that assign Fake-IP.

With `redir-host`, `normal`, the core's DNS disabled, or Fake-IP without an explicit `fake-ip-filter-mode`, ASClash skips CIDR/AND interception lists and sends eligible IPv4 TCP/UDP from managed interfaces to the core, which decides how to route each connection. This general rule does not capture router-local destinations, detected WAN ingress, replies, or connections originating on the router. Features explicitly enabled in LuCI, such as DNS redirection, QUIC blocking, and device or subnet bypass, still apply. CIDR import for bypass works independently. Apply a Fake-IP mode change with a service restart.

In `rule` mode, put the intended `real-ip` exceptions before overlapping `fake-ip` rules and finish the list with a suitable `MATCH` action. `RULE-SET,geosite-ru,real-ip` covers the entries in the selected `geosite-ru` provider. Use a separate suffix rule such as `DOMAIN-SUFFIX,ru,real-ip` for a DNS exception based on the whole zone suffix.

Three decisions apply to a request. The core's DNS chooses the address to return. nftables decides whether to intercept the connection to that address. Mihomo then applies `rules` to connections that reach the core.

**In all three modes, connections to Fake-IP and real IPv4 addresses that match an active CIDR interception rule go to Mihomo.** For grouped AND rules, the transport and destination port conditions must also match when specified. This applies to real DNS answers, including `MATCH,real-ip`, and connections made directly by IPv4. Real addresses with no interception match bypass the core. **Subnets that bypass the core** take precedence.

`DIRECT` in Connections identifies a direct outbound connection from the core after interception. To inspect an individual connection, correlate a fresh DNS response with the original destination in conntrack. The dashboard may show the core's outbound address.

The observed selective interception badge uses LAN traffic. After startup, it needs new connections to make an observation. Check service and core availability separately and, if needed, make client requests to destinations with different routing policies.

</details>

<a id="bypass"></a>

#### Direct access for devices and traffic that bypasses the core

Give a phone, TV or other device with a permanent DHCP reservation direct access from LuCI. Its IPv4 traffic on the managed LAN bypasses Mihomo and uses a separate DNS path. The device can then use ordinary OpenWrt routing.

Under Settings → Traffic that bypasses the core, add **Subnets** manually or use the **GitHub subnet list**. Both sources define destination-based exceptions and work in every ASClash DNS mode. Bypass takes precedence over overlapping interception rules. If a GitHub source fails to refresh, ASClash keeps the last successful copy.

**Source ports** let you bypass TCP, UDP or both for a selected client port. [Inspect the policy](#os).

<details>
<summary><strong>Bypass precedence, caching and scope</strong></summary>

<br>

- **Subnets** are excluded before interception lists are evaluated. The defaults cover special-use ranges: RFC 1918, `169.254.0.0/16` and `100.64.0.0/10`. You can edit or reset the list. Removing a range may make traffic to that range eligible for interception again. You can also add multiple public GitHub sources in IPv4 CIDR text/YAML or IP-CIDR MRS format. Domain MRS files are unsuitable. A failed refresh keeps the last successful copy. If a subnet overlaps an interception list, bypass takes precedence.
- **Source ports.** Under Settings → Traffic that bypasses the core → Source ports, add a port and choose TCP, UDP, or both. For example, `6881` with UDP selected bypasses the core for managed IPv4 traffic **from UDP source port 6881** to real addresses. The destination port is not checked. Fake-IP destinations still go through the core. Traffic using other ports or protocols does not match this exception, so it does not cover an entire torrent client. Save settings and restart Clash. If you previously used YAML `SRC-PORT` rules for bypass, move the relevant ports to LuCI: YAML rules are now handled only by the core.
- **Direct access for devices** uses permanent DHCP reservations selected in LuCI. Selected IPv4 devices on the detected LAN bypass Mihomo and use a separate DNS path. A `DIRECT` rule in YAML takes effect inside Mihomo if the connection reaches the core.

<details>
<summary>⚙️ OpenWrt · GitHub import and cache</summary>

Public GitHub file links include `blob`, `raw` and supported GitHub links through jsDelivr. ASClash reads IP-CIDR MRS with its built-in Rust decoder. Each source has its own cached copy. Status shows the imported source lists, while the built-in service subnets are edited in Settings.

</details>

</details>

<a id="dns"></a>

#### Client DNS and WAN DNS

Finish editing DHCP and DNS in OpenWrt before starting, restarting or stopping ASClash. If the shared UCI queue contains pending `dhcp` changes, ASClash stops the DNS handoff and logs a warning. Review the edits, apply or discard them in OpenWrt and retry the operation. Keep `/opt/clash/.dns_backup` for recovery.

When applying unchanged settings again, ASClash keeps dnsmasq running if the `dhcp` checksum, port, PID and process start time match a previously confirmed restart. It repeats TCP and UDP DNS checks and verifies name resolution. During a normal core restart, switching to the original DNS and back still requires dnsmasq restarts when settings change.

ASClash stages its edits in a private temporary directory, rechecks the committed DHCP file before writing and skips the commit if all values already match. These checks do not lock other programs. Avoid concurrent DHCP commits. If a previous dnsmasq restart failed, retrying restoration still checks the service even when settings match.

Avoid adding a manual Mihomo `server=` entry to the main dnsmasq `conf-dir`. An existing general upstream can still receive queries. A duplicate `cache-size` can prevent startup. ASClash restores the saved settings through UCI on shutdown. Removing a configuration snippet and sending `SIGHUP` alone does not restore them.

During a proxy IP refresh, `nslookup` can exit successfully without addresses, for example after a truncated DNS reply. In that case, if system tools find no IPv4 address, ASClash retries through its built-in helper using the system resolver with a timeout. Fake-IP addresses are excluded. Incomplete results leave the previous cache and active proxy IPs intact. **Diagnostics → Rule lists** shows the number of DNS failures out of all domains checked or the number of subscription files that could not be read.

Forced DNS sends ordinary DNS requests from managed clients through the router, including requests from devices configured with another IPv4 resolver. A separate setting can block DoT, DoQ or both on port 853. Direct-access devices are exempt from this block.

WAN DNS provides a local address for reaching WAN resolvers. The same DNS service handles direct-access devices. To use it from Mihomo, add the listener address to the relevant part of your YAML. Diagnostics shows listener status, upstream servers and the result of a test query.

<details>
<summary><strong>How DNS redirection and WAN resolution work</strong></summary>

<br>

When Mihomo DNS is active, the service points dnsmasq at its listener and restores the previous DNS settings on a full stop. **Forced DNS** redirects eligible client IPv4 TCP/UDP requests to router port 53. **Encrypted DNS blocking (port 853)** is disabled by default. You can block DoT (TCP), DoQ (UDP) or both for IPv4 LAN clients. Upgrades preserve an existing block on both protocols. Direct-access devices are exempt. This setting leaves DoH untouched.

If Private DNS or a VPN stops working while blocking is enabled, check the TCP/853 and UDP/853 counters in Diagnostics. They cover all clients since the rules were installed. Reserve the affected device's IPv4 address in DHCP and add it to the port 853 exceptions. The device can then use external DNS outside the router's DNS filtering. Other proxy rules still apply.

**WAN DNS** exposes a shared local listener using WAN resolvers. The same DNS service is used for direct-access devices. To use it from Mihomo, explicitly add `udp://127.0.0.1:1053` to the appropriate DNS list in your YAML. Port `1053` is the default.

<details>
<summary>⚙️ OpenWrt · dnsmasq</summary>

ASClash waits for Mihomo's DNS listener before pointing dnsmasq at it, and disables dnsmasq caching with `cachesize=0`. With Mihomo DNS disabled, the previous dnsmasq upstream is retained or restored. Redirection includes client requests to manually configured IPv4 resolvers on port 53. Router-originated queries and incoming WAN traffic are excluded.

For direct-access devices, the main dnsmasq instance still handles local names. If the dedicated DNS service becomes unavailable, ASClash suspends device bypass and the regular network policy applies. Adding WAN DNS to Mihomo's `nameserver` gives Mihomo another resolver even when the others are available. It does not switch clients to WAN DNS by itself when the core stops.

</details>

</details>

### Core, profiles and dashboard

#### Core, configuration and updates

The Status tab shows the installed core, its version and the source selected for the next download. Choose official Mihomo, Prizrak-Core or a compatible custom repository. App updates match your router's package architecture and package manager. Core updates are available separately.

The YAML editor validates the configuration with the installed core. You can save and reload the configuration through the API, or save and restart the core. If a new core needs a different YAML configuration, LuCI lets you check a draft and switch the core and configuration together.

<details>
<summary><strong>How updates are selected and configuration is applied</strong></summary>

<br>

- On `mipsel_24kc`, version 4.9.1.5 reports the end of support without contacting GitHub. On other supported devices the app update check looks for a single compatible package in the latest stable release. It matches the release version, package extension and exact OpenWrt architecture. LuCI reports when there is no matching asset.
- ASClash checks the installed build’s origin separately from the selected update source. The installer checks that the downloaded binary runs and validates the YAML and firewall configuration. If the current YAML fails validation, the installed core stays in place and LuCI shows the new candidate. If activation fails, the installer attempts to restore the previous binary, YAML and service state. YAML and API compatibility depends on the core.
- A candidate draft is saved with the original revision of the working YAML. LuCI keeps unsaved text if you switch sources and return to the same candidate. If the working YAML changes, download the draft, load the current configuration and reapply your edits.
- The editor validates YAML with the installed binary. Saving checks the original revision, including the resolved destination when `config.yaml` is a symbolic link. A save updates the link target. API reload requires a running core and a local controller. Use save and restart for listener, interception mode or Tun changes.

<details>
<summary>⚙️ OpenWrt · Candidate validation</summary>

The [installer](luci-app-asclash/rootfs/opt/clash/bin/asclash-kernel-install) checks the candidate before switching. See the [runtime files](#os) for staging and YAML backup locations.

</details>

</details>

#### Core dashboard

Select **Open Dashboard** in Configuration to open the optional dashboard served by the core. Set its directory with `external-ui` and add `external-ui-url` if you want the core to download an archive. ASClash upgrades preserve the active YAML and the user's dashboard.

<details>
<summary><strong>How LuCI chooses the dashboard address</strong></summary>

<br>

The helper reads the active `config.yaml`. `external-ui` enables the dashboard, and `external-controller-tls` and `external-controller` supply HTTPS and HTTP addresses. LuCI builds a link to `/ui/` and prefers HTTPS. It considers HTTP from YAML if the HTTPS address is unsuitable for the browser, such as a loopback listener or a blocked port. For a listener on all interfaces, LuCI uses the hostname you used to open it. This choice happens before navigation. The browser checks network reachability and the certificate when it opens the page.

<details>
<summary>⚙️ OpenWrt · external-ui</summary>

The core handles downloads from `external-ui-url`. For an existing dashboard, set `external-ui` to its directory. Use a `secret` for controller access and restrict access to trusted networks.

</details>

</details>

#### Local configuration and URL downloads

ASClash can run YAML you edit locally or a complete Mihomo configuration from an HTTPS subscription. Switching to a URL keeps the local configuration available. The Configuration source badge shows which profile is active, and the editor title shows which YAML is open.

**Preview what the core will receive**

Open a local YAML document or download a URL configuration. The editor offers three views.

| View | What you see |
|---|---|
| **Source YAML** | The open document, including your edits. Copy a subscription to the local editor to edit it. |
| **For the core** | The selected document prepared with current ASClash settings. For example, Redirect + TPROXY uses a TCP listener on port `17893` and `tproxy-port: 7894`. |
| **What changes?** | Red minus signs indicate original lines and green plus signs indicate prepared lines. Each side uses its own line numbers. Formatting changes are included. |

Previewing does not save edits, refresh the subscription or restart the service. The preview includes unsaved changes and may differ from the running configuration. Core and firewall checks take place separately when applying. Return to **Source YAML** and reopen **For the core** to refresh the preview after changing settings. **Compare with saved** still shows your own edits.

Go shows the original download in new URL previews and stores the processed file after activation. Download the subscription again to inspect its current original text. Rust keeps the original YAML separate from the working configuration for Mihomo and Prizrak-Core. Hide keys and subscription URLs before sharing screenshots.

When applying a profile, ASClash prepares geo databases and HTTP rule sets ahead of time. If a rule set is unreachable directly, Mihomo can fetch it after startup through the proxy configured for that provider. For required geo databases, ASClash can use the running Mihomo's local proxy or start a temporary Mihomo instance if a node or subscription is reachable. Before validating YAML that uses geo databases, ASClash checks available RAM and defers application if memory is insufficient.

<details>
<summary><strong>Download, validate and activate a remote configuration</strong></summary>

<br>

1. Turn on **Download configuration from a URL** under **Settings → Additional Settings**.
2. Open **Configuration → Configuration source**, choose **Configuration from URL**, and enter a trusted HTTPS URL. Choose manual updates, an interval of 1–168 hours, or a daily time on the router.
3. Select **Download from URL**. ASClash prepares and validates the YAML and opens a read-only preview. Downloading leaves the active configuration in place.
4. Select **Make configuration active** to apply the downloaded YAML. Applying it restarts Clash if the service is running. If application fails, ASClash attempts to restore the previous configuration.
5. To edit the download, select **Copy to local editor**. To return to the manual profile, select **Local configuration** and make it active. Return to the local profile before disabling URL downloads.

<details>
<summary>⚙️ OpenWrt · YAML validation</summary>

ASClash inserts its managed proxy-mode and Tun stack settings during YAML preparation. Validation checks the installed core and ASClash firewall requirements. The HTTPS source must return a complete YAML configuration supported by your core. You can save the active URL's schedule separately. Manual mode and switching to the local configuration remove the ASClash URL update job and preserve user cron entries. ASClash revalidates scheduled downloads and the original revision, restarts a running Clash when the YAML changes, and shows the latest result in the source card. Identical YAML updates the timestamp without restarting if the working configuration stayed the same during the download.

</details>

</details>

#### Fake-IP filter assistant

Enable the Fake-IP assistant under **Settings → Additional Settings** to preview a proposed Whitelist or Rule filter in the local editor. You can accept it into your draft or cancel it. The regular configuration save action applies accepted changes.

<details>
<summary><strong>How the assistant builds the filter</strong></summary>

<br>

The assistant uses domain rules and references to providers. Supported IPv4 firewall rules are handled separately by ASClash. The reverse Rule policy suggests `real-ip` for eligible DIRECT domains and `MATCH,fake-ip` for the rest. Connections made directly to an IPv4 address still depend on firewall interception rules. URL profiles keep the filter supplied by their source.

<details>
<summary>⚙️ OpenWrt · Fake-IP</summary>

The [preview helper](luci-app-asclash/src/helper/src/rules.rs) prepares a proposal for the LuCI editor. Viewing it leaves live nftables rules unchanged.

</details>

</details>

#### Subscription device profile

Under **Configuration → Configuration source → Subscription device profile**, you can set the User-Agent, HWID, device model and OS details. The profile is shared by URL downloads and HTTP proxy providers. Sending additional headers is controlled separately for the two uses.

<details>
<summary><strong>Headers sent to Remnawave</strong></summary>

<br>

| Field | HTTP header |
| --- | --- |
| User-Agent | `User-Agent` |
| Custom HWID | `x-hwid` |
| Device OS | `x-device-os` |
| OS version | `x-ver-os` |
| Device model | `x-device-model` |

URL requests always send `User-Agent`. Enable **Send HWID with source requests** to include the remaining fields. The HTTP provider switch adds the profile headers to providers without their own headers. Blank fields use automatic values. For Mihomo and Prizrak-Core, the automatic User-Agent follows Mihomo’s native format: `clash.meta/<version>`. The `-rN` build suffix is omitted from an auto-detected Prizrak-Core version in this header. Explicit headers are left unchanged.

For a custom **AX6S** template in Remnawave, set the device model to `AX6S`, enable HWID for URL downloads, and place a rule matching the `clash.meta/` prefix and `x-device-model` above the generic Mihomo rule. Advanced profile parameters override `{core}` and `{version}` substitutions in the URL or User-Agent. These fields have no separate HTTP headers.

[Remnawave device limits and HWID](https://docs.rw/features/hwid-device-limit/) · [Remnawave response rules](https://docs.rw/learn-en/routing-rules/)

<details>
<summary>⚙️ OpenWrt · HTTP</summary>

The [downloader](luci-app-asclash/src/helper/src/source.rs) uses the profile in `/opt/clash/.subscription-profile.json`. Hiding the card preserves delivery settings. Redact HWID and subscription URLs from shared reports.

</details>

</details>

### Diagnostics and performance

Under **Diagnostics → Rule lists → Processing performance** and in the last startup profile, **Firewall plan** explains the choice of a full rebuild, a set update or no rewrite. A multiplier counts identical decisions in this cycle. Check the cycle status and submission errors for the actual outcome. The panel stays hidden when the report has no plan.

Developers can run `sh tests/test-wan-provider-hotplug.sh --benchmark` on Linux with the branch toolchain. The fixture simulates an HTTP provider failure followed by ten `ifupdate` events. It uses real delays and mock API and network commands. It measures the return from `ifup` and the completion log separately. Two seconds after the burst it counts additional WAN exclusion checks, including those that leave nftables unchanged.

#### When WAN connects

OpenWrt can process subsequent network events while ASClash waits for the route to settle and updates providers in the background. On a normal `ifup`, the worker waits 10 seconds. If the route arrives later, an `ifupdate` event can resume the update. WAN exclusions and fallback DNS are checked independently of provider updates.

For ordinary WAN and LAN `ifupdate` bursts, ASClash checks WAN exclusions immediately. If more events arrive during the check or within one second afterwards, it checks again using the current state of all interfaces. Interface shutdown, WAN route loss and failover bypass this queue. DNS and TUN recovery remain independent.

When refreshing interception and DNS exclusions, ASClash uses one snapshot of the IPv4 default routes. Before retiring an old WAN exclusion for a device reassigned to LAN, it checks the OpenWrt interface role and verifies the IPv4 address in Linux. If LAN data is unavailable or the address is missing, existing exclusions remain in place. A new WAN can still receive protection based on its live route. If routes change during the check or confirmation is pending, the event handler retries once after one second while the same core is running.

Returning from `ifup` does not mean the lists are ready. Look for `clash-hotplug` in the system log. Before each new API request and local list update, the worker checks the uplink and core process and stops if its context is stale.

#### Diagnostics and reliable rule refresh

LuCI shows whether the service is running, whether the API responds, and whether the live firewall, routes and interfaces match the selected mode. The interception badge reflects observed LAN traffic. Diagnostics also reports DNS, bypass and the most recent rule-list cycle. The log provides details about failures and the last startup.

If a provider is temporarily unavailable, ASClash can retain the last complete set. A failure while preparing or applying a new policy preserves the working firewall. A regular restart can reuse existing rules and dnsmasq when checks confirm that they still fit the new startup.

<a id="refresh"></a>

**Manual list refresh.** With the service running, use SSH on the router to start the same check that cron runs every 30 minutes.

```sh
/opt/clash/bin/clash-rules update
```

<details>
<summary><strong>How to verify a refresh</strong></summary>

Check the latest cycle in Diagnostics, then inspect sources and conditions on Status. This command processes available provider data. Unchanged inputs can produce the same counts. Refreshing a subscription is a separate operation.

[How OpenWrt applies changes](#os)

</details>

<details>
<summary><strong>How to read diagnostics and logs</strong></summary>

<br>

Overall status lists the issues currently detected. Waiting for provider files appears as **Check in progress**, and a disabled Forced DNS option appears as **Disabled**. Expand the relevant sections for routing, DNS and rule-list details.

Rule-list status refers to the latest preparation and application cycle. Service status, LAN traffic observations and list results update independently. When the traffic check has yet to observe new connections, the service status alone cannot establish whether interception is working.

In **DNS listener checks**, select **Test DNS from the router**. ASClash queries `example.com` through the main dnsmasq, Mihomo DNS and WAN / DIRECT DNS when their listeners are available. UDP and TCP have separate results and timings. A reply may be cached or contain a Fake-IP address. To verify DNS interception, repeat the query from a LAN client and compare the firewall counters.

**External DNS** shows the result of fresh TXT and SOA queries with randomized names. A resolver policy that rejects these lookups can give an inconclusive result. Diagnostics does not query the servers in the dnsmasq backup directly.

After automatic failover to dnsmasq, ASClash checks external resolution. Diagnostics warns if verification fails. The watchdog retries and can restore forwarding to the core once it recovers.

If boot or a manual start fails because upstream DNS is confirmed unavailable, ASClash waits for a WAN route after a safe shutdown. WAN events and the one-minute watchdog share one pending retry. The first automatic attempt is eligible as soon as a route is available. Repeated DNS failures delay the next attempt by 1, 2, 4 and then 5 minutes. A changed default route or WAN IPv4 address allows an earlier retry. **Diagnostics → Automatic recovery** shows when the next attempt becomes eligible. It runs on a WAN event or the next watchdog check. Manual start is immediate and stopping cancels retries. These delays do not affect live DNS recovery or emergency removal of interception.

Open **Last configuration application** to see the recorded operation result, the latest firewall startup timings and the list status when it can be confirmed for that operation.

<details>
<summary>⚙️ OpenWrt · TPROXY</summary>

The TPROXY reception test observes client TCP connections in TPROXY and MIXED modes. Open a new connection from a LAN client and transfer data while the test runs. The test covers TCP only.

Use the Log tab to filter by source and severity, pause updates, or copy visible entries. Look at `clash` and `clash-rules` for startup failures, and include `clash-hotplug` for interface reconnection issues.

</details>

</details>

<details>
<summary><strong>What to include in a problem report</strong></summary>

<br>

Include the router model, OpenWrt version, ASClash version and installed core. State the network mode, selected interfaces, expected behavior, and one specific request from a LAN client. In Diagnostics, check mode consistency, API availability and the latest list cycle. If the app has just started, wait for the background provider refresh to finish.

```sh
cat /etc/openwrt_release
/etc/init.d/clash status
logread | grep -E 'clash\[|clash-rules\[' | tail -60
nft -t list table inet clash
ip -4 rule show
```

Remove secrets, subscription URLs and tokens before posting logs. For DNS issues, report separately whether the router returned an answer and whether the connection succeeded afterward. DNS redirection counters do not measure response latency or DoH traffic.

</details>

#### Smart groups

With a compatible core, enable the Smart weights display in Additional Settings to see group members and weights on Status. The Smart card supports manual refresh.

<details>
<summary><strong>Where Smart group data comes from</strong></summary>

<br>

LuCI requests weights through the installed core's API. Support for `type: smart` comes from the core. LuCI hides the Smart card if the installed build lacks the weights API.

<details>
<summary>⚙️ OpenWrt · Smart API</summary>

The [Status view](luci-app-asclash/rootfs/www/luci-static/resources/view/asclash/status.js) displays core data. Check the connection chain in the dashboard to identify the selected node. Weights alone cannot identify the route of a particular request.

</details>

</details>

#### Flow offload

> [!IMPORTANT]
> Flow offload changes the router-wide OpenWrt firewall setting. Enable software or hardware offload only with `dns.enable: true`, `dns.enhanced-mode: fake-ip`, and an explicit `fake-ip-filter-mode` of `blacklist`, `whitelist`, or `rule`.
>
> In other modes, including Fake-IP without an explicit `fake-ip-filter-mode`, choose **Disabled** so offloaded flows do not bypass ASClash interception rules.

<details>
<summary><strong>What trial application checks</strong></summary>

<br>

**Flow offload** controls OpenWrt's software or hardware flow acceleration. The support check validates whether the firewall policy can be prepared. Confirm actual hardware acceleration on a forwarded connection. Confirm a trial change in LuCI before it times out and rolls back.

You have 45 seconds to confirm a trial. Check a fresh connection after changing modes, since established flows can keep their previous path. Hardware support depends on the device, driver and firmware.

<details>
<summary>⚙️ OpenWrt · UCI / firewall4</summary>

The [offload helper](luci-app-asclash/rootfs/opt/clash/bin/asclash-offload) reads `flow_offloading` and `flow_offloading_hw` in the `defaults` section. This command reports configuration only. It does not measure CPU use.

```sh
uci show firewall | grep '\.flow_offloading'
```

</details>

</details>

#### Advanced settings

In Settings, proxy mode, Tun stack and flow offload share a card. Interfaces, DNS and device bypass, Traffic that bypasses the core, and additional settings follow below. After **Save Settings**, LuCI shows a result. It prompts you to restart Clash when service settings or its YAML changed.

<details>
<summary><strong>When to use advanced settings</strong></summary>

<br>

| Setting | Effect |
| --- | --- |
| QUIC blocking | Restricts UDP/443 within the scope managed by ASClash. Check client access for apps that require QUIC after enabling it. |
| Provider files in RAM | Keeps rule sets and proxy providers in `tmpfs`. RAM contents need to be restored after a reboot. |
| Smart group weights | Shows weights on Status when the installed core supports Smart groups. |
| Download configuration from a URL | Adds the remote source selector to Configuration. |
| Fake-IP assistant | Previews a filter in the local editor. In Rule mode it can route remaining domains to Mihomo via Fake-IP. |
| Show the subscription device profile | Controls card visibility. Saved profile values and header delivery remain in effect. |
| Show the Diagnostics tab | Controls whether Diagnostics is visible in the LuCI menu. |

Smart weights visibility, subscription profile visibility, diagnostics visibility, URL downloads and Fake-IP assistant preferences save immediately. Use Save Settings for network policy changes.

</details>

## LuCI guide

| Tab | What it does |
| --- | --- |
| **Status** | Manage the core and updates, check observed interception, and inspect applied CIDR lists and Smart group weights when the core exposes that API. |
| **Configuration** | Control the service, edit local YAML, download and activate a URL configuration, manage the subscription device profile, and open the core dashboard. |
| **Settings** | Select interfaces and a proxy mode, configure DNS and device bypass and traffic bypass (subnets and source ports), and check flow offload. |
| **Diagnostics** | Inspect core, DNS, firewall and routing status, run DNS probes, and review configuration application and list processing reports. |
| **Log** | Read service and core messages and copy the visible log. |

### Reading status and applying changes

Click a subsection heading or focus it with Tab and press Enter or Space. A right-pointing arrow means the subsection is collapsed. A downward arrow means it is open. The Interfaces heading shows the mode and selected interfaces even when collapsed. AUTO follows the name detected by the router. Opening a subsection or its help does not change settings.

- **Status.** ASClash and the core have separate version checks. Expand the core source section to change sources or reinstall the core. A positive API indicator requires a confirmed reply.
- **Configuration.** On phones, use “•••” for running service actions. Expand the tools for search, wrapping and font size. “Compare with saved” (⇄) shows your edits. “What changes?” shows how ASClash prepares the YAML for the core. Previewing does not apply changes. Reload rules and groups with “Apply YAML”. Use “Apply and restart” for listener or TUN changes. Restarting interrupts active connections.
- **Settings.** The saved interception mode appears when selecting a different one. Expand devices, subnets, GitHub sources and client ports separately under Bypass. Each heading shows its entry count. Review pending changes before saving.
  - Check exemptions for Private DNS and VPN clients before blocking port 853. If the saved QUIC policy differs from the firewall reading, both states are displayed.
  - Under Resources, the Fake-IP hint is based on the available YAML. Hardware acceleration requires a separate support check and a forwarded client connection after applying changes.
  - Advanced settings (“More” on phones) groups display, subscriptions and editor assistants. Switches take effect immediately. Activate the local configuration before disabling URL downloads.
- **Diagnostics.** Totals count checks by state. One check can produce multiple messages. The issues filter includes core and URL configuration warnings. A new problem expands the affected group. Routine refresh preserves your selection. Refresh diagnostics manually for the latest operation results. Expand File maintenance to scan storage.
- **Log.** On phones, additional filters sit next to search. Pause stops display updates. Turn off automatic scrolling to read older entries while updates continue. The jump button shows the new line count. Copy a single entry or the entire filtered result.

<a id="os"></a>

## Technical reference

**On the router** · [Service](luci-app-asclash/rootfs/etc/init.d/clash) → [rules and routes](luci-app-asclash/rootfs/opt/clash/bin/clash-rules) → [LuCI diagnostics](luci-app-asclash/rootfs/www/luci-static/resources/view/asclash/diagnostics.js)

Use this section to find configuration files, understand when the firewall is rebuilt, and investigate failures. For everyday installation, start with Quick start and the LuCI tasks above.

<details>
<summary><strong>Configuration and runtime files</strong></summary>

<br>

| Path | Purpose |
| --- | --- |
| `/opt/clash/config.yaml` | Active configuration read by the installed core. |
| `/opt/clash/.config-source*.json` and `/opt/clash/.config-source-manual*.yaml` | URL source state, downloaded preview, saved local profile and its draft. |
| `/opt/clash/.subscription-profile.json` | Custom profile fields and header delivery preferences. |
| `/opt/clash/settings` | ASClash settings, including interface selection, bypass and list sources. |
| `/opt/clash/lst/` | Local lists and rule files. |
| `/opt/clash/direct-subnets-cache.json` | Local copies of external subnet lists. |
| `/opt/clash/bin/clash` | Installed core executable. |
| `/opt/clash/bin/kernel-origin.json`, `/opt/clash/bin/.kernel-pending/` and `/opt/clash/.kernel-last-config.yaml` | Installed binary origin, pending candidate and draft, and a YAML backup from before the switch. |
| `/tmp/clash/` | Generated sets, batches and reports for the running service. |

LuCI controls the OpenWrt service through `/etc/init.d/clash`. Published packages are built by the [GitHub Actions matrix](.github/workflows/build.yml). The [developer README](luci-app-asclash/src/helper/README.md) describes the Rust helper. Check scenarios are available in [`tests/`](tests/).

### Sources and package releases

- Rust lives in `main` (`luci-app-asclash/src/helper/`), Go in `legacy/go` (`luci-app-asclash/src/cidr-intersect/`). Check out a release tag to reproduce a build.
- Publish `v4.9.1.5` from `legacy/go` with four IPKs and four APKs. This release leaves Latest unchanged. Verify both `mipsel_24kc` packages. Stable Rust releases from `main` provide three IPKs and three APKs and update Latest. Before publishing Rust, verify that GitHub lists all eight Go files with SHA-256 digests. The updater needs a matching recovery package.
- Release descriptions live in `docs/releases/<tag>.md`. The first line must match `## ASClash <tag>`.
- Checks and builds run without publishing by default. To publish, manually enable `publish` in GitHub Actions and set `release-tag` to `v<PKG_VERSION>`. The updater selects GitHub release assets independently of branch names.

</details>

<details>
<summary><strong>What happens during rule refresh and restart</strong></summary>

<br>

The Rust helper `asclash-helper` reads the firewall projection of the configuration and prepares lists and nftables batches. It merges adjacent IPv4 intervals within each set in nft output and keeps the source CIDRs for reporting. Shell handles procd, locking and policy application. The router does not need a Rust compiler.

On a full start, the service validates the configuration, prepares the firewall and launches Mihomo through procd. It then verifies listeners and routes and points dnsmasq at the ready DNS listener. Providers that appear after the core launches are handled by a separate background cycle.

The complete `inet clash` policy and required `fw4` hooks are submitted in a single transaction. ASClash can update just the sets when safe and rebuilds the complete policy when necessary. A parse, generation or transaction error stops the update. If a provider is unavailable, ASClash retains the last complete set when present. Diagnostics shows the latest cycle, including cache hits and nested timings. Nested timings should not be added together.

A restart or grouped rule update can keep the live firewall when only IPv4 address lifetimes have counted down. For each affected address, positive `valid_lft` and `preferred_lft` values must decrease equally and agree with elapsed time within one second. ASClash restores the previous lifetimes in a copy of the live snapshot and verifies its checksum. The remaining checks for rules, routes and sources still apply.

The temporary file `/tmp/clash/grouped-refresh-policy.timers` stores the sample time, row numbers and lifetimes without IP addresses. Lease extensions, transitions to zero or `forever`, and changes to addresses, flags or routes do not qualify. If lifetimes differ and evidence is missing, ASClash uses the full path. The debug log identifies a successful comparison as `address lifetime countdown`.

On a full debug startup, ASClash records checksums in `/tmp/clash/grouped-refresh-policy.deps` if list sources can be confirmed. On a subsequent debug restart check, `Restart dependencies` reports source and runtime YAML plus settings (`yaml`), helper binary (`helper`), core binary (`core`), list sources (`lists`) and firewall policy (`policy`). Each field reports `same`, `changed` or `unknown` for insufficient evidence. The value `policy=countdown` denotes a verified IPv4 lifetime countdown. Lists and firewall policy use the last confirmed snapshot. Matching core bytes never bypass YAML validation by the core. Reading binaries adds debug overhead. Normal operation skips the extra checksums.

A regular restart can keep the current firewall policy and dnsmasq when the configuration and live state pass reuse checks. A full `stop` restores DNS and removes ASClash rules.

The parsed-provider cache uses file contents and parsing parameters as its key. It holds up to 64 entries and 16 MiB. A valid empty result is distinct from a read or parse failure. Large lists and intermediate batches live in `/tmp/clash`. Temporary sets and live state are separate from user files under `/opt/clash`.

</details>

## Updates, backups and removal

### Core replacement and URL configuration

On upgrades, the installer and LuCI check the candidate against the current YAML. If validation fails, the previous core stays in place. Open **Status**, review the pending core and test a draft before applying or discarding it. Switch to local configuration before activating a candidate with new YAML. On a fresh install without a core or YAML, the installer checks the executable and leaves configuration to LuCI.

Startup at boot and the current service state are tracked separately. Replacing a running core may briefly interrupt traffic. ASClash checks the procd process and its executable after startup. An unknown service state blocks replacement. If replacement fails, ASClash attempts to restore the previous core, YAML and service state. Keep the system log and the staging directory named in it if rollback is incomplete. Core rollback does not undo the package upgrade.

Downloading a URL configuration prepares a preview. Activation saves a local YAML backup and applies the validated configuration. If schedule synchronization or draft removal fails afterwards, LuCI warns that the configuration is already active. Check the active source and save the schedule again or review the retained draft. There is no need to activate again solely because of this warning.

Expand **Core and URL configuration** in **Diagnostics** to review release sources, a pending core, backups, replacement and rollback times, URL downloads, activations, failures and cron consistency. Interval times are estimates. Daily checks use the router clock. A matching cron entry does not confirm server availability.

Operation history in RAM is cleared on reboot. When a reference digest is available, the report compares the saved YAML with the last confirmed URL activation. It cannot verify the configuration in Mihomo memory. The report excludes subscription URLs, request headers and YAML text.


**App updates:** check for an update on the Status tab and install it there, or download the matching IPK/APK from Releases. **Core updates:** on the same tab, select a source and download the matching core. The auto-installer can update both components in one run.

On 24.10, refresh the package index with `opkg update` and allow for a brief service restart. On 25.12, the installer and built-in updater first check whether APK can install the local file offline. If dependencies are missing, make sure your firmware repositories are available and refresh the index with `apk update`. The updater still needs GitHub access to download the new and recovery packages.

Before upgrading, back up `/opt/clash/config.yaml`, `/opt/clash/settings` and custom lists in `/opt/clash/lst/`. If your configuration or dashboard uses symbolic links, back up their targets too. For a custom core, check that a build is available for your architecture and that it supports the APIs you use.

### File maintenance

Open **Diagnostics → File maintenance**. LuCI reads the cached report from `/tmp/asclash-maintenance.last`. Select **Scan files** to update it and expand a group to inspect files. **Remove safe files** is available only when eligible files exist. Each file is checked again before deletion.

- **Current status** shows the latest check time, files retained for review and the estimated removable size.
- **Automatic cleanup** during package installation and **Manual cleanup** each keep their own latest result, date, file count, total size and removal categories. Scanning preserves both results.
- **Operation log** lists the last 12 scans and cleanups, newest first. If cleanup failed, only successful deletions count towards its totals. A busy lock leaves the previous report intact. The log and the latest results stay in RAM until the router reboots.
- **Space used in /opt/clash** groups allocated disk blocks by category. When generating the report, `du` counts backup directories without reading file contents, following symlinks or crossing filesystem boundaries. The core and scripts contribute to total usage but are excluded from removable space. Compression and filesystem allocation can make changes in free space differ from the reported size of removed files. ASClash checks `/proc/self/mountinfo` before and after measuring usage. A nested mount (including a bind mount), an unverifiable mount table, a failed `du` or a zero total makes the breakdown unavailable. Scan again after unmounting. This affects only the storage report.

Manual package installation and the built-in updater run the same maintenance step. It only removes verified package template copies, obsolete v1 MRS cache entries and conversion scratch files in `lst/mrs_cache`. If another operation is active, retry later. The first service start after reboot and successful core installations refresh the report without a background daemon.

After an interrupted upgrade, compare the active `config.yaml` with `.config-upgrade-conflict.*` in `/opt/clash`. On retry, if the live configuration differs from the backup and cannot be verified as the package template, ASClash keeps it active and saves the earlier version separately. Back up important files before removing anything manually. A `bin/.kernel-install.*` directory may contain the only copy of your previous core.

Over SSH run `/opt/clash/bin/asclash-maintenance scan` to inspect files or `/opt/clash/bin/asclash-maintenance cleanup` to recheck and remove eligible files. The package installer uses `migrate`. Exit code 75 indicates a busy operation.

<details>
<summary><strong>What the package preserves during upgrades and retries</strong></summary>

<br>

The package retains the original `config.yaml` backup until installation completes, including a symbolic link if one is in use. It restores user files under `/opt/clash/ui`. When retrying an interrupted installation, it preserves differing versions of files. Look under `/opt/clash/.ui-upgrade-conflicts.*/` for conflict copies. Identical symbolic links share one copy.

The package installs a standard `clash-rules update` cron job for background list refreshes. Scheduled URL configuration has its own job. Disabling the schedule or uninstalling removes the applicable ASClash entries and preserves user jobs.

</details>

<details>
<summary><strong>Moving to a different OpenWrt firmware</strong></summary>

<br>

Check `sysupgrade -l`: the standard backup can include `config.yaml` while leaving out `settings`, custom lists and the core. Back those up separately. Stop ASClash before creating the final settings backup so it can restore dnsmasq's original settings. Have a package matching the new firmware's format and architecture ready. Runtime files in `/tmp/clash` are recreated on startup. Leave the internal `.dns_backup` out of a manual restore.

If the new firmware includes a DNS proxy, check which service manages dnsmasq's upstreams. Use one owner for the initial startup. Check normal DNS, DIRECT bypass and new TCP/UDP connections before testing flow offload separately.

</details>

To uninstall, use `opkg remove luci-app-asclash` or `apk del luci-app-asclash`. The `/opt/clash` directory may retain user data after removal. Back it up before manual cleanup. If you enable Mihomo's external controller, set a `secret` and restrict access to trusted networks.

ASClash is a fork of [SSClash by ZeroChaos](https://github.com/zerolabnet/SSClash), maintained by [Desonator](https://github.com/Desonator). Licensed under GNU GPL v2.

[Back to top ↑](#asclash-for-openwrt)

## ASClash package updates in LuCI

With a core installed, ASClash validates a copy of config.yaml and checks firewall preparation before installation. A failure stops the upgrade before package replacement.

The updater records service and boot state and copies YAML, settings, profile and source drafts into a private directory under /tmp. Retry if the inputs changed during validation.

After installation, ASClash checks the version, configuration and prior service state. A running core must have ready listeners, valid routing and a stable PID. The boot setting is preserved separately.

Version changes require a published package matching the installed revision with SHA-256. Free space is checked before replacement. Failed checks trigger recovery of the previous package and saved files. If recovery fails, the system log identifies the private backup. Save it before rebooting. This does not protect against power loss.

The Status page shows preparation, service checks and recovery. Successful rollback leaves the previous release installed. Check the system log before retrying a failed recovery.

A manually stopped service stays stopped independently of its boot setting. Automatic IPK recovery permits a downgrade only for the verified recovery package. Regular LuCI updates do not force downgrades.
