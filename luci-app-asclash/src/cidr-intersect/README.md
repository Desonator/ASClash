# ASClash Go helper and inspection tools

[README для разработчиков на русском](README.ru.md) · [English project README](../../../README.en.md)

OpenWrt packages build the Go code in this directory as `cidr-intersect` and install it under `/opt/clash/lib/grouped-go/`. ASClash invokes it for configuration, list preparation and validation. The `grouped-and-*.sh` scripts are inspection tools for development and regression fixtures.

| In the repository | On the router |
| --- | --- |
| [`rootfs/`](../../rootfs/) | Paths relative to `/`. For example, `rootfs/etc/init.d/clash` installs as `/etc/init.d/clash`. |
| [`src/cidr-intersect/`](./) | `/opt/clash/lib/grouped-go/cidr-intersect` after the Go build. |
| [`po/`](../../po/) | The Russian catalog is compiled to `/usr/lib/lua/luci/i18n/asclash.ru.lmo`. |
| [`tests/`](../../../tests/) and [`tools/`](../../../tools/) | Tests, inspection scripts and prototypes run from the checkout. |

<a id="pipeline"></a>

## Firewall input and provider lists

The helper reads the firewall-relevant parts of the core's YAML and prepares IPv4 interception data when Fake-IP DNS is active and the configuration explicitly selects `blacklist`, `whitelist` or `rule`. Otherwise the firewall snapshot omits the derived interception lists. Direct-subnet bypass preparation has its own input and still runs. The running policy stays in place when preparation fails.

| Input | Effect |
| --- | --- |
| Core configuration | Supported `rules` and referenced `rule-providers` determine automatically generated selective IP-CIDR interception lists. These are internal ASClash data. |
| LuCI settings | Manual subnets, GitHub subnet lists, source ports and device bypass define independent exceptions. |

<details>
<summary>Checking a refresh</summary>

Manage interception in the core configuration. Run `/opt/clash/bin/clash-rules update` to start the regular cycle. Compare sources and conditions on Status with the last cycle in Diagnostics. If a provider is unavailable, check whether the last complete set was retained.

<details>
<summary>⚙️ From input to nftables transaction</summary>

1. [cidr-prepare.go](cidr-prepare.go) reads the firewall projection and identifies inline CIDRs, matching rule providers and separately reads source-port bypass from ASClash settings. YAML `SRC-PORT` rules stay in the core.
2. [list-parser.go](list-parser.go) decodes provider input, including supported IP-CIDR MRS lists. Provider preparation distinguishes a successfully parsed empty list from a read or parse failure.
3. Grouped AND intersects multiple IPv4 operands when required and associates the result with its protocol and destination-port conditions. The renderer can share a CIDR set across multiple conditions and merge adjacent intervals. Source CIDR counts remain available for reporting.
4. [clash-rules](../../rootfs/opt/clash/bin/clash-rules) handles the operation lock, decides whether to update sets or rebuild the policy, and applies the nftables transaction. The Go command returns data and generated rules to this caller.

</details>

</details>

**Internal mechanisms.** Generating AND output without applying it is a debugging mode. Restart tests can also bypass policy reuse. Both alter service behavior and are outside the LuCI settings. The capture scripts below are development tools.

## Configuration, DNS and LuCI

The same executable supports URL profiles, Fake-IP previews, core identification, dashboard controller discovery and direct-subnet imports. Its commands are short-lived and run when invoked by the service or LuCI helpers.

<details>
<summary>Source files and responsibilities</summary>

| Source | Responsibility |
| --- | --- |
| [config-source.go](config-source.go) | Fetches HTTPS YAML, prepares local or remote profiles and supplies subscription headers. It coordinates activation and scheduled updates with the configuration worker. Revisions include the resolved YAML target when a symbolic link is used. |
| [core-assets.go](core-assets.go) and [core-geo-proxy.go](core-geo-proxy.go) | Stage geo databases and HTTP rule providers for validation and activation. Mihomo can fetch unavailable HTTP rule sets after startup. Required geo databases can be fetched through a verified local proxy or a temporary Mihomo instance. |
| [config-memory.go](config-memory.go) | Checks available RAM for large YAML and estimates the memory needed to validate a profile with staged geo databases. |
| [meow-config.go](meow-config.go) | Identifies supported core variants and prepares compatible runtime configuration for Meow-rs. |
| [fakeip-preview.go](fakeip-preview.go) | Builds Whitelist and Rule filter proposals for the LuCI editor. The editor applies accepted proposals through its normal save path. |
| [dashboard.go](dashboard.go) | Reads dashboard enablement and HTTP/HTTPS controller addresses from the active YAML. LuCI chooses the browser URL. |
| [cidr-prepare.go](cidr-prepare.go) and [list-parser.go](list-parser.go) | Prepare and report direct-subnet caches and sets. The command dispatcher also exposes core identification and the WAN DNS probe. |

The OpenWrt entry points are [the init script](../../rootfs/etc/init.d/clash), [the configuration worker](../../rootfs/opt/clash/bin/asclash-config-save) and the other [packaged helpers](../../rootfs/opt/clash/bin/). The [Makefile](../../Makefile) builds the helper with the `listparser` tag and selects the target architecture.

</details>

The [Diagnostics view](../../rootfs/www/luci-static/resources/view/asclash/diagnostics.js) runs `asclash-api dns-diagnostics` only when requested. It reads the available local endpoints and reports fixed `example.com` queries over UDP and TCP. Application details load when opened and associate firewall list progress with the operation token. The [diagnostics regression](../../../tests/test-list-diagnostics-performance.js) covers both paths and the background polling.

## Grouped AND inspection

The inspection scripts capture the inputs and outputs of the same rule generation so regressions can be reproduced with a fixture.

<details>
<summary>Capture, checksums and verification</summary>

[grouped-and-short-lock.sh](../../../tools/grouped-and/grouped-and-short-lock.sh) drives the capture with a disposable development lock. [grouped-and-snapshot.sh](../../../tools/grouped-and/grouped-and-snapshot.sh) copies only files listed in the input manifest. It checks digests before and after the copy. [grouped-and-collect-input.sh](../../../tools/grouped-and/grouped-and-collect-input.sh) records the configuration, rule and provider evidence. The verification scripts check [snapshot consistency](../../../tools/grouped-and/grouped-and-verify-snapshot.sh), [provider-cache evidence](../../../tools/grouped-and/grouped-and-verify-provider-cache.sh) and [input evidence](../../../tools/grouped-and/grouped-and-verify-evidence.sh). Inspect captures for subscription URLs and credentials before sharing them.

Run the Go suite from this directory on Linux:

```sh
go test -mod=readonly -tags listparser ./...
```

The repository also has tests for [transactional grouped refresh](../../../tests/test-grouped-nft-refresh-transaction.sh), [provider outage](../../../tests/test-grouped-provider-outage.sh), [configuration rollback](../../../tests/test-config-save-worker.sh) and [dashboard startup](../../../tests/test-dashboard-bootstrap.js). They exercise the callers as well as the data preparation code.

</details>
