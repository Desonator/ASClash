#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
workflow=.github/workflows/build.yml
grep -Fq 'default: false' "$workflow"
grep -Fq "if: github.event_name == 'workflow_dispatch' && inputs.publish" "$workflow"
grep -Fq 'ASCLASH_LAST_GO=4.9.1.5' install-asclash.sh
for doc in README.md README.en.md; do
    grep -Fq 'releases/tag/v4.9.1.5' "$doc"
done
arches="aarch64_cortex-a53 arm_cortex-a7_neon-vfpv4 x86_64"
if [ -f luci-app-asclash/src/helper/Cargo.toml ]; then
    [ ! -d tools/reference ]
    [ ! -d luci-app-asclash/src/cidr-intersect ]
    ! grep -q 'package_arch: "mips' "$workflow" || exit 1
    grep -Fxq 'ASCLASH_CHANNEL=stable' install-asclash.sh
    branch=main
    for doc in README.md README.en.md; do
        first=$(grep -F 'wget -O /tmp/install-asclash.sh ' "$doc" | head -n 1)
        case "$first" in
            *githubusercontent.com/Desonator/ASClash/main/install-asclash.sh*) ;;
            *) echo "Expected the stable installer first in $doc" >&2; exit 1 ;;
        esac
        grep -Fq 'githubusercontent.com/Desonator/ASClash/legacy/go/install-asclash.sh' "$doc"
    done
    grep -Fq "make_latest: 'true'" "$workflow"
else
    [ -f luci-app-asclash/src/cidr-intersect/go.mod ]
    [ ! -d tools/prototypes/rust-helper ]
    grep -Fxq 'ASCLASH_CHANNEL=legacy' install-asclash.sh
    branch=legacy/go
    grep -Fq "make_latest: 'false'" "$workflow"
    arches="$arches mipsel_24kc"
fi
[ "$(grep -Fxc "      - $branch" "$workflow")" = 2 ]
grep -Fq "in refs/heads/$branch)" "$workflow"
for arch in $arches; do
    [ "$(grep -Fc "package_arch: \"$arch\"" "$workflow")" = 2 ]
    grep -Fq "$arch)" install-asclash.sh
done
echo "Release channel and architecture checks passed"
