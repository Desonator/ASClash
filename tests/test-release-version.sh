#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
check="$root/tools/check-release-version.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
printf '%s\n' 'PKG_VERSION:=4.9.0.1' 'PKG_RELEASE:=1' > "$work/Makefile"
sh "$check" v4.9.0.1 "$work/Makefile"
for tag in v4.9.0.2 4.9.0.1 v4.9.0.1-rc1 v4.9.0.1.0; do
    if sh "$check" "$tag" "$work/Makefile" > "$work/log" 2>&1; then exit 1; fi
done
printf '%s\n' 'PKG_VERSION:=4.9.0.2' >> "$work/Makefile"
if sh "$check" v4.9.0.1 "$work/Makefile" > "$work/log" 2>&1; then exit 1; fi
grep -Fq 'Cannot determine a unique PKG_VERSION' "$work/log"
echo 'Release tag must match the unique package version.'
