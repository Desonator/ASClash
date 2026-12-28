#!/bin/sh
set -eu
tag=${1:?Expected a release tag}
sh tools/check-release-version.sh "$tag" luci-app-asclash/Makefile
notes="docs/releases/$tag.md"
if [ ! -s "$notes" ] || [ "$(head -n 1 "$notes")" != "## ASClash $tag" ] ||
   ! tail -n +2 "$notes" | grep -q '[^[:space:]]'; then
    echo "Missing or invalid release notes for $tag in $notes" >&2
    exit 1
fi
cat "$notes"
