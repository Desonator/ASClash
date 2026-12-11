#!/bin/sh
set -eu
[ "$#" -eq 2 ] || { echo 'Usage: check-release-version.sh TAG PACKAGE_MAKEFILE' >&2; exit 2; }
tag="$1"
printf '%s\n' "$tag" | grep -Eq '^v[0-9]+(\.[0-9]+){2,3}$' || {
    echo "Invalid release tag '$tag'; expected vX.Y.Z or vX.Y.Z.N" >&2
    exit 1
}
package_version=$(sed -nE 's/^[[:space:]]*PKG_VERSION[[:space:]]*:=[[:space:]]*([0-9]+(\.[0-9]+){2,3})[[:space:]]*$/\1/p' "$2")
case "$package_version" in ''|*'
'*) echo "Cannot determine a unique PKG_VERSION from $2" >&2; exit 1 ;; esac
[ "$tag" = "v$package_version" ] || {
    echo "Release tag '$tag' must match package version 'v$package_version'" >&2
    exit 1
}
