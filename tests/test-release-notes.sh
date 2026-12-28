#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
tag=v$(sed -n 's/^PKG_VERSION:=//p' luci-app-asclash/Makefile)
notes="docs/releases/$tag.md"
workflow=.github/workflows/build.yml
grep -Fq 'sh tools/release-notes.sh "$RELEASE_TAG" > release_notes.md' "$workflow"
grep -Fq 'body_path: release_notes.md' "$workflow"
for doc in README.md README.en.md; do
    grep -Fq "($notes)" "$doc"
done
sh tools/release-notes.sh "$tag" > "$work/body"
cmp "$notes" "$work/body"
mkdir -p "$work/tools" "$work/luci-app-asclash" "$work/docs/releases"
cp tools/check-release-version.sh tools/release-notes.sh "$work/tools/"
cp luci-app-asclash/Makefile "$work/luci-app-asclash/"
cd "$work"
reject() {
    if sh tools/release-notes.sh "$1" > body 2> error; then exit 1; fi
    test ! -s body
}
reject "$tag"
printf '## ASClash %s\n\n' "$tag" > "$notes"
reject "$tag"
printf '## ASClash v0.0.0\n\nWrong release\n' > "$notes"
reject "$tag"
cp "$notes" docs/releases/v0.0.0.md
reject v0.0.0
echo "Release notes match the package version and README links."
