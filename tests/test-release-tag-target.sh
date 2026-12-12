#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
ensure="$root/tools/ensure-release-tag.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

git init -q --bare --initial-branch=main "$work/origin.git"
git init -q --initial-branch=main "$work/checkout"
cd "$work/checkout"
git config user.name 'ASClash tests'
git config user.email 'asclash-test@example.invalid'
git config commit.gpgsign false
git config tag.gpgSign false
git remote add origin "$work/origin.git"
git commit -qm 'Build commit' --allow-empty
build=$(git rev-parse HEAD)
git commit -qm 'Main moved during build' --allow-empty
new_main=$(git rev-parse HEAD)
git push -q origin main
git checkout -q --detach "$build"

sh "$ensure" v4.9.0.2 "$build"
test "$(git ls-remote origin refs/tags/v4.9.0.2 | cut -f1)" = "$build"
sh "$ensure" v4.9.0.2 "$build"

git tag -a v4.9.0.3 "$build" -m 'Correct annotated tag'
git push -q origin refs/tags/v4.9.0.3
sh "$ensure" v4.9.0.3 "$build"
git tag -a v4.9.0.4 "$new_main" -m 'Wrong annotated tag'
git push -q origin refs/tags/v4.9.0.4
if sh "$ensure" v4.9.0.4 "$build" >"$work/error" 2>&1; then exit 1; fi
grep -Fq 'refusing to publish' "$work/error"
test "$(git ls-remote origin 'refs/tags/v4.9.0.4^{}' | cut -f1)" = "$new_main"

if sh "$ensure" v4.9.0.5 "$new_main" >"$work/error" 2>&1; then exit 1; fi
grep -Fq 'does not match build commit' "$work/error"
test -z "$(git ls-remote origin refs/tags/v4.9.0.5)"

git remote set-url origin "$work/missing.git"
if sh "$ensure" v4.9.0.6 "$build" >"$work/error" 2>&1; then exit 1; fi
echo 'Release tags stay tied to the build commit and mismatches abort.'
