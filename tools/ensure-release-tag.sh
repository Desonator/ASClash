#!/bin/sh
set -eu

[ "$#" -eq 2 ] || { echo 'Usage: ensure-release-tag.sh TAG BUILD_COMMIT' >&2; exit 2; }
tag=$1
commit=$2
ref="refs/tags/$tag"

git check-ref-format "$ref"
if [ "$commit" != "$(git rev-parse --verify HEAD)" ]; then
    echo "Release checkout does not match build commit $commit" >&2
    exit 1
fi

remote_tag_commit() {
    refs=$(git ls-remote origin "$ref" "$ref^{}") || return 1
    printf '%s\n' "$refs" | awk -v ref="$ref" '
        $2 == ref { direct = $1 }
        $2 == ref "^{}" { peeled = $1 }
        END { print (peeled == "" ? direct : peeled) }
    '
}

actual=$(remote_tag_commit)
if [ -z "$actual" ]; then
    # Create the tag on the build commit before the release API sees it.
    # Never force: a concurrent tag pointing elsewhere must stop publication.
    git push origin "$commit:$ref"
    actual=$(remote_tag_commit)
fi

if [ "$actual" != "$commit" ]; then
    echo "Release tag $tag points to ${actual:-nothing}, expected $commit; refusing to publish" >&2
    exit 1
fi
printf 'Release tag %s verified at %s\n' "$tag" "$commit"
