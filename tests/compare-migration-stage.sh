#!/bin/sh
# Both executable wrappers receive the same input path and write results to stdout.
set -eu
if [ "$#" -ne 3 ]; then
    printf '%s\n' 'Usage: compare-migration-stage.sh INPUT SHELL_WRAPPER GO_WRAPPER' >&2
    exit 2
fi
input=$1
shell_wrapper=$2
go_wrapper=$3
runs=${RUNS:-5}
timer=${TIME_BIN:-/usr/bin/time}
if ! "$timer" --version 2>/dev/null | grep -qi GNU; then
    printf '%s\n' 'GNU time is required for elapsed time and per-command peak RSS.' >&2
    exit 2
fi
work=$(mktemp -d)
trap 'rm -f "$work/shell" "$work/go"; rmdir "$work"' EXIT
LC_ALL=C
export LC_ALL
measure() {
    "$timer" -f "$1|$2|%e|%M|%x" "$3" "$input" > "$work/$2"
}
printf '%s\n' 'run|implementation|elapsed_s|max_rss_kib|exit'
run=1
while [ "$run" -le "$runs" ]; do
    if [ "$((run % 2))" -eq 1 ]; then
        measure "$run" shell "$shell_wrapper"
        measure "$run" go "$go_wrapper"
    else
        measure "$run" go "$go_wrapper"
        measure "$run" shell "$shell_wrapper"
    fi
    if ! cmp -s "$work/shell" "$work/go"; then
        printf 'Output mismatch at run %s\n' "$run" >&2
        exit 1
    fi
    run=$((run + 1))
done
