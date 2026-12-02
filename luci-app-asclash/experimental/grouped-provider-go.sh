prepare_grouped_text_ipcidr() {
    case "$2:$1" in
        classical:*.mrs) return 2 ;;
        classical:*|ipcidr:*) ;;
        *) return 2 ;;
    esac
    local hash=sha256sum before after
    command -v "$hash" >/dev/null 2>&1 || hash=md5sum
    before=$("$hash" < "$1") || return 1
    case "$2:$1" in
        ipcidr:*.mrs)
            extract_ipv4_cidr_from_rule_provider_file "$1" ipcidr uncached "$hash" "$before" grouped-go || return 1
            ;;
        classical:*)
            prepare_grouped_ipcidr_file "$1" grouped_provider_prepare_classical_go prepare-classical || return 1
            ;;
        *)
            prepare_grouped_ipcidr_file "$1" grouped_provider_prepare_go || return 1
            ;;
    esac
    after=$("$hash" < "$1") || return 1
    [ "$before" = "$after" ]
}

prepare_grouped_ipcidr_file() {
    local helper=/opt/clash/lib/grouped-go/cidr-intersect input="$1" stage="$2"
    shift 2
    [ -x "$helper" ] || return 1
    GOMAXPROCS=1 profile_run "$stage" run_grouped_renderer_stage \
        sh -c 'helper=$1; input=$2; shift 2; exec "$helper" "$@" < "$input"' sh "$helper" "$input" "$@"
}

filter_grouped_nested_entries() {
    local helper=/opt/clash/lib/grouped-go/cidr-intersect
    [ -x "$helper" ] || return 1
    # Open the file inside the monitored child, which runs in the background.
    GOMAXPROCS=1 profile_run grouped_nested_filter_go run_grouped_renderer_stage \
        sh -c 'exec "$1" filter-cidr < "$2"' sh "$helper" "$1"
}
