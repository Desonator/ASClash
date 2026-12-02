intersect_ipv4_cidr_files() {
    local helper=/opt/clash/lib/grouped-go/cidr-intersect
    if [ -x "$helper" ] &&
        GOMAXPROCS=1 profile_run grouped_cidr_intersect_go run_grouped_renderer_stage \
            "$helper" intersect-cidr "$1" "$2"; then
        return 0
    fi
    warn "Grouped CIDR Go helper missing or failed"
    return 3
}
