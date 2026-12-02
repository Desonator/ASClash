render_grouped_port_nft_batch() {
    local batch="$1" udp_mark="$2" helper=/opt/clash/lib/grouped-go/cidr-intersect
    [ -x "$helper" ] || return 1
    (
        ulimit -f 8192 &&
        GOMAXPROCS=1 profile_run grouped_nft_render_go run_grouped_renderer_stage \
            "$helper" render-grouped /tmp/clash "$MARK_TPROXY" "$udp_mark"
    ) > "$batch" && [ -s "$batch" ]
}
