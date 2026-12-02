    local finalized_dir finalized_summary finalized_set
    finalized_dir=$(mktemp -d /tmp/clash/.grouped-finalize.XXXXXX) || return 1
    if ! profile_run grouped_finalize_go /opt/clash/lib/grouped-go/cidr-intersect finalize-grouped /tmp/clash "$finalized_dir"; then
        rm -rf "$finalized_dir"
        warn "Could not finalize grouped CIDR artifacts"
        return 1
    fi
    # Stage the summary on its destination filesystem before publishing files.
    finalized_summary="${ui_summary}.tmp.$$"
    if ! cp "$finalized_dir/fakeip-port-summary.txt" "$finalized_summary" ||
       ! rm -f /tmp/clash/fakeip_port_group_*.cidr; then
        rm -f "$finalized_summary"
        rm -rf "$finalized_dir"
        return 1
    fi
    for finalized_set in "$finalized_dir"/fakeip_port_group_set_*.cidr; do
        [ -f "$finalized_set" ] || continue
        if ! mv -f "$finalized_set" /tmp/clash/; then
            rm -f "$finalized_summary"
            rm -rf "$finalized_dir"
            return 1
        fi
    done
    if ! mv -f "$finalized_dir/fakeip_port_groups" "$metadata" ||
       ! mv -f "$finalized_summary" "$ui_summary"; then
        rm -f "$finalized_summary"
        rm -rf "$finalized_dir"
        return 1
    fi
    rm -rf "$finalized_dir" || return 1
