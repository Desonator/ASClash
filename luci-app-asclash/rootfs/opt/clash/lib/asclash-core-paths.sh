#!/bin/sh

# Meow restricts provider paths to its home and these explicitly selected roots.
# Use the live layout: the settings file may be saved before directory migration.
asclash_meow_safe_paths() {
    local home="$1" roots="" name target
    for name in ruleset proxy_providers; do
        target="/tmp/clash/$name"
        if [ "$(readlink "$home/$name" 2>/dev/null)" = "$target" ]; then
            roots="${roots:+$roots:}$target"
        fi
    done
    printf '%s\n' "$roots"
}
