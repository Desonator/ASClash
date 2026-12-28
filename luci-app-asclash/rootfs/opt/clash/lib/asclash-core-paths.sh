#!/bin/sh

# The source may already contain a saved draft that is not running.
asclash_active_config() {
    if [ -f /tmp/clash/.native-runtime.yaml ] && [ ! -f /tmp/clash/.meow-runtime.yaml ]; then
        printf '%s\n' /tmp/clash/.native-runtime.yaml
    else
        printf '%s/config.yaml\n' "$1"
    fi
}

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
