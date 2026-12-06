#!/bin/sh

# Read a top-level scalar used by the local Mihomo API helpers.
yaml_scalar() {
	awk -v wanted="$1" '
	function trim(s) {
		sub(/^[ \t]+/, "", s)
		sub(/[ \t\r]+$/, "", s)
		return s
	}
	function decode_quoted(value, quote, result, i, ch, escaped_char) {
		result = ""
		for (i = 2; i <= length(value); i++) {
			ch = substr(value, i, 1)
			if (quote == "\047" && ch == "\047" && substr(value, i + 1, 1) == "\047") {
				result = result "\047"
				i++
				continue
			}
			if (ch == quote) break
			if (quote == "\042" && ch == "\\") {
				escaped_char = substr(value, ++i, 1)
				if (escaped_char == "n") result = result "\n"
				else if (escaped_char == "r") result = result "\r"
				else if (escaped_char == "t") result = result "\t"
				else result = result escaped_char
			} else result = result ch
		}
		return result
	}
	/^[^ \t#][^:]*:/ {
		key = $0
		sub(/:.*/, "", key)
		if (key != wanted) next
		value = trim(substr($0, index($0, ":") + 1))
		quote = substr(value, 1, 1)
		if (quote == "\042" || quote == "\047") print decode_quoted(value, quote)
		else { sub(/[ \t]+#.*/, "", value); print trim(value) }
		exit
	}
	' "$CONFIG_FILE" 2>/dev/null
}
