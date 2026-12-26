//go:build goand

package main

import "strings"

// Control for the Rust experiment. Fall back to the full parser for
// anything outside the same small grammar as simple_fields.
func simpleAND(body string) (string, string, string) {
	if !strings.HasPrefix(body, "((") || !strings.HasSuffix(body, "))") || len(body) < 4 {
		return "", "", ""
	}
	ip, network, port := "", "*", ""
	body = body[2 : len(body)-2]
	for {
		leaf, rest, more := strings.Cut(body, "),(")
		key, value, ok := strings.Cut(leaf, ",")
		if !ok || value == "" {
			return "", "", ""
		}
		switch {
		case key == "IP-CIDR" && ip == "" && strings.Contains(value, "/"):
			if _, ok := parseCanonicalIPv4Range(value); !ok {
				return "", "", ""
			}
			ip = value
		case key == "NETWORK" && network == "*" && (value == "tcp" || value == "udp"):
			network = value
		case key == "DST-PORT" && port == "" && strings.Trim(value, "0123456789") == "":
			port = value
		default:
			return "", "", ""
		}
		if !more {
			break
		}
		body = rest
	}
	if network == "*" && port == "" {
		return "", "", ""
	}
	return ip, network, port
}
