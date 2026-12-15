//go:build listparser

package main

import (
	"bytes"
	"testing"
)

func TestGeoBootstrapConfigIsIsolated(t *testing.T) {
	source := []byte(`
mode: global
allow-lan: true
external-controller: 0.0.0.0:9090
tun: {enable: true, auto-route: true}
dns: {enable: true, listen: "0.0.0.0:1053"}
geox-url: {geosite: "https://example.invalid/site"}
proxy-providers:
  seed:
    type: http
    url: "https://bootstrap.example/subscription"
    path: ./proxy_providers/seed.yaml
    proxy: unavailable-group
rule-providers:
  unnecessary: {type: http, url: "https://example.invalid/rules"}
rules: ["GEOSITE,private,DIRECT", "MATCH,REJECT"]
`)
	output, err := geoBootstrapConfig(t.TempDir(), t.TempDir(), source, 17999, "fixture:secret")
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"allow-lan: false", "bind-address: 127.0.0.1", "mixed-port: 17999", "routing-mark: 2", "fixture:secret", "https://bootstrap.example/subscription", "MATCH,ASClash-Geo-Bootstrap"} {
		if !bytes.Contains(output, []byte(text)) {
			t.Errorf("missing %q in %s", text, output)
		}
	}
	for _, text := range []string{"tun:", "dns:", "external-controller:", "rule-providers:", "GEOSITE,", "unavailable-group"} {
		if bytes.Contains(output, []byte(text)) {
			t.Errorf("unexpected %q in bootstrap config", text)
		}
	}
}
