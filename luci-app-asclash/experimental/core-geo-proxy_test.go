//go:build listparser

package main

import (
	"bytes"
	"os"
	"path/filepath"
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

func TestGeoSelectExistingProxy(t *testing.T) {
	cases := []struct {
		name, config, endpoint string
		owned                  bool
	}{
		{"dedicated", "listeners: [{name: asclash-geo-preload, type: mixed, listen: 127.0.0.1, port: 17887, users: [{username: test, password: fixture}]}]", "http://test:fixture@127.0.0.1:17887", true},
		{"dedicated socks", "listeners: [{name: asclash-geo-preload, type: socks, listen: 127.0.0.1, port: 17887, users: [{username: test, password: fixture}]}]", "socks5h://test:fixture@127.0.0.1:17887", true},
		{"legacy", "mixed-port: 17887", "http://127.0.0.1:17887", true},
		{"unrelated LAN", "listeners: [{name: Local-Games, type: mixed, listen: 192.168.1.1, port: 7777}]", "", true},
		{"explicit wildcard", "mixed-port: 17887\nlisteners: [{name: asclash-geo-preload, type: mixed, listen: 0.0.0.0, port: 17887}]", "", true},
		{"not owned", "listeners: [{name: asclash-geo-preload, type: mixed, listen: 127.0.0.1, port: 17887, users: [{username: test, password: fixture}]}]", "", false},
		{"no credentials", "listeners: [{name: asclash-geo-preload, type: mixed, listen: 127.0.0.1, port: 17887}]", "", true},
		{"duplicate", "listeners: [{name: asclash-geo-preload}, {name: asclash-geo-preload}]", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := geoSelectExistingProxy([]byte(tc.config), func(port int, strict bool) bool {
				if port != 17887 || strict == (tc.name == "legacy") {
					t.Fatalf("unexpected verification request: %d, strict=%v", port, strict)
				}
				return tc.owned
			})
			if tc.endpoint == "" {
				if err == nil {
					t.Fatal("unsafe or unavailable listener accepted")
				}
				return
			}
			if err != nil || got.String() != tc.endpoint {
				t.Fatalf("unexpected endpoint %v: %v", got, err)
			}
		})
	}
}

func TestGeoBootstrapProviderCopyAndMemory(t *testing.T) {
	root, stage := t.TempDir(), t.TempDir()
	for _, folder := range []string{"proxy-providers", "proxy_providers"} {
		source := filepath.Join(root, folder, "seed.yaml")
		if err := os.Mkdir(filepath.Dir(source), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(source, []byte("original"), 0600); err != nil {
			t.Fatal(err)
		}
		cache := geoBootstrapCachePath(root, filepath.Join(folder, "seed.yaml"))
		if cache == "" {
			t.Fatal("supported cache folder ignored")
		}
		out := filepath.Join(stage, folder, "seed.yaml")
		if err := geoBootstrapCopy(cache, out); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(out, []byte("changed"), 0600); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(source)
		if err != nil || string(data) != "original" {
			t.Fatal("bootstrap wrote into active cache")
		}
	}
	input := filepath.Join(stage, "meminfo")
	for _, tc := range []struct {
		data  string
		ready bool
	}{
		{"MemAvailable: 32767 kB\n", false},
		{"MemAvailable: 32768 kB\n", true},
		{"MemFree: 65536 kB\n", false},
	} {
		if err := os.WriteFile(input, []byte(tc.data), 0600); err != nil {
			t.Fatal(err)
		}
		if (geoBootstrapCheckMemory(input) == nil) != tc.ready {
			t.Fatalf("unexpected result for %q", tc.data)
		}
	}
}
