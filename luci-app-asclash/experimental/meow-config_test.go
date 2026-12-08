//go:build listparser

package main

import (
	"bytes"
	"strings"
	"testing"
)

const meowMixedFixture = `tproxy-port: 7894
tun: {enable: true, stack: system, auto-route: true, dns-hijack: [any:53]}
listeners:
  - {name: local, type: mixed, port: 7890}
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.0/15
  fake-ip-filter-mode: whitelist
  fake-ip-filter: ['+.example.test', 'RULE-SET:domains']
rule-providers:
  domains: {type: file, behavior: domain, path: './domains.mrs', format: mrs}
rules:
  - AND,((IP-CIDR,192.0.2.0/24),(DST-PORT,443)),VPN
  - MATCH,DIRECT
`

func TestPreviewMeowPreservesFirewallPolicy(t *testing.T) {
	original := []byte(meowMixedFixture)
	var runtime bytes.Buffer
	if err := previewMeowConfig(bytes.NewReader(original), &runtime); err != nil {
		t.Fatal(err)
	}
	firewall, err := readFirewallConfig(bytes.NewReader(original))
	if err != nil || firewall.FilterMode != "whitelist" || len(firewall.groupedInputs) != 1 {
		t.Fatalf("unexpected original firewall projection: %#v, %v", firewall, err)
	}
	if string(original) != meowMixedFixture {
		t.Fatal("original YAML changed")
	}
	for _, fragment := range []string{"name: asclash-tproxy", "name: local", "firewall: false", "transparent: true",
		"udp: false", "device: clash-tun", "auto-route: false", "dns-hijack: []", "routing-mark: 2",
		"fake-ip-filter-mode: blacklist", "match: rule-set:domains", "match: +.example.test"} {
		if !strings.Contains(runtime.String(), fragment) {
			t.Errorf("missing %q in runtime YAML:\n%s", fragment, runtime.String())
		}
	}
	if strings.Contains(runtime.String(), "tproxy-port:") {
		t.Fatal("runtime YAML retained the Mihomo TPROXY shorthand")
	}
}

func TestPreviewMeowRejectsUnsupportedPolicy(t *testing.T) {
	for _, change := range [][2]string{
		{"fake-ip-filter-mode: whitelist", "fake-ip-filter-mode: rule"},
		{"stack: system", "stack: gvisor"},
		{"behavior: domain", "behavior: ipcidr"},
		{"  enhanced-mode: fake-ip", "  nftset: {}\n  enhanced-mode: fake-ip"},
		{"  enhanced-mode: fake-ip", "  response-rules: []\n  enhanced-mode: fake-ip"},
	} {
		var runtime bytes.Buffer
		input := strings.Replace(meowMixedFixture, change[0], change[1], 1)
		if err := previewMeowConfig(strings.NewReader(input), &runtime); err == nil || runtime.Len() != 0 {
			t.Errorf("unexpected result for %q: %v, %q", change[1], err, runtime.String())
		}
	}
}

func TestPreviewMeowConvertsPrizrakSpecificConfig(t *testing.T) {
	input := strings.Replace(meowMixedFixture, "  - {name: local, type: mixed, port: 7890}", `  - name: local
    type: mixed
    port: 7890
    users:
      - username: alice
        password: "123"
proxy-groups:
  - name: VPN
    type: smart
    proxies: [DIRECT]
    url: https://example.test/health
    uselightgbm: false
    collectdata: true
    ping-config: {sampling: 1}`, 1)
	var runtime bytes.Buffer
	if err := previewMeowConfig(strings.NewReader(input), &runtime); err != nil {
		t.Fatal(err)
	}
	for _, fragment := range []string{"type: fallback", "alice: \"123\"", "url: https://example.test/health"} {
		if !strings.Contains(runtime.String(), fragment) {
			t.Errorf("missing %q in runtime YAML", fragment)
		}
	}
	for _, field := range []string{"type: smart", "ping-config:", "uselightgbm:", "collectdata:", "username:"} {
		if strings.Contains(runtime.String(), field) {
			t.Errorf("unexpected %q in runtime YAML", field)
		}
	}
}
