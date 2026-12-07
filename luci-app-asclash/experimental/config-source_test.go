//go:build listparser

package main

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSourceRequestProfile(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("core") != "prizrak-core" || r.URL.Query().Get("version") != "v1.2.3+build" ||
			r.UserAgent() != "Router/prizrak-core/v1.2.3+build" || r.Header.Get("x-hwid") != "router-test01" {
			t.Errorf("unexpected profile in request: %s", r.URL.Path)
		}
		if r.URL.Path == "/denied" {
			w.Header().Set("x-hwid-max-devices-reached", "true")
		}
		fmt.Fprintln(w, "mode: rule")
	}))
	defer server.Close()
	profile := configSourceProfile{URL: server.URL + "/ok?core={core}&version={version}", UserAgent: "Router/{core}/{version}",
		HWID: "router-test01", SendHWID: true}
	core := installedCoreStatus{Kind: "prizrak", Version: "v1.2.3+build"}
	if output, err := fetchSourceYAML(profile, core, server.Client()); err != nil || !bytes.Contains(output, []byte("mode: rule")) {
		t.Fatalf("source download: %q, %v", output, err)
	}
	profile.URL = strings.Replace(profile.URL, "/ok", "/denied", 1)
	if _, err := fetchSourceYAML(profile, core, server.Client()); err == nil || !strings.Contains(err.Error(), "max-devices") {
		t.Fatalf("device limit: %v", err)
	}
	if automaticSourceHWID("AA:BB:CC:DD:EE:FF\n") == "" || automaticSourceHWID("") != "" {
		t.Fatal("unexpected automatic HWID validation")
	}
}

func TestSourceMergeAndFirewallProjection(t *testing.T) {
	current := []byte("tproxy-port: 7894\nrouting-mark: 2\ntun: {enable: true, device: clash-tun, stack: system}\nlisteners: [{name: asclash-redir, type: redir, port: 17893}]\n")
	source := []byte("mode: rule\ntproxy-port: 9876\nrouting-mark: 99\nproxy-groups: [{name: smart, type: smart}]\nlisteners: [{name: custom, type: mixed, port: 7777}]\nrule-providers: {sample: {type: file, behavior: ipcidr, path: ./ruleset/sample.yaml}}\nrules: ['RULE-SET,sample,smart', 'MATCH,DIRECT']\n")
	result, err := mergeSourceSettings(source, current, configSourceProfile{})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"tproxy-port: 7894", "routing-mark: 2", "device: clash-tun", "name: asclash-redir", "name: custom", "type: smart", "path: ./ruleset/sample.yaml"} {
		if !strings.Contains(string(result), want) {
			t.Errorf("merged YAML missing %q:\n%s", want, result)
		}
	}
	if _, err := readFirewallConfig(bytes.NewReader(result)); err != nil {
		t.Fatalf("firewall projection: %v", err)
	}
	if _, err := mergeSourceSettings([]byte("<html>"), current, configSourceProfile{}); err == nil {
		t.Fatal("HTML accepted as YAML")
	}
}

func TestSourceProviderHWIDLeavesExplicitHeaders(t *testing.T) {
	source := []byte(`proxy-providers:
  remote: {type: http, url: "https://example.test/a"}
  custom: {type: http, header: {User-Agent: [custom]}}
  local: {type: file, path: local.yaml}
`)
	profile := configSourceProfile{ProviderHWID: true, HWID: "router-test01", UserAgent: "ASClash/mihomo", DeviceOS: "OpenWrt"}
	result, err := mergeSourceSettings(source, []byte("mode: rule\n"), profile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(result), "router-test01") != 1 || !strings.Contains(string(result), "User-Agent: [custom]") {
		t.Fatalf("unexpected provider headers:\n%s", result)
	}
}
