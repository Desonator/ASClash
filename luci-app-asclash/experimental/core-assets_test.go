//go:build listparser

package main

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNativeConfigUsesSelectedInterceptionMode(t *testing.T) {
	raw := []byte("mode: rule\ntproxy-port: 8888\ntun: {device: nikki, mtu: 1280}\nlisteners: [{name: custom, type: socks, port: 8899}]\n")
	for _, mode := range []string{"tproxy", "tun", "mixed", "redirect_tproxy", "redirect_tun"} {
		t.Run(mode, func(t *testing.T) {
			settings := []byte("PROXY_MODE=" + mode + "\nTUN_STACK=gvisor\n")
			output, err := normalizeCoreMode(raw, settings)
			if err != nil {
				t.Fatal(err)
			}
			for _, check := range []struct {
				value string
				want  bool
			}{
				{"routing-mark: 2", true},
				{"nikki", false},
				{"name: custom", true},
				{"clash-tun", mode == "tun" || mode == "mixed" || mode == "redirect_tun"},
				{"tproxy-port: 7894", mode == "tproxy" || mode == "mixed" || mode == "redirect_tproxy"},
				{"name: asclash-redir", strings.HasPrefix(mode, "redirect_")},
			} {
				if bytes.Contains(output, []byte(check.value)) != check.want {
					t.Errorf("unexpected %q in %s", check.value, output)
				}
			}
			again, err := normalizeCoreMode(output, settings)
			if err != nil || !bytes.Equal(again, output) {
				t.Fatalf("effective YAML changed on a second preparation: %v", err)
			}
		})
	}
}

func TestCoreAssetPreloadOfflineRollbackAndCleanup(t *testing.T) {
	root := t.TempDir()
	write := func(path, data string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	assertFile := func(path, wanted string) {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil || string(data) != wanted {
			t.Fatalf("%s: got %q, err %v", filepath.Base(path), data, err)
		}
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sites":
			fmt.Fprint(w, "fixture-geosite")
		case "/rules":
			if r.Header.Get("User-Agent") != "ASClash fixture" {
				http.Error(w, "missing header", http.StatusBadRequest)
				return
			}
			fmt.Fprint(w, "payload:\n  - DOMAIN,example.test\n")
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	config := fmt.Sprintf(`mode: rule
tun: {enable: true, device: nikki, auto-route: true, mtu: 1280}
geox-url: {geosite: %s/sites}
rule-providers:
  fixture:
    type: http
    behavior: classical
    url: %s/rules
    path: ./ruleset/user.yaml
    header: {User-Agent: [ASClash fixture]}
rules: ["GEOSITE,avito,DIRECT", "RULE-SET,fixture,DIRECT", "MATCH,DIRECT"]
`, server.URL, server.URL)
	configPath := filepath.Join(root, "config.yaml")
	settings := filepath.Join(root, "settings")
	legacy := filepath.Join(root, "ruleset", "unmanaged.yaml")
	write(configPath, config)
	write(settings, "PROXY_MODE=mixed\nTUN_STACK=gvisor\n")
	write(legacy, "preserve user file")
	stage := t.TempDir()
	if err := prepareCoreAssets(root, configPath, settings, stage); err != nil {
		t.Fatal(err)
	}
	assertFile(configPath, config)
	server.Close()

	cold := t.TempDir()
	if err := prepareCoreAssets(cold, configPath, settings, t.TempDir()); err == nil {
		t.Fatal("uncached assets were accepted offline")
	}
	offline := t.TempDir()
	if err := prepareCoreAssets(root, configPath, settings, offline); err != nil {
		t.Fatalf("warm cache failed offline: %v", err)
	}
	if err := activateCoreAssets(root, offline); err != nil {
		t.Fatal(err)
	}
	assertFile(filepath.Join(root, "GeoSite.dat"), "fixture-geosite")
	active, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"clash-tun", "auto-route: false", "stack: gvisor", "mtu: 1280", "routing-mark: 2", coreAssetDir} {
		if !bytes.Contains(active, []byte(value)) {
			t.Fatalf("normalized YAML missing %q", value)
		}
	}
	if err := rollbackCoreAssets(root, offline); err != nil {
		t.Fatal(err)
	}
	assertFile(configPath, config)
	if _, err := os.Stat(filepath.Join(root, "GeoSite.dat")); !os.IsNotExist(err) {
		t.Fatalf("newly introduced GeoSite survived rollback: %v", err)
	}

	orphan := filepath.Join(root, coreAssetDir, "rules", strings.Repeat("1", 64)+".yaml")
	write(orphan, "orphan")
	if err := activateCoreAssets(root, stage); err != nil {
		t.Fatal(err)
	}
	if err := commitCoreAssets(root, stage); err != nil {
		t.Fatal(err)
	}
	if err := checkLiveCoreAssets(root); err != nil {
		t.Fatalf("unchanged assets should allow reload: %v", err)
	}
	assertFile(legacy, "preserve user file")
	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Fatalf("obsolete managed asset survived cleanup: %v", err)
	}
	write(configPath, "mode: rule\nrules: [MATCH,DIRECT]\n")
	withoutGeo := t.TempDir()
	if err := prepareCoreAssets(root, configPath, settings, withoutGeo); err != nil {
		t.Fatal(err)
	}
	if err := activateCoreAssets(root, withoutGeo); err != nil {
		t.Fatal(err)
	}
	if err := commitCoreAssets(root, withoutGeo); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "GeoSite.dat")); !os.IsNotExist(err) {
		t.Fatalf("unused managed GeoSite survived successful startup: %v", err)
	}
}

func TestUnavailableHTTPRuleProviderCanBeLoadedByCore(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "blocked", http.StatusForbidden)
	}))
	defer server.Close()

	root, stage := t.TempDir(), t.TempDir()
	config := fmt.Sprintf(`rule-providers:
  fixture:
    type: http
    behavior: classical
    url: %s/list
    proxy: BOOTSTRAP
rules: ["RULE-SET,fixture,DIRECT", "MATCH,DIRECT"]
`, server.URL)
	configPath := filepath.Join(root, "config.yaml")
	if err := os.WriteFile(configPath, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	if err := prepareCoreAssets(root, configPath, filepath.Join(root, "settings"), stage); err != nil {
		t.Fatal(err)
	}
	set, err := readCoreAssetSet(filepath.Join(stage, "assets.json"))
	if err != nil || len(set.Rules) != 1 || !set.PendingRules[set.Rules[0]] {
		t.Fatalf("provider must remain tracked while awaiting its download: %+v, %v", set, err)
	}
	if err := activateCoreAssets(root, stage); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, set.Rules[0])
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("missing provider must not be replaced by an empty placeholder: %v", err)
	}
	data, err := os.ReadFile(configPath)
	if err != nil || !bytes.Contains(data, []byte("proxy: BOOTSTRAP")) {
		t.Fatalf("provider proxy missing after activation: %s, %v", data, err)
	}
	if err := os.WriteFile(path, []byte("payload: [DOMAIN,example.test]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := commitCoreAssets(root, stage); err != nil {
		t.Fatal(err)
	}
	if err := checkLiveCoreAssets(root); err != nil {
		t.Fatalf("cleanup lost the provider acquired by the core: %v", err)
	}
}
