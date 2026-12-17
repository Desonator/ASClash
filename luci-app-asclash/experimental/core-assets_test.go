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
	"sync/atomic"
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
	set, err := readCoreAssetSet(filepath.Join(stage, "assets.json"))
	if err != nil {
		t.Fatal(err)
	}
	geoCache := filepath.Join(root, set.Geo["GeoSite.dat"])
	if _, err := os.Stat(geoCache); !os.IsNotExist(err) {
		t.Fatalf("unvalidated geo asset is already in cache: %v", err)
	}
	if err := cacheValidatedGeoAssets(root, stage); err != nil {
		t.Fatal(err)
	}
	assertFile(geoCache, "fixture-geosite")
	a, errA := os.Stat(geoCache)
	b, errB := os.Stat(filepath.Join(stage, "GeoSite.dat"))
	if errA != nil || errB != nil || !os.SameFile(a, b) {
		t.Fatal("validated database should not be copied again")
	}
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

func TestCommitCoreAssetsWithoutAnyPreloadedFiles(t *testing.T) {
	root, stage := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(stage, "assets.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := commitCoreAssets(root, stage); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, coreAssetDir, "active.json")); err != nil {
		t.Fatal(err)
	}
}

func TestNormalizeCoreModeEmitsFirewallRedirectMarkers(t *testing.T) {
	for _, raw := range []string{"mode: rule\n", "mode: rule\nlisteners: [{type: redir, name: asclash-redir, listen: 0.0.0.0, port: 17893}]\n"} {
		settings := []byte("PROXY_MODE=redirect_tproxy\n")
		got, err := normalizeCoreMode([]byte(raw), settings)
		if err != nil {
			t.Fatal(err)
		}
		text := string(got)
		begin := strings.Index(text, "# "+sourceRedirBegin)
		end := strings.Index(text, "# "+sourceRedirEnd)
		if begin < 0 || end <= begin || !strings.Contains(text[begin:end], "- name: asclash-redir") {
			t.Fatalf("expected the firewall-readable listener inside its markers: %s", got)
		}
		next, err := normalizeCoreMode(got, settings)
		if err != nil || !bytes.Equal(got, next) {
			t.Fatalf("managed listener did not remain stable: %v\n%s", err, next)
		}
	}
}

func TestCoreAssetDiscoveryFollowsYAMLAliases(t *testing.T) {
	raw := []byte("shared: &geo [GEOSITE,cn,DIRECT]\nsite: &site 'GEOSITE,cn,DIRECT'\n" +
		"rules: [*site, 'MATCH,DIRECT']\n" +
		"filters: &filters ['geoip:cn']\ndns: {fake-ip-filter: *filters}\n")
	_, assets, err := collectCoreAssets(raw)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]int{}
	for _, a := range assets {
		found[a.Path]++
	}
	if found["GeoSite.dat"] != 1 || found["geoip.metadb"] != 1 || len(found) != 2 {
		t.Fatalf("wrong aliased geodata discovery: %v", found)
	}
}

func TestRuleProviderAssetsResolveYAMLMerge(t *testing.T) {
	const explicit = `type: http, behavior: ipcidr, format: mrs, url: https://example.test/selected, proxy: DIRECT, path: ./ruleset/old.mrs, header: {User-Agent: [ASClash]}`
	reference := []byte("rule-providers: {example: {" + explicit + "}}\n")
	_, expected, err := collectCoreAssets(reference)
	if err != nil || len(expected) != 1 {
		t.Fatalf("explicit provider: %v, %v", expected, err)
	}
	for _, tc := range []struct{ name, yaml string }{
		{"inherited fields", `shared: &provider {` + explicit + `}
rule-providers:
  example: {<<: *provider}
`},
		{"sequence precedence and explicit override", `first: &first {type: http, behavior: ipcidr, format: mrs, proxy: DIRECT, path: ./ruleset/old.mrs}
second: &second {behavior: domain, format: yaml, header: {User-Agent: [ASClash]}, url: https://example.test/fallback}
rule-providers:
  example: {<<: [*first, *second], url: https://example.test/selected}
`},
		{"direct alias", `shared: &provider {` + explicit + `}
rule-providers:
  example: *provider
`},
		{"anchored provider", `rule-providers:
  example: &provider {` + explicit + `}
shared: *provider
`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, assets, err := collectCoreAssets([]byte(tc.yaml))
			if err != nil || len(assets) != 1 {
				t.Fatalf("provider assets: %v, %v", assets, err)
			}
			asset := assets[0]
			if asset.Path != expected[0].Path || asset.URL != expected[0].URL ||
				asset.Legacy != "./ruleset/old.mrs" || asset.Headers.Get("User-Agent") != "ASClash" {
				t.Fatalf("unexpected effective asset: %+v", asset)
			}
			firewall, err := readFirewallConfig(bytes.NewReader(out))
			if err != nil || len(firewall.Providers) != 1 || firewall.Providers[0].Path != "./"+asset.Path ||
				firewall.Providers[0].Type != "http" || firewall.Providers[0].Behavior != "ipcidr" {
				t.Fatalf("firewall interpreted the normalized provider differently: %+v, %v\n%s", firewall.Providers, err, out)
			}
			root, err := sourceYAMLMapping(out)
			if err != nil {
				t.Fatal(err)
			}
			if shared := sourceYAMLField(root, "shared"); shared != nil {
				var original map[string]any
				if err := shared.Decode(&original); err != nil || original["path"] != "./ruleset/old.mrs" {
					t.Fatalf("shared provider path was changed: %v, %v\n%s", original, err, out)
				}
			}
			again, _, err := collectCoreAssets(out)
			if err != nil || !bytes.Equal(out, again) {
				t.Fatalf("normalization changed its output on the second pass: %v\n%s", err, again)
			}
		})
	}
}

func TestRuleProviderAssetsRejectCyclicMerge(t *testing.T) {
	config := []byte("rule-providers:\n  example: &provider {<<: *provider, type: http}\n")
	if _, _, err := collectCoreAssets(config); err == nil {
		t.Fatal("cyclic provider merge was accepted")
	}
}

func TestValidatedGeoCacheRepairsEmptyEntry(t *testing.T) {
	root, stage := t.TempDir(), t.TempDir()
	rel := filepath.Join(coreAssetDir, "geo", strings.Repeat("a", 64))
	dst := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(dst), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, nil, 0600); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(stage, "GeoSite.dat")
	if err := os.WriteFile(src, []byte("validated fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	manifest := fmt.Sprintf("{\"geo\":{\"GeoSite.dat\":%q}}", rel)
	if err := os.WriteFile(filepath.Join(stage, "assets.json"), []byte(manifest), 0600); err != nil {
		t.Fatal(err)
	}
	if err := cacheValidatedGeoAssets(root, stage); err != nil {
		t.Fatal(err)
	}
	a, err := os.Stat(src)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.Stat(dst)
	if err != nil || !os.SameFile(a, b) {
		t.Fatalf("repaired entry is not a hard link: %v", err)
	}
	if err := os.Remove(dst); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(src, dst); err != nil {
		t.Fatal(err)
	}
	if err := cacheValidatedGeoAssets(root, stage); err == nil {
		t.Fatal("silently accepted symlink")
	}
	if target, err := os.Readlink(dst); err != nil || target != src {
		t.Fatalf("unsupported entry changed: %q %v", target, err)
	}
}

func TestCoreAssetCheckOnlyDoesNotFillPersistentCache(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "fixture data")
	}))
	defer server.Close()
	root := t.TempDir()
	settings, candidate := filepath.Join(root, "settings"), filepath.Join(root, "candidate.yaml")
	for i := 0; i < 4; i++ {
		cfg := fmt.Sprintf("geox-url: {geosite: '%s/geo/%d'}\n"+
			"rule-providers: {fixture: {type: http, behavior: classical, url: '%s/rules/%d'}}\n"+
			"rules: ['GEOSITE,cn,DIRECT', 'RULE-SET,fixture,DIRECT', 'MATCH,DIRECT']\n", server.URL, i, server.URL, i)
		if err := os.WriteFile(candidate, []byte(cfg), 0600); err != nil {
			t.Fatal(err)
		}
		stage := t.TempDir()
		if err := prepareCoreAssetsWithProxy(root, candidate, settings, stage, nil, true); err != nil {
			t.Fatal(err)
		}
		set, err := readCoreAssetSet(filepath.Join(stage, "assets.json"))
		if err != nil || len(set.Rules) != 1 || !coreAssetAvailable(filepath.Join(stage, set.Rules[0])) ||
			!coreAssetAvailable(filepath.Join(stage, "GeoSite.dat")) {
			t.Fatalf("preview did not stage fresh assets: %+v %v", set, err)
		}
		if _, err := os.Stat(filepath.Join(root, coreAssetDir)); !os.IsNotExist(err) {
			t.Fatalf("preview created a persistent cache: %v", err)
		}
	}
}

func TestASClashNetworkFieldsKeepYAMLOrder(t *testing.T) {
	active := []byte("routing-mark: 2\ntproxy-port: 7894\nlisteners: [{name: asclash-redir, type: redir, listen: 0.0.0.0, port: 17893}]\n")
	for _, tc := range []struct {
		name, input, order string
	}{
		{"before-dns", "mode: rule\ndns: {enable: false}\nrules: ['MATCH,DIRECT']\n", "mode routing-mark tproxy-port listeners dns rules"},
		{"existing-listeners", "mode: rule\ndns: {enable: false}\n# user listeners\nlisteners: [{name: custom, type: mixed, port: 7777}]\nrules: ['MATCH,DIRECT']\n", "mode dns routing-mark tproxy-port listeners rules"},
		{"existing-empty-listeners", "mode: rule\nlisteners: []\ndns: {enable: false}\nrules: ['MATCH,DIRECT']\n", "mode routing-mark tproxy-port listeners dns rules"},
		{"no-dns", "mode: rule\nrules: ['MATCH,DIRECT']\n", "mode routing-mark tproxy-port listeners rules"},
	} {
		for _, entry := range []string{"normalize", "merge"} {
			t.Run(entry+"/"+tc.name, func(t *testing.T) {
				apply := func(input []byte) ([]byte, error) {
					if entry == "merge" {
						return mergeSourceSettings(input, active, configSourceProfile{})
					}
					return normalizeCoreMode(input, []byte("PROXY_MODE=redirect_tproxy\n"))
				}
				out, err := apply([]byte(tc.input))
				if err != nil {
					t.Fatal(err)
				}
				doc, err := sourceYAMLMapping(out)
				if err != nil {
					t.Fatal(err)
				}
				var keys []string
				for i := 0; i < len(doc.Content); i += 2 {
					keys = append(keys, doc.Content[i].Value)
				}
				if got := strings.Join(keys, " "); got != tc.order {
					t.Fatalf("key order = %s; want %s\n%s", got, tc.order, out)
				}
				if strings.Contains(tc.input, "# user listeners") &&
					(!bytes.Contains(out, []byte("# user listeners")) || !bytes.Contains(out, []byte("name: custom"))) {
					t.Fatalf("custom listener/comment lost:\n%s", out)
				}
				begin, end := bytes.Index(out, []byte(sourceRedirBegin)), bytes.Index(out, []byte(sourceRedirEnd))
				if begin < 0 || end <= begin || !bytes.Contains(out[begin:end], []byte("name: asclash-redir")) || bytes.Contains(out[begin:end], []byte("dns:")) {
					t.Fatalf("redirect markers misplaced:\n%s", out)
				}
				if entry == "normalize" {
					repeated, err := apply(out)
					if err != nil || !bytes.Equal(out, repeated) {
						t.Fatalf("normalization is not stable: %v\n%s\n%s", err, out, repeated)
					}
				}
			})
		}
	}
}

func TestASClashYAMLNotesOnlyDescribeActualEdits(t *testing.T) {
	raw := []byte("mode: rule\nrouting-mark: 5 # local note\ntun: {enable: true, device: nikki, stack: system, mtu: 1280}\n" +
		"dns: {enable: true, listen: '127.0.0.1:7874'}\nrules: ['MATCH,DIRECT']\n")
	flags := []byte("PROXY_MODE=redirect_tun\n")
	got, err := normalizeCoreMode(raw, flags)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ASClash: changed routing-mark", "ASClash: changed tun.device", "ASClash: added tun.auto-route", "# local note", sourceRedirBegin, sourceRedirEnd} {
		if !bytes.Contains(got, []byte(want)) {
			t.Fatalf("missing %q:\n%s", want, got)
		}
	}
	for _, unwanted := range []string{"ASClash: changed tun.mtu", "ASClash: added tun.mtu", "ASClash: changed tun.enable", "ASClash: changed dns.listen"} {
		if bytes.Contains(got, []byte(unwanted)) {
			t.Fatalf("unexpected %q:\n%s", unwanted, got)
		}
	}
	again, err := normalizeCoreMode(got, flags)
	if err != nil || !bytes.Equal(again, got) {
		t.Fatalf("notes changed on second apply: %v\n%s", err, again)
	}
	switched, err := normalizeCoreMode(got, []byte("PROXY_MODE=tproxy\n"))
	if err != nil || !bytes.Contains(switched, []byte("ASClash: removed tun")) || !bytes.Contains(switched, []byte("ASClash: removed listeners.asclash-redir")) {
		t.Fatalf("removed fields not noted: %v\n%s", err, switched)
	}
	restored, err := normalizeCoreMode(switched, flags)
	if err != nil || bytes.Contains(restored, []byte("ASClash: removed tun")) ||
		bytes.Contains(restored, []byte("ASClash: removed listeners.asclash-redir")) {
		t.Fatalf("obsolete notes left after restoring fields: %v\n%s", err, restored)
	}
}

func TestHTTPRuleProviderManagedPathNote(t *testing.T) {
	raw := []byte("rule-providers:\n  sample: {type: http, behavior: ipcidr, url: 'https://example.test/list?token=placeholder', path: ./user.yaml}\n" +
		"  own: {type: file, behavior: ipcidr, path: ./local.yaml}\nrules: ['MATCH,DIRECT']\n")
	got, _, err := collectCoreAssets(raw)
	if err != nil || bytes.Count(got, []byte("ASClash: changed rule-providers.path")) != 1 ||
		!bytes.Contains(got, []byte("path: ./local.yaml")) || bytes.Contains(got, []byte("ASClash: changed rule-providers.path ./user.yaml")) {
		t.Fatalf("wrong provider note: %v\n%s", err, got)
	}
	repeated, _, err := collectCoreAssets(got)
	if err != nil || !bytes.Equal(repeated, got) {
		t.Fatalf("path note duplicated: %v\n%s", err, repeated)
	}
}

func TestOneCheckedProviderSnapshotForDuplicateSources(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		fmt.Fprintln(w, "payload: ['DOMAIN,example.test']")
	}))
	defer srv.Close()
	root, stage := t.TempDir(), t.TempDir()
	config := filepath.Join(root, "config.yaml")
	settings := filepath.Join(root, "settings")
	raw := fmt.Sprintf("rule-providers:\n  a: {type: http, behavior: classical, url: %s/list}\n"+
		"  b: {type: http, behavior: classical, url: %s/list}\nrules: ['MATCH,DIRECT']\n", srv.URL, srv.URL)
	if err := os.WriteFile(config, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	if err := prepareCoreAssetsWithProxy(root, config, settings, stage, nil, true); err != nil {
		t.Fatal(err)
	}
	set, err := readCoreAssetSet(filepath.Join(stage, "assets.json"))
	if err != nil || len(set.Rules) != 1 || calls.Load() != 1 {
		t.Fatalf("snapshot %+v requests=%d error=%v", set, calls.Load(), err)
	}
	live := filepath.Join(root, set.Rules[0])
	if _, err := os.Stat(live); !os.IsNotExist(err) {
		t.Fatalf("preview already published provider: %v", err)
	}
	if err := activateCoreAssets(root, stage); err != nil {
		t.Fatal(err)
	}
	stagedInfo, err := os.Stat(filepath.Join(stage, set.Rules[0]))
	if err != nil {
		t.Fatal(err)
	}
	liveInfo, err := os.Stat(live)
	if err != nil || !os.SameFile(stagedInfo, liveInfo) || calls.Load() != 1 {
		t.Fatalf("startup did not use staged file: requests=%d error=%v", calls.Load(), err)
	}
}
