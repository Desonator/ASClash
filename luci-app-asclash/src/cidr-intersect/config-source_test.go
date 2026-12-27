//go:build listparser

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestSourceProviderURLReplacementIsolatesCache(t *testing.T) {
	config := func(url string) []byte {
		return []byte(fmt.Sprintf(`dns: {enable: true, enhanced-mode: fake-ip, fake-ip-filter-mode: whitelist}
rule-providers:
  sample:
    type: http
    behavior: ipcidr
    path: ./ruleset/sample.yaml
    url: %s
rules:
  - "RULE-SET,sample,Proxy"
  - "MATCH,DIRECT"
`, url))
	}
	a := config("https://example.test/a")
	b := config("https://example.test/b")
	isolated, err := isolateSourceProviderPaths(b, a)
	if err != nil {
		t.Fatal(err)
	}
	projection, err := readFirewallConfig(bytes.NewReader(isolated))
	if err != nil {
		t.Fatal(err)
	}
	if len(projection.Providers) != 1 || !strings.Contains(projection.Providers[0].Path, "./ruleset/sample.asclash-source-") {
		t.Fatalf("isolated provider missing from firewall input:\n%s", isolated)
	}
	again, err := isolateSourceProviderPaths(b, isolated)
	if err != nil || !bytes.Equal(again, isolated) {
		t.Fatalf("repeat refresh changed the provider path: %v\n%s", err, again)
	}
	revert, err := isolateSourceProviderPaths(a, isolated)
	if err != nil || !strings.Contains(string(revert), "./ruleset/sample.asclash-source-") || bytes.Equal(revert, isolated) {
		t.Fatalf("second source change reused an old path: %v\n%s", err, revert)
	}
}

func sourceTestWorker(t *testing.T, dir string) (string, string) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("shell worker uses Linux path resolution")
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("shell worker requires sh")
	}
	workerData, err := os.ReadFile(filepath.Join("..", "..", "rootfs", "opt", "clash", "bin", "asclash-config-save"))
	if err != nil {
		t.Fatal(err)
	}
	worker := filepath.Join(dir, "worker")
	script := strings.ReplaceAll(string(workerData), "CLASH_DIR=/opt/clash", fmt.Sprintf("CLASH_DIR=%q", dir))
	script = strings.ReplaceAll(script, "LOCK_FILE=/var/run/asclash-rules.flock", fmt.Sprintf("LOCK_FILE=%q", filepath.Join(dir, "rules.flock")))
	if err := os.WriteFile(worker, []byte(script), 0600); err != nil {
		t.Fatal(err)
	}
	return sh, worker
}

func TestSourceConfigRevisionMatchesShellWorker(t *testing.T) {
	dir := t.TempDir()
	sh, worker := sourceTestWorker(t, dir)
	for _, name := range []string{"first.yaml", "second.yaml"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("mode: rule\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	config := filepath.Join(dir, "config.yaml")
	var previous string
	for _, name := range []string{"first.yaml", "second.yaml"} {
		if err := os.Symlink(name, config); err != nil {
			t.Fatal(err)
		}
		data, target, err := readSourceConfig(config)
		if err != nil {
			t.Fatal(err)
		}
		got, err := exec.Command(sh, worker, "config-revision").CombinedOutput()
		want := sourceConfigRevision(target, data)
		if err != nil || strings.TrimSpace(string(got)) != want || want == previous {
			t.Fatalf("revision for %s: shell %q, Go %q, previous %q, error %v", name, got, want, previous, err)
		}
		previous = want
		if err := os.Remove(config); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSourceUnchangedRejectsRetargetedConfig(t *testing.T) {
	dir := t.TempDir()
	sh, worker := sourceTestWorker(t, dir)
	config := filepath.Join(dir, "config.yaml")
	state := filepath.Join(dir, ".config-source.json")
	yaml := []byte("mode: rule\n")
	for _, name := range []string{"first.yaml", "second.yaml"} {
		if err := os.WriteFile(filepath.Join(dir, name), yaml, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("first.yaml", config); err != nil {
		t.Fatal(err)
	}
	data, target, err := readSourceConfig(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("second.yaml", config+".next"); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(config+".next", config); err != nil {
		t.Fatal(err)
	}
	run := func(name string, args ...string) error {
		return exec.Command(sh, append([]string{name}, args...)...).Run()
	}
	if err := commitSourceState(worker, state, sourceConfigRevision(target, data),
		configSourceState{Mode: "remote", Updated: 20}, run); !errors.Is(err, errSourceRevisionChanged) {
		t.Fatalf("unchanged YAML after retargeting should conflict: %v", err)
	}
	if _, err := os.Stat(state); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale update should not write source state: %v", err)
	}
}

func TestSourceUnchangedRejectsConfigChangeDuringDownload(t *testing.T) {
	dir := t.TempDir()
	sh, worker := sourceTestWorker(t, dir)
	config := filepath.Join(dir, "config.yaml")
	state := filepath.Join(dir, ".config-source.json")
	oldYAML := []byte("mode: rule\n")
	newYAML := []byte("mode: global\n")
	const oldState = `{"mode":"remote","updated":10}`
	if err := os.WriteFile(config, oldYAML, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(state, []byte(oldState), 0600); err != nil {
		t.Fatal(err)
	}
	current, target, err := readSourceConfig(config)
	if err != nil {
		t.Fatal(err)
	}
	initialRevision := sourceConfigRevision(target, current)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(oldYAML[:5])
		w.(http.Flusher).Flush()
		if err := os.WriteFile(config, newYAML, 0600); err != nil {
			t.Error(err)
		}
		_, _ = w.Write(oldYAML[5:])
	}))
	defer server.Close()
	candidate, err := fetchSourceYAML(configSourceProfile{URL: server.URL}, installedCoreStatus{}, server.Client())
	if err != nil || !bytes.Equal(candidate, current) {
		t.Fatalf("downloaded YAML should match the initial snapshot: %q, %v", candidate, err)
	}
	run := func(name string, args ...string) error {
		return exec.Command(sh, append([]string{name}, args...)...).Run()
	}
	next := configSourceState{Mode: "remote", Updated: 20}
	if err := commitSourceState(worker, state, initialRevision, next, run); !errors.Is(err, errSourceRevisionChanged) {
		t.Fatalf("stale unchanged result was not rejected: %v", err)
	}
	if got, err := os.ReadFile(state); err != nil || string(got) != oldState {
		t.Fatalf("source state after rejected update = %q, %v", got, err)
	}
	current, target, err = readSourceConfig(config)
	if err != nil || !bytes.Equal(current, newYAML) {
		t.Fatalf("new YAML was lost: %q, %v", current, err)
	}
	if err := commitSourceState(worker, state, sourceConfigRevision(target, current), next, run); err != nil {
		t.Fatalf("current revision was rejected: %v", err)
	}
	var saved configSourceState
	got, err := os.ReadFile(state)
	if err != nil || json.Unmarshal(got, &saved) != nil || saved.Updated != next.Updated {
		t.Fatalf("source state after successful update = %q, %v", got, err)
	}
}

func TestSourceTransactionRestoresAfterRestartFailure(t *testing.T) {
	for _, failure := range []string{"restart", "runtime", "state"} {
		t.Run(failure, func(t *testing.T) {
			dir := t.TempDir()
			progress := filepath.Join(dir, "asclash-config-source.status-test")
			t.Setenv("ASCLASH_SOURCE_JOB_STATUS", progress)
			old, next := []byte("previous YAML"), []byte("replacement YAML")
			config := filepath.Join(dir, "config.yaml")
			target := filepath.Join(dir, "user.yaml")
			stage := filepath.Join(dir, "config.yaml.tmp-source")
			state := filepath.Join(dir, "state.json")
			for name, data := range map[string][]byte{target: old, stage: next, state: []byte(`{"mode":"manual"}`)} {
				if err := os.WriteFile(name, data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Symlink("user.yaml", config); err != nil {
				t.Fatal(err)
			}
			statePath := state
			if failure == "state" {
				statePath = filepath.Join(dir, "missing", "state.json")
			}
			restarts := 0
			run := func(name string, args ...string) error {
				if name == "worker" {
					current, linkTarget, err := readSourceConfig(config)
					if err != nil || args[2] != sourceConfigRevision(linkTarget, current) {
						return errors.New("revision conflict")
					}
					return os.Rename(args[1], linkTarget)
				}
				if args[0] == "restart" {
					restarts++
					want := "test|queued|restarting\n"
					if restarts == 2 {
						want = "test|queued|rolling-back\n"
					}
					got, err := os.ReadFile(progress)
					if err != nil || string(got) != want {
						t.Fatalf("restart %d progress = %q, %v; want %q", restarts, got, err, want)
					}
					if failure == "restart" && restarts == 1 {
						return errors.New("restart failed")
					}
				} else if failure == "runtime" && restarts == 1 {
					return errors.New("core not running")
				}
				return nil
			}
			err := commitSourceTransaction(dir, "worker", statePath, stage, sourceConfigRevision(target, old),
				sourceConfigRevision(target, next), old, configSourceState{Mode: "remote"}, run)
			want := map[string]string{
				"restart": "Clash restart failed",
				"runtime": "Clash was not running after restart",
				"state":   "could not save configuration source state",
			}[failure]
			if err == nil || !strings.Contains(err.Error(), want) ||
				!strings.Contains(err.Error(), "previous configuration restored") || restarts != 2 {
				t.Fatalf("rollback result: restarts=%d, %v", restarts, err)
			}
			got, _ := os.ReadFile(config)
			link, _ := os.Readlink(config)
			mode, _ := os.ReadFile(state)
			if link != "user.yaml" || !bytes.Equal(got, old) || string(mode) != `{"mode":"manual"}` {
				t.Fatalf("rollback left config %q and state %q", got, mode)
			}
		})
	}
}

func TestSourceTransactionRejectsConcurrentCommitBeforeRestart(t *testing.T) {
	for _, competingSave := range []bool{false, true} {
		t.Run(fmt.Sprintf("competing-save=%t", competingSave), func(t *testing.T) {
			dir := t.TempDir()
			sh, worker := sourceTestWorker(t, dir)
			config := filepath.Join(dir, "config.yaml")
			stage := config + ".tmp-source"
			otherStage := config + ".tmp-other"
			state := filepath.Join(dir, ".config-source.json")
			old, candidate, other := []byte("mode: rule\n"), []byte("mode: direct\n"), []byte("mode: global\n")
			const oldState = `{"mode":"manual"}`
			for name, data := range map[string][]byte{
				config: old, stage: candidate, otherStage: other, state: []byte(oldState),
			} {
				if err := os.WriteFile(name, data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			nextRevision := sourceConfigRevision("", candidate)
			restarts := 0
			run := func(name string, args ...string) error {
				if name == worker {
					if err := exec.Command(sh, append([]string{name}, args...)...).Run(); err != nil {
						return err
					}
					if competingSave && args[0] == "commit-config" && args[1] == stage {
						return exec.Command(sh, worker, "commit-config", otherStage, nextRevision).Run()
					}
					return nil
				}
				if args[0] == "restart" {
					restarts++
				}
				return nil
			}
			err := commitSourceTransaction(dir, worker, state, stage, sourceConfigRevision("", old),
				nextRevision, old, configSourceState{Mode: "remote"}, run)
			gotYAML, yamlErr := os.ReadFile(config)
			gotState, stateErr := os.ReadFile(state)
			if yamlErr != nil || stateErr != nil || restarts != 1 {
				t.Fatalf("unexpected files or restarts: %v, %v, %d", yamlErr, stateErr, restarts)
			}
			if competingSave {
				if !errors.Is(err, errSourceRevisionChanged) || !bytes.Equal(gotYAML, other) || string(gotState) != oldState {
					t.Fatalf("conflict left YAML %q and state %q, error %v", gotYAML, gotState, err)
				}
			} else if err != nil || !bytes.Equal(gotYAML, candidate) || !strings.Contains(string(gotState), `"mode":"remote"`) {
				t.Fatalf("success left YAML %q and state %q, error %v", gotYAML, gotState, err)
			}
		})
	}
}

func TestSubscriptionDefaultMihomoUserAgent(t *testing.T) {
	for _, tc := range []struct {
		name, kind, version string
		profile             configSourceProfile
		want                string
	}{
		{name: "official", kind: "mihomo", version: "v1.19.34", want: "clash.meta/v1.19.34"},
		{name: "prizrak", kind: "prizrak", version: "v1.19.34-r4", want: "clash.meta/v1.19.34"},
		{name: "prizrak detected without v", kind: "prizrak-core", version: "1.19.34-r4", want: "clash.meta/1.19.34"},
		{name: "official prerelease", kind: "mihomo", version: "v1.19.34-rc.1", want: "clash.meta/v1.19.34-rc.1"},
		{name: "prizrak explicit version", kind: "prizrak", version: "v1.19.34-r4",
			profile: configSourceProfile{Version: "v1.20.1-r8"}, want: "clash.meta/v1.20.1-r8"},
		{name: "explicit UA", kind: "prizrak", version: "v1.19.34-r4",
			profile: configSourceProfile{UserAgent: "Client/{core}/{version}"}, want: "Client/prizrak-core/v1.19.34-r4"},
		{name: "unknown version", kind: "mihomo", want: "clash.meta"},
		{name: "manually installed Mihomo", kind: classifyCore("Mihomo Meta v1.19.34 linux arm64", ""), version: "v1.19.34", want: "clash.meta/v1.19.34"},
		{name: "manually installed Prizrak with Mihomo banner", kind: classifyCore("Mihomo Meta v1.19.34-r4 linux arm64", ""), version: "v1.19.34-r4", want: "clash.meta/v1.19.34"},
		{name: "unknown core", want: "clash.meta"},
		{name: "meow unchanged", kind: "meow", version: "v1.2.3", want: "ASClash/v1.2.3 (meow)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			core := installedCoreStatus{Kind: tc.kind, Version: tc.version}
			if got := tc.profile.withCore(core).UserAgent; got != tc.want {
				t.Fatalf("User-Agent = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestMihomoUserAgentOnTheWireAndWithProviders(t *testing.T) {
	const want = "clash.meta/v1.19.34"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.UserAgent(); got != want {
			t.Errorf("request User-Agent = %q, want %q", got, want)
		}
		if r.URL.Query().Get("version") != "v1.19.34-r4" || r.Header.Get("x-hwid") != "" {
			t.Error("URL version or opt-in HWID semantics changed")
		}
		fmt.Fprintln(w, "mode: rule")
	}))
	defer srv.Close()
	core := installedCoreStatus{Kind: "prizrak", Version: "v1.19.34-r4"}
	if _, err := fetchSourceYAML(configSourceProfile{URL: srv.URL + "?version={version}"}, core, srv.Client()); err != nil {
		t.Fatal(err)
	}

	stock, err := os.ReadFile(filepath.Join("..", "..", "rootfs", "opt", "clash", "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	input, err := sourceYAMLMapping(stock)
	if err != nil {
		t.Fatal(err)
	}
	providers := sourceYAMLField(input, "proxy-providers")
	if providers == nil {
		t.Fatal("stock configuration has no example providers")
	}
	example := sourceYAMLField(providers, "provider1")
	if example == nil || sourceYAMLField(example, "header") != nil || sourceYAMLField(input, "global-ua") != nil {
		t.Fatal("stock example overrides the installed core's native User-Agent")
	}
	if unchanged, err := prepareSubscriptionYAML(stock, (configSourceProfile{}).withCore(core)); err != nil || !bytes.Equal(unchanged, stock) {
		t.Fatalf("opted-out provider changed: %v", err)
	}
	const mixed = "proxy-providers:\n  auto: {type: http, url: 'https://example.test/auto'}\n  custom: {type: http, header: {User-Agent: [native-custom]}}\n"
	managed := (configSourceProfile{ProviderHWID: true, HWID: "isolated-hwid"}).withCore(core)
	output, err := prepareSubscriptionYAML([]byte(mixed), managed)
	if err != nil || !bytes.Contains(output, []byte(want)) || !bytes.Contains(output, []byte("native-custom")) ||
		bytes.Count(output, []byte("isolated-hwid")) != 1 {
		t.Fatalf("unexpected managed or custom headers: %s (%v)", output, err)
	}
}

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

func TestSourceMergePreservesLargePlainRuleBlock(t *testing.T) {
	block := "rules:\n" + strings.Repeat("  - DOMAIN-SUFFIX,example.test,DIRECT\n", 8000) +
		"  # keep this observation\n  - AND,((GEOIP,CN),(GEOSITE,cn)),DIRECT\n"
	source := []byte("mode: rule\ncustom-extension: {item: true}\n" + block + "dns: {enable: true}\n")
	current := []byte("tproxy-port: 7894\nrouting-mark: 2\n" + block)
	_, compact, err := sourceSettingsYAML(source, true)
	if err != nil || compact.reduced == nil {
		t.Fatalf("plain rule block was not detached: %v", err)
	}
	fast, err := mergeSourceSettings(source, current, configSourceProfile{})
	if err != nil || !bytes.Contains(fast, []byte(block)) {
		t.Fatalf("source rules were not preserved byte for byte: %v", err)
	}
	full, err := mergeSourceSettingsWithRules(source, current, configSourceProfile{}, false)
	if err != nil {
		t.Fatal(err)
	}
	var fastDoc, fullDoc any
	if yaml.Unmarshal(fast, &fastDoc) != nil || yaml.Unmarshal(full, &fullDoc) != nil || !reflect.DeepEqual(fastDoc, fullDoc) {
		t.Fatal("fast merge changed the effective configuration")
	}
	for _, suffix := range []string{"  # ASCLASH:PROXY-MODE-END\n", "  - &rule MATCH,DIRECT\n"} {
		_, detached, err := sourceSettingsYAML([]byte("mode: rule\n"+block+suffix), true)
		if err != nil || detached.reduced != nil {
			t.Fatalf("ambiguous input did not use the full parser: %q, %v", suffix, err)
		}
	}
	if _, _, err := sourceSettingsYAML([]byte("mode: rule\n"+block+"'rules': ['MATCH,DIRECT']\n"), true); err == nil {
		t.Fatal("duplicate rules key was accepted after detaching the first block")
	}
}

func TestSourceMergeChecksSizeAfterRestoringRuleBlock(t *testing.T) {
	const prefix = "mode: rule\nrules:\n"
	const rule = "  - DOMAIN-SUFFIX,example.test,DIRECT\n"
	source := []byte(prefix + strings.Repeat(rule, (configSourceLimit-len(prefix))/len(rule)))
	_, compact, err := sourceSettingsYAML(source, true)
	if err != nil || compact.reduced == nil {
		t.Fatalf("large source did not use the compact parser: %v", err)
	}
	unchanged, err := mergeSourceSettings(source, []byte("mode: rule\n"), configSourceProfile{})
	if err != nil || !bytes.Equal(unchanged, source) {
		t.Fatalf("source within the size limit was not preserved: %v", err)
	}
	current := []byte("tproxy-port: 7894\ntun: {enable: true, stack: system, device: clash-tun}\n")
	_, err = mergeSourceSettings(source, current, configSourceProfile{})
	if err == nil || err.Error() != "could not prepare source YAML" {
		t.Fatalf("restored source over the size limit was not rejected: %v", err)
	}
}

func TestSourceEnabledDNSKeepsLocalListener(t *testing.T) {
	fallback, err := mergeSourceSettings([]byte("dns: {enable: true}\n"), []byte("mode: rule\n"), configSourceProfile{})
	if err != nil || !bytes.Contains(fallback, []byte("127.0.0.1:7874")) {
		t.Fatalf("default listener: %s (%v)", fallback, err)
	}
	current := []byte("dns: {enable: true, listen: '0.0.0.0:7974'}\n")
	for _, input := range []struct{ dns, address string }{
		{"{enable: true}", "0.0.0.0:7974"},
		{"{enable: true, listen: ''}", "0.0.0.0:7974"},
		{"{enable: true, listen: '127.0.0.1:5353'}", "127.0.0.1:5353"},
	} {
		result, err := mergeSourceSettings([]byte("dns: "+input.dns+"\n"), current, configSourceProfile{})
		if err != nil || !bytes.Contains(result, []byte("dns:\n")) || !bytes.Contains(result, []byte(input.address)) {
			t.Errorf("%s: %s (%v)", input.dns, result, err)
		}
	}
}

func TestSourceDNSListenerWithInheritedSettings(t *testing.T) {
	current := []byte("defaults: &active {listen: '127.0.0.1:5353'}\ndns: {<<: *active, enable: true}\n")
	for _, tc := range []struct{ name, source, port string }{
		{"fill from inherited active listener", "shared: &dns {enable: true}\ndns: *dns\n", "5353"},
		{"keep inherited source listener", "shared: &dns {enable: true, listen: '127.0.0.1:1053'}\ndns: {<<: *dns}\n", "1053"},
		{"replace explicitly empty listener", "shared: &dns {enable: true, listen: '127.0.0.1:1053'}\ndns: {<<: *dns, listen: ''}\n", "5353"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := mergeSourceSettings([]byte(tc.source), current, configSourceProfile{})
			if err != nil {
				t.Fatal(err)
			}
			spec, err := dnsListenerSpec(bytes.NewReader(out))
			if err != nil || spec != "127.0.0.1|127.0.0.1|"+tc.port {
				t.Fatalf("listener = %q, %v\n%s", spec, err, out)
			}
			before, err := sourceYAMLMapping([]byte(tc.source))
			if err != nil {
				t.Fatal(err)
			}
			after, err := sourceYAMLMapping(out)
			if err != nil {
				t.Fatal(err)
			}
			if !sameSourceYAMLValue(sourceYAMLField(before, "shared"), sourceYAMLField(after, "shared")) {
				t.Fatalf("config merge modified the shared DNS anchor\n%s", out)
			}
		})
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

func TestSubscriptionProfileReplacesAndRemovesManagedHeaders(t *testing.T) {
	original := []byte("proxy-providers:\n  automatic:\n    type: http\n  owned:\n    type: http\n    header: {User-Agent: [my-client]}\n")
	profile := configSourceProfile{ProviderHWID: true, HWID: "existing-device"}
	initial, err := prepareSubscriptionYAML(original, profile)
	if err != nil || !bytes.Contains(initial, []byte(profile.HWID)) {
		t.Fatalf("first apply: %s %v", initial, err)
	}
	profile.HWID = "replaced-device"
	changed, err := prepareSubscriptionYAML(initial, profile)
	if err != nil || bytes.Contains(changed, []byte("existing-device")) || !bytes.Contains(changed, []byte("replaced-device")) {
		t.Fatalf("replacement: %s %v", changed, err)
	}
	reset, err := prepareSubscriptionYAML(changed, configSourceProfile{})
	if err != nil || bytes.Contains(reset, []byte("replaced-device")) || !bytes.Contains(reset, []byte("my-client")) {
		t.Fatalf("reset: %s %v", reset, err)
	}
}

func TestSourcePreservesUnicodeNames(t *testing.T) {
	const name = "\U0001F1E9\U0001F1EA Frankfurt \U0001F680"
	const group = "\U0001F30D VPN"
	downloaded := []byte(fmt.Sprintf("proxies: [{name: %q, type: direct}]\nproxy-groups: [{name: %q, type: select, proxies: [%q]}]\nrules: ['MATCH,%s']\n", name, group, name, group))
	merged, err := mergeSourceSettings(downloaded, []byte("mode: rule\n"), configSourceProfile{})
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := isolateSourceProviderPaths(merged, []byte("mode: rule\n"))
	if err != nil {
		t.Fatal(err)
	}
	root, err := sourceYAMLMapping(prepared)
	if err != nil {
		t.Fatal(err)
	}
	proxies, groups := sourceYAMLField(root, "proxies"), sourceYAMLField(root, "proxy-groups")
	if sourceYAMLField(proxies.Content[0], "name").Value != name ||
		sourceYAMLField(groups.Content[0], "name").Value != group ||
		sourceYAMLField(groups.Content[0], "proxies").Content[0].Value != name ||
		sourceYAMLField(root, "rules").Content[0].Value != "MATCH,"+group {
		t.Fatalf("Unicode name or reference changed:\n%s", prepared)
	}
	if !bytes.Contains(prepared, []byte(name)) || !bytes.Contains(prepared, []byte(group)) {
		t.Fatalf("Unicode names were escaped in the displayed YAML:\n%s", prepared)
	}
}

func TestDecodeSourceDraftPreservesEditedYAML(t *testing.T) {
	const edited = "mode: rule\n# changed by user\nrules: ['MATCH,DIRECT']\n"
	var input bytes.Buffer
	if err := json.NewEncoder(&input).Encode(sourceDraft{URL: "https://example.test/config", Hours: 12, YAML: edited}); err != nil {
		t.Fatal(err)
	}
	draft, err := decodeSourceDraft(&input)
	if err != nil || draft.YAML != edited || draft.Hours != 12 {
		t.Fatalf("edited draft changed: %+v (%v)", draft, err)
	}
}

func TestSourceManagedModeComments(t *testing.T) {
	active := []byte("# ASCLASH:PROXY-MODE-BEGIN\n# Proxy Mode: TCP REDIRECT + UDP TUN\ntun: {enable: true, device: clash-tun}\n# ASCLASH:PROXY-MODE-END\nlisteners:\n  # ASCLASH:TCP-REDIRECT-BEGIN\n  - name: asclash-redir\n    type: redir\n    port: 17893\n  # ASCLASH:TCP-REDIRECT-END\n")
	candidate := []byte("mode: rule\nlisteners: [{name: custom, type: mixed}]\n")
	for i := 0; i < 2; i++ {
		var err error
		previous := candidate
		candidate, err = mergeSourceSettings(candidate, active, configSourceProfile{})
		if err != nil {
			t.Fatalf("iteration %d: %v; input:\n%s", i, err, previous)
		}
		for _, text := range []string{sourceModeBegin, sourceModeEnd, sourceRedirBegin, sourceRedirEnd, "Proxy Mode: TCP REDIRECT + UDP TUN", "name: custom"} {
			if bytes.Count(candidate, []byte(text)) != 1 {
				t.Fatalf("expected one %q in prepared YAML:\n%s", text, candidate)
			}
		}
		for _, block := range [][3]string{{sourceModeBegin, "tun:", sourceModeEnd}, {sourceRedirBegin, "name: asclash-redir", sourceRedirEnd}} {
			start, field, end := bytes.Index(candidate, []byte(block[0])), bytes.Index(candidate, []byte(block[1])), bytes.Index(candidate, []byte(block[2]))
			if start >= field || field >= end {
				t.Fatalf("incorrect managed block order:\n%s", candidate)
			}
		}
	}
}

func TestSourceURLEnabledDefaultAndUpgrade(t *testing.T) {
	for _, tc := range []struct {
		settings, mode string
		want           bool
	}{
		{"", "manual", false},
		{"", "remote", true},
		{"CONFIG_SOURCE_URL_ENABLED=true\n", "manual", true},
		{"CONFIG_SOURCE_URL_ENABLED=false\n", "remote", false},
	} {
		if got := sourceURLEnabled(tc.settings, tc.mode); got != tc.want {
			t.Errorf("settings %q, mode %q: enabled = %v, want %v", tc.settings, tc.mode, got, tc.want)
		}
	}
}

func TestSourceURLPreferenceOverridesOldSetting(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "settings"), []byte("CONFIG_SOURCE_URL_ENABLED=true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if enabled, err := readSourceURLPreference(dir, "manual"); err != nil || !enabled {
		t.Fatalf("legacy setting = %v, %v", enabled, err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".config-source-url-enabled"), []byte("false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if enabled, err := readSourceURLPreference(dir, "manual"); err != nil || enabled {
		t.Fatalf("dedicated preference = %v, %v", enabled, err)
	}
}

func TestSourceScheduleValidation(t *testing.T) {
	for _, tc := range []struct {
		hours int
		daily string
		valid bool
	}{
		{0, "", true}, {24, "", true}, {0, "04:30", true}, {0, "23:59", true},
		{24, "04:30", false}, {0, "24:00", false}, {0, "4:30", false}, {169, "", false},
	} {
		p := configSourceProfile{URL: "https://example.test/config", Hours: tc.hours, DailyAt: tc.daily}
		if err := p.validate(); (err == nil) != tc.valid {
			t.Errorf("hours=%d daily=%q: %v", tc.hours, tc.daily, err)
		}
	}
}

func TestManualSourceKeepsDNSFormatting(t *testing.T) {
	manual := []byte(`mode: rule
# ASCLASH:PROXY-MODE-BEGIN
# Proxy Mode: TPROXY
tproxy-port: 7894
# ASCLASH:PROXY-MODE-END
x-dns: &resolver [1.1.1.1]
dns:
  enable: true
  listen: 127.0.0.1:7874
  nameserver-policy:
    # Group A
    "+.example": *resolver
    # Group B
    "+.example.net": *resolver
  fake-ip-filter-mode: rule
  fake-ip-filter: [MATCH,real-ip]
`)
	merged, err := mergeSourceSettings(manual, manual, configSourceProfile{})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(merged, manual) || !bytes.Equal(preserveManualSourceFormatting(manual, merged), manual) {
		t.Fatal("formatting-only merge must keep the original editor text")
	}
	changed := bytes.Replace(manual, []byte("7894"), []byte("7895"), 1)
	merged, err = mergeSourceSettings(manual, changed, configSourceProfile{})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(preserveManualSourceFormatting(manual, merged), merged) {
		t.Fatal("a changed router listener must be applied")
	}
}

func TestInitialConfigSourceTransaction(t *testing.T) {
	for _, tc := range []struct {
		name                               string
		running, failState, saved, removed bool
	}{
		{"empty installation", false, false, true, false},
		{"failed source state", false, true, true, true},
		{"running without YAML", true, false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			stage := filepath.Join(dir, "config.yaml.tmp-fixture")
			state := filepath.Join(dir, ".config-source.json")
			var didSave, didRemove bool
			run := func(name string, args ...string) error {
				switch args[0] {
				case "transaction_state":
					if !tc.running {
						return exec.Command("sh", "-c", "exit 3").Run()
					}
				case "commit-config":
					if args[2] != "missing" {
						t.Fatalf("initial write lacked missing revision: %v", args)
					}
					didSave = true
				case "commit-source-state":
					if tc.failState {
						return fmt.Errorf("state write failed")
					}
				case "rollback-initial-source":
					if args[1] != "new-fingerprint" {
						t.Fatal("initial rollback lacks candidate revision")
					}
					didRemove = true
				default:
					t.Fatalf("unexpected command: %s %v", name, args)
				}
				return nil
			}
			err := commitSourceTransaction(dir, "worker", state, stage, "missing", "new-fingerprint", nil,
				configSourceState{Mode: "remote"}, run)
			if didSave != tc.saved || didRemove != tc.removed || (err != nil) != (tc.running || tc.failState) {
				t.Fatalf("save=%v remove=%v err=%v", didSave, didRemove, err)
			}
		})
	}
}

func TestUnknownServiceDoesNotCommit(t *testing.T) {
	dir := t.TempDir()
	run := func(name string, args ...string) error {
		if args[0] != "transaction_state" {
			t.Fatalf("unexpected command %s %v", name, args)
		}
		return exec.Command("sh", "-c", "exit 2").Run()
	}
	err := commitSourceTransaction(dir, "worker", "state", "stage", "previous", "new", []byte("old"), configSourceState{Mode: "remote"}, run)
	if err == nil || err.Error() != "service-unknown" {
		t.Fatalf("unexpected result %v", err)
	}
}
