//go:build listparser

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGeoValidationMemoryAdmission(t *testing.T) {
	stage := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(stage, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("config.yaml", "rules: [MATCH,DIRECT]\n")
	write("assets.json", `{"geo":{}}`)
	geo, err := checkCoreValidationMemory(stage, func() (int64, error) {
		t.Fatal("unexpected memory probe without Geo data")
		return 0, nil
	})
	if geo || err != nil {
		t.Fatalf("no-Geo path changed: %v, %v", geo, err)
	}

	write("assets.json", `{"geo":{"GeoSite.dat":"site","GeoIP.dat":"ip"}}`)
	for name, size := range map[string]int64{"GeoSite.dat": 4375652, "GeoIP.dat": 16644992} {
		write(name, "")
		if err := os.Truncate(filepath.Join(stage, name), size); err != nil {
			t.Fatal(err)
		}
	}
	for _, test := range []struct {
		free int64
		want bool
	}{{82 << 10, false}, {144 << 10, false}, {160 << 10, true}} {
		geo, err := checkCoreValidationMemory(stage, func() (int64, error) { return test.free, nil })
		if geo != test.want || (err == nil) != test.want {
			t.Fatalf("%d KiB: wanted admission %v, got %v, %v", test.free, test.want, geo, err)
		}
	}
}

func TestLargeYAMLMemoryAdmission(t *testing.T) {
	for _, tt := range []struct {
		name            string
		size, free      int64
		missing, failed bool
	}{
		{"small profile ignores low-memory guard", 255 << 10, 0, true, false},
		{"large profile on constrained device", 1530080, 38 << 10, false, true},
		{"large profile on larger device", 1530080, 112 << 10, false, false},
		{"unreadable budget for large YAML", 512 << 10, 0, true, true},
		{"oversized input", maxListBytes + 1, 256 << 10, false, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			count := 0
			err := checkConfigYAMLMemory(tt.size, func() (int64, error) {
				count++
				if tt.missing {
					return 0, errors.New("fixture")
				}
				return tt.free, nil
			})
			if (err != nil) != tt.failed {
				t.Fatalf("wrong result: %v", err)
			}
			if tt.size < configBudgetThreshold && count != 0 {
				t.Fatal("small profile paid for budget probe")
			}
		})
	}
}

func TestNativeAssetPathsRejectOversizedYAML(t *testing.T) {
	root, stage := t.TempDir(), t.TempDir()
	config := filepath.Join(root, "config.yaml")
	if err := os.WriteFile(config, []byte("mode: rule\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(config, maxListBytes+1); err != nil {
		t.Fatal(err)
	}
	for name, check := range map[string]func() error{
		"startup preparation": func() error {
			return prepareCoreAssets(root, config, filepath.Join(root, "settings"), stage)
		},
		"online reload": func() error { return checkLiveCoreAssets(root) },
	} {
		t.Run(name, func(t *testing.T) {
			if err := check(); err == nil || !strings.Contains(err.Error(), "configuration exceeds") {
				t.Fatalf("oversized YAML did not hit the memory guard: %v", err)
			}
		})
	}
	if files, err := os.ReadDir(stage); err != nil || len(files) != 0 {
		t.Fatalf("asset stage changed after rejection: %v, %v", files, err)
	}
}

func TestOnePassNativeYAMLRetainsTransportAndProviderSemantics(t *testing.T) {
	raw := []byte("mode: rule\n# DNS stays in place\ndns: {enable: true, listen: '127.0.0.1:7874'}\n" +
		"site: &s 'GEOSITE,cn,DIRECT'\nrule-providers:\n  list: {type: http, behavior: ipcidr, url: 'http://example.test/list', path: ./old.yaml}\n" +
		"rules: [*s, 'RULE-SET,list,DIRECT', 'MATCH,DIRECT']\n")
	settings := []byte("PROXY_MODE=redirect_tproxy\n")
	first, assets, err := prepareNativeYAML(raw, settings)
	if err != nil || len(assets) != 2 || !strings.Contains(string(first), "# DNS stays in place") ||
		!strings.Contains(string(first), "ASCLASH:TCP-REDIRECT-END") ||
		!strings.Contains(string(first), "ASClash: changed rule-providers.path") {
		t.Fatalf("incomplete native YAML: %v %+v\n%s", err, assets, first)
	}
	second, _, err := prepareNativeYAML(first, settings)
	if err != nil || !bytes.Equal(first, second) {
		t.Fatalf("one-pass normalized output changed again: %v\n%s", err, second)
	}
}
