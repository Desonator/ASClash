//go:build listparser

package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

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
