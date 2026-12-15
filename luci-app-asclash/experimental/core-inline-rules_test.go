//go:build listparser

package main

import (
	"bytes"
	"gopkg.in/yaml.v3"
	"reflect"
	"strings"
	"testing"
)

func TestLongPlainRulesKeepBytesAndGeo(t *testing.T) {
	prefix := "mode: rule\ndns: {enable: false}\n"
	list := "rules:\n" + strings.Repeat("  - DOMAIN-SUFFIX,example.test,DIRECT\n", 8000) +
		"  # keep this location\n  - AND,((GEOIP,CN),(GEOSITE,cn)),DIRECT\n  - IP-ASN,64500,DIRECT\n"
	raw := []byte(prefix + list + "other: original\n")
	block := detachPlainCoreRules(raw)
	if block.reduced == nil || block.geo != (coreGeoHints{ip: true, site: true, asn: true}) {
		t.Fatal("plain rule list or GEO detection failed")
	}
	settings := []byte("PROXY_MODE=redirect_tproxy\n")
	got, assets, err := prepareNativeYAML(raw, settings)
	if err != nil || len(assets) != 3 || !bytes.Contains(got, []byte(list)) {
		t.Fatalf("lost rule block or geo assets: %v %v", err, assets)
	}
	full, other, _, err := processNativeYAML(raw, raw, "redirect_tproxy", "system", coreGeoHints{})
	if err != nil || !reflect.DeepEqual(assets, other) {
		t.Fatalf("asset mismatch: %v", err)
	}
	var a, b any
	if yaml.Unmarshal(got, &a) != nil || yaml.Unmarshal(full, &b) != nil || !reflect.DeepEqual(a, b) {
		t.Fatal("fast path changed meaning of YAML")
	}
	again, _, err := prepareNativeYAML(got, settings)
	if err != nil || !bytes.Equal(got, again) {
		t.Fatal("fast path is not idempotent")
	}
}

func TestLongComplexRulesFallBackToFullYAML(t *testing.T) {
	start := "rules:\n" + strings.Repeat("  - DOMAIN-SUFFIX,example.test,DIRECT\n", 8000)
	for _, row := range []string{
		"  - 'MATCH,DIRECT'\n", "  - &r MATCH,DIRECT\n", "  - *r\n", "  - MATCH,DIRECT: another\n",
		"  - MATCH,DIRECT # comment\n", "- MATCH,DIRECT\n", "  - MATCH,DIRECT:\n",
		"  - MATCH,DIRECT\n# comment\n  - MATCH,DIRECT\n",
	} {
		if detachPlainCoreRules([]byte(start+row)).reduced != nil {
			t.Errorf("unexpected shortcut for %q", row)
		}
	}
}
