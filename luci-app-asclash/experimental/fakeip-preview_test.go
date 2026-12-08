//go:build listparser

package main

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestFakeIPPreview(t *testing.T) {
	config := `rule-providers:
  local: {behavior: domain}
rules:
  - DOMAIN-SUFFIX,4pda.to,VPN
  - RULE-SET,local,DIRECT
  - DOMAIN,other.example,VPN
  - MATCH,DIRECT
`
	for _, tc := range []struct {
		name, mode, input string
		want              []string
		complete          bool
	}{
		{"rule priority", "rule", config, []string{"DOMAIN-SUFFIX,4pda.to,fake-ip", "RULE-SET,local,real-ip", "DOMAIN,other.example,fake-ip", "MATCH,real-ip"}, true},
		{"whitelist", "whitelist", config, []string{"+.4pda.to", "other.example"}, true},
		{"port fallback", "rule", "rules: ['DST-PORT,443,VPN', 'DOMAIN,example.org,DIRECT', 'MATCH,DIRECT']", []string{"MATCH,fake-ip"}, true},
		{"partial whitelist", "whitelist", "rules: ['DST-PORT,443,VPN', 'DOMAIN,example.org,VPN', 'MATCH,DIRECT']", []string{"example.org"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			if err := previewFakeIPFilter(tc.mode, strings.NewReader(tc.input), &out); err != nil {
				t.Fatal(err)
			}
			var got fakeIPPreview
			if err := json.Unmarshal(out.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got.Entries, tc.want) || got.Complete != tc.complete {
				t.Fatalf("unexpected preview: %+v", got)
			}
		})
	}
}
