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
		{"port fallback", "rule", "rules: ['DST-PORT,443,VPN', 'DOMAIN,example.org,DIRECT', 'MATCH,DIRECT']", []string{"DOMAIN,example.org,fake-ip", "MATCH,real-ip"}, false},
		{"partial whitelist", "whitelist", "rules: ['DST-PORT,443,VPN', 'DOMAIN,example.org,VPN', 'MATCH,DIRECT']", []string{"example.org"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			if err := previewFakeIPFilter(tc.mode, false, strings.NewReader(tc.input), &out); err != nil {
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

func TestFakeIPPreviewCaptureRestWithClassical(t *testing.T) {
	config := `rule-providers:
  geosite-ru: {behavior: domain}
  ru-block: {behavior: classical}
rules:
  - DOMAIN-SUFFIX,4pda.to,VPN
  - RULE-SET,geosite-ru,DIRECT
  - RULE-SET,ru-block,VPN
  - DOMAIN,late.example,DIRECT
  - DOMAIN,late-proxy.example,VPN
  - MATCH,DIRECT
`
	for _, captureRest := range []bool{false, true} {
		var out bytes.Buffer
		if err := previewFakeIPFilter("rule", captureRest, strings.NewReader(config), &out); err != nil {
			t.Fatal(err)
		}
		var got fakeIPPreview
		if err := json.Unmarshal(out.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		want := []string{"DOMAIN-SUFFIX,4pda.to,fake-ip", "RULE-SET,geosite-ru,real-ip",
			"RULE-SET,ru-block,fake-ip", "DOMAIN,late.example,fake-ip", "DOMAIN,late-proxy.example,fake-ip", "MATCH,real-ip"}
		if captureRest {
			want[len(want)-1] = "MATCH,fake-ip"
		}
		if got.CaptureRest != captureRest || !got.Complete || !slices.Equal(got.Entries, want) ||
			len(got.Issues) != 2 || got.Issues[0].Reason != "classical-domain-only" || got.Issues[1].Reason != "direct-deferred" {
			t.Fatalf("unexpected preview: %+v", got)
		}
	}
}

func TestFakeIPPreviewCaptureRestAtMatch(t *testing.T) {
	const input = "rules: ['DOMAIN,local.example,DIRECT', 'MATCH,DIRECT']"
	var out bytes.Buffer
	if err := previewFakeIPFilter("rule", true, strings.NewReader(input), &out); err != nil {
		t.Fatal(err)
	}
	var got fakeIPPreview
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.Entries, []string{"DOMAIN,local.example,real-ip", "MATCH,fake-ip"}) {
		t.Fatalf("unexpected preview: %+v", got)
	}
	if err := previewFakeIPFilter("whitelist", true, strings.NewReader(input), &out); err == nil {
		t.Fatal("whitelist unexpectedly accepted capture-rest")
	}
}

func TestFakeIPPreviewSeparatesFirewallAndDomainRules(t *testing.T) {
	const input = `rule-providers:
  cdn-ip: {behavior: ipcidr}
  cdn-hosts: {behavior: domain}
rules:
  - IP-CIDR,192.0.2.0/24,VPN,no-resolve
  - RULE-SET,cdn-ip,VPN
  - AND,((RULE-SET,cdn-ip),(NETWORK,tcp),(DST-PORT,80,443)),VPN
  - AND,((RULE-SET,cdn-hosts),(NETWORK,tcp)),VPN
  - AND,((RULE-SET,cdn-ip),(DOMAIN-SUFFIX,example.net),(DST-PORT,443)),VPN
  - MATCH,DIRECT
`
	for _, mode := range []string{"whitelist", "rule"} {
		var out bytes.Buffer
		if err := previewFakeIPFilter(mode, false, strings.NewReader(input), &out); err != nil {
			t.Fatal(err)
		}
		var got fakeIPPreview
		if err := json.Unmarshal(out.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		want := []fakeIPPreviewIssue{{4, "connection-rule", "AND,((RULE-SET,cdn-hosts),(NETWORK,tcp)),VPN"}}
		want = append(want, fakeIPPreviewIssue{5, "connection-rule", "AND,((RULE-SET,cdn-ip),(DOMAIN-SUFFIX,example.net),(DST-PORT,443)),VPN"})
		if !slices.Equal(got.Issues, want) {
			t.Fatalf("%s: unexpected issues: %+v", mode, got.Issues)
		}
	}
	var out bytes.Buffer
	ipOnly := strings.Replace(input, "  - AND,((RULE-SET,cdn-hosts),(NETWORK,tcp)),VPN\n", "", 1)
	ipOnly = strings.Replace(ipOnly, "  - AND,((RULE-SET,cdn-ip),(DOMAIN-SUFFIX,example.net),(DST-PORT,443)),VPN\n", "", 1)
	if err := previewFakeIPFilter("whitelist", false, strings.NewReader(ipOnly), &out); err != nil {
		t.Fatal(err)
	}
	var got fakeIPPreview
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !got.Complete || len(got.Issues) != 0 || got.FirewallRules != 3 {
		t.Fatalf("firewall-covered rules made whitelist incomplete: %+v", got)
	}
}

func TestFakeIPPreviewReportsCurrentFilter(t *testing.T) {
	const input = `dns:
  fake-ip-filter-mode: whitelist
  fake-ip-filter: [old.example, old.example]
rule-providers:
  mixed: {behavior: classical}
rules:
  - RULE-SET,mixed,VPN
  - MATCH,DIRECT
`
	var out bytes.Buffer
	if err := previewFakeIPFilter("whitelist", false, strings.NewReader(input), &out); err != nil {
		t.Fatal(err)
	}
	var got fakeIPPreview
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.CurrentMode != "whitelist" || !slices.Equal(got.CurrentEntries, []string{"old.example", "old.example"}) ||
		!got.Complete || !slices.Equal(got.Entries, []string{"RULE-SET:mixed"}) ||
		len(got.Issues) != 1 || got.Issues[0].Reason != "classical-domain-only" {
		t.Fatalf("unexpected preview: %+v", got)
	}
}

func TestFakeIPPreviewDoesNotForceCatchAll(t *testing.T) {
	for _, input := range []string{"rules: ['MATCH,VPN']", "rules: ['DOMAIN,example.org,VPN']"} {
		var out bytes.Buffer
		if err := previewFakeIPFilter("rule", false, strings.NewReader(input), &out); err != nil {
			t.Fatal(err)
		}
		var got fakeIPPreview
		if err := json.Unmarshal(out.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got.Entries[len(got.Entries)-1] != "MATCH,real-ip" || strings.Contains(input, "MATCH,VPN") && got.Complete {
			t.Fatalf("unexpected default policy: %+v", got)
		}
	}
}
