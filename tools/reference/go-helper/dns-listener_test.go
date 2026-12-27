//go:build listparser

package main

import (
	"fmt"
	"io"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestDNSAndFirewallAgreeOnYAMLInheritance(t *testing.T) {
	const anchors = `first: &first
  enable: true
  listen: 127.0.0.1:7874
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter-mode: blacklist
  fake-ip-filter: ['+.example.test']
second: &second {fake-ip-range: 198.19.0.1/16, fake-ip-filter-mode: whitelist}
nested: &nested {<<: *first, fake-ip-filter-mode: rule}
`
	for _, tc := range []struct {
		name, dns, listener, policy string
		filter                      []string
	}{
		{"block merge", "dns:\n  <<: *first\n", "7874", "198.18.0.1/16|blacklist", []string{"+.example.test"}},
		{"flow merge and local override", "dns: {fake-ip-filter-mode: rule, <<: [*first, *second], listen: '127.0.0.1:5353', fake-ip-filter: []}\n", "5353", "198.18.0.1/16|rule", nil},
		{"block sequence", "dns:\n  <<:\n  - *second\n  - *first\n  fake-ip-filter:\n    - other.test\n", "7874", "198.19.0.1/16|whitelist", []string{"other.test"}},
		{"nested merge", "dns:\n  <<: *nested\n", "7874", "198.18.0.1/16|rule", []string{"+.example.test"}},
		{"explicit DNS disabled", "dns:\n  enable: false\n  <<: *first\n", "", "", []string{"+.example.test"}},
		{"inline mapping merge", "dns:\n  <<: {enable: true, listen: '127.0.0.1:7874', enhanced-mode: fake-ip, fake-ip-filter-mode: rule}\n", "7874", "198.18.0.0/15|rule", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			yaml := anchors + tc.dns + "rules:\n  - MATCH,DIRECT\n"
			spec, err := dnsListenerSpec(strings.NewReader(yaml))
			expected := tc.listener
			if expected != "" {
				expected = "127.0.0.1|127.0.0.1|" + expected
			}
			if err != nil || spec != expected {
				t.Fatalf("listener = %q, %v; want %q", spec, err, expected)
			}
			config, err := readFirewallConfig(strings.NewReader(yaml))
			if err != nil || config.fakeIPPolicy() != tc.policy || !reflect.DeepEqual(config.fakeIPFilter, tc.filter) ||
				!reflect.DeepEqual(config.Rules, []string{"MATCH,DIRECT"}) {
				t.Fatalf("firewall policy = %q, filters %q, rules %q, %v", config.fakeIPPolicy(), config.fakeIPFilter, config.Rules, err)
			}
			merged, err := mergeSourceSettings([]byte(yaml), []byte("mode: rule\n"), configSourceProfile{})
			if err != nil {
				t.Fatal(err)
			}
			mergedPolicy, err := readFirewallConfig(strings.NewReader(string(merged)))
			if err != nil || mergedPolicy.fakeIPPolicy() != tc.policy || !reflect.DeepEqual(mergedPolicy.fakeIPFilter, tc.filter) {
				t.Fatalf("source merge changed firewall policy: %q, filters %q, %v\n%s", mergedPolicy.fakeIPPolicy(), mergedPolicy.fakeIPFilter, err, merged)
			}
		})
	}
}

func TestConfigReadersRejectAmbiguousYAML(t *testing.T) {
	const dns = "dns: {enable: true, listen: '127.0.0.1:7874'}\n"
	for _, tc := range []struct {
		name, yaml string
	}{
		{"two documents", dns + "---\n" + dns},
		{"second document with inline content", dns + "--- {dns: {enable: false}}\n"},
		{"duplicate dns", dns + "'dns': {enable: false}\n"},
		{"duplicate dns field", "dns: {enable: true, 'enable': false, listen: '127.0.0.1:7874'}\n"},
		{"duplicate rules", dns + "rules: ['MATCH,DIRECT']\n'rules': ['MATCH,REJECT']\n"},
		{"content after document end", dns + "...\n# trailing comment\n  additional: value\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := dnsListenerSpec(strings.NewReader(tc.yaml)); err == nil {
				t.Fatal("DNS reader accepted ambiguous YAML")
			}
			if _, err := readFirewallConfig(strings.NewReader(tc.yaml)); err == nil {
				t.Fatal("firewall reader accepted ambiguous YAML")
			}
			if _, err := sourceYAMLMapping([]byte(tc.yaml)); err == nil {
				t.Fatal("source reader accepted ambiguous YAML")
			}
		})
	}
	const single = "# comment before document\n---\n" + dns + "...\n# comment after document\n"
	if _, err := dnsListenerSpec(strings.NewReader(single)); err != nil {
		t.Fatal(err)
	}
	if _, err := readFirewallConfig(strings.NewReader(single)); err != nil {
		t.Fatal(err)
	}
	if _, err := sourceYAMLMapping([]byte(single)); err != nil {
		t.Fatal(err)
	}
	withBOM, err := readFirewallConfig(strings.NewReader("\ufeffdns: {enable: true, enhanced-mode: fake-ip, fake-ip-filter-mode: rule}\n"))
	if err != nil || withBOM.fakeIPPolicy() != "198.18.0.0/15|rule" {
		t.Fatalf("firewall ignored the first key after a UTF-8 BOM: %q, %v", withBOM.fakeIPPolicy(), err)
	}
}

func TestDNSListenerSpecUsesOnlyListener(t *testing.T) {
	for _, tc := range []struct {
		name, conf, want string
		fail             bool
	}{
		{"wildcard", "dns:\n  enable: true\n  listen: '0.0.0.0:1053' # local\n  nameserver: ['127.0.0.1:9999']\n", "0.0.0.0|127.0.0.1|1053", false},
		{"flow", "dns: {enable: true, listen: '192.168.1.1:7874'}\n", "192.168.1.1|192.168.1.1|7874", false},
		{"empty-host", "dns: {enable: true, listen: ':7874'}\n", "0.0.0.0|127.0.0.1|7874", false},
		{"default-alias", "defaults: &local {enable: true, listen: 'localhost:7874'}\ndns: *local\n", "127.0.0.1|127.0.0.1|7874", false},
		{"off", "dns: {enable: false, listen: garbage}\n", "", false},
		{"missing", "dns: {enable: true}\n", "", true},
		{"ipv6-only", "dns: {enable: true, listen: '[::1]:7874'}\n", "", true},
		{"invalid-port", "dns: {enable: true, listen: '127.0.0.1:65536'}\n", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := dnsListenerSpec(strings.NewReader(tc.conf))
			if (err != nil) != tc.fail || got != tc.want {
				t.Fatalf("got %q %v, want %q (failure %v)", got, err, tc.want, tc.fail)
			}
		})
	}
}

func TestDNSListenerFileSpecMatchesFullYAML(t *testing.T) {
	plain := strings.Repeat("  - DOMAIN-SUFFIX,example.test,DIRECT\n", 9000)
	header := "mode: rule\n"
	dns := "dns: {enable: true, listen: '0.0.0.0:7874'}\n"
	alias := "seed: &local {enable: true, listen: 'localhost:7874'}\ndns: *local\n"
	rules := "rules:\n"
	cases := []struct {
		name, yaml string
		fast       bool
	}{
		{"plain-list-before-dns", header + rules + plain + dns, true},
		{"anchor-and-end-of-file", header + alias + rules + strings.TrimSuffix(plain, "\n"), true},
		{"disabled", header + "dns: {enable: false}\n" + rules + plain, true},
		{"duplicate-dns", header + dns + rules + plain + dns, true},
		{"second-document-adjacent-to-rules", header + dns + rules + plain + "---\n" + dns, false},
		{"second-document-after-other-field", header + dns + rules + plain + "log-level: warning\n---\n" + dns, true},
		{"quoted-fallback", header + dns + rules + plain + "  - 'MATCH,DIRECT'\n", false},
		{"continuation-fallback", header + dns + rules + plain + "# comment\n  - MATCH,DIRECT\n", false},
		{"invalid-comment-fallback", header + dns + rules + plain + "  # invalid \x01\n", false},
		{"long-line-fallback", header + dns + rules + plain + "  - DOMAIN," + strings.Repeat("a", 20<<10) + ",DIRECT\n", false},
		{"small", header + dns + rules + "  - MATCH,DIRECT\n", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, err := os.CreateTemp(t.TempDir(), "source.yaml")
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if _, err := f.WriteString(tc.yaml); err != nil {
				t.Fatal(err)
			}
			if _, err := f.Seek(0, io.SeekStart); err != nil {
				t.Fatal(err)
			}
			info, err := f.Stat()
			if err != nil {
				t.Fatal(err)
			}
			if _, got := dnsReducedReader(f, info.Size()); got != tc.fast {
				t.Fatalf("fast path = %v, want %v", got, tc.fast)
			}
			want, fullErr := dnsListenerSpec(strings.NewReader(tc.yaml))
			got, fastErr := dnsListenerFileSpec(f, info)
			if got != want || fmt.Sprint(fastErr) != fmt.Sprint(fullErr) {
				t.Fatalf("file=(%q,%v) full=(%q,%v)", got, fastErr, want, fullErr)
			}
			if strings.HasPrefix(tc.name, "second-document-") && (fastErr == nil || got != "") {
				t.Fatalf("file reader accepted a second YAML document: %q, %v", got, fastErr)
			}
			raw, err := os.ReadFile(f.Name())
			if err != nil || string(raw) != tc.yaml {
				t.Fatalf("modified source file: %v", err)
			}
		})
	}
}

func TestOnlyManagedDNSLoop(t *testing.T) {
	for _, tc := range []struct {
		name, port, dns string
		wantLoop        bool
	}{
		{"default", "53", "nameserver: [127.0.0.1]", true},
		{"IPv4 loopback with implicit port", "53", "nameserver: [127.0.0.2]", true},
		{"IPv4 loopback TCP with custom port", "8053", "nameserver: ['tcp://127.255.0.1:8053']", true},
		{"non-loopback IPv4", "53", "nameserver: ['udp://128.0.0.1:53']", false},
		{"IPv6 loopback", "53", "nameserver: ['udp://[::1]:53']", false},
		{"managed", "53", "nameserver: ['udp://127.0.0.1:53', 'tcp://127.0.0.1:53']", true},
		{"custom managed port", "8053", "nameserver: ['127.0.0.1:8053']", true},
		{"separate WAN resolver", "53", "nameserver: ['udp://127.0.0.1:1053']", false},
		{"separate custom resolver", "53", "nameserver: ['udp://127.0.0.1:2053']", false},
		{"mixed", "53", "nameserver: ['127.0.0.1:53', '127.0.0.1:1053']", false},
		{"fallback", "53", "nameserver: ['127.0.0.1:53'], fallback: ['1.1.1.1']", false},
		{"per domain", "53", "nameserver: ['127.0.0.1:53'], nameserver-policy: {example.test: '1.1.1.1'}", false},
		{"encrypted endpoint", "53", "nameserver: ['https://127.0.0.1:53/dns-query']", false},
		{"core routing fragment", "53", "nameserver: ['udp://127.0.0.1:53#DNS']", false},
		{"no managed dnsmasq", "", "nameserver: ['127.0.0.1:53']", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			yaml := "base: &dns {enable: true, listen: '127.0.0.1:7874', " + tc.dns + "}\ndns: *dns\n"
			spec, err := dnsListenerSpec(strings.NewReader(yaml), tc.port)
			want := "127.0.0.1|127.0.0.1|7874"
			if tc.wantLoop {
				want = "loop|" + want
			}
			if err != nil || spec != want {
				t.Fatalf("want %q, got %q, %v", want, spec, err)
			}
		})
	}
}
