//go:build listparser

package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
)

func TestProviderAuto(t *testing.T) {
	var large strings.Builder
	large.WriteString("rows: &rows\n")
	for i := range 4096 {
		fmt.Fprintf(&large, "  - 198.18.%d.%d/32\n", i/256, i%256)
	}
	large.WriteString("payload: *rows\n")
	for _, tc := range []struct {
		name, input, command, want string
		count                      int
		fail                       bool
	}{
		{name: "text", input: "# list\n192.0.2.0/24\n", command: "prepare-ipcidr", want: "192.0.2.0/24\n"},
		{name: "block", input: "payload:\n - 192.0.2.0/24\n", command: "extract-ipcidr", want: "192.0.2.0/24\n"},
		{name: "flow", input: "payload: [192.0.2.0/24]\n", command: "extract-ipcidr", want: "192.0.2.0/24\n"},
		{name: "classical", input: "items: &items ['IP-CIDR,192.0.2.0/24,no-resolve']\npayload: *items\n", command: "extract-classical", want: "192.0.2.0/24\n"},
		{name: "grouped", input: "payload: ['AND,((IP-CIDR,192.0.2.0/24),(NETWORK,tcp))']\n", command: "prepare-classical-and", want: "192.0.2.0/24|tcp|\n"},
		{name: "empty", input: "payload: []\n", command: "extract-ipcidr"},
		{name: "malformed", input: "payload: [192.0.2.0/24\n", command: "extract-ipcidr", fail: true},
		{name: "duplicate", input: "payload:\n - 192.0.2.0/24\npayload: []\n", command: "prepare-ipcidr", fail: true},
		{name: "large alias", input: large.String(), command: "prepare-ipcidr", count: 4096},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, input := range []io.Reader{strings.NewReader(tc.input), struct{ io.Reader }{strings.NewReader(tc.input)}} {
				var output bytes.Buffer
				err := runProviderAuto(input, &output, tc.command)
				if (err != nil) != tc.fail {
					t.Fatalf("unexpected parse status: %v", err)
				}
				if tc.count > 0 {
					if got := strings.Count(output.String(), "\n"); got != tc.count {
						t.Fatalf("got %d rows, want %d", got, tc.count)
					}
				} else if output.String() != tc.want {
					t.Fatalf("got %q, want %q", output.String(), tc.want)
				}
			}
		})
	}
}

func TestListParserFormats(t *testing.T) {
	const and = "AND,((IP-CIDR,192.0.2.0/24),(NETWORK,tcp),(DST-PORT,443))"
	for _, tc := range []struct{ format, behavior, input, want string }{
		{"text", "ipcidr", "\ufeff192.0.2.0/24\r\n2001:db8::/32\n192.0.2.0/24 # duplicate\n", "192.0.2.0/24\n"},
		{"yaml", "ipcidr", "payload:\n  - '192.0.2.0/24'\n  - '2001:db8::/32'\n", "192.0.2.0/24\n"},
		{"yaml", "ipcidr", "list: &items [192.0.2.0/24]\npayload: *items\n", "192.0.2.0/24\n"},
		{"text", "classical", "DOMAIN,example.com\nIP-CIDR,192.0.2.0/24,no-resolve\n", "192.0.2.0/24\n"},
		{"yaml", "classical", "payload: ['IP-CIDR,192.0.2.0/24,no-resolve', 'DOMAIN,example.com']\n", "192.0.2.0/24\n"},
		{"text", "grouped", and + "\n", "192.0.2.0/24|tcp|443\n"},
		{"yaml", "grouped", "payload: ['" + and + "']\n", "192.0.2.0/24|tcp|443\n"},
		{"yaml", "direct", "payload: ['192.0.2.42/24']\n", "192.0.2.0/24\n"},
		{"text", "direct", "192.0.2.42/24\n", "192.0.2.0/24\n"},
	} {
		t.Run(tc.format+"/"+tc.behavior+"/"+tc.input, func(t *testing.T) {
			var output bytes.Buffer
			if err := parseList(strings.NewReader(tc.input), &output, tc.format, tc.behavior); err != nil {
				t.Fatal(err)
			}
			if output.String() != tc.want {
				t.Fatalf("got %q, want %q", output.String(), tc.want)
			}
		})
	}
}

func TestSimpleYAMLListParity(t *testing.T) {
	input := "# Provider\r\npayload: # IPv4 and IPv6\r\n" +
		"  - 192.0.2.0/24 # test\r\n" +
		"  - 2001:db8::/32\r\n" +
		"  - AND,((IP-CIDR,198.51.100.0/24),(NETWORK,tcp))\r\n"
	fast, ok := simpleYAMLListText(strings.NewReader(input))
	full, err := yamlListText(strings.NewReader(input))
	if !ok || err != nil || fast.String() != full.String() {
		t.Fatalf("block payload differs: fast=%q ok=%v full=%v err=%v", fast, ok, full, err)
	}

	for _, input := range []string{
		"payload: [192.0.2.0/24]\n",
		"refs: &rows [192.0.2.0/24]\npayload: *rows\n",
		"payload:\n  - '192.0.2.0/24'\n",
		"payload:\n  - 192.0.2.0/24\n    continued\n",
		"payload:\n  - 192.0.2.0/24\n  - null\n",
		"payload:\n  - 192.0.2.0/24\nother: [metadata]\n",
		"payload:\n  - 192.0.2.0/24\npayload: [198.51.100.0/24]\n",
		"payload:\n  - 192.0.2.0/24\n---\npayload: [198.51.100.0/24]\n",
	} {
		if _, ok := simpleYAMLListText(strings.NewReader(input)); ok {
			t.Fatalf("fast path accepted complex YAML %q", input)
		}
		want, wantErr := yamlListText(strings.NewReader(input))
		got, gotErr := readYAMLListText(strings.NewReader(input))
		if (wantErr == nil) != (gotErr == nil) || wantErr == nil && got.String() != want.String() {
			t.Fatalf("fallback differs for %q: got %v (%v), want %v (%v)", input, got, gotErr, want, wantErr)
		}
	}
}

func mrsFixture(t *testing.T, behavior byte, count uint64, endpoints ...string) []byte {
	t.Helper()
	var raw bytes.Buffer
	raw.WriteString("MRS\x01")
	raw.WriteByte(behavior)
	var field [8]byte
	binary.BigEndian.PutUint64(field[:], uint64(len(endpoints)/2))
	raw.Write(field[:])
	raw.Write(make([]byte, 8))
	raw.WriteByte(1)
	binary.BigEndian.PutUint64(field[:], count)
	raw.Write(field[:])
	for _, address := range endpoints {
		ip := netip.MustParseAddr(address).As16()
		raw.Write(ip[:])
	}
	encoder, err := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1))
	if err != nil {
		t.Fatal(err)
	}
	defer encoder.Close()
	return encoder.EncodeAll(raw.Bytes(), nil)
}

func TestListParserMRS(t *testing.T) {
	fixture := mrsFixture(t, 1, 2, "192.0.2.1", "192.0.2.6", "2001:db8::", "2001:db8::ffff")
	const want = "192.0.2.1/32\n192.0.2.2/31\n192.0.2.4/31\n192.0.2.6/32\n"
	for _, behavior := range []string{"ipcidr", "direct"} {
		var output bytes.Buffer
		if err := parseList(bytes.NewReader(fixture), &output, "mrs", behavior); err != nil || output.String() != want {
			t.Fatalf("%s: %v, output %q", behavior, err, output.String())
		}
	}
	for name, data := range map[string][]byte{
		"domain":         mrsFixture(t, 0, 1, "192.0.2.1", "192.0.2.6"),
		"reversed":       mrsFixture(t, 1, 1, "192.0.2.6", "192.0.2.1"),
		"bad count":      mrsFixture(t, 1, maxMRSRanges+1, "192.0.2.1", "192.0.2.6"),
		"missing range":  mrsFixture(t, 1, 2, "192.0.2.1", "192.0.2.6"),
		"truncated zstd": fixture[:len(fixture)-1],
	} {
		t.Run(name, func(t *testing.T) {
			if err := parseList(bytes.NewReader(data), &bytes.Buffer{}, "mrs", "ipcidr"); err == nil {
				t.Fatal("accepted invalid MRS")
			}
		})
	}
}

func TestPrepareGroupedMRS(t *testing.T) {
	fixture := mrsFixture(t, 1, 5, "192.0.2.1", "192.0.2.6", "192.0.2.16", "192.0.2.17",
		"192.0.2.1", "192.0.2.6", "255.255.255.255", "255.255.255.255", "2001:db8::", "2001:db8::ffff")
	var raw, expected, grouped bytes.Buffer
	cache, err := os.CreateTemp(t.TempDir(), "mrs-cache-*")
	if err != nil {
		t.Fatal(err)
	}
	defer cache.Close()
	if err := decodeCIDRMRS(bytes.NewReader(fixture), &raw, maxMRSPrefixes); err != nil {
		t.Fatal(err)
	}
	if err := prepare(bytes.NewReader(raw.Bytes()), &expected); err != nil {
		t.Fatal(err)
	}
	if err := prepareGroupedMRS(bytes.NewReader(fixture), cache, &grouped); err != nil {
		t.Fatal(err)
	}
	cached, err := os.ReadFile(cache.Name())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw.Bytes(), cached) || !bytes.Equal(expected.Bytes(), grouped.Bytes()) {
		t.Fatalf("cache or grouped output differs: cache=%q grouped=%q", cached, &grouped)
	}
	grouped.Reset()
	if err := prepareGroupedMRS(bytes.NewReader(fixture[:len(fixture)-1]), cache, &grouped); err == nil || grouped.Len() != 0 {
		t.Fatalf("invalid MRS leaked grouped output: %v, %q", err, &grouped)
	}
}

func TestWriteDirectMRSCache(t *testing.T) {
	const source = "https://github.com/example/lists/raw/main/direct.mrs"
	fixture := mrsFixture(t, 1, 3, "192.0.2.0", "192.0.2.255",
		"2001:db8::", "2001:db8::ffff", "192.0.2.0", "192.0.2.255")
	var decoded, legacy, output bytes.Buffer
	if err := parseList(bytes.NewReader(fixture), &decoded, "mrs", "direct"); err != nil {
		t.Fatal(err)
	}
	if err := writeDirectSubnetCache(source, "digest", &decoded, &legacy); err != nil {
		t.Fatal(err)
	}
	if err := writeDirectMRSCache(source, "digest", bytes.NewReader(fixture), &output); err != nil {
		t.Fatal(err)
	}
	var oldCache, newCache directSubnetCache
	if err := json.Unmarshal(legacy.Bytes(), &oldCache); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(output.Bytes(), &newCache); err != nil {
		t.Fatal(err)
	}
	if oldCache.Source != newCache.Source || oldCache.Digest != newCache.Digest ||
		strings.Join(oldCache.Rows, "\n") != strings.Join(newCache.Rows, "\n") {
		t.Fatalf("cache differs: old=%+v new=%+v", oldCache, newCache)
	}
	for _, data := range [][]byte{
		fixture[:len(fixture)-1],
		mrsFixture(t, 1, 1, "0.0.0.0", "255.255.255.255"),
		mrsFixture(t, 1, 1, "2001:db8::", "2001:db8::ffff"),
	} {
		output.Reset()
		if err := writeDirectMRSCache(source, "digest", bytes.NewReader(data), &output); err == nil || output.Len() != 0 {
			t.Fatalf("invalid DIRECT cache input produced output: %v, %q", err, &output)
		}
	}
}

func TestPrepareDirectCacheHit(t *testing.T) {
	dir := t.TempDir()
	source := "https://raw.githubusercontent.com/example/lists/main/direct.txt"
	cachePath := filepath.Join(dir, "cache.json")
	settings := filepath.Join(dir, "settings")
	batch := filepath.Join(dir, "batch")
	expected := filepath.Join(dir, "direct-subnets")
	cache, err := os.Create(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := encodeDirectSubnetCache(source, "sha", []string{"192.0.2.0/24", "198.51.100.0/24"}, cache); err != nil {
		t.Fatal(err)
	}
	if err := cache.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settings, []byte("DIRECT_SUBNETS_URL="+source+"\nDIRECT_SUBNETS=192.0.2.1/24,203.0.113.0/24\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var candidate bytes.Buffer
	if err := prepareDirectCacheHit(cachePath, source, "sha", settings, batch, expected, strings.NewReader("dns: {enable: true, enhanced-mode: fake-ip, fake-ip-range: 198.18.0.0/15}\n"), &candidate); err != nil {
		t.Fatal(err)
	}
	want := "flush set inet clash direct_subnets\nadd element inet clash direct_subnets { 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 }\n"
	data, err := os.ReadFile(batch)
	if err != nil || string(data) != want {
		t.Fatalf("batch=%q, error=%v", data, err)
	}
	data, err = os.ReadFile(expected)
	if err != nil || string(data) != "192.0.2.0/24\n198.51.100.0/24\n203.0.113.0/24\n" {
		t.Fatalf("expected ranges=%q, error=%v", data, err)
	}
	var decoded directSubnetCache
	if err := json.Unmarshal(candidate.Bytes(), &decoded); err != nil || decoded.Source != source ||
		decoded.Digest != "sha" || strings.Join(decoded.Rows, ",") != "192.0.2.0/24,198.51.100.0/24" {
		t.Fatalf("unexpected candidate: %+v, %v", decoded, err)
	}
	for _, tc := range []struct{ digest, config string }{
		{"changed", "dns: {enable: true, enhanced-mode: fake-ip, fake-ip-range: 198.18.0.0/15}\n"},
		{"sha", "dns: {enable: true, enhanced-mode: fake-ip, fake-ip-range: 192.0.2.0/24}\n"},
	} {
		candidate.Reset()
		if err := prepareDirectCacheHit(cachePath, source, tc.digest, settings, batch, expected, strings.NewReader(tc.config), &candidate); err == nil || candidate.Len() != 0 {
			t.Fatalf("invalid refresh produced a candidate: %v, %q", err, &candidate)
		}
		data, err := os.ReadFile(batch)
		if err != nil || string(data) != want {
			t.Fatalf("failed refresh changed batch: %q, %v", data, err)
		}
	}
}

func TestListParserPreservesOutputOnError(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "invalid.mrs")
	output := filepath.Join(dir, "output.txt")
	for path, contents := range map[string]string{input: "invalid", output: "last good output"} {
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := runListParser([]string{"parse-list", "mrs", "ipcidr", input, output}); err == nil {
		t.Fatal("accepted invalid input")
	}
	data, err := os.ReadFile(output)
	if err != nil || string(data) != "last good output" {
		t.Fatalf("previous output changed: %q, %v", data, err)
	}
}
