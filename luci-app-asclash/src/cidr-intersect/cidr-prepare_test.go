package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/md5"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestGroupedParentSnapshotPreservesChainProperties(t *testing.T) {
	input := `{"nftables":[
		{"chain":{"family":"inet","table":"clash","name":"output","type":"route","hook":"output","prio":-150,"policy":"accept"}},
		{"rule":{"family":"inet","table":"clash","chain":"CLASH_MARK","expr":[{"jump":{"target":"CLASH_GROUPED"}}]}},
		{"rule":{"family":"inet","table":"clash","chain":"output","expr":[{"return":null}]}},
		{"set":{"family":"inet","table":"clash","name":"fakeip_whitelist","type":"ipv4_addr","elem":["192.0.2.1"]}}
	]}`
	live, err := readNftClashSnapshot(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := writeGroupedParentSnapshot(&output, live); err != nil {
		t.Fatal(err)
	}
	compact, err := readNftClashSnapshot(&output)
	if err != nil {
		t.Fatal(err)
	}
	if !equalNftExpressions(live.chains, compact.chains) ||
		!equalNftExpressions(live.markRules, compact.markRules) ||
		!equalNftExpressions(live.bypassRules, compact.bypassRules) || len(compact.sets) != 0 {
		t.Fatal("compact baseline must preserve tracked chains and rules without set elements")
	}
}

func TestVerifyProxyServerSetPrefix(t *testing.T) {
	path := filepath.Join(t.TempDir(), "expected")
	if err := os.WriteFile(path, []byte("192.0.2.0\n192.0.2.1\n192.0.2.2\n192.0.2.3\n"), 0600); err != nil {
		t.Fatal(err)
	}
	input := `{"nftables":[{"set":{"family":"inet","table":"clash","name":"proxy_servers","type":"ipv4_addr","flags":["interval"],"auto-merge":true,"elem":[{"prefix":{"addr":"192.0.2.0","len":30}}]}}]}`
	if err := verifyNftIPv4Set(strings.NewReader(input), path, "proxy_servers", "", nil); err != nil {
		t.Fatal(err)
	}
	wider := strings.Replace(input, `"len":30`, `"len":29`, 1)
	if err := verifyNftIPv4Set(strings.NewReader(wider), path, "proxy_servers", "", nil); err == nil {
		t.Fatal("accepted a wider live prefix")
	}
	for _, suffix := range []string{"\n{}", "\ntruncated output"} {
		if err := verifyNftIPv4Set(strings.NewReader(input+suffix), path, "proxy_servers", "", nil); err == nil {
			t.Fatalf("accepted trailing nft output %q", suffix)
		}
	}
}

func TestLookupProxyDNSIPv4(t *testing.T) {
	noAddress := &net.DNSError{IsNotFound: true}
	timeout := &net.DNSError{IsTimeout: true, IsTemporary: true}
	ipv6 := []netip.Addr{netip.MustParseAddr("2001:db8::1")}
	fake := netip.MustParseAddr("198.18.0.1")
	real := netip.MustParseAddr("192.0.2.1")
	for _, tc := range []struct {
		name           string
		a, aaaa        []netip.Addr
		aErr, aaaaErr  error
		want           []netip.Addr
		wantAAAA, fail bool
	}{
		{name: "real IPv4", a: []netip.Addr{fake, real}, want: []netip.Addr{real}},
		{name: "fake IPv4 only", a: []netip.Addr{fake}, fail: true},
		{name: "AAAA only", aErr: noAddress, aaaa: ipv6, wantAAAA: true},
		{name: "A timeout", aErr: timeout, aaaa: ipv6, fail: true},
		{name: "no records", aErr: noAddress, aaaaErr: noAddress, wantAAAA: true, fail: true},
		{name: "AAAA timeout", aErr: noAddress, aaaaErr: timeout, wantAAAA: true, fail: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calledAAAA := false
			result, err := lookupProxyDNSIPv4(context.Background(), func(_ context.Context, family, name string) ([]netip.Addr, error) {
				if name != "proxy.example" {
					t.Fatalf("unexpected name: %s", name)
				}
				switch family {
				case "ip4":
					return tc.a, tc.aErr
				case "ip6":
					calledAAAA = true
					return tc.aaaa, tc.aaaaErr
				default:
					t.Fatalf("unexpected address family: %s", family)
					return nil, nil
				}
			}, "proxy.example", "198.18.0.0/15")
			if (err != nil) != tc.fail || !reflect.DeepEqual(result, tc.want) || calledAAAA != tc.wantAAAA {
				t.Fatalf("addresses=%v, err=%v, AAAA queried=%v", result, err, calledAAAA)
			}
		})
	}
}

func TestCoreIdentity(t *testing.T) {
	for _, test := range []struct{ banner, repo, kind, version string }{
		{"Mihomo Meta v1.19.34-r4 linux arm64", "legiz-ru/Prizrak-Core", "prizrak", "v1.19.34-r4"},
		{"Mihomo Meta v1.19.34", "MetaCubeX/mihomo", "mihomo", "v1.19.34"},
		{"Mihomo Meta v1.19.34", "owner/fork", "custom", "v1.19.34"},
		{"Mihomo Meta v1.19.34-r4", "", "mihomo-compatible", "v1.19.34-r4"},
		{"Prizrak-Core v1.19.34-r4", "", "prizrak", "v1.19.34-r4"},
		{"Meow Meta 0.30.0-alpha+52d9b14", "", "meow", "0.30.0-alpha+52d9b14"},
		{"Other Kernel v1.2.3", "", "", "v1.2.3"},
	} {
		if kind := classifyCore(test.banner, test.repo); kind != test.kind {
			t.Errorf("%q with %q: kind = %q, want %q", test.banner, test.repo, kind, test.kind)
		}
		if version := coreVersionPattern.FindString(test.banner); version != test.version {
			t.Errorf("%q: version = %q, want %q", test.banner, version, test.version)
		}
	}

	dir := t.TempDir()
	binary := filepath.Join(dir, "clash")
	metadata := filepath.Join(dir, "kernel-origin.json")
	if status, err := readInstalledCore(binary, metadata); err != nil || status.Installed {
		t.Fatalf("missing binary: %+v, %v", status, err)
	}
	data := []byte("installed core")
	if err := os.WriteFile(binary, data, 0600); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ fingerprint, want string }{
		{fmt.Sprintf("%x", md5.Sum(data)), "legiz-ru/Prizrak-Core"},
		{strings.Repeat("0", 32), ""},
	} {
		raw := fmt.Sprintf(`{"repo":"legiz-ru/Prizrak-Core","fingerprint":%q}`, test.fingerprint)
		if err := os.WriteFile(metadata, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if repo := verifiedCoreRepository(binary, metadata); repo != test.want {
			t.Errorf("fingerprint %q: repo = %q, want %q", test.fingerprint, repo, test.want)
		}
	}
}

func TestRenderSetMergesOnlyContiguousIPv4Addresses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "group.cidr")
	input := "255.255.255.255/32\n192.0.2.2/31\n192.0.2.1/32\n192.0.2.2/32\n192.0.2.5/32\n0.0.0.0/32\n"
	if err := os.WriteFile(path, []byte(input), 0600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	writer := bufio.NewWriter(&output)
	if err := renderSet(writer, path, "fp_test"); err != nil {
		t.Fatal(err)
	}
	if err := writer.Flush(); err != nil {
		t.Fatal(err)
	}
	want := "add set inet clash fp_test { type ipv4_addr; flags interval; auto-merge; }\n" +
		"add element inet clash fp_test { 0.0.0.0, 192.0.2.1-192.0.2.3, 192.0.2.5, 255.255.255.255 }\n"
	if got := output.String(); got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestWANDNSProbeRetriesTruncatedReplyOverTCP(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()

	go func() {
		packet := make([]byte, 4096)
		if n, client, err := udp.ReadFromUDP(packet); err == nil && n >= 29 {
			// Return a truncated response containing only the original question.
			reply := []byte{packet[0], packet[1], 0x83, 0x80, 0, 1, 0, 0, 0, 0, 0, 0}
			reply = append(reply, packet[12:29]...)
			_, _ = udp.WriteToUDP(reply, client)
		}
	}()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var size uint16
		if binary.Read(conn, binary.BigEndian, &size) != nil {
			return
		}
		query := make([]byte, size)
		if _, err := io.ReadFull(conn, query); err != nil || len(query) < 29 {
			return
		}
		// Copy the question for example.com and answer with one IPv4 record.
		reply := []byte{query[0], query[1], 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0}
		reply = append(reply, query[12:29]...)
		reply = append(reply, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1)
		_, _ = conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(reply))), reply...))
	}()

	if err := probeWANDNS(fmt.Sprint(port)); err != nil {
		t.Fatal(err)
	}
}

func TestHTTPProviderPaths(t *testing.T) {
	input := `{"providers":{
		"Subscription":{"proxies":[{"name":"Node"}],"vehicleType":"HTTP"},
		"Рус / #":{"vehicleType":"Http"},
		"Local":{"vehicleType":"File"},
		"Builtin":{"vehicleType":"Compatible"},
		"..":{"vehicleType":"HTTP"}
	}}`
	var got bytes.Buffer
	if err := httpProviderPaths(strings.NewReader(input), &got); err != nil {
		t.Fatal(err)
	}
	want := "%2E%2E\nSubscription\n%D0%A0%D1%83%D1%81%20%2F%20%23\n"
	if got.String() != want {
		t.Fatalf("provider paths = %q, want %q", got.String(), want)
	}
	for _, invalid := range []string{`{"providers":null}`, `{}`, input + `{}`, `{"providers":[1]}`} {
		got.Reset()
		if err := httpProviderPaths(strings.NewReader(invalid), &got); err == nil || got.Len() != 0 {
			t.Fatalf("invalid response %q produced %q, err=%v", invalid, got.String(), err)
		}
	}
}

func TestClassicalProviderUsesDestinationCIDRs(t *testing.T) {
	input := "IP-CIDR,192.0.2.1/32,src\nIP-CIDR,192.0.2.2/32,no-resolve\nIP-CIDR,192.0.2.3/32\n"
	var got bytes.Buffer
	if err := prepareProvider(strings.NewReader(input), &got, scanClassicalProvider); err != nil {
		t.Fatal(err)
	}
	if want := "192.0.2.2/32\n192.0.2.3/32\n"; got.String() != want {
		t.Fatalf("destination CIDRs = %q, want %q", got.String(), want)
	}
}

func TestExtractClassicalOptionsAndWhitespace(t *testing.T) {
	input := " IP-CIDR, 11.0. 0.1/32 ,NO-RESOLVE, no-resolve # comment\r\n" +
		"IP-CIDR,11.0.0.2,\nIP-CIDR,11.0.0.3,no-resolve,src\n" +
		"IP-CIDR,\t  \nIP-CIDR,11.0.0.4,\u00a0no-resolve\nIP-CIDR,bad\xff"
	var got bytes.Buffer
	if err := extractProvider(strings.NewReader(input), &got, scanClassicalProvider); err != nil {
		t.Fatal(err)
	}
	if got.String() != "11.0.0.1/32\n11.0.0.4\nbad\ufffd\n" {
		t.Fatalf("unexpected extraction %q", got.String())
	}
}

func TestGroupedRefreshBatch(t *testing.T) {
	first := "add set inet clash fp_0123456789ab { type ipv4_addr; flags interval; auto-merge; }\n"
	second := "add set inet clash fp_abcdef012345 { type ipv4_addr; flags interval; auto-merge; }\n"
	elements := "add element inet clash fp_0123456789ab { 192.0.2.128/25 }\n"
	more := "add element inet clash fp_0123456789ab { 198.51.100.0/24, 203.0.113.0/24 }\n"
	rule := "add rule inet clash CLASH_MARK ip daddr @fp_0123456789ab tcp dport 443 counter meta mark set 0x0001\n"
	previous := first + second + strings.Replace(elements, "192.0.2.128/25", "192.0.2.0/25", 1) + rule
	const chain = `{"chain":{"family":"inet","table":"clash","name":"CLASH_GROUPED"}}`
	const liveRule = `{"rule":{"family":"inet","table":"clash","chain":"CLASH_GROUPED","handle":17,"expr":[
		{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":"@fp_0123456789ab"}},
		{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":443}},
		{"counter":null},{"mangle":{"key":{"meta":{"key":"mark"}},"value":1}}]}}`
	snapshot := func(entries ...string) string {
		return `{"nftables":[` + strings.Join(entries, ",") + `]}`
	}
	var got bytes.Buffer
	refresh := func(old, next, live string) error {
		got.Reset()
		return groupedRefreshBatch(strings.NewReader(old), strings.NewReader(next), strings.NewReader(live), nil, &got)
	}
	if err := refresh(previous, first+elements+more+rule, snapshot(chain, liveRule)); err != nil {
		t.Fatal(err)
	}
	deletions := "delete rule inet clash CLASH_GROUPED handle 17\ndelete set inet clash fp_0123456789ab\ndelete set inet clash fp_abcdef012345\n"
	want := deletions + "add set inet clash fp_0123456789ab { type ipv4_addr; flags interval; auto-merge; elements = { 192.0.2.128/25, 198.51.100.0/24, 203.0.113.0/24 }; }\n" +
		strings.Replace(rule, "CLASH_MARK", "CLASH_GROUPED", 1)
	if got.String() != want {
		t.Fatalf("batch = %q; want %q", got.String(), want)
	}
	if err := refresh(previous, "", snapshot(chain, liveRule)); err != nil {
		t.Fatal(err)
	}
	if got.String() != deletions {
		t.Fatalf("empty replacement batch = %q", got.String())
	}
	if err := refresh(previous, "delete table inet clash\n", snapshot(chain, liveRule)); err == nil || got.Len() != 0 {
		t.Fatalf("invalid replacement emitted %q, err=%v", got.String(), err)
	}
	for _, test := range []struct {
		name, old, live string
	}{
		{"missing chain", previous, snapshot(liveRule)},
		{"missing handle", previous, snapshot(chain, strings.Replace(liveRule, `"handle":17,`, "", 1))},
		{"duplicate handle", previous + rule, snapshot(chain, liveRule, liveRule)},
		{"extra rule", previous, snapshot(chain, liveRule, strings.Replace(liveRule, `"handle":17`, `"handle":18`, 1))},
		{"different port", previous, snapshot(chain, strings.Replace(liveRule, `"right":443`, `"right":8443`, 1))},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := refresh(test.old, "", test.live); err == nil || got.Len() != 0 {
				t.Fatalf("unsafe snapshot emitted %q, err=%v", got.String(), err)
			}
		})
	}
}

func TestStageNftRebuildDefersBeforeWritingWholeBatch(t *testing.T) {
	header := "add element inet clash direct_subnets { "
	batch := header + strings.Repeat("192.0.2.1, ", 20000) + "192.0.2.2 }\n"
	var output bytes.Buffer
	if err := stageNftRebuild(strings.NewReader(batch), &output, func() (int64, error) {
		return 22528, nil
	}); err != errNftRebuildMemory || output.Len() >= len(batch) {
		t.Fatalf("staged %d of %d bytes with error %v", output.Len(), len(batch), err)
	}
	output.Reset()
	if err := stageNftRebuild(strings.NewReader(batch), &output, func() (int64, error) {
		return 65536, nil
	}); err != nil || output.String() != batch {
		t.Fatalf("stage with headroom changed the batch or failed: %v", err)
	}
}

func TestNftRebuildShapeIgnoresTableIdentity(t *testing.T) {
	const rules = "add chain inet clash proxy\n"
	want, _, err := nftRebuildShape(strings.NewReader("delete table inet clash\nadd table inet clash\n"+rules), false)
	if err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []string{"create table inet clash\n", "delete table inet handle 17\ncreate table inet clash\n"} {
		got, _, err := nftRebuildShape(strings.NewReader(prefix+rules), false)
		if err != nil || got != want {
			t.Fatalf("identity changed the rebuild shape for %q: %v", prefix, err)
		}
	}
}

func TestPlanNftSetUpdateEmitsOnlyChangedSets(t *testing.T) {
	batch := func(cidr string) string {
		var text strings.Builder
		text.WriteString("add table inet clash\n")
		for _, name := range []string{"direct_subnets", "proxy_servers", "fakeip_whitelist", "fp_aaaaaaaaaaaa"} {
			fmt.Fprintf(&text, "add set inet clash %s { %s }\n", name, nftIntervalSetOptions)
			fmt.Fprintf(&text, "add element inet clash %s { %s }\n", name, cidr)
		}
		return text.String()
	}
	shape, _, err := nftRebuildShape(strings.NewReader(batch("192.0.2.1")), false)
	if err != nil {
		t.Fatal(err)
	}
	input := batch("192.0.2.2")
	old, _ := parseCanonicalIPv4Range("192.0.2.1")
	read := func(string) ([]ipv4Range, error) { return []ipv4Range{old}, nil }
	var forward bytes.Buffer
	plan := func(candidate string, available int64) error {
		return planNftSetUpdate(strings.NewReader(candidate), shape,
			&forward, read, func() (int64, error) { return available, nil }, make(map[string]string))
	}
	if err := plan(input, 32768); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"direct_subnets", "proxy_servers", "fakeip_whitelist", "fp_aaaaaaaaaaaa"} {
		if !strings.Contains(forward.String(), "set "+name+"\n3221225986 3221225986\n") {
			t.Fatalf("missing replacement for %s in %q", name, &forward)
		}
	}
	forward.Reset()
	if err := plan(batch("192.0.2.1"), 32768); err != nil || forward.Len() != 0 {
		t.Fatalf("unchanged sets produced a transaction: %v", err)
	}
	if err := plan(input+"add chain inet clash changed\n", 32768); err == nil {
		t.Fatal("changed structure reused the set update path")
	}
	if err := plan(input, 16384); err != errNftRebuildMemory {
		t.Fatalf("low memory did not defer the update: %v", err)
	}
}

func TestNftSetDigestCacheIsBoundToGeneration(t *testing.T) {
	const name = "direct_subnets"
	batch := "add set inet clash direct_subnets { " + nftIntervalSetOptions + " }\n" +
		"add element inet clash direct_subnets { 192.0.2.1 }\n"
	shape, _, err := nftRebuildShape(strings.NewReader(batch), false)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := parseCanonicalIPv4Range("192.0.2.1")
	foreign, _ := parseCanonicalIPv4Range("192.0.2.2")
	live := before
	reads := 0
	read := func(string) ([]ipv4Range, error) {
		reads++
		return []ipv4Range{live}, nil
	}
	var forward bytes.Buffer
	plan := func(confirmed map[string]string) error {
		return planNftSetUpdate(strings.NewReader(batch), shape,
			&forward, read, func() (int64, error) { return 32768, nil }, confirmed)
	}
	path := filepath.Join(t.TempDir(), "digests")
	cache := loadNftSetDigestCache(path, "21")
	if err := plan(cache.Sets); err != nil || reads != 1 || cache.Sets[name] != nftRangeDigest([]ipv4Range{before}) {
		t.Fatalf("cold plan failed: reads=%d cache=%v err=%v", reads, cache.Sets, err)
	}
	data, err := json.Marshal(cache)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := plan(loadNftSetDigestCache(path, "21").Sets); err != nil || reads != 1 || forward.Len() != 0 {
		t.Fatalf("warm plan read the kernel or emitted work: reads=%d err=%v", reads, err)
	}
	live = foreign
	newCache := loadNftSetDigestCache(path, "22")
	if err := plan(newCache.Sets); err != nil || reads != 2 ||
		newCache.Sets[name] != nftRangeDigest([]ipv4Range{foreign}) ||
		!strings.Contains(forward.String(), "set direct_subnets\n3221225985 3221225985\n") {
		t.Fatalf("generation change did not refresh the live set: reads=%d err=%v", reads, err)
	}
}

func TestCompactNftRebuildPreservesOtherCommands(t *testing.T) {
	input := "delete table inet clash\n" +
		"add set inet clash direct_subnets { type ipv4_addr; flags interval; auto-merge; } \n" +
		"add element inet clash direct_subnets { 192.0.2.0/24 }\n" +
		"add element inet clash direct_subnets { 198.51.100.1 }\n" +
		"add rule inet clash CLASH_MARK ip daddr @direct_subnets return\n" +
		"add element inet clash direct_subnets { 203.0.113.1 }\n" +
		"add set inet clash proxy_servers { type ipv4_addr; flags interval; auto-merge; }"
	var output strings.Builder
	if err := compactNftRebuild(strings.NewReader(input), &output); err != nil {
		t.Fatal(err)
	}
	want := "delete table inet clash\n" +
		"add set inet clash direct_subnets { type ipv4_addr; flags interval; auto-merge; elements = { 192.0.2.0/24, 198.51.100.1 }; }\n" +
		"add rule inet clash CLASH_MARK ip daddr @direct_subnets return\n" +
		"add element inet clash direct_subnets { 203.0.113.1 }\n" +
		"add set inet clash proxy_servers { type ipv4_addr; flags interval; auto-merge; }"
	if output.String() != want {
		t.Fatalf("compacted batch = %q; want %q", output.String(), want)
	}
}

func TestMigrationCandidates(t *testing.T) {
	var output strings.Builder
	manifest := "a|first\na|second\nb|third\n"
	for _, variant := range []struct {
		selectedOrder bool
		want          string
	}{
		{true, "missing\nb|third\na|first\n"},
		{false, manifest},
	} {
		output.Reset()
		err := selectProviderRows(strings.NewReader(manifest), strings.NewReader("missing\nb\na\n"), &output, variant.selectedOrder)
		if err != nil || output.String() != variant.want {
			t.Fatalf("provider rows: %q, %v", output.String(), err)
		}
	}
	output.Reset()
	err := subtractSortedRows(strings.NewReader("10.0.0.0/8\n192.0.2.0/24\n192.0.2.1/32\n"),
		strings.NewReader("10.0.0.0/8\n192.0.2.0/24\n"), &output)
	if err != nil || output.String() != "192.0.2.1/32\n" {
		t.Fatalf("exact CIDR subtraction: %q, %v", output.String(), err)
	}
}

func TestFinalizeGroupedWithAutoExclusion(t *testing.T) {
	root := t.TempDir()
	key := strings.Repeat("a", 32)
	write := func(dir, name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	baseline, combined := filepath.Join(root, "baseline"), filepath.Join(root, "combined")
	for _, dir := range []string{baseline, combined} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		write(dir, "fakeip_port_groups", key+"|tcp|443|VPN\n")
		write(dir, "fakeip_port_provider_sources", key+"|sample\n")
		write(dir, "fakeip_port_provider_ui_map", "")
	}
	write(baseline, "fakeip_port_group_"+key+".cidr", "192.0.2.1/32\n")
	write(combined, "fakeip_port_group_"+key+".cidr", "192.0.2.0/24\n192.0.2.1/32\n192.0.2.0/24\n")
	auto := filepath.Join(root, "auto")
	write(root, "auto", "192.0.2.0/24\n")
	want, got := t.TempDir(), t.TempDir()
	if err := run([]string{"finalize-grouped", baseline, want}); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"finalize-grouped", combined, got, auto}); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(want)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		a, err := os.ReadFile(filepath.Join(want, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(filepath.Join(got, entry.Name()))
		if err != nil || !bytes.Equal(a, b) {
			t.Fatalf("%s differs: %q vs %q (%v)", entry.Name(), a, b, err)
		}
	}
}

func TestRemoteDirectSubnets(t *testing.T) {
	raw, err := directSubnetURL("https://github.com/example/lists/blob/main/networks.txt")
	if err != nil || raw != "https://raw.githubusercontent.com/example/lists/main/networks.txt" {
		t.Fatalf("GitHub URL: %q, %v", raw, err)
	}
	if alternate, err := directSubnetURL("https://github.com/example/lists/raw/main/networks.txt"); err != nil || alternate != raw {
		t.Fatalf("GitHub raw URL: %q, %v", alternate, err)
	}
	for _, invalid := range []string{"http://github.com/example/lists/blob/main/networks.txt",
		"https://raw.githubusercontent.com@localhost/example/lists/main/networks.txt",
		"https://raw.githubusercontent.com/example/lists/main/../networks.txt"} {
		if _, err := directSubnetURL(invalid); err == nil {
			t.Errorf("accepted %q", invalid)
		}
	}
	for _, input := range []string{"# list\r\n192.0.2.9/24 # comment\r\n192.0.2.0/24\n",
		"---\npayload:\n  - '192.0.2.9/24' # comment\n  - 192.0.2.0/24\n",
		"payload: [192.0.2.9/24, '192.0.2.0/24']\n"} {
		rows, err := readRemoteDirectSubnets(strings.NewReader(input))
		if err != nil || strings.Join(rows, ",") != "192.0.2.0/24" {
			t.Fatalf("list: %v, %v", rows, err)
		}
	}
	rows, err := readRemoteDirectSubnetFormat(strings.NewReader("192.0.2.0/24\n2001:db8::/32\n"), true)
	if err != nil || strings.Join(rows, ",") != "192.0.2.0/24" {
		t.Fatalf("converted MRS list: %v, %v", rows, err)
	}
	for _, invalid := range []string{"# empty", "<html>", "payload: [example.org]", "0.0.0.0/0", strings.Repeat(" ", directSubnetMaxBytes+1)} {
		if _, err := readRemoteDirectSubnets(strings.NewReader(invalid)); err == nil {
			t.Error("accepted an invalid remote list")
		}
	}
	dir := t.TempDir()
	settings := filepath.Join(dir, "settings")
	cache := filepath.Join(dir, directSubnetCacheName)
	if err := os.WriteFile(settings, []byte("DIRECT_SUBNETS=\nDIRECT_SUBNETS_URL="+raw+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cache, []byte(`{"source":"`+raw+`","updated":10,"rows":["198.18.0.0/16"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := directSubnetRows(settings, "198.18.0.0/15"); err == nil {
		t.Fatal("accepted remote list overlapping Fake-IP")
	}
	if rows, err := directSubnetRows(settings, ""); err != nil || strings.Join(rows, ",") != "198.18.0.0/16" {
		t.Fatalf("failed to reuse matching cache: %v, %v", rows, err)
	}
	if err := os.WriteFile(settings, []byte("DIRECT_SUBNETS=\nDIRECT_SUBNETS_URL="+raw+".new\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if rows, err := directSubnetRows(settings, ""); err != nil || len(rows) != 0 {
		t.Fatalf("reused cache for another URL: %v, %v", rows, err)
	}
}

func TestDirectSubnetRows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings")
	if rows, err := directSubnetRows(path, "198.18.0.0/15"); err != nil || len(rows) != 5 {
		t.Fatalf("defaults: %v, %v", rows, err)
	}
	for _, test := range []struct {
		value, want string
		invalid     bool
	}{
		{"", "", false},
		{"192.168.1.10/24,192.168.1.0/24", "192.168.1.0/24", false},
		{"198.18.0.0/16", "", true},
		{"198.0.0.0/7", "", true},
		{"0.0.0.0/0", "", true},
		{"2001:db8::/32", "", true},
	} {
		if err := os.WriteFile(path, []byte("DIRECT_SUBNETS="+test.value+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		rows, err := directSubnetRows(path, "198.18.0.0/15")
		if (err != nil) != test.invalid || strings.Join(rows, ",") != test.want {
			t.Errorf("%q: rows %v, error %v", test.value, rows, err)
		}
	}
}

func TestMultipleDirectSubnetSources(t *testing.T) {
	work := t.TempDir()
	settings := filepath.Join(work, "settings")
	cache := filepath.Join(work, directSubnetCacheName)
	first := "https://raw.githubusercontent.com/example/project/main/ru.mrs"
	second := "https://cdn.jsdelivr.net/gh/hydraponique/roscomvpn-geoip/release/mihomo/direct.mrs"
	canonical, err := directSubnetURL(second)
	if err != nil || canonical != "https://raw.githubusercontent.com/hydraponique/roscomvpn-geoip/release/mihomo/direct.mrs" {
		t.Fatalf("jsDelivr URL: %q, %v", canonical, err)
	}
	write := func(path, content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(cache, fmt.Sprintf(`{"sources":[{"source":%q,"updated":1,"rows":["192.0.2.0/24","203.0.113.0/24"]},{"source":%q,"updated":2,"rows":["192.0.2.0/24","198.51.100.0/24"]}]}`, first, canonical))
	for _, item := range []struct{ sources, want string }{
		{first + " " + second, "192.0.2.0/24,198.51.100.0/24,203.0.113.0/24"},
		{second, "192.0.2.0/24,198.51.100.0/24"},
		{"", ""},
	} {
		write(settings, "DIRECT_SUBNETS=\nDIRECT_SUBNETS_URL="+item.sources+"\n")
		rows, err := directSubnetRows(settings, "198.18.0.0/15")
		if err != nil || strings.Join(rows, ",") != item.want {
			t.Errorf("sources %q: got %v, %v; want %s", item.sources, rows, err, item.want)
		}
	}
}

func TestPreparedDirectSubnetSnapshot(t *testing.T) {
	dir := t.TempDir()
	settings := filepath.Join(dir, "settings")
	remote := filepath.Join(dir, directSubnetCacheName)
	prepared := filepath.Join(dir, "prepared")
	output := filepath.Join(dir, "output")
	source := "https://raw.githubusercontent.com/example/project/main/direct.txt"
	write := func(path, contents string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	snapshot := func(fakeIPRange, want string) {
		t.Helper()
		if err := writePreparedDirectSubnetSnapshot(output, settings, fakeIPRange, remote, prepared); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(output)
		if err != nil || string(got) != want {
			t.Fatalf("snapshot = %q, %v; want %q", got, err, want)
		}
	}
	write(settings, "DIRECT_SUBNETS=192.0.2.0/24\nDIRECT_SUBNETS_URL="+source+"\n")
	write(remote, fmt.Sprintf(`{"source":%q,"rows":["203.0.113.0/24"]}`, source))
	snapshot("198.18.0.0/15", "192.0.2.0/24\n203.0.113.0/24")
	stamp := time.Unix(1000, 0)
	if err := os.Chtimes(prepared, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	snapshot("198.18.0.0/15", "192.0.2.0/24\n203.0.113.0/24")
	info, err := os.Stat(prepared)
	if err != nil || !info.ModTime().Equal(stamp) {
		t.Fatalf("cache was rewritten on a hit: %v, %v", info, err)
	}
	if err := os.Truncate(prepared, 110); err != nil {
		t.Fatal(err)
	}
	snapshot("198.18.0.0/15", "192.0.2.0/24\n203.0.113.0/24")
	write(remote, fmt.Sprintf(`{"source":%q,"rows":["203.0.114.0/24"]}`, source))
	snapshot("198.18.0.0/15", "192.0.2.0/24\n203.0.114.0/24")
	write(settings, "DIRECT_SUBNETS=\nDIRECT_SUBNETS_URL="+source+"\n")
	snapshot("198.18.0.0/15", "203.0.114.0/24")
	if err := writePreparedDirectSubnetSnapshot(output, settings, "203.0.114.0/24", remote, prepared); err == nil {
		t.Fatal("cache reused despite overlap with changed Fake-IP range")
	}
}

func TestDirectSubnetRefreshTimestamp(t *testing.T) {
	cache := filepath.Join(t.TempDir(), "cache")
	first := "https://raw.githubusercontent.com/example/project/main/first.txt"
	second := "https://raw.githubusercontent.com/example/project/main/second.txt"
	single := fmt.Sprintf(`{"source":%q,"updated":200,"rows":["192.0.2.0/24","escaped\"q, value",null]}`, first)
	multi := fmt.Sprintf(`{"sources":[%s,{"source":%q,"updated":100,"rows":[]}]}`, single, second)
	negative := fmt.Sprintf(`{"source":%q,"updated":-1,"rows":["198.51.100.0/24"]}`, second)
	multiNegative := fmt.Sprintf(`{"sources":[%s,%s]}`, single, negative)
	future := fmt.Sprintf(`{"source":%q,"updated":301,"rows":["198.51.100.0/24"]}`, second)
	multiFuture := fmt.Sprintf(`{"sources":[%s,%s]}`, single, future)
	oversize := fmt.Sprintf(`{"source":%q,"updated":200,"rows":[%s""]}`, first, strings.Repeat(`"","`, directSubnetMaxMRSRows))
	for _, tc := range []struct {
		payload string
		sources string
		want    int64
	}{
		{single, first, 200},
		{multi, first + " " + second, 100},
		{multi, second, 100},
		{negative, second, 0},
		{multiNegative, first + " " + second, 0},
		{future, second, 0},
		{multiFuture, first + " " + second, 0},
		{single, first + " " + second, 0},
		{oversize, first, 0},
		{fmt.Sprintf(`{"source":%q,"updated":200,"rows":[42]}`, first), first, 0},
		{`{"sources":[`, first, 0},
	} {
		if err := os.WriteFile(cache, []byte(tc.payload), 0600); err != nil {
			t.Fatal(err)
		}
		got, err := directSubnetRefreshTimestamp(cache, tc.sources, 300)
		if err != nil || got != tc.want {
			t.Fatalf("timestamp = %d, %v; want %d", got, err, tc.want)
		}
	}
}

func TestDirectSubnetCacheDocument(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache")
	source := "https://raw.githubusercontent.com/example/project/main/direct.txt"
	document := fmt.Sprintf(`{"source":%q,"updated":200,"rows":["192.0.2.0/24"]}`, source)
	limit := directSubnetMaxSources * directSubnetMaxCacheBytes
	for _, tc := range []struct {
		name, suffix string
		valid        bool
	}{
		{"whitespace", "\n\t ", true},
		{"second document", "\n{}", false},
		{"damaged tail", "\n{", false},
		{"exact size limit", strings.Repeat(" ", limit-len(document)), true},
		{"over size limit", strings.Repeat(" ", limit-len(document)+1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(document+tc.suffix), 0600); err != nil {
				t.Fatal(err)
			}
			if cached := loadDirectSubnetCache(path, source); (cached.Source != "") != tc.valid {
				t.Errorf("cache loaded = %t, want %t", cached.Source != "", tc.valid)
			}
			if updated, err := directSubnetRefreshTimestamp(path, source, 300); err != nil || (updated == 200) != tc.valid {
				t.Errorf("cache timestamp = %d, %v, valid = %t", updated, err, tc.valid)
			}
		})
	}
}

func TestDirectSubnetDownload(t *testing.T) {
	dir := t.TempDir()
	settings := filepath.Join(dir, "settings")
	source := "https://raw.githubusercontent.com/example/project/main/ru.mrs"
	if err := os.WriteFile(settings, []byte("DIRECT_SUBNETS_URL="+source+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cache := `{"source":"` + source + `","rows":["192.0.2.0/24","198.51.100.0/24"]}`
	if err := os.WriteFile(filepath.Join(dir, directSubnetCacheName), []byte(cache), 0600); err != nil {
		t.Fatal(err)
	}
	validSession := strings.Repeat("a", 32)
	for _, item := range []struct{ method, session, source, want string }{
		{"POST", validSession, source, "192.0.2.0/24\n198.51.100.0/24\n"},
		{"GET", validSession, source, "405 Method Not Allowed\n"},
		{"POST", strings.Repeat("b", 32), source, "403 Forbidden\n"},
		{"POST", validSession, "https://raw.githubusercontent.com/example/project/main/other.mrs", "404 Not Found\n"},
	} {
		form := url.Values{"sessionid": {item.session}, "source": {item.source}}
		var response bytes.Buffer
		err := serveDirectSubnetDownload(strings.NewReader(form.Encode()), &response, item.method, settings,
			func(session string) bool { return session == validSession })
		header, body, ok := strings.Cut(response.String(), "\r\n\r\n")
		if err != nil || !ok || body != item.want {
			t.Errorf("%s: %q, %v", item.method, response.String(), err)
		}
		if item.want[0] == '1' && !strings.Contains(header, `filename="ru-cidr.txt"`) {
			t.Errorf("missing filename: %s", header)
		}
	}
}

func TestReadStaticProxyServers(t *testing.T) {
	for _, input := range []string{
		"x-server: &server static.example\nproxies:\n- name: proxy\n  server: *server\n  ws-opts:\n    server: ignored.example\n",
		"proxies: [{name: proxy, server: 'static.example', ws-opts: {server: ignored.example}}]\n",
		"proxies:\n  - {name: proxy, server: \"static.example\"} # comment\n",
		"x-proxies: &entries\n  - name: proxy\n    server: static.example\nproxies: *entries\n",
		"proxies:\n  - {server: '2001:db8::1'}\n  - {server: '[2001:db8::2]'}\n  - {server: static.example}\n",
	} {
		cfg, err := readFirewallConfig(strings.NewReader(input))
		if err != nil || strings.Join(cfg.proxyServers, ",") != "static.example" {
			t.Errorf("proxy servers for %q: got %v, error %v", input, cfg.proxyServers, err)
		}
	}
	if _, err := readFirewallConfig(strings.NewReader("proxies: [{server: *missing}]\n")); err == nil {
		t.Fatal("unresolved server alias accepted")
	}
	for _, tc := range []struct{ input, want string }{
		{"proxies: [{server: '::ffff:192.0.2.3'}]", "192.0.2.3\n"},
		{"proxies: [{server: '2001:db8::1'}]", ""},
	} {
		cfg, err := readFirewallConfig(strings.NewReader(tc.input))
		if err != nil || cfg.proxyServers == nil {
			t.Fatalf("read %q: got %v, error %v", tc.input, cfg.proxyServers, err)
		}
		dir := t.TempDir()
		if err := writeFirewallConfigSnapshot(cfg, dir); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(dir, "proxy-servers"))
		if err != nil || string(got) != tc.want {
			t.Fatalf("proxy-servers for %q: got %q, error %v", tc.input, got, err)
		}
	}
}

func TestReadFirewallConfig(t *testing.T) {
	input := `dns:
  enable: 'TRUE'
  enhanced-mode: fake-ip
  fake-ip-filter-mode: "RULE" # comment
  nameserver-policy:
    enable: false
rule-providers: # comment
  first:
    path: './file#1.yaml'
    behavior: ipcidr
    type: file
  second: {}
rules:
- RULE-SET,first,PROXY
- 'AND,((IP-CIDR,192.0.2.0/24),(NETWORK,tcp),(DST-PORT,443)),PROXY'
- 'DOMAIN,example.test,group #1' # comment
proxy-groups:
  - name: anything
    type: smart
`
	got, err := readFirewallConfig(strings.NewReader(strings.ReplaceAll(input, "\n", "\r\n")))
	got.firewallRules = nil
	want := firewallConfig{
		FakeIPRange: "198.18.0.0/15", FilterMode: "rule",
		Providers: []configProvider{
			{Name: "first", Behavior: "ipcidr", Type: "file", Path: "./file"},
			{Name: "second", Behavior: "classical", Type: "http"},
		},
		Rules: []string{
			"RULE-SET,first,PROXY",
			"AND,((IP-CIDR,192.0.2.0/24),(NETWORK,tcp),(DST-PORT,443)),PROXY",
			"DOMAIN,example.test,group #1",
		},
		groupedInputs: []string{"AND,((IP-CIDR,192.0.2.0/24),(NETWORK,tcp),(DST-PORT,443)),PROXY"},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("readFirewallConfig = %#v, %v; want %#v", got, err, want)
	}
}

func TestFirewallRulesUseDecodedRuleScalars(t *testing.T) {
	input := `dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-filter-mode: rule
rules:
  - 'IP-CIDR,192.0.2.0/24,PROXY,no-resolve' # comment
  - "AND,((NETWORK,udp),(DST-PORT,443),(IP-CIDR,203.0.113.0/24,no-resolve)),QUIC"
`
	config, err := readFirewallConfig(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	config.deriveRules()
	if !reflect.DeepEqual(config.PlainCIDRs, []string{"192.0.2.0/24"}) {
		t.Fatalf("plain CIDRs = %v", config.PlainCIDRs)
	}
	if !reflect.DeepEqual(config.GroupedRules, []string{"IP-CIDR:203.0.113.0/24|udp|443|QUIC"}) {
		t.Fatalf("grouped rules = %v", config.GroupedRules)
	}
}

func TestFirewallIndentlessSequences(t *testing.T) {
	for _, section := range []string{
		"proxy-groups:\n- name: first\n  type: select\n- name: second\n  type: select\n",
		"dns:\n  nameserver:\n  - https://one.example/dns-query\n  - https://two.example/dns-query\n  enable: true\n  enhanced-mode: fake-ip\n",
	} {
		input := section + "rules:\n- MATCH,DIRECT\n"
		got, err := readFirewallConfig(strings.NewReader(input))
		if err != nil || !reflect.DeepEqual(got.Rules, []string{"MATCH,DIRECT"}) {
			t.Errorf("%q: rules=%v err=%v", section, got.Rules, err)
		}
		if strings.HasPrefix(section, "dns:") && got.FakeIPRange != "198.18.0.0/15" {
			t.Errorf("DNS fields after the sequence were lost: %q", got.FakeIPRange)
		}
	}
	for _, input := range []string{
		"dns:\n  enable: true\n  nameserver:\n  - https://one.example\n  enable: false\n",
		"proxy-groups:\n- name: first\nproxy-groups:\n- name: second\n",
	} {
		if _, err := readFirewallConfig(strings.NewReader(input)); err == nil {
			t.Errorf("accepted duplicate mapping key in %q", input)
		}
	}
}

func TestReadFirewallConfigRejectsUnsupportedInput(t *testing.T) {
	for _, input := range []string{
		"dns: {enable: true",
		"dns:\n  enable: true\n  enhanced-mode: fake-ip\n  fake-ip-range: ::1",
		"dns:\n  enable: 1",
		"rule-providers:\n  first: {type: file",
	} {
		if _, err := readFirewallConfig(strings.NewReader(input)); err == nil {
			t.Errorf("accepted %q", input)
		}
	}
}

func TestNormalizeGroupedSets(t *testing.T) {
	input, output := t.TempDir(), t.TempDir()
	tcp := strings.Repeat("a", 32)
	udp := strings.Repeat("b", 32)
	missing := strings.Repeat("c", 32)
	metadata := tcp + "|tcp|443|proxy\n"
	for name, data := range map[string]string{
		"fakeip_port_groups":                 udp + "|udp|53|proxy\n" + metadata + metadata + missing + "|tcp|80|proxy\n",
		"fakeip_port_provider_sources":       tcp + "|zeta\n" + tcp + "|alpha\n" + tcp + "|alpha\n",
		"fakeip_port_group_" + tcp + ".cidr": "203.0.113.0/24\n192.0.2.0/24\n203.0.113.0/24\n",
		"fakeip_port_group_" + udp + ".cidr": "192.0.2.0/24\n203.0.113.0/24\n",
	} {
		if err := os.WriteFile(filepath.Join(input, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := run([]string{"normalize-grouped-sets", input, output}); err != nil {
		t.Fatal(err)
	}
	cidrs := "192.0.2.0/24\n203.0.113.0/24\n"
	key := fmt.Sprintf("set_%x", md5.Sum([]byte(cidrs)))
	for name, want := range map[string]string{
		"fakeip_port_group_" + key + ".cidr": cidrs,
		"fakeip_port_groups":                 key + "|tcp|443|proxy\n" + key + "|udp|53|proxy\n",
		"fakeip_port_ui_rows":                key + "|alpha, zeta|tcp|443|2\n" + key + "||udp|53|2\n",
	} {
		got, err := os.ReadFile(filepath.Join(output, name))
		if err != nil || string(got) != want {
			t.Fatalf("%s = %q, %v; want %q", name, got, err, want)
		}
	}
	if err := normalizeGroupedSets(input, output); err == nil {
		t.Fatal("accepted a nonempty output directory")
	}
}

func TestFilterProvider(t *testing.T) {
	input := " 010.000.000.013/030 |tcp|443 \r\n" +
		" 010.000.000.013/030 |tcp|443 \r\n" +
		"255.255.255.255\n256.0.0.0/24\n1.2.3.4/33\n::1\n- 1.2.3.4\n1.2.3.4#comment\n"
	row := "010.000.000.013/030|tcp|443 \n"
	for _, tc := range []struct {
		unique bool
		want   string
	}{
		{false, row + row + "255.255.255.255\n"},
		{true, row + "255.255.255.255\n"},
	} {
		var got bytes.Buffer
		if err := filterProvider(strings.NewReader(input), &got, tc.unique); err != nil {
			t.Fatal(err)
		}
		if got.String() != tc.want {
			t.Fatalf("unique=%v: got %q, want %q", tc.unique, got.String(), tc.want)
		}
	}
}

func TestPrepareIPCIDR(t *testing.T) {
	input := "payload:\r\n  - 192.0.2.1/32 # note\r\n" +
		"198.51.100.0/24 other\n192.0.2.1/32\n" +
		"  - 010.000.000.013/030\n2001:db8::/32\n256.0.0.0/24\n"
	const want = "010.000.000.013/030\n192.0.2.1/32\n198.51.100.0/24\n"
	var got bytes.Buffer
	if err := prepare(strings.NewReader(input), &got); err != nil {
		t.Fatal(err)
	}
	if got.String() != want {
		t.Fatalf("got %q, want %q", got.String(), want)
	}
}

func TestPrepareClassical(t *testing.T) {
	input := "payload:\r\n  - iP-cIdR, 192.0.2.0/24 ,no-resolve # note\r\n" +
		"- IP-CIDR,198.51.100.0/25\nIP-CIDR,192.0.2.0/24\n" +
		"- IP-CIDR,010.000.000.013/030\n- IP-CIDR,256.1.2.3\n" +
		"- IP-CIDR,2001:db8::/32\n- IP-CIDR6,2001:db8::/32\n" +
		"- DOMAIN,example.org\n- AND,((IP-CIDR,203.0.113.0/24),(DST-PORT,443))\n"
	const want = "010.000.000.013/030\n192.0.2.0/24\n198.51.100.0/25\n"
	var got bytes.Buffer
	if err := prepareProvider(strings.NewReader(input), &got, scanClassicalProvider); err != nil {
		t.Fatal(err)
	}
	if got.String() != want {
		t.Fatalf("got %q, want %q", got.String(), want)
	}
}

func TestIntersectLargePaddedInputAndLateFailure(t *testing.T) {
	dir := t.TempDir()
	left, right := filepath.Join(dir, "left"), filepath.Join(dir, "right")
	input := strings.Repeat("010.000.000.001/032\r\n", 4096) + "255.255.255.255"
	if err := os.WriteFile(left, []byte(input), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(right, []byte("0.0.0.0/0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := intersectCIDRs(left, right, &output); err != nil || output.String() != "10.0.0.1/32\n255.255.255.255/32\n" {
		t.Fatalf("intersection = %q, err = %v", output.String(), err)
	}
	if err := os.WriteFile(right, []byte(input+"\n1.2.3.4/33"), 0600); err != nil {
		t.Fatal(err)
	}
	output.Reset()
	if err := intersectCIDRs(left, right, &output); err == nil || output.Len() != 0 {
		t.Fatalf("bad row: output = %q, err = %v", output.String(), err)
	}
}

func TestIntersectFullIPv4Range(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "full.cidr")
	if err := os.WriteFile(path, []byte("0.0.0.0/0\n255.255.255.255/32\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := intersectCIDRs(path, path, &output); err != nil {
		t.Fatal(err)
	}
	if got := output.String(); got != "0.0.0.0/0\n" {
		t.Fatalf("unexpected full-range intersection: %q", got)
	}
}

func TestDirectSourcePortPolicy(t *testing.T) {
	dir := t.TempDir()
	settings := filepath.Join(dir, "settings")
	write := func(value string) {
		t.Helper()
		if err := os.WriteFile(settings, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	const legacy = "mode: rule\nrules:\n  - AND,((NETWORK,UDP),(SRC-PORT,6881)),DIRECT\n"
	for _, tc := range []struct{ name, dns, guard, policy string }{
		{"selective", "  enable: true\n  enhanced-mode: fake-ip\n  fake-ip-filter-mode: rule\n", "198.18.0.0/15", "198.18.0.0/15|rule"},
		{"general fake-ip", "  enable: true\n  enhanced-mode: fake-ip\n  fake-ip-range: 198.19.0.0/16\n", "198.19.0.0/16", "198.19.0.0/16|"},
		{"redir-host", "  enable: true\n  enhanced-mode: redir-host\n", "", ""},
		{"normal", "  enable: true\n  enhanced-mode: normal\n", "", ""},
		{"DNS off", "  enable: false\n  enhanced-mode: fake-ip\n  fake-ip-filter-mode: rule\n", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config, err := readFirewallConfig(strings.NewReader("dns:\n" + tc.dns + legacy))
			if err != nil || config.fakeIPPolicy() != tc.policy {
				t.Fatalf("unexpected Fake-IP policy: %q %v", config.fakeIPPolicy(), err)
			}
			write("")
			rows, err := directSourcePortPolicy(config, settings)
			if err != nil || len(rows) != 0 {
				t.Fatalf("YAML rule unexpectedly produced bypass %v: %v", rows, err)
			}
			const source = "https://raw.githubusercontent.com/example/lists/main/direct.txt"
			write("DIRECT_SOURCE_PORTS=both:6881,udp:53,tcp:65535,udp:6881\nDIRECT_SUBNETS=172.18.0.0/16\nDIRECT_SUBNETS_URL=" + source + "\n")
			cache := filepath.Join(dir, directSubnetCacheName)
			if err := os.WriteFile(cache, []byte(fmt.Sprintf(`{"source":%q,"rows":["8.8.8.0/24"]}`, source)), 0600); err != nil {
				t.Fatal(err)
			}
			subnets, err := directSubnetRows(settings, config.FakeIPRange)
			if err != nil || strings.Join(subnets, ",") != "172.18.0.0/16,8.8.8.0/24" {
				t.Fatalf("manual and remote CIDRs must be combined in every mode: %v %v", subnets, err)
			}
			if err := writeDirectSourcePorts(config, dir, settings); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(filepath.Join(dir, "direct-source-ports"))
			if err != nil {
				t.Fatal(err)
			}
			rowList := []string{"tcp|65535", "tcp|6881", "udp|53", "udp|6881"}
			var wantRows, wantLabels []string
			suffix := strings.ReplaceAll(tc.guard, "/", "-")
			if suffix == "" {
				suffix = "real"
			}
			for _, row := range rowList {
				wantRows = append(wantRows, row+"|"+tc.guard)
				wantLabels = append(wantLabels, "asclash-src-port-"+strings.ReplaceAll(row, "|", "-")+"-"+suffix)
			}
			if string(data) != strings.Join(wantRows, "\n")+"\n" {
				t.Fatalf("unexpected bypass rows: %q", data)
			}
			rows, err = directSourcePortPolicy(config, settings)
			if err != nil || strings.Join(rows, ",") != strings.Join(wantLabels, ",") {
				t.Fatalf("wrong live-rule labels: %v %v", rows, err)
			}
		})
	}
	for _, value := range []string{"udp:0", "tcp:65536", "both:+1", "tcp:65535,", "icmp:53", "tcp:01", "udp:2;bad", "tcp:1\nDIRECT_SOURCE_PORTS=udp:2"} {
		write("DIRECT_SOURCE_PORTS=" + value + "\n")
		if _, err := directSourcePortRows(settings); err == nil {
			t.Errorf("accepted %q", value)
		}
	}
}
