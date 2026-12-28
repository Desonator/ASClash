// cidr-prepare reproduces the ipcidr extraction, IPv4 filtering and C-locale
// sort -u pipeline. It reads one text provider from stdin.
package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"maps"
	"math/bits"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Preserve accepted zero padding and bare IPv4 addresses for byte parity.
var ipv4 = regexp.MustCompile(`^(0*([0-9][0-9]?|1[0-9][0-9]|2[0-4][0-9]|25[0-5])[.]){3}0*([0-9][0-9]?|1[0-9][0-9]|2[0-4][0-9]|25[0-5])(/0*([0-9]|[12][0-9]|3[0-2]))?$`)

const space = " \t\r\n\v\f"

func scanProvider(input io.Reader, emit func(string) error) error {
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		line, _, _ := strings.Cut(scanner.Text(), "#")
		line = strings.Trim(line, space)
		if line == "" {
			continue
		}
		line = strings.TrimLeft(strings.TrimPrefix(line, "-"), space)
		if end := strings.IndexAny(line, space); end >= 0 {
			line = line[:end]
		}
		if strings.ContainsRune(line, ':') {
			continue
		}
		if err := emit(line); err != nil {
			return err
		}
	}
	return scanner.Err()
}

func extractProvider(input io.Reader, output io.Writer, scan func(io.Reader, func(string) error) error) error {
	writer := bufio.NewWriter(output)
	if err := scan(input, func(line string) error {
		if _, err := writer.WriteString(line); err != nil {
			return err
		}
		return writer.WriteByte('\n')
	}); err != nil {
		return err
	}
	return writer.Flush()
}

func scanClassicalProvider(input io.Reader, emit func(string) error) error {
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		line, _, _ := strings.Cut(scanner.Text(), "#")
		line = strings.Trim(line, space)
		line = strings.TrimLeft(strings.TrimPrefix(line, "-"), space)
		if len(line) < 8 || !strings.EqualFold(line[:8], "IP-CIDR,") {
			continue
		}
		address, options, more := strings.Cut(line[8:], ",")
		for more {
			var option string
			option, options, more = strings.Cut(options, ",")
			if !strings.EqualFold(strings.TrimSpace(option), "no-resolve") {
				address = ""
				break
			}
		}
		if address == "" || strings.ContainsRune(address, ':') {
			continue
		}
		// Keep the original rune mapping for spaced or malformed addresses.
		if strings.ContainsAny(address, space) || !utf8.ValidString(address) {
			address = strings.Map(func(r rune) rune {
				if strings.ContainsRune(space, r) {
					return -1
				}
				return r
			}, address)
			if address == "" {
				continue
			}
		}
		if err := emit(address); err != nil {
			return err
		}
	}
	return scanner.Err()
}

func prepare(input io.Reader, output io.Writer) error {
	return prepareProvider(input, output, scanProvider)
}

func verifyProviderStream(input io.Reader, algorithm, expected string, parse func(io.Reader) error) error {
	var digest hash.Hash
	switch algorithm {
	case "sha256sum":
		digest = sha256.New()
	case "md5sum":
		digest = md5.New()
	default:
		return fmt.Errorf("unsupported provider checksum algorithm %q", algorithm)
	}
	if err := parse(io.TeeReader(input, digest)); err != nil {
		return err
	}
	if fmt.Sprintf("%x", digest.Sum(nil)) != expected {
		return errors.New("provider content changed before or during parsing")
	}
	return nil
}

func prepareVerifiedProvider(input io.Reader, output io.Writer, behavior, algorithm, expected string, project func(io.Reader) (io.Reader, error)) error {
	scan := scanProvider
	switch behavior {
	case "ipcidr":
	case "classical":
		scan = scanClassicalProvider
	default:
		return fmt.Errorf("unsupported provider behavior %q", behavior)
	}
	return prepareProvider(input, output, func(input io.Reader, emit func(string) error) error {
		return verifyProviderStream(input, algorithm, expected, func(verified io.Reader) error {
			if project != nil {
				rows, err := project(verified)
				if err != nil {
					return err
				}
				verified = rows
			}
			return scan(verified, emit)
		})
	})
}

func prepareProvider(input io.Reader, output io.Writer, scan func(io.Reader, func(string) error) error) error {
	seen := make(map[string]struct{})
	if err := scan(input, func(line string) error {
		address, _, _ := strings.Cut(line, "|")
		if ipv4.MatchString(address) {
			seen[line] = struct{}{}
		}
		return nil
	}); err != nil {
		return err
	}
	rows := make([]string, 0, len(seen))
	for row := range seen {
		rows = append(rows, row)
	}
	sort.Strings(rows)
	writer := bufio.NewWriter(output)
	for _, row := range rows {
		if _, err := fmt.Fprintln(writer, row); err != nil {
			return err
		}
	}
	return writer.Flush()
}

// trimProviderField matches AWK sub with a leading-or-trailing space pattern.
func trimProviderField(value string) string {
	left := strings.TrimLeft(value, space)
	if left != value {
		return left
	}
	return strings.TrimRight(value, space)
}

// filterProvider accepts parser output and preserves the fields after the CIDR.
func filterProvider(input io.Reader, output io.Writer, unique bool) error {
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	writer := bufio.NewWriter(output)
	var rows []string
	for scanner.Scan() {
		line := trimProviderField(scanner.Text())
		address, fields, grouped := strings.Cut(line, "|")
		address = trimProviderField(address)
		if !ipv4.MatchString(address) {
			continue
		}
		row := address
		if grouped {
			row += "|" + fields
		}
		if unique {
			rows = append(rows, row)
		} else if _, err := writer.WriteString(row + "\n"); err != nil {
			return err
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	sort.Strings(rows)
	for i, row := range rows {
		if i > 0 && row == rows[i-1] {
			continue
		}
		if _, err := writer.WriteString(row + "\n"); err != nil {
			return err
		}
	}
	return writer.Flush()
}

func renderSet(w *bufio.Writer, path, name string) error {
	ranges, err := readRanges(path)
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "add set inet clash %s { type ipv4_addr; flags interval; auto-merge; }\n", name)
	// Keep the longest possible command below the refresh scanner's 1 MiB limit.
	const batchSize = 28000
	var storage [31]byte
	for i, interval := range ranges {
		if i%batchSize == 0 {
			fmt.Fprintf(w, "add element inet clash %s { ", name)
		} else {
			w.WriteString(", ")
		}
		w.Write(appendNFTIPv4Interval(storage[:0], interval))
		if (i+1)%batchSize == 0 || i+1 == len(ranges) {
			if _, err := w.WriteString(" }\n"); err != nil {
				return err
			}
		}
	}
	return nil
}

func appendNFTIPv4Interval(dst []byte, interval ipv4Range) []byte {
	dst = ipv4RangeAddress(interval.first).AppendTo(dst)
	if interval.first != interval.last {
		dst = append(dst, '-')
		dst = ipv4RangeAddress(interval.last).AppendTo(dst)
	}
	return dst
}

func ipv4RangeAddress(value uint32) netip.Addr {
	return netip.AddrFrom4([4]byte{byte(value >> 24), byte(value >> 16), byte(value >> 8), byte(value)})
}

func renderSetElements(w *bufio.Writer, input io.Reader, name string) error {
	scanner := bufio.NewScanner(input)
	rows := make([]string, 0, 500)
	writeRows := func() {
		fmt.Fprintf(w, "add element inet clash %s { %s }\n", name, strings.Join(rows, ", "))
		rows = rows[:0]
	}
	for scanner.Scan() {
		line := scanner.Text()
		if strings.Trim(line, " \t") == "" {
			continue
		}
		if !firewallCIDR.MatchString(line) {
			return fmt.Errorf("invalid IPv4 entry in %s", name)
		}
		rows = append(rows, line)
		if len(rows) == cap(rows) {
			writeRows()
		}
	}
	if len(rows) > 0 {
		writeRows()
	}
	return scanner.Err()
}

func renderGrouped(dir, tcpMark, udpMark string, output io.Writer) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(output)
	sets := make(map[string]string)
	for _, entry := range entries {
		key, found := strings.CutPrefix(entry.Name(), "fakeip_port_group_set_")
		key, valid := strings.CutSuffix(key, ".cidr")
		if !found || !valid {
			continue
		}
		stat, err := entry.Info()
		if err != nil {
			return err
		}
		if !stat.Mode().IsRegular() {
			return fmt.Errorf("CIDR artifact is not a regular file: %s", entry.Name())
		}
		if stat.Size() == 0 {
			continue
		}
		if len(key) < 12 {
			return fmt.Errorf("invalid CIDR set key: %s", key)
		}
		name := "fp_" + key[:12]
		if err := renderSet(w, filepath.Join(dir, entry.Name()), name); err != nil {
			return err
		}
		sets["set_"+key] = name
	}
	metadata, err := os.Open(filepath.Join(dir, "fakeip_port_groups"))
	if err != nil {
		return err
	}
	defer metadata.Close()
	scanner := bufio.NewScanner(metadata)
	for scanner.Scan() {
		row := scanner.Text()
		if row == "" {
			continue
		}
		fields := strings.SplitN(row, "|", 4)
		if len(fields) != 4 {
			return fmt.Errorf("invalid grouped metadata row: %q", row)
		}
		name := sets[fields[0]]
		if name == "" {
			continue
		}
		ports := fields[2]
		if ports == "" && fields[1] != "tcp" && fields[1] != "udp" {
			return fmt.Errorf("missing protocol for unrestricted grouped ports: %q", row)
		}
		if strings.ContainsRune(ports, ',') {
			ports = "{ " + ports + " }"
		}
		for _, protocol := range []struct{ name, mark string }{{"tcp", tcpMark}, {"udp", udpMark}} {
			if (fields[1] == "tcp" || fields[1] == "udp") && fields[1] != protocol.name {
				continue
			}
			action := "reject"
			if fields[3] != "reject" {
				action = "meta mark set " + protocol.mark
			}
			match := "meta l4proto " + protocol.name
			if ports != "" {
				match = protocol.name + " dport " + ports
			}
			fmt.Fprintf(w, "add rule inet clash CLASH_MARK ip daddr @%s %s counter %s\n", name, match, action)
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	return w.Flush()
}

type ipv4Range struct{ first, last uint32 }

func cidrRange(line string) ipv4Range {
	ip, mask, hasMask := strings.Cut(line, "/")
	prefix := uint64(32)
	if hasMask {
		prefix, _ = strconv.ParseUint(mask, 10, 8)
	}
	var address uint64
	for _, octet := range strings.Split(ip, ".") {
		value, _ := strconv.ParseUint(octet, 10, 8)
		address = address<<8 | value
	}
	size := uint64(1) << (32 - prefix)
	first := address &^ (size - 1)
	return ipv4Range{uint32(first), uint32(first + size - 1)}
}

func prepareClassicalAND(input io.Reader, output io.Writer) error {
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	writer := bufio.NewWriter(output)
	for scanner.Scan() {
		line, _, _ := strings.Cut(scanner.Text(), "#")
		line = strings.TrimLeft(strings.TrimPrefix(strings.Trim(line, space), "-"), space)
		body, found := strings.CutPrefix(line, "AND,")
		if !found {
			continue
		}
		address, network, ports := classicalANDCondition(flatLogicLeaves(body))
		if address != "" {
			if _, err := fmt.Fprintf(writer, "%s|%s|%s\n", address, network, ports); err != nil {
				return err
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	return writer.Flush()
}

func classicalANDCondition(leaves []string) (string, string, string) {
	address, network, ports := "", "*", ""
	var overlap ipv4Range
	count := 0
	for _, leaf := range leaves {
		key, value, found := strings.Cut(strings.TrimRight(leaf, space), ",")
		if !found {
			return "", "", ""
		}
		switch key {
		case "IP-CIDR":
			if !firewallCIDR.MatchString(value) {
				return "", "", ""
			}
			next := cidrRange(value)
			if count == 0 {
				address, overlap = value, next
			} else {
				overlap.first = max(overlap.first, next.first)
				overlap.last = min(overlap.last, next.last)
			}
			count++
		case "NETWORK":
			value = strings.ToLower(value)
			if network != "*" || (value != "tcp" && value != "udp") {
				return "", "", ""
			}
			network = value
		case "DST-PORT":
			if ports != "" || !portList.MatchString(value) {
				return "", "", ""
			}
			ports = value
		default:
			return "", "", ""
		}
	}
	if count == 0 || overlap.first > overlap.last || (network == "*" && ports == "") {
		return "", "", ""
	}
	if count > 1 {
		first := overlap.first
		address = fmt.Sprintf("%d.%d.%d.%d/%d", first>>24, first>>16&255, first>>8&255, first&255,
			32-(bits.Len64(uint64(overlap.last)-uint64(first)+1)-1))
	}
	return address, network, ports
}

func readRanges(path string) ([]ipv4Range, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	var ranges []ipv4Range
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		// Only reserve after a valid sample. Avoid retaining a large backing
		// array for small files, pipes or a malformed first row. Limit the
		// hint to 4 MiB per file even for sparse or unusually padded input.
		if len(ranges) == 1024 {
			if info, err := file.Stat(); err == nil && info.Mode().IsRegular() {
				hint := int(min(info.Size()/14+1, 1<<19))
				if hint > cap(ranges) {
					reserved := make([]ipv4Range, len(ranges), hint)
					copy(reserved, ranges)
					ranges = reserved
				}
			}
		}
		line := scanner.Text()
		if interval, ok := parseCanonicalIPv4Range(line); ok {
			ranges = append(ranges, interval)
			continue
		}
		// Retain support for the zero-padded entries accepted by existing inputs.
		if !ipv4.MatchString(line) {
			return nil, fmt.Errorf("%s: invalid IPv4 row", path)
		}
		ranges = append(ranges, cidrRange(line))
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return mergeIPv4Ranges(ranges), nil
}

func mergeIPv4Ranges(ranges []ipv4Range) []ipv4Range {
	slices.SortFunc(ranges, func(a, b ipv4Range) int { return cmp.Compare(a.first, b.first) })
	merged := ranges[:0]
	for _, next := range ranges {
		if len(merged) == 0 || uint64(next.first) > uint64(merged[len(merged)-1].last)+1 {
			merged = append(merged, next)
		} else {
			tail := &merged[len(merged)-1]
			tail.last = max(tail.last, next.last)
		}
	}
	return merged
}

type nftIPv4Set struct {
	Family string            `json:"family"`
	Table  string            `json:"table"`
	Name   string            `json:"name"`
	Type   json.RawMessage   `json:"type"`
	Flags  []string          `json:"flags"`
	Size   uint32            `json:"size"`
	Handle uint64            `json:"handle"`
	Merge  *bool             `json:"auto-merge"`
	Elem   []json.RawMessage `json:"elem"`
}

type nftClashSnapshot struct {
	sets                     map[string]nftIPv4Set
	setDigests               map[string]string
	groupedTransitions       int
	unconditionalGroupedJump bool
	groupedRules             [][]json.RawMessage
	groupedHandles           []uint64
	markRules                [][]json.RawMessage
	bypassRules              map[string][][]json.RawMessage
	chains                   map[string]nftClashChain
}

type nftClashChain struct {
	Family   string          `json:"family"`
	Table    string          `json:"table"`
	Name     string          `json:"name"`
	Type     string          `json:"type,omitempty"`
	Hook     string          `json:"hook,omitempty"`
	Priority json.RawMessage `json:"prio,omitempty"`
	Policy   string          `json:"policy,omitempty"`
	Device   string          `json:"dev,omitempty"`
	Devices  []string        `json:"devs,omitempty"`
}

type nftClashRule struct {
	Handle uint64            `json:"handle,omitempty"`
	Family string            `json:"family"`
	Table  string            `json:"table"`
	Chain  string            `json:"chain"`
	Expr   []json.RawMessage `json:"expr"`
}

type nftRuleEntry struct {
	Rule  *nftClashRule  `json:"rule,omitempty"`
	Chain *nftClashChain `json:"chain,omitempty"`
}

func trackedNftChain(chain *nftClashChain) bool {
	return chain != nil && chain.Family == "inet" && chain.Table == "clash" &&
		(chain.Name == "CLASH_MARK" || chain.Name == "CLASH_GROUPED" || isNftBypassChain(chain.Name))
}

func isNftBypassChain(chain string) bool {
	switch chain {
	case "mangle", "mangle_prerouting", "dnat_prerouting", "output", "output_route", "output_redirect", "device_bypass":
		return true
	}
	return false
}

func equalNftExpressions(left, right any) bool {
	a, aErr := json.Marshal(left)
	b, bErr := json.Marshal(right)
	return aErr == nil && bErr == nil && bytes.Equal(a, b)
}

func decodeNftSnapshot(input io.Reader, response any) error {
	decoder := json.NewDecoder(input)
	if err := decoder.Decode(response); err != nil {
		return err
	}
	if err := decoder.Decode(new(json.RawMessage)); err != io.EOF {
		return fmt.Errorf("unexpected data after nft JSON")
	}
	return nil
}

func readNftClashSnapshot(input io.Reader) (nftClashSnapshot, error) {
	var response struct {
		SetDigests map[string]string `json:"set_digests"`
		NFTables   []struct {
			Set   *nftIPv4Set    `json:"set"`
			Rule  *nftClashRule  `json:"rule"`
			Chain *nftClashChain `json:"chain"`
		} `json:"nftables"`
	}
	if err := decodeNftSnapshot(input, &response); err != nil {
		return nftClashSnapshot{}, err
	}
	snapshot := nftClashSnapshot{sets: make(map[string]nftIPv4Set), setDigests: response.SetDigests}
	for _, entry := range response.NFTables {
		if chain := entry.Chain; trackedNftChain(chain) {
			if snapshot.chains == nil {
				snapshot.chains = make(map[string]nftClashChain)
			}
			if _, exists := snapshot.chains[chain.Name]; exists {
				return nftClashSnapshot{}, fmt.Errorf("duplicate live nft chain %s", chain.Name)
			}
			snapshot.chains[chain.Name] = *chain
		}
		set := entry.Set
		if set != nil && set.Family == "inet" && set.Table == "clash" && string(set.Type) == `"ipv4_addr"` {
			if _, exists := snapshot.sets[set.Name]; exists {
				return nftClashSnapshot{}, fmt.Errorf("duplicate live nft set %s", set.Name)
			}
			snapshot.sets[set.Name] = *set
		}
		rule := entry.Rule
		if rule == nil || rule.Family != "inet" || rule.Table != "clash" {
			continue
		}
		if isNftBypassChain(rule.Chain) {
			if snapshot.bypassRules == nil {
				snapshot.bypassRules = make(map[string][][]json.RawMessage)
			}
			snapshot.bypassRules[rule.Chain] = append(snapshot.bypassRules[rule.Chain], rule.Expr)
		}
		switch rule.Chain {
		case "CLASH_GROUPED":
			snapshot.groupedRules = append(snapshot.groupedRules, rule.Expr)
			snapshot.groupedHandles = append(snapshot.groupedHandles, rule.Handle)
		case "CLASH_MARK":
			snapshot.markRules = append(snapshot.markRules, rule.Expr)
			for _, raw := range rule.Expr {
				var expression struct {
					Jump *struct {
						Target string `json:"target"`
					} `json:"jump"`
					Goto *struct {
						Target string `json:"target"`
					} `json:"goto"`
				}
				if err := json.Unmarshal(raw, &expression); err != nil {
					return nftClashSnapshot{}, err
				}
				if expression.Jump != nil && expression.Jump.Target == "CLASH_GROUPED" {
					snapshot.groupedTransitions++
					snapshot.unconditionalGroupedJump = len(rule.Expr) == 1
				}
				if expression.Goto != nil && expression.Goto.Target == "CLASH_GROUPED" {
					snapshot.groupedTransitions++
				}
			}
		}
	}
	return snapshot, nil
}

func readNftAutoMerge(path string) (map[string]uint64, error) {
	if path == "" {
		return nil, nil
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	sets := make(map[string]uint64)
	var name string
	var handle uint64
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		fields := strings.Fields(line)
		if len(fields) == 6 && fields[0] == "set" && fields[2] == "{" && fields[3] == "#" && fields[4] == "handle" {
			name = fields[1]
			handle, err = strconv.ParseUint(fields[5], 10, 64)
			if err != nil {
				return nil, err
			}
		} else if line == "}" {
			name = ""
		} else if name != "" && line == "auto-merge" {
			sets[name] = handle
		}
	}
	return sets, scanner.Err()
}

func verifyNftIPv4Set(input io.Reader, expectedPath, name, textPath string, readSet nftIPv4RangeReader) error {
	expected, err := readRanges(expectedPath)
	if err != nil {
		return err
	}
	snapshot, err := readNftClashSnapshot(input)
	if err != nil {
		return err
	}
	merge, err := readNftAutoMerge(textPath)
	if err != nil {
		return err
	}
	return verifyNftIPv4Ranges(snapshot.sets, expected, name, merge, readSet)
}

type nftIPv4RangeReader func(string) ([]ipv4Range, error)

var readLiveNftIPv4Ranges nftIPv4RangeReader

func ownedIPv4Set(name string) bool {
	switch name {
	case "fakeip_whitelist", "proxy_servers", "direct_subnets":
		return true
	default:
		return groupedSetName.MatchString(name)
	}
}

const wanInterceptSet = "wan_intercept_exclusions"

var nftInterfaceName = regexp.MustCompile(`^[A-Za-z0-9_.:@-]{1,15}$`)

func writeNftRollbackWANSet(w *bufio.Writer) error {
	data, err := exec.Command("nft", "-j", "-s", "list", "set", "inet", "clash", wanInterceptSet).Output()
	if err != nil {
		return err
	}
	var response struct {
		NFTables []struct {
			Set *nftIPv4Set `json:"set"`
		} `json:"nftables"`
	}
	if err := decodeNftSnapshot(bytes.NewReader(data), &response); err != nil {
		return err
	}
	var set *nftIPv4Set
	for _, object := range response.NFTables {
		if object.Set == nil {
			continue
		}
		if set != nil || object.Set.Name != wanInterceptSet || object.Set.Family != "inet" ||
			object.Set.Table != "clash" || string(object.Set.Type) != `"ifname"` || len(object.Set.Flags) != 0 {
			return fmt.Errorf("unexpected WAN set in nft rollback snapshot")
		}
		set = object.Set
	}
	if set == nil {
		return fmt.Errorf("missing WAN set in nft rollback snapshot")
	}
	names := make([]string, 0, len(set.Elem))
	for _, raw := range set.Elem {
		var name string
		if err := json.Unmarshal(raw, &name); err != nil || !nftInterfaceName.MatchString(name) {
			return fmt.Errorf("invalid interface in nft rollback snapshot")
		}
		names = append(names, strconv.Quote(name))
	}
	if len(names) != 0 {
		fmt.Fprintf(w, "elements = { %s }; ", strings.Join(names, ", "))
	}
	return nil
}

// writeNftRollbackTable declares the named sets before replaying the remaining
// terse dump. This keeps the saved rules, counters and anonymous operands.
func writeNftRollbackTable(input io.Reader, output io.Writer, textPath string, readSet nftIPv4RangeReader) error {
	var metadata struct {
		NFTables []struct {
			Set *nftIPv4Set     `json:"set"`
			Map json.RawMessage `json:"map"`
		} `json:"nftables"`
	}
	if err := decodeNftSnapshot(input, &metadata); err != nil {
		return err
	}
	merge, err := readNftAutoMerge(textPath)
	if err != nil {
		return err
	}
	sets := make(map[string]bool)
	for _, object := range metadata.NFTables {
		if len(object.Map) != 0 {
			return fmt.Errorf("unsupported map in nft rollback snapshot")
		}
		set := object.Set
		if set == nil {
			continue
		}
		if (set.Name != wanInterceptSet && !ownedIPv4Set(set.Name)) || sets[set.Name] {
			return fmt.Errorf("unsupported or duplicate nft rollback set %q", set.Name)
		}
		valid := set.Family == "inet" && set.Table == "clash" && len(set.Elem) == 0
		if set.Name == wanInterceptSet {
			valid = valid && string(set.Type) == `"ifname"` && len(set.Flags) == 0 && set.Merge == nil
		} else {
			valid = valid && string(set.Type) == `"ipv4_addr"` && slices.Equal(set.Flags, []string{"interval"}) &&
				((set.Merge != nil && *set.Merge) || (set.Merge == nil && set.Handle != 0 && merge[set.Name] == set.Handle))
		}
		if !valid {
			return fmt.Errorf("unsupported metadata for nft rollback set %q", set.Name)
		}
		sets[set.Name] = true
	}
	snapshot, err := os.Open(textPath)
	if err != nil {
		return err
	}
	defer snapshot.Close()
	w := bufio.NewWriter(output)
	w.WriteString("add table inet clash\n")
	var table bytes.Buffer
	scanner := bufio.NewScanner(snapshot)
	scanner.Buffer(make([]byte, 4096), 1024*1024)
	var current string
	for scanner.Scan() {
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)
		if current != "" {
			switch {
			case trimmed == "}":
				var err error
				if current == wanInterceptSet {
					err = writeNftRollbackWANSet(w)
				} else {
					err = writeNftRollbackSet(w, current, readSet)
				}
				if err != nil {
					return err
				}
				w.WriteString("}\n")
				delete(sets, current)
				current = ""
			case strings.HasPrefix(trimmed, "elements"):
				return fmt.Errorf("unexpected elements in terse nft snapshot: %s", current)
			case trimmed != "":
				fmt.Fprint(w, strings.TrimSuffix(trimmed, ";"), "; ")
			}
		} else if header, ok := strings.CutPrefix(trimmed, "set "); ok {
			name, rest, found := strings.Cut(header, " ")
			if !found || !strings.HasPrefix(rest, "{") || !sets[name] {
				return fmt.Errorf("unexpected set in terse nft snapshot: %q", name)
			}
			current = name
			fmt.Fprintf(w, "add set inet clash %s { ", name)
		} else {
			fmt.Fprintln(&table, line)
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	if len(sets) != 0 {
		return fmt.Errorf("incomplete named sets in terse nft snapshot")
	}
	if !bytes.HasPrefix(bytes.TrimSpace(table.Bytes()), []byte("table inet clash {")) {
		return fmt.Errorf("missing inet clash table in terse nft snapshot")
	}
	if _, err := w.Write(table.Bytes()); err != nil {
		return err
	}
	return w.Flush()
}

func writeNftRollbackSet(w *bufio.Writer, name string, readSet nftIPv4RangeReader) error {
	ranges, err := readSet(name)
	if err != nil {
		return fmt.Errorf("snapshot %s for rollback: %w", name, err)
	}
	if len(ranges) == 0 {
		return nil
	}
	w.WriteString("elements = { ")
	var storage [31]byte
	for i, interval := range ranges {
		if i != 0 {
			w.WriteString(", ")
		}
		w.Write(appendNFTIPv4Interval(storage[:0], interval))
	}
	_, err = w.WriteString(" }; ")
	return err
}

var errNftRebuildMemory = errors.New("insufficient memory while staging nftables rebuild")

func nftRebuildAvailable(path string) (int64, error) {
	file, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 3 && fields[0] == "MemAvailable:" && fields[2] == "kB" {
			return strconv.ParseInt(fields[1], 10, 64)
		}
	}
	return 0, scanner.Err()
}

// Stage in bounded chunks, including when a producer emits one long line.
// The final compact batch still gets its exact submit and rollback estimates.
func stageNftRebuild(input io.Reader, output io.Writer, available func() (int64, error)) error {
	return stageNftRebuildWithBudget(input, output, available, false)
}

func stageNftRebuildWithBudget(input io.Reader, output io.Writer, available func() (int64, error), classify bool) error {
	const prefix = "add element inet clash "
	reader := bufio.NewReaderSize(input, 32*1024)
	var processed, checked, entries, checkedEntries int64
	var continuation, owned bool
	check := func() error {
		kib, err := available()
		if err != nil {
			return err
		}
		required := int64(16384)
		if !classify {
			required = 20480 + (768*entries+1023)/1024
		}
		if kib < required {
			return errNftRebuildMemory
		}
		checked, checkedEntries = processed, entries
		return nil
	}
	if err := check(); err != nil {
		return err
	}
	writer := bufio.NewWriterSize(output, 32*1024)
	for {
		chunk, err := reader.ReadSlice('\n')
		if err != nil && err != io.EOF && err != bufio.ErrBufferFull {
			return err
		}
		if !continuation {
			owned = false
			if rest, found := bytes.CutPrefix(chunk, []byte(prefix)); found {
				name, body, found := bytes.Cut(rest, []byte(" {"))
				owned = found && ownedIPv4Set(string(name)) && len(bytes.TrimSpace(body)) > 0 &&
					!bytes.Equal(bytes.TrimSpace(body), []byte("}"))
				if owned {
					entries++
				}
			}
		}
		if owned {
			entries += int64(bytes.Count(chunk, []byte(",")))
		}
		continuation = err == bufio.ErrBufferFull
		processed += int64(len(chunk))
		if processed-checked >= 64*1024 || entries-checkedEntries >= 1024 || err == io.EOF {
			if err := check(); err != nil {
				return err
			}
		}
		if _, writeErr := writer.Write(chunk); writeErr != nil {
			return writeErr
		}
		if err == io.EOF {
			return writer.Flush()
		}
	}
}

type nftSetUpdateUnsupported string

func (err nftSetUpdateUnsupported) Error() string { return string(err) }

const nftIntervalSetOptions = "type ipv4_addr; flags interval; auto-merge;"

var nftForwardDelete = regexp.MustCompile(`^delete rule inet fw4 (input|forward) handle [0-9]+$`)
var nftClashTableDelete = regexp.MustCompile(`^delete table inet handle [0-9]+$`)

// The digest covers the builder's complete command sequence except for owned
// set membership and the handles of the table and fw4 hooks being recreated.
func nftRebuildShape(input io.Reader, keepEntries bool) (string, map[string][]ipv4Range, error) {
	digest := sha256.New()
	sets := make(map[string][]ipv4Range)
	reader := bufio.NewReader(input)
	for {
		line, err := reader.ReadString('\n')
		if err != nil && err != io.EOF {
			return "", nil, err
		}
		line = strings.TrimSpace(line)
		switch {
		case line == "", line == "delete table inet clash", nftClashTableDelete.MatchString(line), nftForwardDelete.MatchString(line):
		case line == "create table inet clash":
			fmt.Fprintln(digest, "add table inet clash") // Retain compatibility with existing shape digests.
		case strings.HasPrefix(line, "add set inet clash "):
			name, body, found := strings.Cut(strings.TrimPrefix(line, "add set inet clash "), " {")
			if !found || !ownedIPv4Set(name) || strings.TrimSpace(body) != nftIntervalSetOptions+" }" {
				return "", nil, nftSetUpdateUnsupported("unsupported rebuild set declaration")
			}
			if _, duplicate := sets[name]; duplicate {
				return "", nil, nftSetUpdateUnsupported("duplicate rebuild set declaration")
			}
			sets[name] = nil
			fmt.Fprintln(digest, line)
		case strings.HasPrefix(line, "add element inet clash "):
			name, body, found := strings.Cut(strings.TrimPrefix(line, "add element inet clash "), " {")
			body, closed := strings.CutSuffix(body, "}")
			if _, declared := sets[name]; !found || !closed || !declared {
				return "", nil, nftSetUpdateUnsupported("unsupported rebuild set elements")
			}
			if keepEntries {
				for body != "" {
					var row string
					row, body, _ = strings.Cut(body, ",")
					row = strings.TrimSpace(row)
					if row == "" {
						continue
					}
					interval, ok := parseCanonicalIPv4Range(row)
					if !ok && ipv4.MatchString(row) {
						interval, ok = cidrRange(row), true
					}
					if !ok {
						left, right, rangeOK := strings.Cut(row, "-")
						start, firstOK := parseCanonicalIPv4Range(left)
						end, lastOK := parseCanonicalIPv4Range(right)
						if !rangeOK || !firstOK || !lastOK || start.first != start.last ||
							end.first != end.last || start.first > end.last {
							return "", nil, nftSetUpdateUnsupported("unsupported rebuild IPv4 interval")
						}
						interval = ipv4Range{start.first, end.last}
					}
					sets[name] = append(sets[name], interval)
				}
			}
		default:
			fmt.Fprintln(digest, line)
		}
		if err == io.EOF {
			return fmt.Sprintf("%x", digest.Sum(nil)), sets, nil
		}
	}
}

type nftSetChange struct {
	name  string
	after []ipv4Range
}

func writeNftSetUpdate(output io.Writer, changes []nftSetChange) error {
	w := bufio.NewWriter(output)
	for _, change := range changes {
		fmt.Fprintf(w, "set %s\n", change.name)
		for _, interval := range change.after {
			fmt.Fprintf(w, "%d %d\n", interval.first, interval.last)
		}
	}
	return w.Flush()
}

type nftSetDigestCache struct {
	Generation string
	Sets       map[string]string
}

func loadNftSetDigestCache(path, generation string) nftSetDigestCache {
	if file, err := os.Open(path); err == nil {
		defer file.Close()
		var cache nftSetDigestCache
		if json.NewDecoder(io.LimitReader(file, 256*1024)).Decode(&cache) == nil &&
			cache.Generation == generation && cache.Sets != nil {
			return cache
		}
	}
	return nftSetDigestCache{Generation: generation, Sets: make(map[string]string)}
}

func nftRangeDigest(ranges []ipv4Range) string {
	sum := sha256.New()
	hashIPv4Ranges(sum, ranges)
	return hex.EncodeToString(sum.Sum(nil))
}

func planNftSetUpdate(candidate io.Reader, expectedShape string, forward io.Writer,
	readSet nftIPv4RangeReader, available func() (int64, error), confirmed map[string]string) error {
	shape, sets, err := nftRebuildShape(candidate, true)
	if err != nil {
		return err
	}
	if shape != expectedShape || len(sets) == 0 || readSet == nil {
		return nftSetUpdateUnsupported("rebuild structure changed")
	}
	return planNftSetChanges(sets, forward, readSet, available, confirmed)
}

func planNftSetChanges(sets map[string][]ipv4Range, forward io.Writer, readSet nftIPv4RangeReader,
	available func() (int64, error), confirmed map[string]string) error {
	var changes []nftSetChange
	var nextEntries, oldEntries int
	check := func() error {
		kib, err := available()
		if err != nil {
			return err
		}
		// Charge the forward batch and the larger live or replacement set.
		required := 16384 + (768*int64(max(nextEntries, oldEntries))+32*int64(nextEntries)+1023)/1024
		if kib < required {
			return errNftRebuildMemory
		}
		return nil
	}
	for _, name := range slices.Sorted(maps.Keys(sets)) {
		if err := check(); err != nil {
			return err
		}
		next := mergeIPv4Ranges(sets[name])
		if digest, present := confirmed[name]; present && digest == nftRangeDigest(next) {
			continue
		}
		previous, err := readSet(name)
		if err != nil {
			return err
		}
		confirmed[name] = nftRangeDigest(previous)
		if slices.Equal(next, previous) {
			continue
		}
		changes = append(changes, nftSetChange{name, next})
		nextEntries += len(next)
		oldEntries += len(previous)
	}
	if err := check(); err != nil {
		return err
	}
	return writeNftSetUpdate(forward, changes)
}

// compactNftRebuild folds only adjacent additions to a newly declared, owned
// set. Unrelated commands and nonadjacent mutations keep their original order.
func compactNftRebuild(input io.Reader, output io.Writer) error {
	const prefix = "add set inet clash "
	const suffix = " { type ipv4_addr; flags interval; auto-merge; }"
	r := bufio.NewReader(input)
	w := bufio.NewWriter(output)
	var declaration, elementPrefix string
	var initializing bool
	closeDeclaration := func() {
		if initializing {
			w.WriteString(" }; }\n")
		} else {
			w.WriteString(declaration)
		}
		declaration, elementPrefix = "", ""
		initializing = false
	}
	for {
		line, err := r.ReadString('\n')
		if err != nil && err != io.EOF {
			return err
		}
		trimmed := strings.TrimSpace(line)
		body, matching := strings.CutPrefix(trimmed, elementPrefix)
		body, closed := strings.CutSuffix(body, "}")
		if elementPrefix != "" && matching && closed && strings.TrimSpace(body) != "" {
			if !initializing {
				w.WriteString(strings.TrimSuffix(strings.TrimSpace(declaration), "}") + "elements = { ")
				initializing = true
			} else {
				w.WriteString(", ")
			}
			w.WriteString(strings.TrimSpace(body))
		} else {
			closeDeclaration()
			name, found := strings.CutPrefix(trimmed, prefix)
			name, owned := strings.CutSuffix(name, suffix)
			if found && owned && ownedIPv4Set(name) {
				declaration = line
				elementPrefix = "add element inet clash " + name + " {"
			} else {
				w.WriteString(line)
			}
		}
		if err == io.EOF {
			closeDeclaration()
			return w.Flush()
		}
	}
}

// nft policy evidence retains the complete terse rule/chain metadata and
// hashes canonical IPv4 intervals without embedding them in the snapshot.
func writeLiveNftPolicy(input io.Reader, output io.Writer, readSet nftIPv4RangeReader) error {
	var evidence struct {
		NFTables   []json.RawMessage `json:"nftables"`
		SetDigests map[string]string `json:"set_digests"`
	}
	if err := decodeNftSnapshot(input, &evidence); err != nil {
		return err
	}
	evidence.SetDigests = make(map[string]string)
	hasGroupedChain, groupedJump := false, false
	for _, entry := range evidence.NFTables {
		var object struct {
			Set   *nftIPv4Set     `json:"set"`
			Map   json.RawMessage `json:"map"`
			Chain *nftClashChain  `json:"chain"`
			Rule  *nftClashRule   `json:"rule"`
		}
		if err := json.Unmarshal(entry, &object); err != nil {
			return err
		}
		if len(object.Map) != 0 {
			return fmt.Errorf("unsupported map in nft policy evidence")
		}
		if chain := object.Chain; trackedNftChain(chain) && chain.Name == "CLASH_GROUPED" {
			hasGroupedChain = true
		}
		if rule := object.Rule; rule != nil && rule.Family == "inet" && rule.Table == "clash" &&
			rule.Chain == "CLASH_MARK" && len(rule.Expr) == 1 {
			var expression struct {
				Jump struct{ Target string } `json:"jump"`
			}
			if err := json.Unmarshal(rule.Expr[0], &expression); err != nil {
				return err
			}
			if expression.Jump.Target == "CLASH_GROUPED" {
				if groupedJump {
					return fmt.Errorf("nft policy contains duplicate grouped jumps")
				}
				groupedJump = true
			}
		}
		set := object.Set
		if set == nil {
			continue
		}
		if set.Family != "inet" || set.Table != "clash" || set.Name == "" ||
			string(set.Type) != `"ipv4_addr"` || !slices.Equal(set.Flags, []string{"interval"}) {
			return fmt.Errorf("unsupported nft policy set %q", set.Name)
		}
		if _, exists := evidence.SetDigests[set.Name]; exists {
			return fmt.Errorf("duplicate nft policy set %q", set.Name)
		}
		ranges, err := readSet(set.Name)
		if err != nil {
			return fmt.Errorf("read live %s set: %w", set.Name, err)
		}
		sum := sha256.New()
		hashIPv4Ranges(sum, ranges)
		evidence.SetDigests[set.Name] = fmt.Sprintf("%x", sum.Sum(nil))
	}
	if !hasGroupedChain || !groupedJump {
		return fmt.Errorf("nft policy is missing the grouped chain or its parent jump")
	}
	return json.NewEncoder(output).Encode(evidence)
}

func nftIPv4SetMetadata(sets map[string]nftIPv4Set, name string, merge map[string]uint64) (nftIPv4Set, error) {
	set, exists := sets[name]
	if !exists {
		return set, groupedPolicyMismatch("live %s set is missing", name)
	}
	if set.Size != 0 {
		return set, groupedPolicyMismatch("live %s set has an unexpected size limit: %d", name, set.Size)
	}
	if len(set.Flags) != 1 || set.Flags[0] != "interval" {
		return set, groupedPolicyMismatch("live %s set must have only the interval flag, got %v", name, set.Flags)
	}
	if (set.Merge != nil && !*set.Merge) || (set.Merge == nil && (set.Handle == 0 || merge[name] != set.Handle)) {
		return set, fmt.Errorf("live %s set does not confirm auto-merge", name)
	}
	return set, nil
}

func liveNftSetDigest(input io.Reader, output io.Writer, name, textPath, expectedPath string) error {
	if readLiveNftIPv4Ranges == nil {
		return fmt.Errorf("reading live nft sets requires Linux")
	}
	snapshot, err := readNftClashSnapshot(input)
	if err != nil {
		return err
	}
	merge, err := readNftAutoMerge(textPath)
	if err != nil {
		return err
	}
	set, err := nftIPv4SetMetadata(snapshot.sets, name, merge)
	if err != nil {
		return err
	}
	actual, err := readLiveNftIPv4Ranges(name)
	if err != nil {
		return err
	}
	if expectedPath != "" {
		expected, err := readRanges(expectedPath)
		if err != nil {
			return err
		}
		if !slices.Equal(actual, expected) {
			return groupedPolicyMismatch("live %s set differs from the requested addresses", name)
		}
	}
	set.Elem = nil
	sum := sha256.New()
	if err := json.NewEncoder(sum).Encode(set); err != nil {
		return err
	}
	hashIPv4Ranges(sum, actual)
	_, err = fmt.Fprintf(output, "%x\n", sum.Sum(nil))
	return err
}

func hashIPv4Ranges(sum hash.Hash, ranges []ipv4Range) {
	var interval [8]byte
	for _, span := range ranges {
		binary.BigEndian.PutUint32(interval[:4], span.first)
		binary.BigEndian.PutUint32(interval[4:], span.last)
		sum.Write(interval[:])
	}
}

func verifyNftIPv4Ranges(sets map[string]nftIPv4Set, expected []ipv4Range, name string, merge map[string]uint64, readSet nftIPv4RangeReader) error {
	set, err := nftIPv4SetMetadata(sets, name, merge)
	if err != nil {
		return err
	}
	if readSet != nil {
		actual, err := readSet(name)
		if err != nil {
			return fmt.Errorf("read live %s set: %w", name, err)
		}
		if !slices.Equal(actual, expected) {
			return groupedPolicyMismatch("live %s set differs from the requested addresses", name)
		}
		return nil
	}
	actual := make([]ipv4Range, 0, len(set.Elem))
	for _, elem := range set.Elem {
		var address string
		if json.Unmarshal(elem, &address) == nil {
			if interval, ok := parseCanonicalIPv4Range(address); ok {
				actual = append(actual, interval)
				continue
			}
		}
		var pair struct {
			Range  []string `json:"range"`
			Prefix *struct {
				Address string `json:"addr"`
				Length  int    `json:"len"`
			} `json:"prefix"`
		}
		if json.Unmarshal(elem, &pair) != nil {
			return fmt.Errorf("invalid element in live %s set", name)
		}
		if len(pair.Range) == 2 {
			first, okFirst := parseCanonicalIPv4Range(pair.Range[0])
			last, okLast := parseCanonicalIPv4Range(pair.Range[1])
			if okFirst && okLast && first.first == first.last && last.first == last.last && first.first <= last.last {
				actual = append(actual, ipv4Range{first.first, last.last})
				continue
			}
		}
		if pair.Prefix != nil {
			if interval, ok := parseCanonicalIPv4Range(fmt.Sprintf("%s/%d", pair.Prefix.Address, pair.Prefix.Length)); ok {
				actual = append(actual, interval)
				continue
			}
		}
		return fmt.Errorf("unsupported element in live %s set", name)
	}
	if !slices.Equal(mergeIPv4Ranges(actual), expected) {
		return groupedPolicyMismatch("live %s set differs from the requested addresses", name)
	}
	return nil
}

func parseCanonicalIPv4Range(line string) (ipv4Range, bool) {
	address, prefix := netip.Addr{}, 32
	if strings.Contains(line, "/") {
		parsed, err := netip.ParsePrefix(line)
		if err != nil {
			return ipv4Range{}, false
		}
		address, prefix = parsed.Addr(), parsed.Bits()
	} else {
		parsed, err := netip.ParseAddr(line)
		if err != nil {
			return ipv4Range{}, false
		}
		address = parsed
	}
	if !address.Is4() {
		return ipv4Range{}, false
	}
	octets := address.As4()
	size := uint64(1) << (32 - prefix)
	first := uint64(binary.BigEndian.Uint32(octets[:])) &^ (size - 1)
	return ipv4Range{uint32(first), uint32(first + size - 1)}, true
}

func intersectCIDRs(leftPath, rightPath string, output io.Writer) error {
	left, err := readRanges(leftPath)
	if err != nil {
		return err
	}
	right, err := readRanges(rightPath)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(output)
	var row [19]byte // 255.255.255.255/32 and LF
	for i, j := 0, 0; i < len(left) && j < len(right); {
		first := uint64(max(left[i].first, right[j].first))
		last := uint64(min(left[i].last, right[j].last))
		for first <= last {
			power := min(bits.TrailingZeros64(first), bits.Len64(last-first+1)-1)
			line := ipv4RangeAddress(uint32(first)).AppendTo(row[:0])
			line = strconv.AppendUint(append(line, '/'), uint64(32-power), 10)
			if _, err := w.Write(append(line, '\n')); err != nil {
				return err
			}
			first += uint64(1) << power
		}
		if left[i].last < right[j].last {
			i++
		} else {
			j++
		}
	}
	return w.Flush()
}

// normalizeGroupedSets writes content-addressed sets to a separate directory.
// The caller publishes the output only after the whole command succeeds.
func normalizeGroupedSets(inputDir, outputDir string) error {
	return normalizeGroupedSetsExcluding(inputDir, outputDir, nil)
}

// excludeGroupedRows expects sorted, unique CIDRs in both inputs and compacts
// the group in place. AUTO exclusion is exact, not subnet containment.
func excludeGroupedRows(lines, excluded []string) []string {
	result := lines[:0]
	index := 0
	for _, line := range lines {
		for index < len(excluded) && excluded[index] < line {
			index++
		}
		if strings.Trim(line, " \t") != "" && (index == len(excluded) || excluded[index] != line) {
			result = append(result, line)
		}
	}
	return result
}

func normalizeGroupedSetsExcluding(inputDir, outputDir string, excluded []string) error {
	entries, err := os.ReadDir(outputDir)
	if err != nil {
		return err
	}
	if len(entries) != 0 {
		return fmt.Errorf("%s: grouped output directory must be empty", outputDir)
	}
	metadata, err := os.ReadFile(filepath.Join(inputDir, "fakeip_port_groups"))
	if err != nil {
		return err
	}
	sourceMap, err := os.ReadFile(filepath.Join(inputDir, "fakeip_port_provider_sources"))
	if err != nil {
		return err
	}
	labels := make(map[string][]string)
	for _, row := range sortedUnique(strings.Split(string(sourceMap), "\n")) {
		if key, label, ok := strings.Cut(row, "|"); ok {
			labels[key] = append(labels[key], label)
		}
	}
	var rows, uiRows []string
	written := make(map[string]bool)
	for _, row := range sortedUnique(strings.Split(string(metadata), "\n")) {
		if row == "" {
			continue
		}
		fields := strings.SplitN(row, "|", 4)
		if len(fields) != 4 || len(fields[0]) != md5.Size*2 || strings.Trim(fields[0], "0123456789abcdef") != "" {
			return fmt.Errorf("invalid grouped metadata row %q", row)
		}
		key := fields[0]
		data, err := os.ReadFile(filepath.Join(inputDir, "fakeip_port_group_"+key+".cidr"))
		if os.IsNotExist(err) || err == nil && len(data) == 0 {
			continue
		}
		if err != nil {
			return err
		}
		lines := sortedUnique(strings.Split(strings.TrimSuffix(string(data), "\n"), "\n"))
		if excluded != nil {
			lines = excludeGroupedRows(lines, excluded)
			if len(lines) == 0 {
				continue
			}
		}
		// The strings reference a copy of data. Reuse the original file
		// buffer for the normalized bytes used by both the hash and writer.
		normalized := data[:0]
		for _, line := range lines {
			normalized = append(normalized, line...)
			normalized = append(normalized, '\n')
		}
		setKey := fmt.Sprintf("set_%x", md5.Sum(normalized))
		if !written[setKey] {
			if err := os.WriteFile(filepath.Join(outputDir, "fakeip_port_group_"+setKey+".cidr"), normalized, 0644); err != nil {
				return err
			}
			written[setKey] = true
		}
		rows = append(rows, strings.Join(append([]string{setKey}, fields[1:]...), "|"))
		uiRows = append(uiRows, fmt.Sprintf("%s|%s|%s|%s|%d", setKey, strings.Join(labels[key], ", "), fields[1], fields[2], len(lines)))
	}
	for _, file := range []struct {
		name string
		rows []string
	}{
		{"fakeip_port_groups", sortedUnique(rows)},
		{"fakeip_port_ui_rows", uiRows},
	} {
		var data string
		if len(file.rows) > 0 {
			data = strings.Join(file.rows, "\n") + "\n"
		}
		if err := os.WriteFile(filepath.Join(outputDir, file.name), []byte(data), 0644); err != nil {
			return err
		}
	}
	return nil
}

// summarizeGroupedProviders counts the union of each provider's contributions
// and falls back to the set size for labels without their own CIDR source.
func summarizeGroupedProviders(inputDir, outputDir string) error {
	providers, err := os.ReadFile(filepath.Join(inputDir, "fakeip_port_provider_ui_map"))
	if err != nil {
		return err
	}
	counts := make(map[string]int)
	var current string
	var cidrs []string
	for _, row := range sortedUnique(strings.Split(string(providers), "\n")) {
		if row == "" {
			continue
		}
		fields := strings.Split(row, "|")
		if len(fields) != 3 || fields[0] == "" || len(fields[1]) != md5.Size*2 ||
			strings.Trim(fields[1], "0123456789abcdef") != "" {
			return fmt.Errorf("invalid grouped provider row %q", row)
		}
		switch fields[2] {
		case "nested", "provider", "inline":
		default:
			return fmt.Errorf("invalid grouped provider source %q", fields[2])
		}
		if fields[0] != current {
			if len(cidrs) > 0 {
				counts[current] = len(sortedUnique(cidrs))
			}
			current, cidrs = fields[0], nil
		}
		data, err := os.ReadFile(filepath.Join(inputDir, "fakeip_provider_ui_"+fields[1]+"_"+fields[2]+".cidr"))
		if os.IsNotExist(err) || err == nil && len(data) == 0 {
			continue
		}
		if err != nil {
			return err
		}
		lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
		if len(cidrs) == 0 {
			cidrs = lines
		} else {
			cidrs = append(cidrs, lines...)
		}
	}
	if len(cidrs) > 0 {
		counts[current] = len(sortedUnique(cidrs))
	}
	uiRows, err := os.ReadFile(filepath.Join(outputDir, "fakeip_port_ui_rows"))
	if err != nil {
		return err
	}
	var summary []string
	for _, row := range strings.Split(string(uiRows), "\n") {
		fields := strings.Split(row, "|")
		if len(fields) != 5 {
			continue
		}
		for _, label := range strings.FieldsFunc(fields[1], func(r rune) bool { return r == ',' || r == '&' }) {
			label = strings.Trim(label, space)
			if label == "" {
				continue
			}
			count := fields[4]
			if n, ok := counts[label]; ok {
				count = strconv.Itoa(n)
			}
			summary = append(summary, strings.Join([]string{label, fields[2], fields[3], count, fields[0], fields[4]}, "|"))
		}
	}
	var data string
	if len(summary) > 0 {
		data = strings.Join(sortedUnique(summary), "\n") + "\n"
	}
	return os.WriteFile(filepath.Join(outputDir, "fakeip-port-summary.txt"), []byte(data), 0644)
}

type configProvider struct {
	Name     string `json:"name"`
	Behavior string `json:"behavior"`
	Type     string `json:"type"`
	Path     string `json:"path"`
	Interval string `json:"-"`
}

type firewallConfig struct {
	FakeIPRange        string           `json:"fake_ip_range"`
	FilterMode         string           `json:"fake_ip_filter_mode"`
	Providers          []configProvider `json:"providers"`
	Rules              []string         `json:"rules"`
	PlainCIDRs         []string         `json:"plain_cidrs"`
	GroupedRules       []string         `json:"grouped_rules"`
	GroupedDiagnostics []string         `json:"grouped_diagnostics"`
	AutoProviders      []string         `json:"auto_providers"`
	ProxyProviders     []string         `json:"proxy_providers"`
	firewallRules      []string
	groupedInputs      []string
	flowConfig         bool
	fakeIPFilter       []string
	subscriptions      []configProvider
	proxyServers       []string
}

func (c firewallConfig) subscriptionRows() ([]string, error) {
	var rows []string
	for _, provider := range c.subscriptions {
		if provider.Path == "" || provider.Interval == "" {
			continue
		}
		for _, field := range []string{provider.Name, provider.Path, provider.Interval} {
			if strings.ContainsAny(field, "|\r\n") {
				return nil, fmt.Errorf("invalid proxy-provider field")
			}
		}
		rows = append(rows, strings.Join([]string{provider.Name, provider.Path, provider.Interval}, "|"))
	}
	return rows, nil
}

var (
	firewallCIDR  = regexp.MustCompile(`^((25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)[.]){3}(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)(/([0-9]|[12][0-9]|3[0-2]))?$`)
	groupAction   = regexp.MustCompile(`,([^,()]+)$`)
	flatLogicBody = regexp.MustCompile(`^\(\([^()]+\)([[:space:]]*,[[:space:]]*\([^()]+\))*\)$`)
	logicSep      = regexp.MustCompile(`\)[[:space:]]*,[[:space:]]*\(`)
	portList      = regexp.MustCompile(`^[0-9]+(-[0-9]+)?(,[0-9]+(-[0-9]+)?)*$`)
)

func (c *firewallConfig) deriveRules() {
	c.PlainCIDRs, c.GroupedRules = []string{}, []string{}
	if c.FilterMode == "" {
		c.ProxyProviders, c.AutoProviders, c.GroupedDiagnostics = []string{}, []string{}, []string{}
		return
	}
	counts := map[string]int{}
	samples := map[string]string{}
	for _, rule := range c.firewallRules {
		switch {
		case strings.HasPrefix(rule, "IP-CIDR,"):
			fields := strings.Split(rule, ",")
			if len(fields) < 3 || !destinationIPOptions(fields[3:]) {
				continue
			}
			cidr := configScalar(fields[1])
			if action := configScalar(fields[2]); action == "" || excludedProviderAction(action) {
				continue
			}
			if firewallCIDR.MatchString(cidr) {
				c.PlainCIDRs = append(c.PlainCIDRs, cidr)
			}
		}
	}
	for _, rule := range c.groupedInputs {
		if row, reason := groupedRuleRow(rule); reason == "" {
			c.GroupedRules = append(c.GroupedRules, row)
		} else {
			if counts[reason] == 0 {
				samples[reason] = rule[:min(len(rule), 180)]
			}
			counts[reason]++
		}
	}
	c.PlainCIDRs = sortedUnique(c.PlainCIDRs)
	c.GroupedDiagnostics = []string{fmt.Sprintf("accepted|%d", len(c.GroupedRules))}
	for _, reason := range slices.Sorted(maps.Keys(counts)) {
		c.GroupedDiagnostics = append(c.GroupedDiagnostics, fmt.Sprintf("skipped|%s|%d|%s", reason, counts[reason], samples[reason]))
	}
	c.ProxyProviders = c.proxyProviderNames()
	c.AutoProviders = c.autoProviderNames()
}

func excludedProviderAction(action string) bool {
	switch strings.ToUpper(action) {
	case "DIRECT", "REJECT", "REJECT-DROP", "PASS":
		return true
	}
	return false
}

func destinationIPOptions(options []string) bool {
	for _, option := range options {
		if !strings.EqualFold(strings.TrimSpace(option), "no-resolve") {
			return false
		}
	}
	return true
}

func flatLogicLeaves(body string) []string {
	body = strings.TrimSpace(body)
	if !flatLogicBody.MatchString(body) {
		return nil
	}
	return logicSep.Split(body[2:len(body)-2], -1)
}

func providerOperand(fields []string) string {
	if len(fields) < 2 || !destinationIPOptions(fields[2:]) {
		return ""
	}
	name := strings.TrimSpace(fields[1])
	if strings.ContainsAny(name, space+";|") {
		return ""
	}
	return name
}

func (c *firewallConfig) proxyProviderNames() []string {
	names := []string{}
	for _, rule := range c.firewallRules {
		switch {
		case strings.HasPrefix(rule, "RULE-SET,"):
			fields := strings.Split(rule, ",")
			if len(fields) >= 3 && fields[2] != "" && !excludedProviderAction(fields[2]) &&
				destinationIPOptions(fields[3:]) {
				if name := providerOperand(fields[:2]); name != "" {
					names = append(names, name)
				}
			}
		case strings.HasPrefix(rule, "OR,("):
			upper := strings.ToUpper(rule)
			if strings.Contains(upper, "SRC-IP-CIDR,") || strings.Contains(upper, "SRC-PORT,") {
				continue
			}
			tail := strings.LastIndex(rule, ")),")
			if tail < 0 {
				continue
			}
			action, _, _ := strings.Cut(rule[tail+3:], ",")
			action = strings.Map(func(r rune) rune {
				if strings.ContainsRune(space, r) {
					return -1
				}
				return r
			}, action)
			if excludedProviderAction(action) {
				continue
			}
			for _, leaf := range flatLogicLeaves(rule[3 : tail+2]) {
				fields := strings.Split(leaf, ",")
				if strings.TrimSpace(fields[0]) == "RULE-SET" {
					if name := providerOperand(fields); name != "" {
						names = append(names, name)
					}
				}
			}
		}
	}
	return sortedUnique(names)
}

func (c *firewallConfig) autoProviderNames() []string {
	names := append([]string{}, c.ProxyProviders...)
	for _, entry := range c.fakeIPFilter {
		switch c.FilterMode {
		case "whitelist":
			if len(entry) >= 9 && strings.EqualFold(entry[:9], "RULE-SET:") {
				if name := strings.Trim(strings.TrimSpace(entry[9:]), "'\""); name != "" {
					names = append(names, name)
				}
			}
		case "rule":
			fields := strings.Split(entry, ",")
			if len(fields) >= 3 && strings.EqualFold(fields[0], "RULE-SET") &&
				strings.EqualFold(strings.TrimSpace(fields[len(fields)-1]), "fake-ip") {
				if name := strings.TrimSpace(fields[1]); name != "" {
					names = append(names, name)
				}
			}
		}
	}
	return sortedUnique(names)
}

// Source-port bypass is an ASClash setting, never inferred from core rules.
func directSourcePortRows(settings string) ([]string, error) {
	data, err := os.ReadFile(settings)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	const key = "DIRECT_SOURCE_PORTS="
	var raw string
	found := false
	for _, line := range strings.Split(string(data), "\n") {
		if value, ok := strings.CutPrefix(line, key); ok {
			if found {
				return nil, fmt.Errorf("duplicate DIRECT_SOURCE_PORTS setting")
			}
			found = true
			raw = strings.TrimSpace(value)
		}
	}
	if raw == "" {
		return nil, nil
	}
	var rows []string
	for _, item := range strings.Split(raw, ",") {
		protocol, port, ok := strings.Cut(item, ":")
		value, portErr := strconv.ParseUint(port, 10, 16)
		if !ok || portErr != nil || value == 0 || port != strconv.FormatUint(value, 10) ||
			(protocol != "tcp" && protocol != "udp" && protocol != "both") {
			return nil, fmt.Errorf("invalid DIRECT_SOURCE_PORTS entry: %q", item)
		}
		if protocol == "tcp" || protocol == "both" {
			rows = append(rows, "tcp|"+port)
		}
		if protocol == "udp" || protocol == "both" {
			rows = append(rows, "udp|"+port)
		}
	}
	return sortedUnique(rows), nil
}

func writeDirectSourcePorts(config firewallConfig, dir, settings string) error {
	rows, err := directSourcePortRows(settings)
	if err != nil {
		return err
	}
	// FakeIPRange can be set even without an explicit filter mode. Never
	// bypass the synthetic destination in general or selective interception.
	for i, row := range rows {
		rows[i] = row + "|" + config.FakeIPRange
	}
	var data string
	if len(rows) > 0 {
		data = strings.Join(rows, "\n") + "\n"
	}
	return os.WriteFile(filepath.Join(dir, "direct-source-ports"), []byte(data), 0600)
}

func directSourcePortPolicy(config firewallConfig, settings string) ([]string, error) {
	rows, err := directSourcePortRows(settings)
	if err != nil {
		return nil, err
	}
	guard := strings.ReplaceAll(config.FakeIPRange, "/", "-")
	if guard == "" {
		guard = "real"
	}
	for i, row := range rows {
		rows[i] = "asclash-src-port-" + strings.ReplaceAll(row, "|", "-") + "-" + guard
	}
	return rows, nil
}

func groupedRuleRow(rule string) (string, string) {
	match := groupAction.FindStringSubmatchIndex(rule)
	if match == nil || !strings.HasPrefix(rule, "AND,") || match[0] < len("AND,") {
		return "", "malformed-rule-or-missing-action"
	}
	action := strings.TrimSpace(rule[match[2]:match[3]])
	if action == "" {
		return "", "missing-action"
	}
	check := strings.Map(func(r rune) rune {
		if strings.ContainsRune(space+"'\"", r) {
			return -1
		}
		return r
	}, action)
	check = strings.ToUpper(check)
	if excludedProviderAction(check) {
		return "", "excluded-action-" + check
	}
	if strings.Contains(strings.ToUpper(rule), "SRC-IP-CIDR,") {
		return "", "unsupported-source-cidr"
	}
	if strings.Contains(strings.ToUpper(rule), "SRC-PORT,") {
		return "", "unsupported-source-port"
	}
	leaves := flatLogicLeaves(rule[4:match[0]])
	if len(leaves) == 0 {
		return "", "unsupported-and-condition"
	}
	var providers, addresses []string
	network, ports := "*", ""
	networkCount, portCount := 0, 0
	for _, leaf := range leaves {
		fields := strings.Split(leaf, ",")
		key := strings.TrimSpace(fields[0])
		if len(fields) < 2 {
			return "", "unsupported-and-condition"
		}
		value := strings.TrimSpace(fields[1])
		switch key {
		case "RULE-SET":
			name := providerOperand(fields)
			if name == "" {
				return "", "unsupported-and-condition"
			}
			providers = append(providers, "RULE-SET:"+name)
		case "IP-CIDR":
			if !firewallCIDR.MatchString(value) || !destinationIPOptions(fields[2:]) {
				return "", "unsupported-and-condition"
			}
			addresses = append(addresses, "IP-CIDR:"+value)
		case "NETWORK":
			networkCount++
			network = strings.ToLower(value)
			if len(fields) != 2 || networkCount > 1 || (network != "tcp" && network != "udp") {
				return "", "unsupported-or-multiple-network"
			}
		case "DST-PORT":
			portCount++
			ports = strings.TrimSpace(strings.Join(fields[1:], ","))
			if !portList.MatchString(ports) || portCount > 1 {
				return "", "missing-or-multiple-dst-port"
			}
		default:
			return "", "unsupported-and-condition"
		}
	}
	operands := append(providers, addresses...)
	if len(operands) == 0 {
		return "", "no-supported-ip-cidr-operand"
	}
	if portCount == 0 && networkCount == 0 {
		return "", "missing-network-and-dst-port"
	}
	return strings.Join(operands, ";") + "|" + network + "|" + ports + "|" + action, ""
}

type firewallFlowError struct{ section string }

func (e firewallFlowError) Error() string {
	return "invalid or unsupported flow YAML in " + e.section
}

type firewallAliasError struct{ section string }

func (e firewallAliasError) Error() string {
	return "invalid or unsupported YAML alias in " + e.section
}

type firewallAnchor struct {
	value  string
	lines  []string
	indent int
}

var firewallAnchorName = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

func (anchor firewallAnchor) expand(key string, indent int, sequence bool) ([]string, error) {
	if anchor.value != "" {
		lines, err := expandFirewallFlow(key, anchor.value, indent, sequence)
		if err != nil {
			return nil, firewallAliasError{key}
		}
		return lines, nil
	}
	if len(anchor.lines) == 0 {
		return nil, firewallAliasError{key}
	}
	first := strings.TrimLeft(anchor.lines[0], " ")
	if strings.HasPrefix(first, "- ") != sequence {
		return nil, firewallAliasError{key}
	}
	base := len(anchor.lines[0]) - len(first)
	prefix := strings.Repeat(" ", indent)
	lines := []string{prefix + key + ":"}
	for _, line := range anchor.lines {
		if len(line)-len(strings.TrimLeft(line, " ")) < base {
			return nil, firewallAliasError{key}
		}
		lines = append(lines, prefix+"  "+line[base:])
	}
	return lines, nil
}

// flowItems splits a flow collection without splitting quoted
// rules, URLs, or nested collections.
func flowItems(value string, open, close byte) ([]string, bool) {
	if len(value) < 2 || value[0] != open || value[len(value)-1] != close {
		return nil, false
	}
	body := value[1 : len(value)-1]
	var items []string
	var stack []byte
	var quote byte
	start := 0
	for i := 0; i < len(body); i++ {
		ch := body[i]
		if quote != 0 {
			if quote == '"' && ch == '\\' {
				i++
			} else if ch == quote {
				if quote == '\'' && i+1 < len(body) && body[i+1] == quote {
					i++
				} else {
					quote = 0
				}
			}
			continue
		}
		switch ch {
		case '\'', '"':
			if i == start || strings.ContainsRune(space+"[{,:", rune(body[i-1])) {
				quote = ch
			}
		case '[', '{':
			stack = append(stack, ch)
		case ']', '}':
			if len(stack) == 0 || (ch == ']') != (stack[len(stack)-1] == '[') {
				return nil, false
			}
			stack = stack[:len(stack)-1]
		case ',':
			if len(stack) == 0 {
				item := strings.TrimSpace(body[start:i])
				if item == "" {
					return nil, false
				}
				items = append(items, item)
				start = i + 1
			}
		}
	}
	if quote != 0 || len(stack) != 0 {
		return nil, false
	}
	if item := strings.TrimSpace(body[start:]); item != "" {
		items = append(items, item)
	}
	return items, true
}

func readFirewallFlow(scanner *bufio.Scanner, key, value string, indent int, sequence bool) ([]string, error) {
	open, close := byte('{'), byte('}')
	if sequence {
		open, close = '[', ']'
	}
	if value[0] != open {
		return nil, firewallFlowError{key}
	}
	const maxFlowBytes = 16 * 1024 * 1024
	var joined strings.Builder
	joined.WriteString(value)
	for {
		if value != "" && value[len(value)-1] == close {
			if _, complete := flowItems(joined.String(), open, close); complete {
				return expandFirewallFlow(key, joined.String(), indent, sequence)
			}
		}
		if !scanner.Scan() {
			return nil, firewallFlowError{key}
		}
		raw := stripConfigComment(scanner.Text())
		value = strings.TrimSpace(raw)
		if value == "" {
			continue
		}
		lineIndent := len(raw) - len(strings.TrimLeft(raw, " "))
		// Do not consume a following block mapping key if a closing
		// delimiter was omitted. A closing delimiter may align with its key.
		if (lineIndent <= indent && value[0] != close) || joined.Len()+len(value)+1 > maxFlowBytes {
			return nil, firewallFlowError{key}
		}
		joined.WriteByte(' ')
		joined.WriteString(value)
	}
}

func expandFirewallFlow(key, value string, indent int, sequence bool) ([]string, error) {
	open, close := byte('{'), byte('}')
	if sequence {
		open, close = '[', ']'
	}
	items, ok := flowItems(value, open, close)
	if !ok {
		return nil, firewallFlowError{key}
	}
	prefix := strings.Repeat(" ", indent)
	lines := []string{prefix + key + ":"}
	child := prefix + "  "
	for _, item := range items {
		if sequence {
			if key == "proxies" {
				fields, err := expandFirewallFlow("proxy", item, indent+2, false)
				if err != nil {
					return nil, firewallFlowError{key}
				}
				lines = append(lines, child+"-")
				lines = append(lines, fields[1:]...)
				continue
			}
			text := configScalar(item)
			// The normalized firewall input uses plain scalar rule tokens.
			if text == "" || strings.ContainsAny(text, "\r\n#") || strings.ContainsAny(text[:1], "[{&*!|>") {
				return nil, firewallFlowError{key}
			}
			lines = append(lines, child+"- "+text)
			continue
		}
		name, scalar, found := strings.Cut(item, ":")
		name, scalar = strings.TrimSpace(name), strings.TrimSpace(scalar)
		if !found || name == "" || scalar == "" || strings.ContainsAny(configScalar(name), ":|\r\n#") {
			return nil, firewallFlowError{key}
		}
		if (key == "rule-providers" || key == "proxy-providers" || (key == "dns" && configScalar(name) == "fake-ip-filter")) &&
			!strings.HasPrefix(scalar, "*") {
			nested, err := expandFirewallFlow(name, scalar, indent+2, key == "dns")
			if err != nil {
				return nil, err
			}
			lines = append(lines, nested...)
		} else {
			lines = append(lines, child+name+": "+scalar)
		}
	}
	return lines, nil
}

func firewallMergeKey(key string) bool {
	switch strings.TrimSpace(key) {
	case "<<", "!!merge <<", "!!merge '<<'", `!!merge "<<"`:
		return true
	}
	return false
}

// Resolve a mapping without decoding the rest of the configuration.
func mergeFirewallFields(fields map[string][]string, kind, value string, anchors map[string]*firewallAnchor, active map[*firewallAnchor]bool, budget *int) error {
	sources := []string{value}
	if strings.HasPrefix(value, "[") {
		var ok bool
		sources, ok = flowItems(value, '[', ']')
		if !ok {
			return firewallAliasError{kind}
		}
	}
	for _, source := range sources {
		var anchor *firewallAnchor
		var lines []string
		var err error
		switch {
		case strings.HasPrefix(source, "*"):
			anchor = anchors[source[1:]]
			if anchor == nil || active[anchor] {
				return firewallAliasError{kind}
			}
			lines, err = anchor.expand(kind, 0, false)
		case strings.HasPrefix(source, "{"):
			lines, err = expandFirewallFlow(kind, source, 0, false)
		default:
			return firewallAliasError{kind}
		}
		if err != nil {
			return firewallAliasError{kind}
		}
		for _, line := range lines {
			*budget -= len(line)
		}
		if *budget < 0 {
			return firewallAliasError{kind}
		}
		local := make(map[string][]string)
		var nested []string
		for i := 1; i < len(lines); {
			start := i
			i++
			for i < len(lines) {
				child := strings.TrimLeft(lines[i], " ")
				indent := len(lines[i]) - len(child)
				if indent == 2 && !strings.HasPrefix(child, "- ") {
					break
				}
				i++
			}
			key, _, ok := strings.Cut(strings.TrimSpace(lines[start]), ":")
			if !ok {
				return firewallAliasError{kind}
			}
			key = strings.TrimSpace(key)
			if firewallMergeKey(key) {
				if nested != nil {
					return firewallAliasError{kind}
				}
				nested = lines[start:i]
				continue
			}
			key = configScalar(key)
			if _, duplicate := local[key]; duplicate {
				return firewallAliasError{kind}
			}
			local[key] = lines[start:i]
		}
		if nested != nil {
			_, merge, _ := strings.Cut(nested[0], ":")
			merge = strings.TrimSpace(merge)
			if merge == "" {
				var items []string
				for _, line := range nested[1:] {
					item, ok := strings.CutPrefix(strings.TrimSpace(line), "- ")
					if !ok {
						return firewallAliasError{kind}
					}
					items = append(items, item)
				}
				merge = "[" + strings.Join(items, ",") + "]"
			}
			if anchor != nil {
				active[anchor] = true
			}
			err = mergeFirewallFields(local, kind, merge, anchors, active, budget)
			if anchor != nil {
				delete(active, anchor)
			}
			if err != nil {
				return err
			}
		}
		for key, lines := range local {
			if _, exists := fields[key]; !exists {
				fields[key] = lines
			}
		}
	}
	return nil
}

func setFirewallProviderField(provider *configProvider, key, value string, subscription bool) {
	switch key {
	case "behavior":
		if value == "" {
			value = "classical"
		}
		provider.Behavior = value
	case "type":
		if value == "" {
			value = "http"
		}
		provider.Type = value
	case "path":
		provider.Path = value
	case "interval":
		if subscription {
			provider.Interval = value
		}
	}
}

// readFirewallConfig projects the sections consumed by the
// firewall. Unknown sections are opaque and the input is never rewritten.
func readFirewallConfig(input io.Reader) (firewallConfig, error) {
	return readProjectedConfig(input, false)
}

func readProjectedConfig(input io.Reader, subscriptionsOnly bool) (firewallConfig, error) {
	result := firewallConfig{Providers: []configProvider{}, Rules: []string{}}
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 4096), 1024*1024)
	var section, enable, enhanced, ipRange, filter string
	var fieldIndent, childrenIndent, filterIndent int
	proxyItemIndent, proxyFieldIndent := -1, -1
	var providerFields map[string]bool
	providers := &result.Providers
	var pending []string
	var anchors map[string]*firewallAnchor
	var openAnchors []*firewallAnchor
	const anchorLimit = 1024 * 1024
	var anchorBytes, aliasBytes int
	var dnsDefaults map[string][]string
	dnsFields := make(map[string]bool)
	rootFields := make(map[string]bool)
	var mergeItems []string
	var mergeIndent int
	dnsMergeSeen, documentStarted, documentEnded, firstLine := false, false, false, true
	loadDefaults := func(value string) error {
		if anchorBytes > anchorLimit {
			return firewallAliasError{section}
		}
		kind := "provider"
		if section == "dns" {
			kind = section
		}
		fields := make(map[string][]string)
		budget := anchorLimit - aliasBytes
		err := mergeFirewallFields(fields, kind, value, anchors, make(map[*firewallAnchor]bool), &budget)
		aliasBytes = anchorLimit - budget
		if err != nil {
			return firewallAliasError{section}
		}
		if section == "dns" {
			dnsDefaults = fields
			return nil
		}
		provider := &(*providers)[len(*providers)-1]
		for _, key := range []string{"type", "behavior", "path", "interval"} {
			lines := fields[key]
			if providerFields[key] || len(lines) == 0 {
				continue
			}
			_, raw, _ := strings.Cut(lines[0], ":")
			raw = strings.TrimSpace(raw)
			if strings.HasPrefix(raw, "*") {
				anchor := anchors[raw[1:]]
				if anchor == nil || anchor.value == "" || strings.ContainsAny(anchor.value[:1], "[{&*!|>") {
					return firewallAliasError{section}
				}
				raw = anchor.value
			}
			setFirewallProviderField(provider, key, configScalar(raw), section == "proxy-providers")
		}
		return nil
	}
	finishMerge := func() error {
		mergeIndent = 0
		if len(mergeItems) == 0 {
			return firewallAliasError{section}
		}
		err := loadDefaults("[" + strings.Join(mergeItems, ",") + "]")
		mergeItems = nil
		return err
	}
	for {
		var source string
		fromScanner := len(pending) == 0
		if !fromScanner {
			source, pending = pending[0], pending[1:]
		} else if scanner.Scan() {
			source = scanner.Text()
			if firstLine {
				source = strings.TrimPrefix(source, "\ufeff")
				firstLine = false
			}
			if documentEnded {
				line := strings.TrimSpace(source)
				if line != "" && !strings.HasPrefix(line, "#") {
					return result, errors.New("unexpected content after YAML document")
				}
				continue
			}
			if source != "" && source[0] != ' ' && source[0] != '#' {
				line := strings.TrimSpace(stripConfigComment(source))
				switch {
				case line == "---" || strings.HasPrefix(line, "--- ") || strings.HasPrefix(line, "---\t"):
					if documentStarted {
						return result, errors.New("expected one YAML document")
					}
					if line != "---" {
						return result, errors.New("expected a block YAML mapping after document start")
					}
					documentStarted = true
					continue
				case line == "...":
					documentStarted, documentEnded = true, true
					continue
				}
				if line != "" && !strings.HasPrefix(line, "%") {
					documentStarted = true
				}
			}
		} else {
			if mergeIndent != 0 {
				if err := finishMerge(); err != nil {
					return result, err
				}
			}
			if dnsDefaults == nil {
				break
			}
			for _, key := range []string{"enable", "enhanced-mode", "fake-ip-range", "fake-ip-filter-mode", "fake-ip-filter"} {
				if !dnsFields[key] {
					pending = append(pending, dnsDefaults[key]...)
				}
			}
			dnsDefaults = nil
			section, fieldIndent, filterIndent = "dns", 0, 0
			continue
		}
		if mergeIndent != 0 {
			raw := stripConfigComment(source)
			line := strings.TrimSpace(raw)
			if line == "" {
				continue
			}
			if item, ok := strings.CutPrefix(line, "- "); ok && len(raw)-len(strings.TrimLeft(raw, " ")) >= mergeIndent {
				aliasBytes += len(item)
				if aliasBytes > anchorLimit {
					return result, firewallAliasError{section}
				}
				mergeItems = append(mergeItems, item)
				continue
			}
			if err := finishMerge(); err != nil {
				return result, err
			}
		}
		if len(openAnchors) != 0 || strings.ContainsAny(source, "{[&*") ||
			strings.Contains(source, "<<:") || (section != "rules" && strings.Contains(source, "!!merge")) {
			raw := stripConfigComment(source)
			indent := len(raw) - len(strings.TrimLeft(raw, " "))
			name, value, mapping := strings.Cut(strings.TrimSpace(raw), ":")
			key := configScalar(name)
			value = strings.TrimSpace(value)
			if fromScanner && strings.TrimSpace(raw) != "" {
				for len(openAnchors) != 0 && indent <= openAnchors[len(openAnchors)-1].indent {
					openAnchors = openAnchors[:len(openAnchors)-1]
				}
				for _, anchor := range openAnchors {
					anchorBytes += len(raw)
					if anchorBytes <= anchorLimit {
						anchor.lines = append(anchor.lines, strings.TrimRight(raw, space))
					}
				}
				if mapping && strings.HasPrefix(value, "&") {
					end := strings.IndexAny(value, space)
					if end < 0 {
						end = len(value)
					}
					anchorName := value[1:end]
					if firewallAnchorName.MatchString(anchorName) && len(anchors) < 128 {
						if anchors == nil {
							anchors = make(map[string]*firewallAnchor)
						}
						value = strings.TrimSpace(value[end:])
						anchorBytes += len(value)
						anchor := &firewallAnchor{value: value, indent: indent}
						anchors[anchorName] = anchor
						if value == "" {
							openAnchors = append(openAnchors, anchor)
						}
						source = strings.Repeat(" ", indent) + strings.TrimSpace(name) + ":"
						if value != "" {
							source += " " + value
						}
					}
				}
			}
			top := indent == 0 && (key == "proxy-providers" ||
				(!subscriptionsOnly && (key == "dns" || key == "rules" || key == "rule-providers" || key == "proxies")))
			providerSection := section == "rule-providers" || section == "proxy-providers"
			provider := providerSection && indent > 0 && (fieldIndent == 0 || indent == fieldIndent)
			dnsField := section == "dns" && indent > 0 && (fieldIndent == 0 || indent == fieldIndent)
			filterList := dnsField && key == "fake-ip-filter"
			selection := top || provider || filterList
			sequence := (top && (key == "rules" || key == "proxies")) || filterList
			dnsScalar := dnsField && (key == "enable" || key == "enhanced-mode" || key == "fake-ip-range" || key == "fake-ip-filter-mode")
			providerScalar := providerSection && indent > fieldIndent &&
				(key == "type" || key == "behavior" || key == "path" || (section == "proxy-providers" && key == "interval"))
			if mapping && firewallMergeKey(name) && (dnsField || (providerSection && indent > 0)) {
				if dnsField {
					if dnsMergeSeen {
						return result, firewallAliasError{section}
					}
					dnsMergeSeen = true
				} else {
					if indent <= fieldIndent || (childrenIndent != 0 && indent != childrenIndent) ||
						len(*providers) == 0 || providerFields["<<"] {
						return result, firewallAliasError{section}
					}
					childrenIndent = indent
					providerFields["<<"] = true
				}
				result.flowConfig = true
				if value == "" {
					mergeIndent = indent
				} else if err := loadDefaults(value); err != nil {
					return result, err
				}
				continue
			}
			if mapping && selection && strings.HasPrefix(value, "*") {
				anchor := anchors[value[1:]]
				if anchor == nil || anchorBytes > anchorLimit {
					return result, firewallAliasError{key}
				}
				lines, err := anchor.expand(key, indent, sequence)
				if err != nil {
					return result, err
				}
				for _, line := range lines {
					aliasBytes += len(line)
				}
				if aliasBytes > anchorLimit {
					return result, firewallAliasError{key}
				}
				result.flowConfig = true
				source, pending = lines[0], append(lines[1:], pending...)
			}
			if mapping && (dnsScalar || providerScalar) && strings.HasPrefix(value, "*") {
				anchor := anchors[value[1:]]
				if anchor == nil || anchor.value == "" || strings.ContainsAny(anchor.value[:1], "[{&*!|>") {
					return result, firewallAliasError{key}
				}
				result.flowConfig = true
				source = strings.Repeat(" ", indent) + name + ": " + anchor.value
			}
			if mapping && value != "" && value != "{}" && value != "[]" &&
				selection && strings.ContainsAny(value[:1], "{[") {
				if top {
					name = key
				}
				var err error
				var lines []string
				if fromScanner {
					lines, err = readFirewallFlow(scanner, name, value, indent, sequence)
				} else {
					lines, err = expandFirewallFlow(name, value, indent, sequence)
				}
				if err != nil {
					return result, err
				}
				result.flowConfig = true
				source, pending = lines[0], append(lines[1:], pending...)
			}
		}
		raw := stripConfigComment(source)
		line := strings.Trim(raw, space)
		if line == "" {
			continue
		}
		indent := len(raw) - len(strings.TrimLeft(raw, " "))
		if section == "proxies" {
			item := line == "-" || strings.HasPrefix(line, "- ")
			field := indent
			if item && (proxyItemIndent < 0 || indent == proxyItemIndent) {
				proxyItemIndent, proxyFieldIndent = indent, -1
				line = strings.TrimSpace(line[1:])
				if strings.HasPrefix(line, "{") {
					lines, err := expandFirewallFlow("proxy", line, indent, false)
					if err != nil {
						return result, firewallFlowError{"proxies"}
					}
					pending = append(lines[1:], pending...)
					continue
				}
				if line == "" {
					continue
				}
				field++
				field += len(strings.TrimLeft(raw, " ")[1:]) - len(strings.TrimLeft(strings.TrimLeft(raw, " ")[1:], " "))
			}
			if field > proxyItemIndent && (indent > 0 || item) {
				if proxyItemIndent < 0 {
					return result, firewallFlowError{"proxies"}
				}
				if proxyFieldIndent < 0 {
					proxyFieldIndent = field
				}
				if field == proxyFieldIndent {
					key, value, ok := strings.Cut(line, ":")
					if !ok || configScalar(key) == "<<" {
						return result, firewallAliasError{"proxies"}
					}
					if configScalar(key) == "server" {
						value = strings.TrimSpace(value)
						if strings.HasPrefix(value, "*") {
							anchor := anchors[value[1:]]
							if anchor == nil || anchor.value == "" {
								return result, firewallAliasError{"proxies"}
							}
							value = anchor.value
						}
						if value == "" || strings.ContainsAny(value[:1], "[{&*!|>") {
							return result, firewallFlowError{"proxies"}
						}
						server := configScalar(value)
						if server == "" || strings.ContainsAny(server, space) {
							return result, firewallFlowError{"proxies"}
						}
						server = ipv4FirewallProxyServer(server)
						if server == "" {
							continue
						}
						// A short scalar in a long YAML line would keep the whole line alive.
						if len(source) > 4*len(server) {
							server = strings.Clone(server)
						}
						result.proxyServers = append(result.proxyServers, server)
					}
				}
				continue
			}
		}
		if line == "-" || strings.HasPrefix(line, "- ") || strings.HasPrefix(line, "-\t") {
			if section == "rules" {
				rule := configScalar(strings.TrimSpace(line[1:]))
				result.Rules = append(result.Rules, rule)
				result.firewallRules = append(result.firewallRules, rule)
				if strings.HasPrefix(rule, "AND,") {
					result.groupedInputs = append(result.groupedInputs, rule)
				}
				continue
			}
			legacyLine, _, _ := strings.Cut(strings.TrimSpace(source), "#")
			legacyItem := strings.TrimSpace(legacyLine[1:])
			if section == "dns" && filterIndent > 0 && indent >= filterIndent {
				result.fakeIPFilter = append(result.fakeIPFilter, strings.Trim(legacyItem, "'\""))
			}
			// A sequence can start at the same indentation as its parent
			// key. Neither "- name:" nor "- https://" is a mapping key.
			continue
		}
		key, value, mapping := strings.Cut(line, ":")
		key, value = configScalar(key), strings.TrimSpace(value)
		if indent == 0 {
			if mapping {
				if rootFields[key] {
					return result, fmt.Errorf("duplicate YAML key %q", key)
				}
				rootFields[key] = true
			}
			section, fieldIndent, childrenIndent, filterIndent = "", 0, 0, 0
			proxyItemIndent, proxyFieldIndent = -1, -1
			providers = &result.Providers
			if key == "proxy-providers" {
				providers = &result.subscriptions
			} else if subscriptionsOnly {
				continue
			}
			switch key {
			case "dns", "rule-providers", "proxy-providers", "rules", "proxies":
				if !mapping {
					continue
				}
				if key == "proxies" && result.proxyServers == nil {
					result.proxyServers = []string{}
				}
				if value == "" {
					section = key
				} else if value != "{}" && value != "[]" &&
					!((key == "proxy-providers" || key == "proxies") && (strings.EqualFold(value, "null") || value == "~")) {
					return result, fmt.Errorf("unsupported inline %s section", key)
				}
			}
			continue
		}
		if !mapping {
			continue
		}
		if fieldIndent == 0 {
			fieldIndent = indent
		}
		switch section {
		case "dns":
			if indent <= filterIndent {
				filterIndent = 0
			}
			if indent != fieldIndent {
				continue
			}
			if dnsFields[key] {
				return result, fmt.Errorf("duplicate DNS key %q", key)
			}
			dnsFields[key] = true
			value = configScalar(value)
			switch key {
			case "enable":
				enable = strings.ToLower(value)
			case "enhanced-mode":
				enhanced = strings.ToLower(value)
			case "fake-ip-range":
				ipRange = value
			case "fake-ip-filter-mode":
				filter = strings.ToLower(value)
			case "fake-ip-filter":
				if value == "" {
					filterIndent = indent
				}
			}
		case "rule-providers", "proxy-providers":
			if indent == fieldIndent {
				if value != "" && value != "{}" {
					return result, fmt.Errorf("unsupported inline rule-provider %q", key)
				}
				*providers = append(*providers, configProvider{Name: key, Behavior: "classical", Type: "http"})
				providerFields = make(map[string]bool, 3)
				childrenIndent = 0
				continue
			}
			if childrenIndent == 0 {
				childrenIndent = indent
			}
			if indent != childrenIndent || len(*providers) == 0 {
				continue
			}
			provider := &(*providers)[len(*providers)-1]
			if section == "rule-providers" {
				_, legacyValue, _ := strings.Cut(source, ":")
				legacyValue, _, _ = strings.Cut(legacyValue, "#")
				value = strings.Trim(strings.TrimSpace(legacyValue), "'\"")
			} else {
				value = configScalar(value)
			}
			switch key {
			case "type", "behavior", "path", "interval":
				if providerFields[key] {
					return result, fmt.Errorf("duplicate provider key %q", key)
				}
				providerFields[key] = true
				setFirewallProviderField(provider, key, value, section == "proxy-providers")
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return result, err
	}
	switch enable {
	case "", "true", "false":
	default:
		return result, fmt.Errorf("invalid dns.enable: %q", enable)
	}
	switch enhanced {
	case "", "fake-ip", "redir-host", "normal":
	default:
		return result, fmt.Errorf("invalid dns.enhanced-mode: %q", enhanced)
	}
	switch filter {
	case "", "blacklist", "whitelist", "rule":
	default:
		return result, fmt.Errorf("invalid dns.fake-ip-filter-mode: %q", filter)
	}
	if enable == "true" && enhanced == "fake-ip" {
		if ipRange == "" {
			ipRange = "198.18.0.0/15"
		}
		if !firewallCIDR.MatchString(ipRange) {
			return result, fmt.Errorf("invalid dns.fake-ip-range: %q", ipRange)
		}
		result.FakeIPRange, result.FilterMode = ipRange, filter
	}
	return result, nil
}

func configScalar(value string) string {
	value = strings.Trim(value, space)
	if len(value) >= 2 && value[0] == value[len(value)-1] {
		switch value[0] {
		case '\'':
			return strings.ReplaceAll(value[1:len(value)-1], "''", "'")
		case '"':
			if decoded, err := strconv.Unquote(value); err == nil {
				return decoded
			}
		}
	}
	return value
}

func stripConfigComment(line string) string {
	var quote byte
	for i := 0; i < len(line); i++ {
		switch {
		case quote == '"' && line[i] == '\\':
			i++
		case quote != 0 && line[i] == quote:
			quote = 0
		case quote == 0 && line[i] == '#' && (i == 0 || strings.ContainsRune(space, rune(line[i-1]))):
			return line[:i]
		case quote == 0 && (line[i] == '\'' || line[i] == '"') &&
			(i == 0 || strings.ContainsRune(space+"[{,:", rune(line[i-1]))):
			quote = line[i]
		}
	}
	return line
}

func (c firewallConfig) fakeIPPolicy() string {
	// Keep the DNS range guard active even with full interception.
	if c.FakeIPRange == "" {
		return ""
	}
	return c.FakeIPRange + "|" + c.FilterMode
}

func ipv4FirewallProxyServer(server string) string {
	if !strings.ContainsRune(server, ':') {
		return server
	}
	host := server
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	address, err := netip.ParseAddr(host)
	if err != nil {
		return server
	}
	address = address.Unmap()
	if address.Is4() {
		return address.String()
	}
	return ""
}

func encodedProxyURLHost(scheme, payload string) string {
	encoding := base64.StdEncoding
	if strings.ContainsAny(payload, "-_") {
		encoding = base64.URLEncoding
	}
	if !strings.HasSuffix(payload, "=") {
		encoding = encoding.WithPadding(base64.NoPadding)
	}
	decoded, err := encoding.Strict().DecodeString(payload)
	if err != nil {
		return ""
	}
	var host, port string
	if scheme == "vmess" {
		var config struct {
			Address string          `json:"add"`
			Port    json.RawMessage `json:"port"`
		}
		if json.Unmarshal(decoded, &config) != nil {
			return ""
		}
		host, port = config.Address, string(config.Port)
		if strings.HasPrefix(port, "\"") && json.Unmarshal(config.Port, &port) != nil {
			return ""
		}
	} else {
		text := string(decoded)
		at := strings.LastIndexByte(text, '@')
		if at < 0 {
			return ""
		}
		method, password, ok := strings.Cut(text[:at], ":")
		if !ok || method == "" || password == "" {
			return ""
		}
		address := text[at+1:]
		colon := strings.LastIndexByte(address, ':')
		if colon < 0 {
			return ""
		}
		host, port = address[:colon], address[colon+1:]
	}
	if number, err := strconv.ParseUint(port, 10, 16); err != nil || number == 0 {
		return ""
	}
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
		address, err := netip.ParseAddr(host)
		if err != nil || !address.Is6() {
			return ""
		}
	}
	if address, err := netip.ParseAddr(host); err == nil {
		return address.String()
	}
	if host == "" || strings.ContainsAny(host, ":@/?#[]\\") || strings.IndexFunc(host, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) >= 0 {
		return ""
	}
	return host
}

func readProxyURLServers(input io.Reader, output io.Writer) error {
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 16*1024), 1024*1024)
	valid, skipped, written := 0, 0, 0
	for scanner.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(scanner.Text(), "\ufeff"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		scheme, payload, _ := strings.Cut(line, "://")
		switch scheme {
		case "vless", "vmess", "ss", "trojan":
		default:
			skipped++
			continue
		}
		if suffix := strings.IndexAny(payload, "?#"); suffix >= 0 {
			payload = payload[:suffix]
		}
		var host string
		if (scheme == "vmess" || scheme == "ss") && !strings.ContainsRune(payload, '@') {
			host = encodedProxyURLHost(scheme, payload)
			if host == "" {
				return fmt.Errorf("invalid encoded %s endpoint in subscription", scheme)
			}
		} else {
			endpoint, err := url.Parse(line)
			if err != nil || endpoint.User == nil || endpoint.Hostname() == "" {
				skipped++
				continue
			}
			host = endpoint.Hostname()
			if strings.HasPrefix(endpoint.Host, "[") {
				address, err := netip.ParseAddr(host)
				if err != nil || !address.Is6() {
					skipped++
					continue
				}
			} else if strings.ContainsRune(host, ':') {
				skipped++
				continue
			}
		}
		valid++
		if host = ipv4FirewallProxyServer(host); host != "" {
			if _, err := fmt.Fprintln(output, host); err != nil {
				return err
			}
			written++
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	if valid == 0 || (written == 0 && skipped > 0) {
		return fmt.Errorf("subscription has no confirmed IPv4 or IPv6 proxy endpoints")
	}
	return nil
}

func readProxyYAMLServers(input io.Reader, output io.Writer) error {
	config, err := readFirewallConfig(input)
	if err != nil {
		return err
	}
	if config.proxyServers == nil {
		return fmt.Errorf("subscription has no proxies section")
	}
	for _, server := range config.proxyServers {
		if server != "0.0.0.0" {
			if _, err := fmt.Fprintln(output, server); err != nil {
				return err
			}
		}
	}
	return nil
}

func subscriptionBase64Character(b byte) bool {
	return b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' ||
		b == '+' || b == '/' || b == '-' || b == '_' || b == '='
}

type proxySubscriptionBase64 struct {
	input      *bufio.Reader
	remainder  int
	sawPadding bool
}

// Normalize wrapped, URL-safe and unpadded input for the standard streaming decoder.
func (r *proxySubscriptionBase64) Read(p []byte) (int, error) {
	n := 0
	for n < len(p) {
		b, err := r.input.ReadByte()
		if err != nil {
			if err == io.EOF && !r.sawPadding && r.remainder >= 2 {
				for n < len(p) && r.remainder != 0 {
					p[n] = '='
					n++
					r.remainder = (r.remainder + 1) % 4
				}
				if r.remainder != 0 {
					return n, nil
				}
			}
			return n, err
		}
		switch b {
		case ' ', '\t', '\r', '\n':
			continue
		case '-':
			b = '+'
		case '_':
			b = '/'
		}
		if !subscriptionBase64Character(b) || (r.sawPadding && b != '=') {
			return n, fmt.Errorf("invalid Base64 proxy subscription")
		}
		r.sawPadding = r.sawPadding || b == '='
		p[n] = b
		n++
		r.remainder = (r.remainder + 1) % 4
	}
	return n, nil
}

func readProxySubscriptionServers(input io.Reader, output io.Writer) error {
	reader := bufio.NewReaderSize(input, 4096)
	if prefix, err := reader.Peek(3); err == nil && bytes.Equal(prefix, []byte("\ufeff")) {
		_, _ = reader.Discard(3)
	}
	for {
		next, err := reader.Peek(1)
		if err == io.EOF {
			return fmt.Errorf("empty proxy subscription")
		}
		if err != nil {
			return err
		}
		switch next[0] {
		case ' ', '\t', '\r', '\n':
			_, _ = reader.Discard(1)
		case '#':
			for {
				_, err := reader.ReadSlice('\n')
				if err != bufio.ErrBufferFull {
					if err != nil && err != io.EOF {
						return err
					}
					break
				}
			}
		default:
			prefix, err := reader.Peek(reader.Size())
			if err != nil && err != io.EOF {
				return err
			}
			first, _, _ := bytes.Cut(prefix, []byte("\n"))
			if scheme, _, found := bytes.Cut(first, []byte("://")); found &&
				len(scheme) != 0 && bytes.IndexAny(scheme, " \t:\r") < 0 {
				return readProxyURLServers(reader, output)
			}
			first = bytes.TrimSpace(first)
			if bytes.Equal(first, []byte("---")) {
				return readProxyYAMLServers(reader, output)
			}
			for _, b := range first {
				if b != ' ' && b != '\t' && !subscriptionBase64Character(b) {
					return readProxyYAMLServers(reader, output)
				}
			}
			decoded := base64.NewDecoder(base64.StdEncoding.Strict(), &proxySubscriptionBase64{input: reader})
			return readProxyURLServers(decoded, output)
		}
	}
}

func writeFirewallConfigSnapshot(config firewallConfig, dir string) error {
	subscriptions, err := config.subscriptionRows()
	if err != nil {
		return err
	}
	providers := make([]string, 0, len(config.Providers))
	for _, p := range config.Providers {
		providers = append(providers, strings.Join([]string{p.Name, p.Behavior, p.Type, p.Path}, "|"))
	}
	var fakeIP []string
	var groupedInputs []string
	if policy := config.fakeIPPolicy(); policy != "" {
		fakeIP = []string{policy}
	}
	if config.FilterMode != "" {
		groupedInputs = config.groupedInputs
	}
	var groupedInputBytes int
	for _, line := range groupedInputs {
		groupedInputBytes += len(line) + 1
	}
	for name, rows := range map[string][]string{
		"fake-ip": fakeIP, "providers": providers, "proxy-providers": config.ProxyProviders,
		"auto-providers": config.AutoProviders, "plain-cidrs": config.PlainCIDRs,
		"subscription-providers": subscriptions,
		"proxy-servers":          config.proxyServers,
		"grouped-inputs":         groupedInputs, "grouped-rules": config.GroupedRules,
		"grouped-diagnostics": config.GroupedDiagnostics,
	} {
		// Omit oversized evidence. The parsed rules remain usable, but the
		// Shell capture path will mark the evidence as incomplete.
		if name == "grouped-inputs" && groupedInputBytes > 16*1024*1024 {
			continue
		}
		var data string
		if len(rows) != 0 {
			data = strings.Join(rows, "\n") + "\n"
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			return err
		}
	}
	return nil
}

var groupedSetName = regexp.MustCompile(`^fp_[0-9a-f]{12}$`)

// groupedRefreshBatch replaces the contents of a dedicated regular chain.
func readGroupedBatch(input io.Reader) (map[string][]string, []string, error) {
	sets := make(map[string][]string)
	var rules []string
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 4096), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) < 6 || fields[0] != "add" || fields[2] != "inet" || fields[3] != "clash" {
			return nil, nil, fmt.Errorf("unexpected grouped batch command")
		}
		switch fields[1] {
		case "set", "element":
			if !groupedSetName.MatchString(fields[4]) {
				return nil, nil, fmt.Errorf("unexpected grouped set name")
			}
			name := fields[4]
			_, declared := sets[name]
			if declared != (fields[1] == "element") {
				return nil, nil, fmt.Errorf("duplicate grouped set or element before declaration")
			}
			sets[name] = append(sets[name], line)
		case "rule":
			if !strings.HasPrefix(line, "add rule inet clash CLASH_MARK ip daddr @fp_") {
				return nil, nil, fmt.Errorf("unexpected grouped batch rule")
			}
			rules = append(rules, strings.Replace(line, " CLASH_MARK ", " CLASH_GROUPED ", 1))
		default:
			return nil, nil, fmt.Errorf("unexpected grouped batch operation")
		}
	}
	return sets, rules, scanner.Err()
}

func groupedPortIntervals(value any) ([][2]uint16, bool) {
	items := []any{value}
	if object, ok := value.(map[string]any); ok && len(object) == 1 {
		if set, ok := object["set"].([]any); ok {
			items = set
		}
	}
	ports := make([][2]uint16, 0, len(items))
	port := func(value any) (uint16, bool) {
		n, ok := value.(float64)
		if !ok || n < 0 || n > 65535 || n != float64(uint16(n)) {
			return 0, false
		}
		return uint16(n), true
	}
	for _, item := range items {
		if p, ok := port(item); ok {
			ports = append(ports, [2]uint16{p, p})
			continue
		}
		object, _ := item.(map[string]any)
		span, _ := object["range"].([]any)
		if len(object) != 1 || len(span) != 2 {
			return nil, false
		}
		first, startOK := port(span[0])
		last, endOK := port(span[1])
		if !startOK || !endOK || first > last {
			return nil, false
		}
		ports = append(ports, [2]uint16{first, last})
	}
	slices.SortFunc(ports, func(a, b [2]uint16) int { return cmp.Compare(a[0], b[0]) })
	merged := ports[:0]
	for _, p := range ports {
		if len(merged) == 0 || uint32(p[0]) > uint32(merged[len(merged)-1][1])+1 {
			merged = append(merged, p)
		} else {
			tail := &merged[len(merged)-1]
			tail[1] = max(tail[1], p[1])
		}
	}
	return merged, len(merged) != 0
}

func verifyGroupedRule(rule string, raw []json.RawMessage) error {
	if len(raw) != 4 {
		return fmt.Errorf("unexpected expression count")
	}
	body, prefixOK := strings.CutPrefix(rule, "add rule inet clash CLASH_GROUPED ip daddr ")
	set, tail, setOK := strings.Cut(body, " ")
	test, action, actionOK := strings.Cut(tail, " counter ")
	if !prefixOK || !setOK || !actionOK || !groupedSetName.MatchString(strings.TrimPrefix(set, "@")) || !strings.HasPrefix(set, "@") {
		return fmt.Errorf("invalid generated rule")
	}
	record := func(kind, name, field string) map[string]any {
		return map[string]any{kind: map[string]any{name: field}}
	}
	payload := func(protocol, field string) map[string]any {
		return map[string]any{"payload": map[string]any{"protocol": protocol, "field": field}}
	}
	match := func(left map[string]any, right any) map[string]any {
		return map[string]any{"match": map[string]any{"op": "==", "left": left, "right": right}}
	}
	actual := make([]map[string]any, len(raw))
	for i, expression := range raw {
		if err := json.Unmarshal(expression, &actual[i]); err != nil {
			return err
		}
	}
	expected := []map[string]any{match(payload("ip", "daddr"), set), nil, {"counter": nil}, nil}
	if protocol, found := strings.CutPrefix(test, "meta l4proto "); found && (protocol == "tcp" || protocol == "udp") {
		expected[1] = match(record("meta", "key", "l4proto"), protocol)
		// Some nft versions print the numeric protocol identifier.
		if live, ok := actual[1]["match"].(map[string]any); ok {
			switch live["right"] {
			case float64(6):
				live["right"] = "tcp"
			case float64(17):
				live["right"] = "udp"
			}
		}
	} else {
		protocol, ports, found := strings.Cut(test, " dport ")
		if !found || (protocol != "tcp" && protocol != "udp") {
			return fmt.Errorf("invalid generated protocol or port condition")
		}
		var items []any
		for _, value := range strings.Split(strings.Trim(ports, "{} "), ",") {
			first, last, ranged := strings.Cut(strings.TrimSpace(value), "-")
			start, err := strconv.ParseUint(strings.TrimSpace(first), 10, 16)
			if err != nil {
				return err
			}
			if ranged {
				end, err := strconv.ParseUint(strings.TrimSpace(last), 10, 16)
				if err != nil {
					return err
				}
				items = append(items, map[string]any{"range": []any{float64(start), float64(end)}})
			} else {
				items = append(items, float64(start))
			}
		}
		wanted, valid := groupedPortIntervals(map[string]any{"set": items})
		live, matched := actual[1]["match"].(map[string]any)
		if !valid || !matched {
			return fmt.Errorf("invalid port condition")
		}
		have, valid := groupedPortIntervals(live["right"])
		if !valid {
			return fmt.Errorf("invalid live port condition")
		}
		live["right"] = have
		expected[1] = match(payload(protocol, "dport"), wanted)
	}
	if _, ok := actual[2]["counter"]; ok {
		actual[2]["counter"] = nil
	}
	if action == "reject" {
		expected[3] = map[string]any{"reject": nil}
		if reflect.DeepEqual(actual[3]["reject"], map[string]any{"type": "icmp", "expr": "port-unreachable"}) {
			actual[3]["reject"] = nil
		}
	} else {
		mark, found := strings.CutPrefix(action, "meta mark set ")
		number, err := strconv.ParseUint(mark, 0, 32)
		if !found || err != nil {
			return fmt.Errorf("invalid generated action")
		}
		expected[3] = map[string]any{"mangle": map[string]any{"key": record("meta", "key", "mark"), "value": float64(number)}}
	}
	if !reflect.DeepEqual(actual, expected) {
		return fmt.Errorf("expressions differ from the generated rule")
	}
	return nil
}

func writeGroupedParentSnapshot(output io.Writer, live nftClashSnapshot) error {
	var confirmed struct {
		NFTables []nftRuleEntry `json:"nftables"`
	}
	for _, name := range slices.Sorted(maps.Keys(live.chains)) {
		chain := live.chains[name]
		confirmed.NFTables = append(confirmed.NFTables, nftRuleEntry{Chain: &chain})
	}
	addRules := func(chain string, rules [][]json.RawMessage) {
		for _, expr := range rules {
			rule := &nftClashRule{Family: "inet", Table: "clash", Chain: chain, Expr: expr}
			confirmed.NFTables = append(confirmed.NFTables, nftRuleEntry{Rule: rule})
		}
	}
	addRules("CLASH_MARK", live.markRules)
	for _, chain := range slices.Sorted(maps.Keys(live.bypassRules)) {
		addRules(chain, live.bypassRules[chain])
	}
	return json.NewEncoder(output).Encode(confirmed)
}

var readNftGeneration func() (uint32, error)
var applyNftSetUpdate func(io.Reader, uint32) error
var applyNftWANExclusions func(io.Reader, uint32) error
var errNftSetUpdateUnconfirmed = errors.New("nft set transaction unconfirmed")

type groupedPolicyMismatchError struct{ error }

func groupedPolicyMismatch(format string, args ...any) error {
	return groupedPolicyMismatchError{fmt.Errorf(format, args...)}
}

func verifyEmptyGroupedPolicy(input io.Reader) error {
	live, err := readNftClashSnapshot(input)
	if err != nil {
		return err
	}
	if live.groupedTransitions != 1 || !live.unconditionalGroupedJump || len(live.groupedRules) != 0 {
		return groupedPolicyMismatch("live grouped chain does not match an empty policy")
	}
	for name := range live.sets {
		if groupedSetName.MatchString(name) {
			return groupedPolicyMismatch("live empty grouped policy retains set %s", name)
		}
	}
	return nil
}

func verifyGroupedPolicy(input io.Reader, confirmed io.Writer, batchPath, whitelistPath, previousMarkPath, textPath string, readSet nftIPv4RangeReader, bypassPaths ...string) error {
	expectedWhitelist, err := readRanges(whitelistPath)
	if err != nil {
		return err
	}
	batch, err := os.Open(batchPath)
	if err != nil {
		return err
	}
	defer batch.Close()
	expectedSets, expectedRules, err := readGroupedBatch(batch)
	if err != nil {
		return err
	}
	live, err := readNftClashSnapshot(input)
	if err != nil {
		return err
	}
	if live.groupedTransitions != 1 || !live.unconditionalGroupedJump {
		return groupedPolicyMismatch("live CLASH_MARK must jump unconditionally to CLASH_GROUPED exactly once")
	}
	if previousMarkPath != "" {
		previous, err := os.Open(previousMarkPath)
		if err != nil {
			return err
		}
		defer previous.Close()
		before, err := readNftClashSnapshot(previous)
		if err != nil {
			return err
		}
		// Both nft snapshots are stateless and contain ordered expressions without rule handles.
		if !equalNftExpressions(before.markRules, live.markRules) {
			return groupedPolicyMismatch("live CLASH_MARK rules changed during grouped refresh")
		}
		if before.bypassRules != nil && !equalNftExpressions(before.bypassRules, live.bypassRules) {
			return groupedPolicyMismatch("live bypass chains differ from the confirmed rules")
		}
		// Older baselines and single-chain readbacks lack full chain metadata.
		if before.chains["mangle"].Name != "" && !equalNftExpressions(before.chains, live.chains) {
			return groupedPolicyMismatch("live chain properties differ from the confirmed policy")
		}
		// The full pre-commit snapshot includes the whitelist; compact baselines
		// carry only rules and chain properties.
		if _, fullSnapshot := before.sets["fakeip_whitelist"]; fullSnapshot {
			for _, name := range []string{"direct_subnets", "proxy_servers"} {
				if !equalNftExpressions(before.sets[name], live.sets[name]) ||
					(before.setDigests != nil && (before.setDigests[name] == "" || before.setDigests[name] != live.setDigests[name])) {
					return groupedPolicyMismatch("live %s set changed during grouped refresh", name)
				}
			}
		}
	}
	if err := verifyGroupedRules(expectedRules, live); err != nil {
		return err
	}
	merge, err := readNftAutoMerge(textPath)
	if err != nil {
		return err
	}
	liveSets := live.sets
	for index, path := range bypassPaths {
		name := [...]string{"direct_subnets", "proxy_servers"}[index]
		expected, err := readRanges(path)
		if err != nil {
			return err
		}
		if err := verifyNftIPv4Ranges(liveSets, expected, name, merge, readSet); err != nil {
			return err
		}
	}
	if err := verifyNftIPv4Ranges(liveSets, expectedWhitelist, "fakeip_whitelist", merge, readSet); err != nil {
		return err
	}
	for name, commands := range expectedSets {
		var expected []ipv4Range
		for _, command := range commands[1:] {
			_, body, found := strings.Cut(command, "{")
			body, closed := strings.CutSuffix(strings.TrimSpace(body), "}")
			if !found || !closed {
				return fmt.Errorf("invalid IPv4 elements in generated set %s", name)
			}
			for _, item := range strings.Split(body, ",") {
				item = strings.TrimSpace(item)
				if interval, ok := parseCanonicalIPv4Range(item); ok {
					expected = append(expected, interval)
					continue
				}
				first, last, found := strings.Cut(item, "-")
				left, okLeft := parseCanonicalIPv4Range(strings.TrimSpace(first))
				right, okRight := parseCanonicalIPv4Range(strings.TrimSpace(last))
				if !found || !okLeft || !okRight || left.first != left.last || right.first != right.last || left.first > right.last {
					return fmt.Errorf("invalid IPv4 interval in generated set %s", name)
				}
				expected = append(expected, ipv4Range{left.first, right.last})
			}
		}
		if err := verifyNftIPv4Ranges(liveSets, mergeIPv4Ranges(expected), name, merge, readSet); err != nil {
			return err
		}
	}
	if confirmed != nil {
		return writeGroupedParentSnapshot(confirmed, live)
	}
	return nil
}

func verifyGroupedRules(expected []string, live nftClashSnapshot) error {
	if len(live.groupedRules) != len(expected) {
		return groupedPolicyMismatch("live CLASH_GROUPED rule count differs from the generated batch")
	}
	for i, rule := range expected {
		if err := verifyGroupedRule(rule, live.groupedRules[i]); err != nil {
			return groupedPolicyMismatch("live CLASH_GROUPED rule %d: %w", i+1, err)
		}
	}
	return nil
}

func groupedRefreshBatch(previous, next, snapshot, whitelist io.Reader, output io.Writer) error {
	sets, previousRules, err := readGroupedBatch(previous)
	if err != nil {
		return err
	}
	nextSets, rules, err := readGroupedBatch(next)
	if err != nil {
		return err
	}
	live, err := readNftClashSnapshot(snapshot)
	if err != nil {
		return err
	}
	if chain, ok := live.chains["CLASH_GROUPED"]; !ok || chain.Hook != "" {
		return groupedPolicyMismatch("live CLASH_GROUPED regular chain is missing")
	}
	if err := verifyGroupedRules(previousRules, live); err != nil {
		return err
	}
	seen := make(map[uint64]bool, len(live.groupedHandles))
	for _, handle := range live.groupedHandles {
		if handle == 0 || seen[handle] {
			return groupedPolicyMismatch("invalid or duplicate live CLASH_GROUPED rule handle %d", handle)
		}
		seen[handle] = true
	}
	w := bufio.NewWriter(output)
	if whitelist != nil {
		fmt.Fprintln(w, "flush set inet clash fakeip_whitelist")
		if err := renderSetElements(w, whitelist, "fakeip_whitelist"); err != nil {
			return err
		}
	}
	for _, handle := range live.groupedHandles {
		fmt.Fprintf(w, "delete rule inet clash CLASH_GROUPED handle %d\n", handle)
	}
	for _, name := range slices.Sorted(maps.Keys(sets)) {
		if !slices.Equal(sets[name], nextSets[name]) {
			fmt.Fprintln(w, "delete set inet clash "+name)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(nextSets)) {
		if !slices.Equal(sets[name], nextSets[name]) {
			if err := writeGroupedSetInitializer(w, name, nextSets[name]); err != nil {
				return err
			}
		}
	}
	for _, line := range rules {
		fmt.Fprintln(w, line)
	}
	return w.Flush()
}

// Declare elements with the new set. Separate add-element commands make nft
// load the live interval sets into its userspace cache before applying the batch.
func writeGroupedSetInitializer(w *bufio.Writer, name string, lines []string) error {
	declaration := strings.TrimSpace(lines[0])
	if len(lines) == 1 {
		_, err := fmt.Fprintln(w, declaration)
		return err
	}
	prefix := "add element inet clash " + name + " {"
	declaration, ok := strings.CutSuffix(declaration, "}")
	if !ok {
		return fmt.Errorf("invalid grouped set declaration: %s", name)
	}
	fmt.Fprint(w, strings.TrimSpace(declaration), " elements = { ")
	for index, line := range lines[1:] {
		elements, hasPrefix := strings.CutPrefix(strings.TrimSpace(line), prefix)
		elements, hasSuffix := strings.CutSuffix(elements, "}")
		elements = strings.TrimSpace(elements)
		if !hasPrefix || !hasSuffix || elements == "" {
			return fmt.Errorf("invalid grouped set elements: %s", name)
		}
		if index > 0 {
			fmt.Fprint(w, ", ")
		}
		fmt.Fprint(w, elements)
	}
	_, err := fmt.Fprintln(w, " }; }")
	return err
}

func httpProviderPaths(input io.Reader, output io.Writer) error {
	var response struct {
		Providers map[string]struct {
			VehicleType string `json:"vehicleType"`
		} `json:"providers"`
	}
	decoder := json.NewDecoder(input)
	if err := decoder.Decode(&response); err != nil {
		return err
	}
	if response.Providers == nil || decoder.Decode(new(any)) != io.EOF {
		return fmt.Errorf("invalid provider API response")
	}
	for _, name := range slices.Sorted(maps.Keys(response.Providers)) {
		if name == "" || !strings.EqualFold(response.Providers[name].VehicleType, "HTTP") {
			continue
		}
		path := url.PathEscape(name)
		if path == "." || path == ".." {
			path = strings.ReplaceAll(path, ".", "%2E")
		}
		if _, err := fmt.Fprintln(output, path); err != nil {
			return err
		}
	}
	return nil
}

func probeWANDNS(port string) error {
	number, err := strconv.Atoi(port)
	if err != nil || number <= 53 || number > 65535 {
		return fmt.Errorf("invalid WAN DNS port: %q", port)
	}
	target := net.JoinHostPort("127.0.0.1", strconv.Itoa(number))
	dialer := net.Dialer{}
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, target)
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	addresses, err := resolver.LookupNetIP(ctx, "ip4", "example.com.")
	if err != nil {
		return err
	}
	if len(addresses) == 0 {
		return fmt.Errorf("WAN DNS did not return an IPv4 address")
	}
	return nil
}

func lookupProxyDNSIPv4(ctx context.Context, lookup func(context.Context, string, string) ([]netip.Addr, error), domain, fakeRange string) ([]netip.Addr, error) {
	var fakePrefix netip.Prefix
	if fakeRange != "" {
		var err error
		fakePrefix, err = netip.ParsePrefix(fakeRange)
		if err != nil {
			return nil, err
		}
	}
	addresses, err := lookup(ctx, "ip4", domain)
	if err == nil {
		var real []netip.Addr
		for _, address := range addresses {
			address = address.Unmap()
			if address.Is4() && !fakePrefix.Contains(address) {
				real = append(real, address)
			}
		}
		if len(real) == 0 {
			return nil, fmt.Errorf("A lookup returned no usable IPv4 addresses")
		}
		return real, nil
	}
	var dnsErr *net.DNSError
	if !errors.As(err, &dnsErr) || !dnsErr.IsNotFound || dnsErr.IsTimeout || dnsErr.IsTemporary {
		return nil, err
	}
	addresses, err = lookup(ctx, "ip6", domain)
	if err != nil {
		return nil, err
	}
	for _, address := range addresses {
		if address.Is6() && !address.Is4In6() {
			return nil, nil
		}
	}
	return nil, fmt.Errorf("AAAA lookup returned no IPv6 addresses")
}

// subscriptionEncoding checks the outer format without buffering a base64 line.
// selectProviderRows preserves the manifest's first match in selected order.
func selectProviderRows(manifest, selected io.Reader, output io.Writer, selectedOrder bool) error {
	names := bufio.NewScanner(selected)
	var order []string
	wanted := make(map[string]string)
	for names.Scan() {
		if name := names.Text(); name != "" {
			order = append(order, name)
			wanted[name] = ""
		}
	}
	if err := names.Err(); err != nil {
		return err
	}
	writer := bufio.NewWriter(output)
	rows := bufio.NewScanner(manifest)
	rows.Buffer(make([]byte, 4096), 1024*1024)
	for rows.Scan() {
		row := rows.Text()
		name, _, _ := strings.Cut(row, "|")
		first, ok := wanted[name]
		if !ok {
			continue
		}
		if selectedOrder {
			if first == "" {
				wanted[name] = row
			}
		} else if _, err := fmt.Fprintln(writer, row); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if selectedOrder {
		for _, name := range order {
			row := wanted[name]
			if row == "" {
				row = name
			}
			if _, err := fmt.Fprintln(writer, row); err != nil {
				return err
			}
		}
	}
	return writer.Flush()
}

// subtractSortedRows excludes exact matches using two C-locale sorted streams.
func subtractSortedRows(input, excluded io.Reader, output io.Writer) error {
	rows, skip := bufio.NewScanner(input), bufio.NewScanner(excluded)
	writer := bufio.NewWriter(output)
	hasSkip := skip.Scan()
	for rows.Scan() {
		row := rows.Text()
		for hasSkip && skip.Text() < row {
			hasSkip = skip.Scan()
		}
		if !hasSkip || skip.Text() != row {
			if _, err := fmt.Fprintln(writer, row); err != nil {
				return err
			}
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for hasSkip {
		hasSkip = skip.Scan()
	}
	if err := skip.Err(); err != nil {
		return err
	}
	return writer.Flush()
}

const defaultDirectSubnets = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16,100.64.0.0/10"
const directSubnetCacheName = "direct-subnets-cache.json"
const directSubnetMaxBytes = 1024 * 1024
const directSubnetMaxRows = 32768
const directSubnetMaxMRSRows = 65536
const directSubnetMaxCacheBytes = 2 * 1024 * 1024

type directSubnetCache struct {
	Source  string              `json:"source"`
	Updated int64               `json:"updated"`
	Rows    []string            `json:"rows"`
	Digest  string              `json:"digest,omitempty"`
	Sources []directSubnetCache `json:"sources,omitempty"`
}

const directSubnetMaxSources = 4

type directSubnetCacheMiss struct{}

func (directSubnetCacheMiss) Error() string { return "GitHub subnet content changed" }

func directSubnetURL(value string) (string, error) {
	address, err := url.Parse(value)
	if err != nil || address.Scheme != "https" || address.User != nil ||
		address.RawQuery != "" || address.ForceQuery || address.Fragment != "" {
		return "", fmt.Errorf("expected a public GitHub file URL")
	}
	parts := strings.Split(strings.TrimPrefix(address.Path, "/"), "/")
	if address.Host == "cdn.jsdelivr.net" && len(parts) >= 4 && parts[0] == "gh" {
		parts = parts[1:]
		if repo, ref, ok := strings.Cut(parts[1], "@"); ok {
			parts = append([]string{parts[0], repo, ref}, parts[2:]...)
		}
		address.Host = "raw.githubusercontent.com"
	}
	if address.Host == "github.com" && len(parts) >= 5 && (parts[2] == "blob" || parts[2] == "raw") {
		parts = append(parts[:2], parts[3:]...)
		address.Host = "raw.githubusercontent.com"
	}
	if address.Host != "raw.githubusercontent.com" || len(parts) < 4 {
		return "", fmt.Errorf("expected a public GitHub file URL")
	}
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return "", fmt.Errorf("invalid GitHub file path")
		}
	}
	address.Path, address.RawPath = "/"+strings.Join(parts, "/"), ""
	return address.String(), nil
}

func parseDirectSubnet(entry string) (netip.Prefix, error) {
	return parseDirectSubnetPrefix(entry, false)
}

func parseDirectSubnetPrefix(entry string, ignoreIPv6 bool) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(strings.TrimSpace(entry))
	if err == nil && ignoreIPv6 && prefix.Addr().Is6() {
		return netip.Prefix{}, nil
	}
	if err != nil || !prefix.Addr().Is4() || prefix.Bits() == 0 {
		return netip.Prefix{}, fmt.Errorf("invalid DIRECT subnet: %q", entry)
	}
	return prefix.Masked(), nil
}

func readRemoteDirectSubnets(input io.Reader) ([]string, error) {
	return readRemoteDirectSubnetFormat(input, false)
}

func readRemoteDirectSubnetFormat(input io.Reader, convertedMRS bool) ([]string, error) {
	data, err := io.ReadAll(io.LimitReader(input, directSubnetMaxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > directSubnetMaxBytes {
		return nil, fmt.Errorf("expanded GitHub subnet list exceeds 1 MiB")
	}
	var rows []string
	readEntry := func(entry string) error {
		entry = configScalar(entry)
		prefix, err := parseDirectSubnetPrefix(entry, convertedMRS)
		if err != nil {
			return err
		}
		if !prefix.IsValid() {
			return nil
		}
		rows = append(rows, prefix.String())
		if len(rows) > directSubnetMaxRows {
			return fmt.Errorf("GitHub subnet list exceeds 32768 IPv4 entries")
		}
		return nil
	}
	started, payload := false, false
	for _, line := range strings.Split(strings.TrimPrefix(string(data), "\uFEFF"), "\n") {
		entry := strings.TrimSpace(stripConfigComment(line))
		if entry == "" || !started && entry == "---" {
			continue
		}
		if !started && !convertedMRS {
			if body, ok := strings.CutPrefix(entry, "payload:"); ok {
				started, payload = true, true
				if body = strings.TrimSpace(body); body != "" {
					items, ok := flowItems(body, '[', ']')
					if !ok {
						return nil, fmt.Errorf("invalid YAML IPv4 payload")
					}
					for _, item := range items {
						if err := readEntry(item); err != nil {
							return nil, err
						}
					}
					payload = false
				}
				continue
			}
		}
		started = true
		if payload {
			item, ok := strings.CutPrefix(entry, "- ")
			if !ok {
				return nil, fmt.Errorf("expected a YAML IPv4 payload entry")
			}
			entry = item
		}
		if err := readEntry(entry); err != nil {
			return nil, err
		}
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("GitHub subnet list is empty")
	}
	return sortedUnique(rows), nil
}

func writeDirectSubnetCache(source, digest string, input io.Reader, output io.Writer) error {
	raw, err := directSubnetURL(source)
	if err != nil {
		return err
	}
	rows, err := readRemoteDirectSubnetFormat(input, strings.HasSuffix(strings.ToLower(raw), ".mrs"))
	if err != nil {
		return err
	}
	return encodeDirectSubnetCache(raw, digest, rows, output)
}

func encodeDirectSubnetCache(raw, digest string, rows []string, output io.Writer) error {
	return json.NewEncoder(output).Encode(directSubnetCache{
		Source: raw, Updated: time.Now().Unix(), Rows: rows, Digest: digest,
	})
}

func decodeDirectSubnetCache(path string, cache any) bool {
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()
	input := &io.LimitedReader{R: file, N: directSubnetMaxSources*directSubnetMaxCacheBytes + 1}
	decoder := json.NewDecoder(input)
	if err := decoder.Decode(cache); err != nil {
		return false
	}
	// The decoder may read past the object. Check both sources for trailing data.
	tail := io.MultiReader(decoder.Buffered(), input)
	var buf [4096]byte
	for {
		n, err := tail.Read(buf[:])
		if len(bytes.Trim(buf[:n], " \t\r\n")) != 0 {
			return false
		}
		if err != nil {
			return err == io.EOF && input.N > 0
		}
	}
}

func readDirectSubnetCaches(path string) []directSubnetCache {
	var cache directSubnetCache
	if !decodeDirectSubnetCache(path, &cache) || len(cache.Sources) > directSubnetMaxSources {
		return nil
	}
	if cache.Source != "" {
		return []directSubnetCache{cache}
	}
	return cache.Sources
}

func loadDirectSubnetCache(path, source string) directSubnetCache {
	raw, err := directSubnetURL(source)
	if err == nil {
		for _, cache := range readDirectSubnetCaches(path) {
			if cache.Source == raw && len(cache.Rows) <= directSubnetMaxMRSRows {
				return cache
			}
		}
	}
	return directSubnetCache{}
}

type directSubnetRowCount int

// JSON validates the value before calling UnmarshalJSON. Count string and null
// entries without decoding their contents or allocating a slice of CIDRs.
func (count *directSubnetRowCount) UnmarshalJSON(value []byte) error {
	*count = 0
	if string(value) == "null" {
		return nil
	}
	if value[0] != '[' {
		return fmt.Errorf("DIRECT cache rows must be an array")
	}
	inString := false
	for i := 1; i < len(value)-1; i++ {
		ch := value[i]
		if inString {
			switch ch {
			case '\\':
				i++
			case '"':
				inString = false
			}
			continue
		}
		switch ch {
		case '"':
			inString = true
			*count++
		case 'n':
			// The only valid JSON value beginning with n is null.
			i += len("null") - 1
			*count++
		case ',', ' ', '\t', '\r', '\n':
		default:
			return fmt.Errorf("DIRECT cache rows must contain strings")
		}
	}
	return nil
}

type directSubnetFreshness struct {
	Source  string                  `json:"source"`
	Updated int64                   `json:"updated"`
	Rows    directSubnetRowCount    `json:"rows"`
	Sources []directSubnetFreshness `json:"sources"`
}

func directSubnetRefreshTimestamp(path, source string, now int64) (int64, error) {
	selected := strings.Fields(source)
	if len(selected) > directSubnetMaxSources {
		return 0, fmt.Errorf("too many GitHub subnet sources")
	}
	var cache directSubnetFreshness
	var entries []directSubnetFreshness
	if decodeDirectSubnetCache(path, &cache) && len(cache.Sources) <= directSubnetMaxSources {
		if cache.Source != "" {
			entries = []directSubnetFreshness{cache}
		} else {
			entries = cache.Sources
		}
	}
	var oldest int64
	for i, link := range selected {
		raw, err := directSubnetURL(link)
		if err != nil {
			return 0, err
		}
		var updated int64
		for _, entry := range entries {
			if entry.Source == raw && entry.Rows <= directSubnetMaxMRSRows {
				if entry.Updated > 0 && entry.Updated <= now {
					updated = entry.Updated
				}
				break
			}
		}
		if i == 0 || updated < oldest {
			oldest = updated
		}
	}
	return oldest, nil
}

func readDirectSubnetSettings(settingsPath string) (value, source string, err error) {
	data, err := os.ReadFile(settingsPath)
	if err != nil && !os.IsNotExist(err) {
		return "", "", err
	}
	value = defaultDirectSubnets
	for _, line := range strings.Split(string(data), "\n") {
		if entry, ok := strings.CutPrefix(line, "DIRECT_SUBNETS="); ok {
			value = strings.TrimSpace(entry)
		}
		if entry, ok := strings.CutPrefix(line, "DIRECT_SUBNETS_URL="); ok {
			source = strings.TrimSpace(entry)
		}
	}
	return value, source, nil
}

func mergeDirectSubnetRows(manual, fakeIPRange string, remote []string) ([]string, error) {
	var fakeIP netip.Prefix
	if fakeIPRange != "" {
		var err error
		fakeIP, err = netip.ParsePrefix(fakeIPRange)
		if err != nil {
			return nil, err
		}
	}
	var local []string
	if manual != "" {
		local = strings.Split(manual, ",")
	}
	rows := make([]string, 0, len(local)+len(remote))
	var canonical [18]byte
	for _, entries := range [][]string{local, remote} {
		for _, entry := range entries {
			prefix, err := parseDirectSubnet(entry)
			if err != nil {
				return nil, err
			}
			if fakeIP.IsValid() && prefix.Overlaps(fakeIP) {
				return nil, fmt.Errorf("DIRECT subnet %s overlaps Fake-IP range %s", prefix, fakeIP)
			}
			text := prefix.AppendTo(canonical[:0])
			if string(text) != entry {
				entry = string(text)
			}
			rows = append(rows, entry)
		}
	}
	return sortedUnique(rows), nil
}

func directSubnetRows(settingsPath, fakeIPRange string, cachePaths ...string) ([]string, error) {
	value, source, err := readDirectSubnetSettings(settingsPath)
	if err != nil {
		return nil, err
	}
	cachePath := filepath.Join(filepath.Dir(settingsPath), directSubnetCacheName)
	if len(cachePaths) != 0 {
		cachePath = cachePaths[0]
	}
	selected := strings.Fields(source)
	if len(selected) > directSubnetMaxSources {
		return nil, fmt.Errorf("too many GitHub subnet sources")
	}
	var remote []string
	if len(selected) != 0 {
		caches := readDirectSubnetCaches(cachePath)
		for _, link := range selected {
			raw, err := directSubnetURL(link)
			if err != nil {
				return nil, err
			}
			for _, cache := range caches {
				if cache.Source == raw && len(cache.Rows) <= directSubnetMaxMRSRows {
					remote = append(remote, cache.Rows...)
					break
				}
			}
		}
	}
	return mergeDirectSubnetRows(value, fakeIPRange, remote)
}

func preparedDirectSubnetKey(settings, remoteCache, fakeIPRange string) (string, error) {
	key := sha256.New()
	fmt.Fprintf(key, "direct-subnet-snapshot-v1\n%s\n", fakeIPRange)
	for _, path := range []string{settings, remoteCache} {
		file, err := os.Open(path)
		if os.IsNotExist(err) {
			key.Write([]byte{0})
			continue
		}
		if err != nil {
			return "", err
		}
		digest := sha256.New()
		_, err = io.Copy(digest, file)
		file.Close()
		if err != nil {
			return "", err
		}
		key.Write([]byte{1})
		key.Write(digest.Sum(nil))
	}
	return fmt.Sprintf("%x\n", key.Sum(nil)), nil
}

func reusePreparedDirectSubnets(path, output, key string) bool {
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()
	header := make([]byte, len(key))
	if _, err := io.ReadFull(file, header); err != nil || string(header) != key {
		return false
	}
	var expected [sha256.Size]byte
	if _, err := io.ReadFull(file, expected[:]); err != nil {
		return false
	}
	dst, err := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return false
	}
	digest := sha256.New()
	_, err = io.Copy(io.MultiWriter(dst, digest), file)
	closeErr := dst.Close()
	return err == nil && closeErr == nil && slices.Equal(expected[:], digest.Sum(nil))
}

func writePreparedDirectSubnetSnapshot(output, settings, fakeIPRange, remoteCache, prepared string) error {
	if remoteCache == "" {
		remoteCache = filepath.Join(filepath.Dir(settings), directSubnetCacheName)
	}
	key, keyErr := preparedDirectSubnetKey(settings, remoteCache, fakeIPRange)
	if keyErr == nil && reusePreparedDirectSubnets(prepared, output, key) {
		return nil
	}
	rows, err := directSubnetRows(settings, fakeIPRange, remoteCache)
	if err != nil {
		return err
	}
	data := []byte(strings.Join(rows, "\n"))
	if err := os.WriteFile(output, data, 0600); err != nil {
		return err
	}
	if keyErr != nil {
		return nil
	}
	after, err := preparedDirectSubnetKey(settings, remoteCache, fakeIPRange)
	if err != nil || after != key {
		return nil
	}
	staged, err := os.CreateTemp(filepath.Dir(prepared), ".direct-subnets-prepared.*")
	if err != nil {
		return nil
	}
	defer os.Remove(staged.Name())
	_, headerErr := staged.WriteString(key)
	digest := sha256.Sum256(data)
	_, digestErr := staged.Write(digest[:])
	_, dataErr := staged.Write(data)
	closeErr := staged.Close()
	if headerErr == nil && digestErr == nil && dataErr == nil && closeErr == nil {
		_ = os.Rename(staged.Name(), prepared)
	}
	return nil
}

func exportDirectSubnetCGI() error {
	authorize := func(session string) bool {
		request := fmt.Sprintf(`{"ubus_rpc_session":%q,"scope":"asclash","object":"direct-subnets","function":"download"}`, session)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		reply, err := exec.CommandContext(ctx, "/bin/ubus", "-S", "call", "session", "access", request).Output()
		var permission struct{ Access bool }
		return err == nil && json.Unmarshal(reply, &permission) == nil && permission.Access
	}
	return serveDirectSubnetDownload(os.Stdin, os.Stdout, os.Getenv("REQUEST_METHOD"), "/opt/clash/settings", authorize)
}

func serveDirectSubnetDownload(input io.Reader, reply io.Writer, method, settings string, authorize func(string) bool) error {
	respond := func(status string) error {
		_, err := fmt.Fprintf(reply, "Status: %s\r\nContent-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\n\r\n%s\n", status, status)
		return err
	}
	if method != "POST" {
		return respond("405 Method Not Allowed")
	}
	body, err := io.ReadAll(io.LimitReader(input, 4097))
	if err != nil || len(body) > 4096 {
		return respond("400 Bad Request")
	}
	form, err := url.ParseQuery(string(body))
	if err != nil {
		return respond("400 Bad Request")
	}
	session := form.Get("sessionid")
	if !regexp.MustCompile(`^[a-f0-9]{32}$`).MatchString(session) || !authorize(session) {
		return respond("403 Forbidden")
	}
	source, err := directSubnetURL(form.Get("source"))
	if err != nil {
		return respond("400 Bad Request")
	}
	_, selected, err := readDirectSubnetSettings(settings)
	if err != nil {
		return respond("500 Internal Server Error")
	}
	active := slices.ContainsFunc(strings.Fields(selected), func(link string) bool {
		raw, err := directSubnetURL(link)
		return err == nil && raw == source
	})
	if !active {
		return respond("404 Not Found")
	}
	cache := loadDirectSubnetCache(filepath.Join(filepath.Dir(settings), directSubnetCacheName), source)
	if len(cache.Rows) == 0 {
		return respond("404 Not Found")
	}
	filename := filepath.Base(source)
	filename = strings.TrimSuffix(filename, filepath.Ext(filename))
	filename = regexp.MustCompile(`[^A-Za-z0-9._-]`).ReplaceAllString(filename, "-")
	output := bufio.NewWriter(reply)
	if _, err := fmt.Fprintf(output, "Content-Type: text/plain; charset=utf-8\r\nContent-Disposition: attachment; filename=\"%s-cidr.txt\"\r\nCache-Control: no-store\r\n\r\n", filename); err != nil {
		return err
	}
	for _, row := range cache.Rows {
		if _, err := fmt.Fprintln(output, row); err != nil {
			return err
		}
	}
	return output.Flush()
}

var (
	coreVersionPattern = regexp.MustCompile(`(?i)v?[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9a-z.-]+)?(?:\+[0-9a-z.-]+)?`)
	coreRepoPattern    = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	meowBanner         = regexp.MustCompile(`(?im)^[ \t]*meow(?:-rs| meta)?[ \t]+v?[0-9]`)
	prizrakBanner      = regexp.MustCompile(`(?im)^[ \t]*prizrak(?:-core)?(?:[ \t]|$)`)
	mihomoBanner       = regexp.MustCompile(`(?im)^[ \t]*mihomo(?:[ \t]|$)`)
)

type installedCoreStatus struct {
	Installed bool   `json:"installed"`
	Detected  bool   `json:"detected"`
	Version   string `json:"version"`
	Kind      string `json:"kind"`
	Repo      string `json:"repo"`
	Size      int64  `json:"size"`
}

func classifyCore(banner, repo string) string {
	switch {
	case meowBanner.MatchString(banner):
		return "meow"
	case prizrakBanner.MatchString(banner):
		return "prizrak"
	case mihomoBanner.MatchString(banner):
		switch {
		case strings.EqualFold(repo, "legiz-ru/Prizrak-Core"):
			return "prizrak"
		case strings.EqualFold(repo, "MetaCubeX/mihomo"):
			return "mihomo"
		case repo != "":
			return "custom"
		default:
			return "mihomo-compatible"
		}
	default:
		return ""
	}
}

func verifiedCoreRepository(binaryPath, metadataPath string) string {
	raw, err := os.ReadFile(metadataPath)
	if err != nil {
		return ""
	}
	var origin struct{ Repo, Fingerprint string }
	if json.Unmarshal(raw, &origin) != nil || !coreRepoPattern.MatchString(origin.Repo) || len(origin.Fingerprint) != 32 {
		return ""
	}
	binary, err := os.Open(binaryPath)
	if err != nil {
		return ""
	}
	defer binary.Close()
	hash := md5.New()
	if _, err := io.Copy(hash, binary); err != nil || fmt.Sprintf("%x", hash.Sum(nil)) != origin.Fingerprint {
		return ""
	}
	return origin.Repo
}

func readInstalledCore(binaryPath, metadataPath string) (installedCoreStatus, error) {
	stat, err := os.Stat(binaryPath)
	if os.IsNotExist(err) {
		return installedCoreStatus{}, nil
	}
	if err != nil {
		return installedCoreStatus{}, err
	}
	status := installedCoreStatus{Installed: true, Size: stat.Size()}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, binaryPath, "-v")
	command.WaitDelay = time.Second
	output, err := command.CombinedOutput()
	if err != nil {
		return status, nil
	}
	status.Repo = verifiedCoreRepository(binaryPath, metadataPath)
	if current, err := os.Stat(binaryPath); err != nil || !os.SameFile(stat, current) {
		return installedCoreStatus{}, fmt.Errorf("core changed during detection")
	}
	banner := string(output)
	status.Detected = true
	status.Version = coreVersionPattern.FindString(banner)
	status.Kind = classifyCore(banner, status.Repo)
	return status, nil
}

func run(args []string) error {
	if len(args) == 1 && args[0] == "core-identity" {
		status, err := readInstalledCore("/opt/clash/bin/clash", "/opt/clash/bin/kernel-origin.json")
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(status)
	}
	if len(args) == 1 && args[0] == "direct-subnet-export-cgi" {
		return exportDirectSubnetCGI()
	}
	if (len(args) == 3 || len(args) == 4) && args[0] == "direct-subnet-refresh-timestamp" {
		now := time.Now().Unix()
		if len(args) == 4 {
			var err error
			now, err = strconv.ParseInt(args[3], 10, 64)
			if err != nil {
				return err
			}
		}
		updated, err := directSubnetRefreshTimestamp(args[1], args[2], now)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(os.Stdout, updated)
		return err
	}
	if len(args) == 3 && args[0] == "direct-subnet-sources-status" {
		selected := strings.Fields(args[2])
		if len(selected) > directSubnetMaxSources {
			return fmt.Errorf("too many GitHub subnet sources")
		}
		caches := readDirectSubnetCaches(args[1])
		unique := make(map[string]struct{})
		var rows []string
		var oldest int64
		for i, source := range selected {
			raw, err := directSubnetURL(source)
			if err != nil {
				return err
			}
			var cache directSubnetCache
			for _, entry := range caches {
				if entry.Source == raw && len(entry.Rows) <= directSubnetMaxMRSRows {
					cache = entry
					break
				}
			}
			if i == 0 || cache.Updated < oldest {
				oldest = cache.Updated
			}
			for _, row := range cache.Rows {
				unique[row] = struct{}{}
			}
			rows = append(rows, fmt.Sprintf("%d|%d", len(cache.Rows), cache.Updated))
		}
		_, err := fmt.Fprintf(os.Stdout, "%d|%d\n%s\n", len(unique), oldest, strings.Join(rows, "\n"))
		return err
	}
	if len(args) >= 2 && args[0] == "combine-direct-subnet-caches" {
		var caches []directSubnetCache
		for _, path := range args[1:] {
			entries := readDirectSubnetCaches(path)
			if len(entries) != 1 || entries[0].Source == "" || len(entries[0].Rows) > directSubnetMaxMRSRows {
				return fmt.Errorf("invalid GitHub subnet cache: %s", path)
			}
			caches = append(caches, entries[0])
		}
		if len(caches) > directSubnetMaxSources {
			return fmt.Errorf("too many GitHub subnet sources")
		}
		return json.NewEncoder(os.Stdout).Encode(directSubnetCache{Sources: caches})
	}
	if len(args) == 3 && args[0] == "select-direct-subnet-cache" {
		cache := loadDirectSubnetCache(args[1], args[2])
		if cache.Source == "" {
			return fmt.Errorf("no cached GitHub subnet list")
		}
		return json.NewEncoder(os.Stdout).Encode(cache)
	}
	if len(args) == 2 && args[0] == "direct-subnets-url" {
		address, err := directSubnetURL(args[1])
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(os.Stdout, address)
		return err
	}
	if (len(args) == 2 || len(args) == 3) && args[0] == "prepare-direct-subnet-cache" {
		digest := ""
		if len(args) == 3 {
			digest = args[2]
		}
		return writeDirectSubnetCache(args[1], digest, os.Stdin, os.Stdout)
	}
	if len(args) == 4 && args[0] == "reuse-direct-subnet-cache" {
		cache := loadDirectSubnetCache(args[1], args[2])
		if len(cache.Rows) == 0 || args[3] == "" || cache.Digest != args[3] {
			return fmt.Errorf("GitHub subnet content changed")
		}
		cache.Updated = time.Now().Unix()
		return json.NewEncoder(os.Stdout).Encode(cache)
	}
	if (len(args) == 3 || len(args) == 4 && args[3] == "show" || len(args) == 5 && args[3] == "page") && args[0] == "direct-subnets-cache-status" {
		cache := loadDirectSubnetCache(args[1], args[2])
		rows := cache.Rows
		if len(args) == 5 {
			const pageSize = 250
			page, err := strconv.Atoi(args[4])
			if err != nil || page < 0 || page > directSubnetMaxMRSRows/pageSize {
				return fmt.Errorf("invalid GitHub subnet cache page")
			}
			start := min(len(rows), page*pageSize)
			rows = rows[start:min(len(rows), start+pageSize)]
		}
		if _, err := fmt.Fprintf(os.Stdout, "%d|%d\n", len(cache.Rows), cache.Updated); err != nil {
			return err
		}
		if len(args) >= 4 && len(rows) != 0 {
			_, err := fmt.Fprintln(os.Stdout, strings.Join(rows, "\n"))
			return err
		}
		return nil
	}
	if len(args) == 2 && args[0] == "subtract-sorted-rows" {
		excluded, err := os.Open(args[1])
		if err != nil {
			return err
		}
		defer excluded.Close()
		return subtractSortedRows(os.Stdin, excluded, os.Stdout)
	}
	if len(args) == 3 && args[0] == "select-provider-rows" && (args[2] == "manifest" || args[2] == "selected") {
		manifest, err := os.Open(args[1])
		if err != nil {
			return err
		}
		defer manifest.Close()
		return selectProviderRows(manifest, os.Stdin, os.Stdout, args[2] == "selected")
	}
	if len(args) == 1 && args[0] == "read-proxy-servers" {
		writer := bufio.NewWriter(os.Stdout)
		if err := readProxyYAMLServers(os.Stdin, writer); err != nil {
			return err
		}
		return writer.Flush()
	}
	if (len(args) == 1 || len(args) == 3) && args[0] == "read-proxy-subscription-servers" {
		writer := bufio.NewWriter(os.Stdout)
		if len(args) == 3 {
			if err := verifyProviderStream(os.Stdin, args[1], args[2], func(input io.Reader) error {
				return readProxySubscriptionServers(input, writer)
			}); err != nil {
				return err
			}
			return writer.Flush()
		}
		if err := readProxySubscriptionServers(os.Stdin, writer); err != nil {
			return err
		}
		return writer.Flush()
	}
	if (len(args) == 2 || len(args) == 3) && (args[0] == "verify-proxy-server-set" || args[0] == "verify-fakeip-whitelist" || args[0] == "verify-direct-subnet-set") {
		textPath := ""
		var name string
		switch args[0] {
		case "verify-proxy-server-set":
			name = "proxy_servers"
		case "verify-fakeip-whitelist":
			name = "fakeip_whitelist"
		case "verify-direct-subnet-set":
			name = "direct_subnets"
		}
		if len(args) == 3 {
			textPath = args[2]
		}
		return verifyNftIPv4Set(os.Stdin, args[1], name, textPath, nil)
	}
	if len(args) == 3 && args[0] == "verify-live-fakeip-whitelist" {
		if readLiveNftIPv4Ranges == nil {
			return fmt.Errorf("reading live nft sets requires Linux")
		}
		return verifyNftIPv4Set(os.Stdin, args[1], "fakeip_whitelist", args[2], readLiveNftIPv4Ranges)
	}
	if len(args) == 4 && args[0] == "live-nft-set-digest" {
		return liveNftSetDigest(os.Stdin, os.Stdout, args[1], args[2], args[3])
	}
	if len(args) == 1 && (args[0] == "nft-generation" || args[0] == "nft-next-generation") {
		if readNftGeneration == nil {
			return fmt.Errorf("nft generation checks require Linux")
		}
		generation, err := readNftGeneration()
		if err != nil {
			return err
		}
		if args[0] == "nft-next-generation" {
			generation++
			if generation == 0 {
				generation = 1
			}
		}
		_, err = fmt.Fprintln(os.Stdout, generation)
		return err
	}
	if len(args) == 6 && args[0] == "confirm-grouped-rebuild" {
		if readLiveNftIPv4Ranges == nil {
			return fmt.Errorf("reading live nft sets requires Linux")
		}
		return verifyGroupedPolicy(os.Stdin, os.Stdout, args[1], args[2], "", args[3], readLiveNftIPv4Ranges, args[4:]...)
	}
	if len(args) == 1 && args[0] == "capture-live-nft-policy" {
		if readLiveNftIPv4Ranges == nil {
			return fmt.Errorf("reading live nft sets requires Linux")
		}
		return writeLiveNftPolicy(os.Stdin, os.Stdout, readLiveNftIPv4Ranges)
	}
	if len(args) == 1 && args[0] == "compact-nft-rebuild" {
		return compactNftRebuild(os.Stdin, os.Stdout)
	}
	if (len(args) == 2 || len(args) == 3 && args[2] == "classify") && args[0] == "stage-nft-rebuild" {
		return stageNftRebuildWithBudget(os.Stdin, os.Stdout, func() (int64, error) {
			return nftRebuildAvailable(args[1])
		}, len(args) == 3)
	}
	if len(args) == 1 && args[0] == "nft-rebuild-shape" {
		shape, _, err := nftRebuildShape(os.Stdin, false)
		if err == nil {
			_, err = fmt.Fprintln(os.Stdout, shape)
		}
		return err
	}
	if len(args) == 6 && args[0] == "plan-nft-set-update" {
		forward, err := os.Create(args[2])
		if err != nil {
			return err
		}
		defer forward.Close()
		cache := loadNftSetDigestCache(args[4], args[5])
		err = planNftSetUpdate(os.Stdin, args[1], forward, readLiveNftIPv4Ranges, func() (int64, error) {
			return nftRebuildAvailable(args[3])
		}, cache.Sets)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(cache)
	}
	if len(args) == 4 && args[0] == "plan-nft-ipv4-set-update" {
		name := args[1]
		if readLiveNftIPv4Ranges == nil || !ownedIPv4Set(name) {
			return fmt.Errorf("nft IPv4 set updates require Linux and an ASClash-managed set")
		}
		live, err := readNftClashSnapshot(os.Stdin)
		if err != nil {
			return err
		}
		merge, err := readNftAutoMerge(args[3])
		if err != nil {
			return err
		}
		if _, err := nftIPv4SetMetadata(live.sets, name, merge); err != nil {
			return err
		}
		ranges, err := readRanges(args[2])
		if err != nil {
			return err
		}
		sets := map[string][]ipv4Range{name: ranges}
		return planNftSetChanges(sets, os.Stdout, readLiveNftIPv4Ranges, func() (int64, error) {
			return nftRebuildAvailable("/proc/meminfo")
		}, make(map[string]string))
	}
	if len(args) == 2 && (args[0] == "apply-nft-set-update" || args[0] == "apply-nft-wan-exclusions") {
		apply := applyNftSetUpdate
		if args[0] == "apply-nft-wan-exclusions" {
			apply = applyNftWANExclusions
		}
		generation, err := strconv.ParseUint(args[1], 10, 32)
		if err != nil || generation == 0 || apply == nil {
			return fmt.Errorf("nft set updates require Linux and a nonzero expected generation")
		}
		return apply(os.Stdin, uint32(generation))
	}
	if len(args) == 2 && args[0] == "write-nft-rollback-table" {
		if readLiveNftIPv4Ranges == nil {
			return fmt.Errorf("reading live nft sets requires Linux")
		}
		return writeNftRollbackTable(os.Stdin, os.Stdout, args[1], readLiveNftIPv4Ranges)
	}
	if len(args) == 5 && args[0] == "verify-live-grouped-policy" {
		if readLiveNftIPv4Ranges == nil {
			return fmt.Errorf("reading live nft sets requires Linux")
		}
		return verifyGroupedPolicy(os.Stdin, nil, args[1], args[2], args[3], args[4], readLiveNftIPv4Ranges)
	}
	if len(args) == 1 && args[0] == "verify-empty-grouped-policy" {
		return verifyEmptyGroupedPolicy(os.Stdin)
	}
	if ((len(args) >= 3 && len(args) <= 5) || len(args) == 7) && args[0] == "verify-grouped-policy" {
		previousMark, textPath := "", ""
		if len(args) >= 4 {
			previousMark = args[3]
		}
		if len(args) >= 5 {
			textPath = args[4]
		}
		if len(args) == 7 {
			return verifyGroupedPolicy(os.Stdin, nil, args[1], args[2], previousMark, textPath, nil, args[5:]...)
		}
		return verifyGroupedPolicy(os.Stdin, nil, args[1], args[2], previousMark, textPath, nil)
	}
	if len(args) == 3 && args[0] == "proxy-dns-ipv4" {
		resolver := &net.Resolver{PreferGo: true, StrictErrors: true}
		addresses, err := lookupProxyDNSIPv4(context.Background(), resolver.LookupNetIP, args[1], args[2])
		if err != nil {
			return err
		}
		for _, address := range addresses {
			if _, err := fmt.Fprintln(os.Stdout, address); err != nil {
				return err
			}
		}
		return nil
	}
	if len(args) == 2 && args[0] == "wan-dns-probe" {
		return probeWANDNS(args[1])
	}
	if len(args) == 1 && args[0] == "http-provider-paths" {
		return httpProviderPaths(os.Stdin, os.Stdout)
	}
	if len(args) == 1 && args[0] == "read-proxy-providers" {
		config, err := readProjectedConfig(os.Stdin, true)
		if err != nil {
			return err
		}
		rows, err := config.subscriptionRows()
		if err != nil {
			return err
		}
		if len(rows) != 0 {
			_, err = fmt.Fprintln(os.Stdout, strings.Join(rows, "\n"))
		}
		return err
	}
	if len(args) == 0 {
		return prepare(os.Stdin, os.Stdout)
	}
	if len(args) == 4 && args[0] == "prepare-verified-provider" {
		return prepareVerifiedProvider(os.Stdin, os.Stdout, args[1], args[2], args[3], nil)
	}
	if len(args) == 1 && args[0] == "prepare-classical" {
		return prepareProvider(os.Stdin, os.Stdout, scanClassicalProvider)
	}
	if len(args) == 1 && args[0] == "prepare-classical-and" {
		return prepareClassicalAND(os.Stdin, os.Stdout)
	}
	if len(args) == 3 && args[0] == "prepare-verified-classical-and" {
		return verifyProviderStream(os.Stdin, args[1], args[2], func(input io.Reader) error {
			return prepareClassicalAND(input, os.Stdout)
		})
	}
	if (len(args) == 1 || len(args) == 3) && (args[0] == "extract-ipcidr" || args[0] == "extract-classical") {
		scan := scanProvider
		if args[0] == "extract-classical" {
			scan = scanClassicalProvider
		}
		if len(args) == 3 {
			return verifyProviderStream(os.Stdin, args[1], args[2], func(input io.Reader) error {
				return extractProvider(input, os.Stdout, scan)
			})
		}
		return extractProvider(os.Stdin, os.Stdout, scan)
	}
	if len(args) == 1 && (args[0] == "filter-cidr" || args[0] == "filter-cidr-unique") {
		return filterProvider(os.Stdin, os.Stdout, args[0] == "filter-cidr-unique")
	}
	if len(args) == 4 && args[0] == "render-grouped" {
		return renderGrouped(args[1], args[2], args[3], os.Stdout)
	}
	if len(args) == 3 && args[0] == "intersect-cidr" {
		return intersectCIDRs(args[1], args[2], os.Stdout)
	}
	if len(args) == 3 && args[0] == "normalize-grouped-sets" {
		return normalizeGroupedSets(args[1], args[2])
	}
	if (len(args) == 3 || len(args) == 4) && args[0] == "finalize-grouped" {
		var excluded []string
		if len(args) == 4 {
			auto, err := os.ReadFile(args[3])
			if err != nil {
				return err
			}
			excluded = sortedUnique(strings.Split(string(auto), "\n"))
		}
		if err := normalizeGroupedSetsExcluding(args[1], args[2], excluded); err != nil {
			return err
		}
		return summarizeGroupedProviders(args[1], args[2])
	}
	if (len(args) == 4 || len(args) == 5) && args[0] == "grouped-refresh-batch" {
		previous, err := os.Open(args[1])
		if err != nil {
			return err
		}
		defer previous.Close()
		next, err := os.Open(args[2])
		if err != nil {
			return err
		}
		defer next.Close()
		snapshot, err := os.Open(args[3])
		if err != nil {
			return err
		}
		defer snapshot.Close()
		if len(args) == 5 {
			whitelist, err := os.Open(args[4])
			if err != nil {
				return err
			}
			defer whitelist.Close()
			return groupedRefreshBatch(previous, next, snapshot, whitelist, os.Stdout)
		}
		return groupedRefreshBatch(previous, next, snapshot, nil, os.Stdout)
	}
	if len(args) == 2 && args[0] == "validate-direct-source-ports" {
		_, err := directSourcePortRows(args[1])
		return err
	}
	if len(args) == 2 && args[0] == "direct-source-port-policy" {
		config, err := readFirewallConfig(os.Stdin)
		if err != nil {
			return err
		}
		rows, err := directSourcePortPolicy(config, args[1])
		if err != nil {
			return err
		}
		for _, row := range rows {
			if _, err := fmt.Fprintln(os.Stdout, row); err != nil {
				return err
			}
		}
		return nil
	}
	if len(args) == 1 && args[0] == "fake-ip-policy" {
		config, err := readFirewallConfig(os.Stdin)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(os.Stdout, config.fakeIPPolicy())
		return err
	}
	if len(args) >= 1 && len(args) <= 5 && args[0] == "read-firewall-config" {
		config, err := readFirewallConfig(os.Stdin)
		if err != nil {
			if _, ok := err.(firewallAliasError); ok {
				return err
			}
			if config.flowConfig {
				return firewallFlowError{"firewall configuration: " + err.Error()}
			}
			return err
		}
		config.deriveRules()
		if len(args) == 5 {
			output := filepath.Join(args[1], "direct-subnets")
			if err := writePreparedDirectSubnetSnapshot(output, args[2], config.FakeIPRange, args[3], args[4]); err != nil {
				return err
			}
		} else if len(args) >= 3 {
			rows, err := directSubnetRows(args[2], config.FakeIPRange, args[3:]...)
			if err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(args[1], "direct-subnets"), []byte(strings.Join(rows, "\n")), 0600); err != nil {
				return err
			}
		}
		if len(args) >= 3 {
			if err := writeDirectSourcePorts(config, args[1], args[2]); err != nil {
				return err
			}
		}
		if len(args) >= 2 {
			return writeFirewallConfigSnapshot(config, args[1])
		}
		return json.NewEncoder(os.Stdout).Encode(config)
	}
	return fmt.Errorf("usage: cidr-prepare [extract-ipcidr | extract-classical | prepare-classical | prepare-classical-and | filter-cidr | filter-cidr-unique | intersect-cidr LEFT RIGHT | render-grouped DIRECTORY TCP_MARK UDP_MARK | normalize-grouped-sets INPUT_DIR OUTPUT_DIR | finalize-grouped INPUT_DIR OUTPUT_DIR | grouped-refresh-batch PREVIOUS NEXT LIVE [WHITELIST] | read-proxy-providers | read-proxy-servers | select-provider-rows MANIFEST ORDER | subtract-sorted-rows EXCLUDED | read-firewall-config [OUTPUT_DIR]]")
}

func sortedUnique(rows []string) []string {
	sort.Strings(rows)
	return slices.Compact(rows)
}

var runCommand = run

func main() {
	if err := runCommand(os.Args[1:]); err != nil {
		if errors.Is(err, errNftSetUpdateUnconfirmed) {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(129)
		}
		if errors.Is(err, errNftRebuildMemory) {
			os.Exit(75)
		}
		if _, unsupported := err.(nftSetUpdateUnsupported); unsupported {
			os.Exit(6)
		}
		if _, ok := err.(directSubnetCacheMiss); ok {
			os.Exit(4)
		}
		fmt.Fprintln(os.Stderr, err)
		if _, ok := err.(firewallFlowError); ok {
			os.Exit(2)
		}
		if _, ok := err.(firewallAliasError); ok {
			os.Exit(3)
		}
		if _, mismatch := err.(groupedPolicyMismatchError); mismatch &&
			(os.Args[1] == "verify-grouped-policy" || os.Args[1] == "verify-live-grouped-policy" || os.Args[1] == "verify-empty-grouped-policy") {
			os.Exit(5)
		}
		os.Exit(1)
	}
}
