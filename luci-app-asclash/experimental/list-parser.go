//go:build listparser

package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
	"gopkg.in/yaml.v3"
)

const (
	maxListBytes           = 16 << 20
	maxStructuredYAMLBytes = 2 << 20
	maxMRSRanges           = 1 << 20
	maxMRSPrefixes         = 1 << 20
)

func init() {
	runCommand = runListParser
}

func runListParser(args []string) error {
	if len(args) > 0 && args[0] == "preview-fakeip-filter" {
		captureRest := len(args) == 3 && args[2] == "capture-rest"
		if len(args) != 2 && !captureRest {
			return errors.New("usage: preview-fakeip-filter rule|whitelist [capture-rest]")
		}
		return previewFakeIPFilter(args[1], captureRest, os.Stdin, os.Stdout)
	}
	if len(args) > 0 && args[0] == "core-config-prepare" {
		return runCoreConfigPrepare(args[1:], os.Stdout)
	}
	if len(args) > 0 && args[0] == "prepare-native-config" {
		return runPrepareNativeConfig(args[1:])
	}
	if len(args) == 2 && args[0] == "config-memory-check" {
		return checkConfigFileMemory(args[1])
	}
	if len(args) > 0 && args[0] == "dns-listener" {
		return runDNSListener(args[1:], os.Stdout)
	}
	if len(args) > 0 && args[0] == "core-ipv4-listeners" {
		return runCoreIPv4Listeners(args[1:])
	}
	if len(args) > 0 && args[0] == "core-assets" {
		return runCoreAssets(args[1:])
	}
	if len(args) > 0 && args[0] == "preview-meow-config" {
		return runMeowPreview(args[1:])
	}
	if len(args) > 0 && args[0] == "dashboard" {
		return runDashboard(configSourceDir, args[1:])
	}
	if len(args) > 0 && args[0] == "config-source" {
		return runConfigSource(args[1:])
	}
	if len(args) == 7 && args[0] == "prepare-direct-cache-hit" {
		return prepareDirectCacheHit(args[1], args[2], args[3], args[4], args[5], args[6], os.Stdin, os.Stdout)
	}
	if len(args) == 3 && args[0] == "prepare-direct-mrs-cache" {
		return writeDirectMRSCache(args[1], args[2], os.Stdin, os.Stdout)
	}
	if (len(args) == 3 || len(args) == 5) && args[0] == "prepare-grouped-mrs" {
		input, err := os.Open(args[1])
		if err != nil {
			return err
		}
		defer input.Close()
		return writeListFile(args[2], func(cache *os.File) error {
			if len(args) == 5 {
				return verifyProviderStream(input, args[3], args[4], func(verified io.Reader) error {
					return prepareGroupedMRS(verified, cache, os.Stdout)
				})
			}
			return prepareGroupedMRS(input, cache, os.Stdout)
		})
	}
	if len(args) == 0 {
		return runProviderAuto(os.Stdin, os.Stdout, "prepare-ipcidr")
	}
	if len(args) == 1 {
		switch args[0] {
		case "prepare-classical", "prepare-classical-and", "extract-ipcidr", "extract-classical":
			return runProviderAuto(os.Stdin, os.Stdout, args[0])
		}
	}
	if len(args) == 3 {
		command := args[0]
		switch command {
		case "prepare-verified-classical-and":
			command = "prepare-classical-and"
		case "extract-ipcidr", "extract-classical":
		default:
			command = ""
		}
		if command != "" {
			return verifyProviderStream(os.Stdin, args[1], args[2], func(input io.Reader) error {
				return runProviderAuto(input, os.Stdout, command)
			})
		}
	}
	if len(args) == 4 && args[0] == "prepare-verified-provider" {
		return prepareVerifiedProvider(os.Stdin, os.Stdout, args[1], args[2], args[3], providerInput)
	}
	if args[0] != "parse-list" {
		return run(args)
	}
	if len(args) != 5 && !(len(args) == 7 && args[1] == "mrs") {
		return errors.New("usage: parse-list text|yaml|mrs ipcidr|classical|grouped|direct INPUT OUTPUT [HASH DIGEST]")
	}
	input, err := os.Open(args[3])
	if err != nil {
		return err
	}
	defer input.Close()

	return writeListFile(args[4], func(output *os.File) error {
		if len(args) == 7 {
			return verifyProviderStream(input, args[5], args[6], func(verified io.Reader) error {
				return parseList(verified, output, args[1], args[2])
			})
		}
		return parseList(input, output, args[1], args[2])
	})
}

// The caller supplies private settings/config snapshots and publishes only
// after checking that the snapshots still match and nft accepts the batch.
func prepareDirectCacheHit(cachePath, source, digest, settingsPath, batchPath, expectedPath string, configInput io.Reader, candidate io.Writer) error {
	cache := loadDirectSubnetCache(cachePath, source)
	if len(cache.Rows) == 0 || digest == "" || cache.Digest != digest {
		return directSubnetCacheMiss{}
	}
	manual, selected, err := readDirectSubnetSettings(settingsPath)
	if err != nil {
		return err
	}
	if selected != source {
		return errors.New("GitHub subnet source changed")
	}
	config, err := readFirewallConfig(configInput)
	if err != nil {
		return err
	}
	rows, err := mergeDirectSubnetRows(manual, config.FakeIPRange, cache.Rows)
	if err != nil {
		return err
	}
	if batchPath != "" {
		if err := writeListFile(batchPath, func(output *os.File) error {
			return writeDirectSubnetBatch(output, rows)
		}); err != nil {
			return err
		}
	}
	if err := writeListFile(expectedPath, func(output *os.File) error {
		writer := bufio.NewWriter(output)
		for _, row := range rows {
			if _, err := fmt.Fprintln(writer, row); err != nil {
				return err
			}
		}
		return writer.Flush()
	}); err != nil {
		return err
	}
	return encodeDirectSubnetCache(cache.Source, digest, cache.Rows, candidate)
}

func writeDirectSubnetBatch(output io.Writer, rows []string) error {
	writer := bufio.NewWriter(output)
	if _, err := writer.WriteString("flush set inet clash direct_subnets\n"); err != nil {
		return err
	}
	for chunk := range slices.Chunk(rows, 256) {
		if _, err := fmt.Fprintf(writer, "add element inet clash direct_subnets { %s }\n", strings.Join(chunk, ", ")); err != nil {
			return err
		}
	}
	return writer.Flush()
}

func writeDirectMRSCache(source, digest string, input io.Reader, output io.Writer) error {
	raw, err := directSubnetURL(source)
	if err != nil {
		return err
	}
	if !strings.HasSuffix(strings.ToLower(raw), ".mrs") {
		return errors.New("DIRECT MRS cache requires a GitHub MRS source")
	}
	var rows []string
	if err := walkCIDRMRS(input, directSubnetMaxMRSRows, func(prefix netip.Prefix) error {
		if prefix.Bits() == 0 {
			return fmt.Errorf("invalid DIRECT subnet: %q", prefix.String())
		}
		rows = append(rows, prefix.String())
		return nil
	}); err != nil {
		return err
	}
	if len(rows) == 0 {
		return errors.New("GitHub subnet list is empty")
	}
	sourceJSON, err := json.Marshal(raw)
	if err != nil {
		return err
	}
	digestJSON, err := json.Marshal(digest)
	if err != nil {
		return err
	}
	writer := bufio.NewWriter(output)
	fmt.Fprintf(writer, `{"source":%s,"updated":%d,"rows":[`, sourceJSON, time.Now().Unix())
	for i, row := range sortedUnique(rows) {
		if i != 0 {
			writer.WriteByte(',')
		}
		// Rows are serialized IPv4 prefixes produced by walkCIDRMRS.
		writer.WriteByte('"')
		writer.WriteString(row)
		writer.WriteByte('"')
	}
	writer.WriteByte(']')
	if digest != "" {
		fmt.Fprintf(writer, `,"digest":%s`, digestJSON)
	}
	writer.WriteString("}\n")
	return writer.Flush()
}

func writeListFile(path string, write func(*os.File) error) error {
	output, err := os.CreateTemp(filepath.Dir(path), ".parse-list-*")
	if err != nil {
		return err
	}
	defer os.Remove(output.Name())
	parseErr := write(output)
	closeErr := output.Close()
	if err := errors.Join(parseErr, closeErr); err != nil {
		return err
	}
	return os.Rename(output.Name(), path)
}

func prepareGroupedMRS(input io.Reader, cache io.ReadWriteSeeker, output io.Writer) error {
	cacheWriter := bufio.NewWriter(cache)
	var scratch [19]byte
	count := 0
	if err := walkCIDRMRS(input, maxMRSPrefixes, func(prefix netip.Prefix) error {
		text := append(prefix.AppendTo(scratch[:0]), '\n')
		_, err := cacheWriter.Write(text)
		count++
		return err
	}); err != nil {
		return err
	}
	if err := cacheWriter.Flush(); err != nil {
		return err
	}
	if _, err := cache.Seek(0, io.SeekStart); err != nil {
		return err
	}

	// The stream is closed. Reclaim its buffers before allocating the
	// sort array, whose exact size is now known from validated output.
	debug.FreeOSMemory()
	type cidrRow [19]byte
	rows := make([]cidrRow, 0, count)
	scanner := bufio.NewScanner(cache)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) >= len(cidrRow{}) || len(rows) >= count {
			return errors.New("unexpected grouped MRS cache row")
		}
		var row cidrRow
		copy(row[:], line)
		row[len(line)] = '\n'
		rows = append(rows, row)
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	if len(rows) != count {
		return errors.New("incomplete grouped MRS cache")
	}

	writer := bufio.NewWriter(output)
	slices.SortFunc(rows, func(a, b cidrRow) int {
		return bytes.Compare(a[:], b[:])
	})
	for i := range rows {
		row := rows[i][:]
		if i > 0 && rows[i] == rows[i-1] {
			continue
		}
		end := bytes.IndexByte(row, '\n') + 1
		if _, err := writer.Write(row[:end]); err != nil {
			return err
		}
	}
	return writer.Flush()
}

var yamlProviderHeader = regexp.MustCompile(`^(?:payload[ \t]*:|[A-Za-z_][A-Za-z0-9_.-]*[ \t]*:(?:[ \t]|$)|["'{%]|---(?:[ \t]|$))`)

func providerInput(input io.Reader) (io.Reader, error) {
	reader := bufio.NewReaderSize(input, 64<<10)
	var prefix bytes.Buffer
	yaml := false
	for {
		line, err := reader.ReadSlice('\n')
		prefix.Write(line)
		trimmed := bytes.TrimSpace(bytes.TrimPrefix(line, []byte("\xef\xbb\xbf")))
		if len(trimmed) > 0 && trimmed[0] != '#' {
			yaml = yamlProviderHeader.Match(trimmed)
			break
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read provider header: %w", err)
		}
		if prefix.Len() >= 64<<10 {
			return nil, errors.New("provider header exceeds 64 KiB")
		}
	}
	if !yaml {
		return io.MultiReader(bytes.NewReader(bytes.TrimPrefix(prefix.Bytes(), []byte("\xef\xbb\xbf"))), reader), nil
	}
	if seeker, ok := input.(io.ReadSeeker); ok {
		if _, err := seeker.Seek(-int64(prefix.Len()+reader.Buffered()), io.SeekCurrent); err == nil {
			return readYAMLListText(seeker)
		}
	}
	return yamlListText(io.MultiReader(&prefix, reader))
}

func runProviderAuto(input io.Reader, output io.Writer, command string) error {
	rows, err := providerInput(input)
	if err != nil {
		return err
	}
	switch command {
	case "prepare-ipcidr":
		return prepare(rows, output)
	case "prepare-classical":
		return prepareProvider(rows, output, scanClassicalProvider)
	case "prepare-classical-and":
		return prepareClassicalAND(rows, output)
	case "extract-ipcidr":
		return extractProvider(rows, output, scanProvider)
	case "extract-classical":
		return extractProvider(rows, output, scanClassicalProvider)
	default:
		return fmt.Errorf("unsupported provider command %q", command)
	}
}

func parseList(input io.Reader, output io.Writer, format, behavior string) error {
	if format == "mrs" {
		switch behavior {
		case "ipcidr":
			return decodeCIDRMRS(input, output, maxMRSPrefixes)
		case "direct":
			var rows bytes.Buffer
			if err := decodeCIDRMRS(input, &rows, directSubnetMaxRows); err != nil {
				return err
			}
			return writeDirectList(&rows, output)
		default:
			return fmt.Errorf("unsupported MRS behavior %q", behavior)
		}
	}

	switch format {
	case "text":
		reader := bufio.NewReader(input)
		if header, _ := reader.Peek(3); bytes.Equal(header, []byte("\xef\xbb\xbf")) {
			reader.Discard(3)
		}
		input = reader
	case "yaml":
		payload, err := readYAMLListText(input)
		if err != nil {
			return err
		}
		input = payload
	default:
		return fmt.Errorf("unsupported list format %q", format)
	}

	switch behavior {
	case "ipcidr":
		return prepare(input, output)
	case "classical":
		return prepareProvider(input, output, scanClassicalProvider)
	case "grouped":
		return prepareClassicalAND(input, output)
	case "direct":
		return writeDirectList(input, output)
	default:
		return fmt.Errorf("unsupported list behavior %q", behavior)
	}
}

func writeDirectList(input io.Reader, output io.Writer) error {
	rows, err := readRemoteDirectSubnets(input)
	if err != nil {
		return err
	}
	_, err = io.WriteString(output, strings.Join(rows, "\n")+"\n")
	return err
}

func readYAMLListText(input io.Reader) (*bytes.Buffer, error) {
	if seeker, ok := input.(io.ReadSeeker); ok {
		start, err := seeker.Seek(0, io.SeekCurrent)
		if err == nil {
			if text, ok := simpleYAMLListText(seeker); ok {
				return text, nil
			}
			if _, err := seeker.Seek(start, io.SeekStart); err != nil {
				return nil, err
			}
		}
	}
	return yamlListText(input)
}

// Recognize only a single block payload of plain, single-line scalars.
// Anything outside that subset is interpreted by the full YAML decoder.
func simpleYAMLListText(input io.Reader) (*bytes.Buffer, bool) {
	limited := &io.LimitedReader{R: input, N: maxListBytes + 1}
	scanner := bufio.NewScanner(limited)
	var text bytes.Buffer
	header := false
	indent := -1
	for scanner.Scan() {
		line := scanner.Text()
		if index := strings.IndexByte(line, '#'); index >= 0 {
			if index > 0 && line[index-1] != ' ' {
				return nil, false
			}
			line = line[:index]
		}
		line = strings.TrimRight(line, " ")
		if line == "" {
			continue
		}
		if !header {
			if line != "payload:" {
				return nil, false
			}
			header = true
			continue
		}
		item := strings.TrimLeft(line, " ")
		level := len(line) - len(item)
		if indent == -1 {
			indent = level
		}
		value, ok := strings.CutPrefix(item, "- ")
		value = strings.TrimLeft(value, " ")
		if !ok || level != indent || !simpleYAMLRule(value) {
			return nil, false
		}
		text.WriteString(value)
		text.WriteByte('\n')
	}
	return &text, header && indent >= 0 && scanner.Err() == nil && limited.N != 0
}

func simpleYAMLRule(value string) bool {
	if value == "" || strings.Contains(value, ": ") || strings.HasSuffix(value, ":") {
		return false
	}
	for i := range len(value) {
		c := value[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case i > 0 && strings.IndexByte(" ._:/,()-", c) >= 0:
		default:
			return false
		}
	}
	// YAML null entries decode differently from literal text.
	return !strings.EqualFold(value, "null")
}

func yamlListText(input io.Reader) (*bytes.Buffer, error) {
	limited := &io.LimitedReader{R: input, N: maxStructuredYAMLBytes + 1}
	decoder := yaml.NewDecoder(limited)
	var document yaml.Node
	if err := decoder.Decode(&document); err != nil {
		return nil, err
	}
	if err := decoder.Decode(new(yaml.Node)); err != io.EOF {
		return nil, errors.New("expected a single YAML provider document")
	}
	if limited.N == 0 {
		return nil, errors.New("structured YAML provider exceeds 2 MiB")
	}
	// A direct payload alias can reference one large sequence without
	// expanding it repeatedly. Nested aliases retain yaml.v3's normal checks.
	root := document.Content[0]
	if root.Kind == yaml.MappingNode {
		for i := 0; i < len(root.Content); i += 2 {
			key, value := root.Content[i], root.Content[i+1]
			if key.Value == "payload" && value.Kind == yaml.AliasNode && value.Alias.Kind == yaml.SequenceNode {
				root.Content[i+1] = value.Alias
			}
		}
	}
	var doc struct {
		Payload *[]string `yaml:"payload"`
	}
	if err := document.Decode(&doc); err != nil {
		return nil, err
	}
	if doc.Payload == nil {
		return nil, errors.New("YAML provider lacks a payload sequence")
	}
	var text bytes.Buffer
	for _, row := range *doc.Payload {
		if strings.ContainsAny(row, "\r\n") || len(row)+1 > maxStructuredYAMLBytes-text.Len() {
			return nil, errors.New("invalid or oversized YAML provider payload")
		}
		text.WriteString(row)
		text.WriteByte('\n')
	}
	return &text, nil
}

func decodeCIDRMRS(input io.Reader, output io.Writer, prefixLimit int) error {
	writer := bufio.NewWriter(output)
	if err := walkCIDRMRS(input, prefixLimit, func(prefix netip.Prefix) error {
		_, err := fmt.Fprintln(writer, prefix)
		return err
	}); err != nil {
		return err
	}
	return writer.Flush()
}

// MRS v1 stores its header and versioned IP ranges inside a zstd stream.
func walkCIDRMRS(input io.Reader, prefixLimit int, emit func(netip.Prefix) error) error {
	decoder, err := zstd.NewReader(input,
		zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderMaxWindow(8<<20),
		zstd.WithDecoderMaxMemory(16<<20))
	if err != nil {
		return err
	}
	defer decoder.Close()

	var header [21]byte
	if _, err := io.ReadFull(decoder, header[:]); err != nil {
		return fmt.Errorf("MRS header: %w", err)
	}
	if string(header[:4]) != "MRS\x01" {
		return errors.New("expected MRS v1")
	}
	if header[4] == 0 {
		return errors.New("domain/geosite MRS cannot be used as an IP-CIDR list")
	}
	if header[4] != 1 {
		return errors.New("expected IP-CIDR MRS v1")
	}
	if binary.BigEndian.Uint64(header[5:13]) == 0 || binary.BigEndian.Uint64(header[5:13]) > maxMRSRanges {
		return errors.New("invalid MRS rule count")
	}
	if binary.BigEndian.Uint64(header[13:]) != 0 {
		return errors.New("unsupported MRS header extension")
	}

	var payload [9]byte
	if _, err := io.ReadFull(decoder, payload[:]); err != nil {
		return fmt.Errorf("MRS payload header: %w", err)
	}
	count := binary.BigEndian.Uint64(payload[1:])
	if payload[0] != 1 || count == 0 || count > maxMRSRanges {
		return errors.New("invalid MRS range version or count")
	}

	var endpoints [32]byte
	emitted := 0
	for i := uint64(0); i < count; i++ {
		if _, err := io.ReadFull(decoder, endpoints[:]); err != nil {
			return fmt.Errorf("MRS range %d: %w", i, err)
		}
		first := netip.AddrFrom16([16]byte(endpoints[:16])).Unmap()
		last := netip.AddrFrom16([16]byte(endpoints[16:])).Unmap()
		if first.BitLen() != last.BitLen() || first.Compare(last) > 0 {
			return fmt.Errorf("invalid MRS range %d", i)
		}
		if !first.Is4() {
			continue
		}
		low := uint64(binary.BigEndian.Uint32(endpoints[12:16]))
		high := uint64(binary.BigEndian.Uint32(endpoints[28:32]))
		for low <= high {
			width := min(bits.TrailingZeros32(uint32(low)), bits.Len64(high-low+1)-1)
			prefix := netip.PrefixFrom(netip.AddrFrom4([4]byte{
				byte(low >> 24), byte(low >> 16), byte(low >> 8), byte(low),
			}), 32-width)
			emitted++
			if emitted > prefixLimit {
				return errors.New("MRS exceeds IPv4 prefix limit")
			}
			if err := emit(prefix); err != nil {
				return err
			}
			low += uint64(1) << width
		}
	}
	var trailing [1]byte
	if _, err := io.ReadFull(decoder, trailing[:]); err != io.EOF {
		if err != nil {
			return fmt.Errorf("MRS stream: %w", err)
		}
		return errors.New("unexpected data after MRS ranges")
	}
	return nil
}
