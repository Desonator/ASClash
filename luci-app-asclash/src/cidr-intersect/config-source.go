//go:build listparser

package main

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const configSourceDir = "/opt/clash"
const configSourceLimit = 2 << 20

var errSourceRevisionChanged = errors.New("configuration changed during source update")

type configSourceProfile struct {
	URL          string `json:"url"`
	Hours        int    `json:"hours"`
	DailyAt      string `json:"dailyAt,omitempty"`
	HWID         string `json:"hwid"`
	UserAgent    string `json:"userAgent"`
	DeviceOS     string `json:"deviceOS"`
	OSVersion    string `json:"osVersion"`
	Model        string `json:"model"`
	Core         string `json:"core"`
	Version      string `json:"version"`
	SendHWID     bool   `json:"sendHWID"`
	ProviderHWID bool   `json:"providerHWID"`
}

type configSourceState struct {
	Draft   *configSourceProfile `json:"draft,omitempty"`
	Mode    string               `json:"mode"`
	Profile configSourceProfile  `json:"profile"`
	Updated int64                `json:"updated"`
}

type sourceDraft struct {
	URL        string `json:"url"`
	Hours      int    `json:"hours"`
	DailyAt    string `json:"dailyAt,omitempty"`
	YAML       string `json:"yaml"`
	Downloaded int64  `json:"downloaded,omitempty"`
}

const sourceDraftFile = ".config-source-url-draft.json"
const sourceAttemptFile = "/tmp/asclash-config-source-attempt.json"

type sourceAttempt struct {
	Started int64  `json:"started"`
	Result  string `json:"result"`
}

func saveSourceAttempt(attempt sourceAttempt) {
	_ = writeListFile(sourceAttemptFile, func(file *os.File) error {
		return json.NewEncoder(file).Encode(attempt)
	})
}

func decodeSourceDraft(reader io.Reader) (sourceDraft, error) {
	var draft sourceDraft
	decoder := json.NewDecoder(io.LimitReader(reader, 6*configSourceLimit+8192))
	if decoder.Decode(&draft) != nil || decoder.Decode(new(any)) != io.EOF || len(draft.YAML) > configSourceLimit {
		return sourceDraft{}, errors.New("invalid or oversized URL configuration draft")
	}
	return draft, nil
}

var sourceHWID = regexp.MustCompile(`^[a-zA-Z0-9=-]{10,64}$`)
var prizrakReleaseVersion = regexp.MustCompile(`^(v?[0-9]+\.[0-9]+\.[0-9]+)-r[0-9]+$`)

func (p configSourceProfile) validate() error {
	u, err := url.Parse(strings.NewReplacer("{core}", "core", "{version}", "version").Replace(p.URL))
	if err != nil || !strings.HasPrefix(p.URL, "https://") || u.Hostname() == "" || u.User != nil || u.Fragment != "" ||
		strings.Contains(u.Host, "{") || len(p.URL) > 4096 {
		return errors.New("invalid HTTPS source")
	}
	if p.Hours < 0 || p.Hours > 168 {
		return errors.New("invalid update interval")
	}
	if p.DailyAt != "" {
		if _, err := time.Parse("15:04", p.DailyAt); err != nil || len(p.DailyAt) != 5 || p.Hours != 0 {
			return errors.New("invalid daily update time")
		}
	}
	if p.HWID != "" && !sourceHWID.MatchString(p.HWID) {
		return errors.New("invalid HWID format")
	}
	for _, value := range []string{p.UserAgent, p.DeviceOS, p.OSVersion, p.Model, p.Core, p.Version} {
		if len(value) > 256 || strings.ContainsAny(value, "\r\n\x00") {
			return errors.New("invalid device profile value")
		}
	}
	return nil
}

func (p configSourceProfile) withCore(core installedCoreStatus) configSourceProfile {
	if p.Core == "" {
		p.Core = core.Kind
		if p.Core == "prizrak" {
			p.Core = "prizrak-core"
		}
	}
	detectedVersion := p.Version == ""
	if detectedVersion {
		p.Version = core.Version
	}
	if p.Core == "" {
		p.Core = "unknown"
	}
	if p.Version == "" {
		p.Version = "unknown"
	}
	if p.UserAgent == "" {
		switch kind := strings.ToLower(p.Core); kind {
		case "mihomo", "prizrak", "prizrak-core", "mihomo-compatible":
			// Match upstream Mihomo's default for external downloads.
			// Keep the full version for explicit templates and URL substitutions.
			version := p.Version
			if detectedVersion && kind != "mihomo" {
				version = prizrakReleaseVersion.ReplaceAllString(version, "$1")
			}
			p.UserAgent = "clash.meta"
			if version != "unknown" {
				p.UserAgent += "/" + version
			}
		case "unknown":
			p.UserAgent = "clash.meta"
		default:
			p.UserAgent = "ASClash/{version} ({core})"
		}
	}
	p.UserAgent = strings.NewReplacer("{core}", p.Core, "{version}", p.Version).Replace(p.UserAgent)
	return p
}

var (
	errSourceTransport = errors.New("source request failed")
	errSourceTimeout   = errors.New("source request timed out")
)

func fetchSourceYAML(p configSourceProfile, core installedCoreStatus, client *http.Client) ([]byte, error) {
	if err := p.validate(); err != nil {
		return nil, err
	}
	p = p.withCore(core)
	address := strings.NewReplacer("{core}", url.QueryEscape(p.Core), "{version}", url.QueryEscape(p.Version)).Replace(p.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, errors.New("invalid source request")
	}
	req.Header.Set("User-Agent", p.UserAgent)
	req.Header.Set("Accept", "application/x-yaml, application/yaml, text/plain")
	if p.SendHWID {
		if !sourceHWID.MatchString(p.HWID) {
			return nil, errors.New("HWID is unavailable or invalid")
		}
		for key, value := range map[string]string{"x-hwid": p.HWID, "x-device-os": p.DeviceOS, "x-ver-os": p.OSVersion, "x-device-model": p.Model} {
			if value != "" {
				req.Header.Set(key, value)
			}
		}
	}
	response, err := client.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, errSourceTimeout
		}
		return nil, errSourceTransport
	}
	defer response.Body.Close()
	for _, key := range []string{"x-hwid-max-devices-reached", "x-hwid-limit", "x-hwid-not-supported"} {
		if strings.EqualFold(response.Header.Get(key), "true") {
			return nil, fmt.Errorf("Remnawave refused the request (%s)", key)
		}
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("source HTTP %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, configSourceLimit+1))
	if err != nil || len(body) == 0 || len(body) > configSourceLimit {
		return nil, errors.New("invalid source response size")
	}
	return body, nil
}

// An HTTPS source may be retried through an explicitly opted-in loopback
// proxy on the current core. Never launch a temporary core before there is a
// candidate, and do not retry HTTP refusals or follow redirects.
func fetchSourceCandidate(p configSourceProfile, core installedCoreStatus, current []byte) ([]byte, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	body, err := fetchSourceYAML(p, core, client)
	if len(current) == 0 || (!errors.Is(err, errSourceTransport) && !errors.Is(err, errSourceTimeout)) {
		return body, err
	}
	pid, stateErr := geoRunningCore(context.Background())
	if stateErr != nil || pid == 0 {
		return nil, err
	}
	endpoint, proxyErr := geoSelectExistingProxyMode(current, func(port int, strict bool) bool {
		return geoOwnsTCPListenerOn(pid, port, strict)
	}, false)
	if proxyErr != nil {
		return nil, err
	}
	proxied := http.DefaultTransport.(*http.Transport).Clone()
	proxied.Proxy = http.ProxyURL(endpoint)
	defer proxied.CloseIdleConnections()
	return fetchSourceYAML(p, core, &http.Client{Transport: proxied, CheckRedirect: client.CheckRedirect})
}

func sourceYAMLMapping(data []byte) (*yaml.Node, error) {
	var document yaml.Node
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	if decoder.Decode(&document) != nil || len(document.Content) != 1 ||
		document.Content[0].Kind != yaml.MappingNode || decoder.Decode(new(yaml.Node)) != io.EOF {
		return nil, errors.New("source must return one YAML mapping")
	}
	root := document.Content[0]
	for _, mapping := range []*yaml.Node{root, sourceYAMLField(root, "dns")} {
		if mapping == nil || mapping.Kind != yaml.MappingNode {
			continue
		}
		keys := make(map[string]bool)
		for i := 0; i < len(mapping.Content); i += 2 {
			key := mapping.Content[i]
			if key.Kind != yaml.ScalarNode {
				continue
			}
			if keys[key.Value] {
				return nil, fmt.Errorf("duplicate YAML key %q", key.Value)
			}
			keys[key.Value] = true
		}
	}
	return root, nil
}

func sourceYAMLField(node *yaml.Node, key string) *yaml.Node {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			return node.Content[i+1]
		}
	}
	return nil
}

// A local override must not change any other uses of the anchored mapping.
func sourceMappingOverride(node *yaml.Node) *yaml.Node {
	if node.Kind != yaml.AliasNode && node.Anchor == "" {
		return node
	}
	return &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{
		{Kind: yaml.ScalarNode, Tag: "!!merge", Value: "<<"}, node,
	}}
}

func sourceReplaceField(node *yaml.Node, key string, value *yaml.Node) {
	for i := 0; i < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			if value == nil {
				node.Content = append(node.Content[:i], node.Content[i+2:]...)
			} else {
				node.Content[i+1] = value
			}
			return
		}
	}
	if value != nil {
		node.Content = append(node.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: key}, value)
	}
}

// Preserve an existing top-level key's position. Place new transport keys
// beside listeners, or before DNS (before rules when there is no DNS).
func replaceSourceNetworkField(node *yaml.Node, key string, value *yaml.Node) *yaml.Node {
	for i := 0; i < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			field := node.Content[i]
			sourceReplaceField(node, key, value)
			return field
		}
	}
	if value == nil {
		return nil
	}
	field := &yaml.Node{Kind: yaml.ScalarNode, Value: key}
	for _, anchor := range []string{"listeners", "dns", "rules"} {
		for i := 0; i < len(node.Content); i += 2 {
			if node.Content[i].Value == anchor {
				node.Content = append(node.Content, nil, nil)
				copy(node.Content[i+2:], node.Content[i:len(node.Content)-2])
				node.Content[i], node.Content[i+1] = field, value
				return field
			}
		}
	}
	node.Content = append(node.Content, field, value)
	return field
}

// Descriptive comments use fixed field names only; never copy an old value,
// URL, or credential into a note.
func noteASClashYAMLField(field *yaml.Node, key, action string) bool {
	if field == nil {
		return false
	}
	for _, line := range strings.Split(field.HeadComment, "\n") {
		if strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "#")) == "ASClash: "+action+" "+key {
			return false
		}
	}
	for _, previous := range []string{"added", "changed", "removed"} {
		clearASClashYAMLNote(field, key, previous)
	}
	appendSourceComment(&field.HeadComment, "ASClash: "+action+" "+key)
	return true
}

func clearASClashYAMLNote(field *yaml.Node, key, action string) bool {
	if field == nil || field.HeadComment == "" {
		return false
	}
	lines := strings.Split(field.HeadComment, "\n")
	kept := lines[:0]
	for _, line := range lines {
		if strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "#")) != "ASClash: "+action+" "+key {
			kept = append(kept, line)
		}
	}
	if len(kept) == len(lines) {
		return false
	}
	field.HeadComment = strings.Join(kept, "\n")
	return true
}

func sourceYAMLKey(node *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			return node.Content[i]
		}
	}
	return nil
}

func sameSourceYAMLValue(a, b *yaml.Node) bool {
	if a == nil || b == nil {
		return a == b
	}
	if a.Kind != b.Kind || a.Tag != b.Tag || a.Value != b.Value || len(a.Content) != len(b.Content) {
		return false
	}
	for i := range a.Content {
		if !sameSourceYAMLValue(a.Content[i], b.Content[i]) {
			return false
		}
	}
	return true
}

func noteReplacedSourceField(field *yaml.Node, key string, old, current *yaml.Node) {
	if sameSourceYAMLValue(old, current) {
		return
	}
	action := "changed"
	if old == nil {
		action = "added"
	}
	noteASClashYAMLField(field, key, action)
}

var sourceUnicodeEscape = regexp.MustCompile(`\\+U[0-9A-Fa-f]{8}`)

// yaml.v3 escapes supplementary Unicode characters, including emoji and flags.
// Keep their literal UTF-8 form only when re-encoding gives exactly the same YAML.
func marshalSourceYAML(node *yaml.Node) (result []byte, resultErr error) {
	clearSourceModeComments(node, "", true)
	defer func() {
		if resultErr == nil {
			result = finishSourceModeBlocks(result)
		}
	}()
	encoded, err := yaml.Marshal(node)
	if err != nil || !bytes.Contains(encoded, []byte(`\U`)) {
		return encoded, err
	}
	literal := sourceUnicodeEscape.ReplaceAllFunc(encoded, func(value []byte) []byte {
		slashes := len(value) - 9
		if slashes%2 == 0 {
			return value
		}
		code, err := strconv.ParseUint(string(value[slashes+1:]), 16, 32)
		if err != nil || code < 0x10000 || code > 0x10ffff {
			return value
		}
		return append(append([]byte(nil), value[:slashes-1]...), string(rune(code))...)
	})
	if !bytes.Equal(literal, encoded) {
		var document yaml.Node
		if yaml.Unmarshal(literal, &document) == nil {
			if canonical, err := yaml.Marshal(&document); err == nil && bytes.Equal(canonical, encoded) {
				return literal, nil
			}
		}
	}
	return encoded, nil
}

const (
	sourceModeBegin  = "ASCLASH:PROXY-MODE-BEGIN"
	sourceModeEnd    = "ASCLASH:PROXY-MODE-END"
	sourceRedirBegin = "ASCLASH:TCP-REDIRECT-BEGIN"
	sourceRedirEnd   = "ASCLASH:TCP-REDIRECT-END"
)

func sourceModeDescription(current []byte) string {
	if !bytes.Contains(current, []byte(sourceModeBegin)) {
		return ""
	}
	inMode := false
	for _, line := range strings.Split(string(current), "\n") {
		comment := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "#"))
		switch comment {
		case sourceModeBegin:
			inMode = true
		case sourceModeEnd:
			inMode = false
		default:
			if inMode && strings.HasPrefix(comment, "Proxy Mode: ") {
				return comment
			}
		}
	}
	return ""
}

func clearSourceModeComments(node *yaml.Node, description string, endsOnly bool) {
	for _, comment := range []*string{&node.HeadComment, &node.LineComment, &node.FootComment} {
		if *comment == "" {
			continue
		}
		lines := strings.Split(*comment, "\n")
		kept := lines[:0]
		for _, line := range lines {
			key := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "#"))
			switch key {
			case sourceModeEnd, sourceRedirEnd:
				continue
			case sourceModeBegin, sourceRedirBegin:
				if !endsOnly {
					continue
				}
			}
			if description != "" && key == description {
				continue
			}
			kept = append(kept, line)
		}
		*comment = strings.Join(kept, "\n")
	}
	for _, child := range node.Content {
		clearSourceModeComments(child, description, endsOnly)
	}
}

// Emit closing markers after serialization. yaml.v3 can move the foot comment
// of the final listener onto the next mapping value when encoding a flow value.
func finishSourceModeBlocks(data []byte) []byte {
	if !bytes.Contains(data, []byte(sourceModeBegin)) && !bytes.Contains(data, []byte(sourceRedirBegin)) {
		return data
	}
	lines := strings.Split(string(data), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		proxyMode := line == "# "+sourceModeBegin
		if !proxyMode && line != "# "+sourceRedirBegin {
			continue
		}
		indent := len(lines[i]) - len(strings.TrimLeft(lines[i], " "))
		end := i + 1
		seen := false
		for j := i + 1; j < len(lines); j++ {
			trimmed := strings.TrimSpace(lines[j])
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			width := len(lines[j]) - len(strings.TrimLeft(lines[j], " "))
			if seen && width <= indent && (!proxyMode || (!strings.HasPrefix(trimmed, "tproxy-port:") && !strings.HasPrefix(trimmed, "tun:"))) {
				break
			}
			seen = true
			end = j + 1
		}
		if !seen {
			continue
		}
		marker := sourceRedirEnd
		if proxyMode {
			marker = sourceModeEnd
		}
		lines = append(lines, "")
		copy(lines[end+1:], lines[end:])
		lines[end] = strings.Repeat(" ", indent) + "# " + marker
	}
	return []byte(strings.Join(lines, "\n"))
}

func appendSourceComment(comment *string, line string) {
	if *comment != "" {
		*comment += "\n"
	}
	*comment += "# " + line
}

func mergeSourceSettings(downloaded, current []byte, profile configSourceProfile) ([]byte, error) {
	return mergeSourceSettingsWithRules(downloaded, current, profile, true)
}

func sourceSettingsYAML(data []byte, compact bool) (*yaml.Node, plainCoreRuleBlock, error) {
	if compact {
		block := detachPlainCoreRules(data)
		if block.reduced != nil && !bytes.Contains(block.original, []byte("ASCLASH:")) &&
			!bytes.Contains(block.original, []byte("Proxy Mode: ")) {
			if root, err := sourceYAMLMapping(block.reduced); err == nil && hasUniqueEmptyRules(root) {
				return root, block, nil
			}
		}
	}
	root, err := sourceYAMLMapping(data)
	return root, plainCoreRuleBlock{}, err
}

func mergeSourceSettingsWithRules(downloaded, current []byte, profile configSourceProfile, compact bool) ([]byte, error) {
	source, rules, err := sourceSettingsYAML(downloaded, compact)
	if err != nil {
		return nil, err
	}
	active, _, err := sourceSettingsYAML(current, compact)
	if err != nil {
		return nil, errors.New("could not read active proxy settings")
	}
	// The active configuration reflects the router's locally selected transport.
	description := sourceModeDescription(current)
	clearSourceModeComments(source, sourceModeDescription(downloaded), false)
	clearSourceModeComments(active, description, false)
	oldMark := sourceYAMLField(source, "routing-mark")
	mark := sourceYAMLField(active, "routing-mark")
	markKey := replaceSourceNetworkField(source, "routing-mark", mark)
	if mark != nil {
		noteReplacedSourceField(markKey, "routing-mark", oldMark, mark)
	}
	var removed []string
	if oldMark != nil && mark == nil {
		removed = append(removed, "routing-mark")
	}
	var first *yaml.Node
	for _, key := range []string{"tproxy-port", "tun"} {
		old, oldKey := sourceYAMLField(source, key), sourceYAMLKey(source, key)
		sourceReplaceField(source, key, nil)
		if value := sourceYAMLField(active, key); value != nil {
			field := replaceSourceNetworkField(source, key, value)
			if oldKey != nil {
				field.HeadComment, field.LineComment, field.FootComment = oldKey.HeadComment, oldKey.LineComment, oldKey.FootComment
			}
			noteReplacedSourceField(field, key, old, value)
			if first == nil {
				first = field
			}
		} else if old != nil {
			removed = append(removed, key)
		}
	}
	// dnsmasq needs a local IPv4 listener when the source enables Mihomo DNS.
	if dns := sourceYAMLField(source, "dns"); dns != nil {
		var next struct {
			Enable bool
			Listen string
		}
		if err := dns.Decode(&next); err != nil {
			return nil, errors.New("could not read DNS settings in source YAML")
		}
		if next.Enable && dns.Kind == yaml.MappingNode {
			dns.Style &^= yaml.FlowStyle
		}
		if next.Enable && strings.TrimSpace(next.Listen) == "" {
			var previous struct{ Listen string }
			if activeDNS := sourceYAMLField(active, "dns"); activeDNS != nil {
				if err := activeDNS.Decode(&previous); err != nil {
					return nil, errors.New("could not read active DNS settings")
				}
			}
			address := previous.Listen
			if strings.TrimSpace(address) == "" {
				address = "127.0.0.1:7874"
			}
			localDNS := sourceMappingOverride(dns)
			localDNS.Style &^= yaml.FlowStyle
			listen := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: address}
			old := sourceYAMLField(localDNS, "listen")
			if old != nil {
				listen.HeadComment, listen.LineComment, listen.FootComment = old.HeadComment, old.LineComment, old.FootComment
			}
			sourceReplaceField(localDNS, "listen", listen)
			sourceReplaceField(source, "dns", localDNS)
			noteReplacedSourceField(sourceYAMLKey(localDNS, "listen"), "dns.listen", old, listen)
		}
	}
	var entries []*yaml.Node
	redirect, replacedRedirect := false, false
	for _, item := range []struct {
		node    *yaml.Node
		managed bool
	}{{source, false}, {active, true}} {
		list := sourceYAMLField(item.node, "listeners")
		if list == nil {
			continue
		}
		if list.Kind != yaml.SequenceNode {
			return nil, errors.New("listeners must be a YAML sequence for source mode")
		}
		for _, entry := range list.Content {
			if entry.Kind != yaml.MappingNode {
				return nil, errors.New("listener aliases are unsupported in source mode")
			}
			name := sourceYAMLField(entry, "name")
			managed := name != nil && name.Value == "asclash-redir"
			replacedRedirect = replacedRedirect || managed && !item.managed
			if managed == item.managed {
				if managed {
					redirect = true
					appendSourceComment(&entry.HeadComment, sourceRedirBegin)
				}
				entries = append(entries, entry)
			}
		}
	}
	if first != nil {
		if description == "" {
			switch {
			case sourceYAMLField(active, "tun") != nil && sourceYAMLField(active, "tproxy-port") != nil:
				description = "Proxy Mode: Tproxy (TCP) + Tun (UDP)"
			case sourceYAMLField(active, "tun") != nil && redirect:
				description = "Proxy Mode: TCP REDIRECT + UDP TUN"
			case sourceYAMLField(active, "tun") != nil:
				description = "Proxy Mode: TUN"
			case redirect:
				description = "Proxy Mode: TCP REDIRECT + UDP TPROXY"
			default:
				description = "Proxy Mode: TPROXY"
			}
		}
		appendSourceComment(&first.HeadComment, sourceModeBegin)
		appendSourceComment(&first.HeadComment, description)
	}
	if list := sourceYAMLField(source, "listeners"); list != nil {
		// Keep the existing key, comments and anchor in the original position.
		list.Content = entries
		list.Style &^= yaml.FlowStyle
	} else if len(entries) != 0 {
		replaceSourceNetworkField(source, "listeners", &yaml.Node{Kind: yaml.SequenceNode, Content: entries})
	}
	if replacedRedirect && !redirect {
		removed = append(removed, "listeners.asclash-redir")
	}
	if len(removed) != 0 {
		noteKey := markKey
		if noteKey == nil || mark == nil {
			noteKey = first
		}
		if noteKey == nil && len(source.Content) != 0 {
			noteKey = source.Content[0]
		}
		for _, key := range removed {
			noteASClashYAMLField(noteKey, key, "removed")
		}
	}
	if profile.ProviderHWID {
		if err := addSourceProviderHeaders(source, profile); err != nil {
			return nil, err
		}
	}
	output, err := marshalSourceYAML(source)
	if err == nil && rules.reduced != nil {
		var restored bool
		output, restored = rules.restore(output)
		if !restored {
			return mergeSourceSettingsWithRules(downloaded, current, profile, false)
		}
	}
	if err != nil || len(output) > configSourceLimit {
		return nil, errors.New("could not prepare source YAML")
	}
	return output, nil
}

// Isolate HTTP providers whose configured destination is already used by a
// different provider. Mihomo and the firewall parser then read the same path.
func isolateSourceProviderPaths(candidate, current []byte) ([]byte, error) {
	source, err := sourceYAMLMapping(candidate)
	if err != nil {
		return nil, err
	}
	active, err := sourceYAMLMapping(current)
	if err != nil {
		return nil, err
	}
	type provider struct {
		location *yaml.Node
		identity string
		http     bool
	}
	providers := func(config *yaml.Node) []provider {
		var result []provider
		for _, section := range []string{"rule-providers", "proxy-providers"} {
			list := sourceYAMLField(config, section)
			if list == nil || list.Kind != yaml.MappingNode {
				continue
			}
			for i := 1; i < len(list.Content); i += 2 {
				entry := list.Content[i]
				if entry.Kind != yaml.MappingNode {
					continue
				}
				location := sourceYAMLField(entry, "path")
				if location == nil || location.Kind != yaml.ScalarNode || location.Value == "" {
					continue
				}
				kind := sourceYAMLField(entry, "type")
				http := kind != nil && kind.Value == "http"
				if !http {
					result = append(result, provider{location: location})
					continue
				}
				hash := sha256.New()
				fmt.Fprintln(hash, section)
				for _, field := range []string{"url", "behavior", "format", "header", "proxy"} {
					if value := sourceYAMLField(entry, field); value != nil {
						fmt.Fprintln(hash, field)
						if err := yaml.NewEncoder(hash).Encode(value); err != nil {
							// The full validation step will report malformed values.
							fmt.Fprintln(hash, value.Value)
						}
					}
				}
				result = append(result, provider{location, fmt.Sprintf("%x", hash.Sum(nil)[:12]), true})
			}
		}
		return result
	}
	normalizedPath := func(value string) string {
		if path.IsAbs(value) {
			return path.Clean(value)
		}
		return path.Join(configSourceDir, value)
	}
	known := make(map[string]string)
	for _, entry := range providers(active) {
		known[normalizedPath(entry.location.Value)] = entry.identity
	}
	incoming := providers(source)
	for _, entry := range incoming {
		if !entry.http {
			known[normalizedPath(entry.location.Value)] = ""
		}
	}
	changed := false
	for _, entry := range incoming {
		if !entry.http {
			continue
		}
		location := entry.location.Value
		ext := path.Ext(location)
		prefix := strings.TrimSuffix(location, ext)
		scoped := prefix + ".asclash-source-" + entry.identity + ext
		key := normalizedPath(location)
		old, occupied := known[key]
		// Keep the path scoped after the first collision. The original filename
		// may still contain the manual configuration's cached provider.
		scopedPrefix := normalizedPath(prefix) + ".asclash-source-"
		hadScopedPath := false
		for existing := range known {
			if strings.HasPrefix(existing, scopedPrefix) && strings.HasSuffix(existing, ext) {
				hadScopedPath = true
				break
			}
		}
		if (occupied && old != entry.identity) || hadScopedPath {
			entry.location.Value = scoped
			key = normalizedPath(scoped)
			changed = true
		}
		known[key] = entry.identity
	}
	if !changed {
		return candidate, nil
	}
	return marshalSourceYAML(source)
}

func addSourceProviderHeaders(source *yaml.Node, profile configSourceProfile) error {
	if !sourceHWID.MatchString(profile.HWID) {
		return errors.New("HWID is unavailable or invalid")
	}
	providers := sourceYAMLField(source, "proxy-providers")
	if providers == nil {
		return nil
	}
	if providers.Kind != yaml.MappingNode {
		return errors.New("cannot add HWID headers to this proxy-provider section")
	}
	for i := 1; i < len(providers.Content); i += 2 {
		provider := providers.Content[i]
		if provider.Kind != yaml.MappingNode || sourceYAMLField(provider, "header") != nil {
			continue
		}
		if kind := sourceYAMLField(provider, "type"); kind == nil || kind.Value != "http" {
			continue
		}
		if sourceYAMLField(provider, "<<") != nil {
			continue
		}
		headers := &yaml.Node{Kind: yaml.MappingNode}
		for _, field := range []struct{ key, value string }{
			{"User-Agent", profile.UserAgent}, {"x-hwid", profile.HWID}, {"x-device-os", profile.DeviceOS},
			{"x-ver-os", profile.OSVersion}, {"x-device-model", profile.Model},
		} {
			if field.value != "" {
				headers.Content = append(headers.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: field.key},
					&yaml.Node{Kind: yaml.SequenceNode, Content: []*yaml.Node{{Kind: yaml.ScalarNode, Tag: "!!str", Value: field.value}}})
			}
		}
		provider.Content = append(provider.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: "header", LineComment: managedSubscriptionHeader}, headers)
	}
	return nil
}

func resolveSubscriptionProfile(requestProfile configSourceProfile) configSourceProfile {
	if requestProfile.DeviceOS == "" {
		requestProfile.DeviceOS = "OpenWrt"
	}
	if requestProfile.OSVersion == "" {
		if release, err := os.ReadFile("/etc/openwrt_release"); err == nil {
			for _, line := range strings.Split(string(release), "\n") {
				if value, ok := strings.CutPrefix(line, "DISTRIB_RELEASE="); ok {
					requestProfile.OSVersion = strings.Trim(value, "'\"")
					break
				}
			}
		}
	}
	if requestProfile.Model == "" {
		if model, err := os.ReadFile("/tmp/sysinfo/model"); err == nil {
			requestProfile.Model = strings.TrimSpace(string(model))
		}
	}
	if (requestProfile.SendHWID || requestProfile.ProviderHWID) && requestProfile.HWID == "" {
		mac, err := os.ReadFile("/sys/class/net/eth0/address")
		if err == nil {
			requestProfile.HWID = automaticSourceHWID(string(mac))
		}
	}
	return requestProfile
}

const profilePath = "/opt/clash/.subscription-profile.json"
const managedSubscriptionHeader = "ASCLASH: subscription profile"

func sourceProfile(saved configSourceProfile) (configSourceProfile, error) {
	if raw, err := os.ReadFile(profilePath); err == nil {
		var profile configSourceProfile
		if json.Unmarshal(raw, &profile) != nil {
			return profile, errors.New("invalid subscription profile")
		}
		return profile, nil
	} else if !os.IsNotExist(err) {
		return saved, err
	}
	if saved.ProviderHWID || saved.SendHWID || saved.HWID != "" || saved.UserAgent != "" ||
		saved.DeviceOS != "" || saved.OSVersion != "" || saved.Model != "" || saved.Core != "" || saved.Version != "" {
		return saved, nil
	}
	if settings, err := os.ReadFile(filepath.Join(configSourceDir, "settings")); err == nil {
		for _, line := range strings.Split(string(settings), "\n") {
			key, value, _ := strings.Cut(strings.TrimSpace(line), "=")
			switch key {
			case "ENABLE_HWID":
				saved.ProviderHWID = value == "true"
			case "HWID_USER_AGENT":
				saved.UserAgent = value
			case "HWID_DEVICE_OS":
				saved.DeviceOS = value
			}
		}
	}
	if !saved.ProviderHWID {
		saved.UserAgent, saved.DeviceOS = "", ""
	}
	return saved, nil
}

func decodeSourceProfile(input io.Reader) (configSourceProfile, error) {
	var profile configSourceProfile
	decoder := json.NewDecoder(io.LimitReader(input, 8192))
	if decoder.Decode(&profile) != nil || decoder.Decode(new(any)) != io.EOF {
		return profile, errors.New("invalid subscription profile")
	}
	return profile, nil
}

func prepareSubscriptionYAML(data []byte, profile configSourceProfile) ([]byte, error) {
	if !profile.ProviderHWID && !bytes.Contains(data, []byte(managedSubscriptionHeader)) {
		return data, nil
	}
	node, err := sourceYAMLMapping(data)
	if err != nil {
		return nil, err
	}
	if providers := sourceYAMLField(node, "proxy-providers"); providers != nil && providers.Kind == yaml.MappingNode {
		for i := 1; i < len(providers.Content); i += 2 {
			provider := providers.Content[i]
			if provider.Kind != yaml.MappingNode {
				continue
			}
			for j := 0; j+1 < len(provider.Content); j += 2 {
				key := provider.Content[j]
				if key.Value == "header" && strings.TrimPrefix(key.LineComment, "# ") == managedSubscriptionHeader {
					sourceReplaceField(provider, "header", nil)
					break
				}
			}
		}
	}
	if profile.ProviderHWID {
		if err := addSourceProviderHeaders(node, profile); err != nil {
			return nil, err
		}
	}
	return marshalSourceYAML(node)
}

// Existing active URL configurations keep working until switched back to local.
func sourceURLEnabled(settings, mode string) bool {
	enabled := mode == "remote"
	for _, line := range strings.Split(settings, "\n") {
		key, value, found := strings.Cut(strings.TrimSpace(line), "=")
		if found && key == "CONFIG_SOURCE_URL_ENABLED" {
			enabled = value == "true"
		}
	}
	return enabled
}

func readSourceURLPreference(dir, mode string) (bool, error) {
	data, err := os.ReadFile(filepath.Join(dir, ".config-source-url-enabled"))
	if err == nil {
		switch strings.TrimSpace(string(data)) {
		case "true":
			return true, nil
		case "false":
			return false, nil
		default:
			return false, errors.New("invalid URL download setting")
		}
	}
	if !os.IsNotExist(err) {
		return false, errors.New("could not read URL download setting")
	}
	settings, err := os.ReadFile(filepath.Join(dir, "settings"))
	if err != nil && !os.IsNotExist(err) {
		return false, errors.New("could not read configuration source settings")
	}
	return sourceURLEnabled(string(settings), mode), nil
}

func runConfigSource(args []string) error {
	if len(args) != 1 {
		return errors.New("invalid configuration source action")
	}
	statePath := filepath.Join(configSourceDir, ".config-source.json")
	state := configSourceState{Mode: "manual"}
	if raw, err := os.ReadFile(statePath); err == nil {
		if json.Unmarshal(raw, &state) != nil || (state.Mode != "manual" && state.Mode != "remote") {
			return errors.New("invalid configuration source state")
		}
	} else if !os.IsNotExist(err) {
		return errors.New("could not read configuration source state")
	}
	urlEnabled, err := readSourceURLPreference(configSourceDir, state.Mode)
	if err != nil {
		return err
	}
	switch args[0] {
	case "tick":
		if !urlEnabled {
			return nil
		}
	case "check", "remote-download", "remote":
		if !urlEnabled {
			return errors.New("configuration URL downloads are disabled")
		}
	}
	global, err := sourceProfile(state.Profile)
	if err != nil {
		return err
	}
	switch args[0] {
	case "preview-manual", "preview-remote":
		// Only use the selected document. Never fetch a URL from a preview.
		body, err := io.ReadAll(io.LimitReader(os.Stdin, maxListBytes+1))
		if err != nil || len(body) == 0 || len(body) > maxListBytes {
			return errors.New("invalid preview size")
		}
		return applySourceConfig(args[0], statePath, state, global, string(body))
	case "profile":
		global.URL, global.Hours, global.DailyAt = "", 0, ""
		core, _ := readInstalledCore(filepath.Join(configSourceDir, "bin/clash"), filepath.Join(configSourceDir, "bin/kernel-origin.json"))
		return json.NewEncoder(os.Stdout).Encode(struct {
			Profile   configSourceProfile `json:"profile"`
			Automatic configSourceProfile `json:"automatic"`
		}{global, resolveSubscriptionProfile(configSourceProfile{SendHWID: true}).withCore(core)})
	case "profile-save":
		profile, err := decodeSourceProfile(os.Stdin)
		if err != nil {
			return err
		}
		profile.URL, profile.Hours, profile.DailyAt = "https://example.invalid/", 0, ""
		if err := profile.validate(); err != nil {
			return err
		}
		profile.URL = ""
		return writeListFile(profilePath, func(file *os.File) error { return json.NewEncoder(file).Encode(profile) })
	case "profile-prepare":
		data, err := io.ReadAll(io.LimitReader(os.Stdin, maxListBytes+1))
		if err != nil || len(data) > maxListBytes {
			return errors.New("invalid configuration size")
		}
		if err := checkConfigYAMLMemory(int64(len(data)), availableConfigRAM); err != nil {
			return err
		}
		if global.ProviderHWID {
			core, _ := readInstalledCore(filepath.Join(configSourceDir, "bin/clash"), filepath.Join(configSourceDir, "bin/kernel-origin.json"))
			global = resolveSubscriptionProfile(global).withCore(core)
		}
		prepared, err := prepareSubscriptionYAML(data, global)
		if err != nil {
			return err
		}
		_, err = os.Stdout.Write(prepared)
		return err
	case "status":
		var routerTime string
		if urlEnabled {
			value, _ := exec.Command("date", "+%Y-%m-%d %H:%M %Z").Output()
			routerTime = strings.TrimSpace(string(value))
		}
		var attempt *sourceAttempt
		if state.Mode == "remote" {
			if data, err := os.ReadFile(sourceAttemptFile); err == nil {
				var record sourceAttempt
				if json.Unmarshal(data, &record) == nil && record.Started > 0 {
					attempt = &record
				}
			}
		}
		return json.NewEncoder(os.Stdout).Encode(struct {
			configSourceState
			URLEnabled  bool           `json:"urlEnabled"`
			RouterTime  string         `json:"routerTime,omitempty"`
			LastAttempt *sourceAttempt `json:"lastAttempt,omitempty"`
		}{state, urlEnabled, routerTime, attempt})
	case "manual-draft":
		paths := []string{".config-source-manual-draft.yaml", "config.yaml"}
		if state.Mode == "remote" {
			paths[1] = ".config-source-manual.yaml"
		}
		for _, name := range paths {
			data, err := os.ReadFile(filepath.Join(configSourceDir, name))
			if err == nil {
				_, err = os.Stdout.Write(data)
				return err
			}
			if !os.IsNotExist(err) {
				return errors.New("could not read local YAML")
			}
		}
		return errors.New("could not read local YAML")
	case "schedule":
		draft, err := decodeSourceDraft(os.Stdin)
		if err != nil {
			return err
		}
		if !urlEnabled || state.Mode != "remote" || draft.URL != state.Profile.URL {
			return errors.New("activate this URL before saving its schedule")
		}
		previous := state
		state.Profile.Hours, state.Profile.DailyAt = draft.Hours, draft.DailyAt
		if err := state.Profile.validate(); err != nil {
			return err
		}
		if err := writeSourceState(statePath, state); err != nil {
			return err
		}
		worker := filepath.Join(configSourceDir, "bin/asclash-config-save")
		if runSourceCommand(worker, "source", "sync-cron") != nil {
			if writeSourceState(statePath, previous) != nil || runSourceCommand(worker, "source", "sync-cron") != nil {
				return errors.New("could not update or restore the schedule")
			}
			return errors.New("could not update the schedule; previous schedule restored")
		}
		return nil
	case "check", "remote-download", "remote", "manual-save", "manual", "tick":
	default:
		return errors.New("invalid configuration source action")
	}
	if args[0] == "tick" && (state.Mode != "remote" ||
		state.Profile.DailyAt == "" && (state.Profile.Hours == 0 ||
			time.Now().Unix()-state.Updated < int64(state.Profile.Hours)*3600)) {
		return nil
	}

	profile := state.Profile
	var downloadedYAML string
	if args[0] == "remote" || args[0] == "remote-download" || args[0] == "check" {
		draft, err := decodeSourceDraft(os.Stdin)
		if err != nil {
			return err
		}
		profile.URL, profile.Hours, profile.DailyAt = draft.URL, draft.Hours, draft.DailyAt
		if args[0] == "remote" {
			file, err := os.Open(filepath.Join(configSourceDir, sourceDraftFile))
			if err != nil {
				return errors.New("download the URL configuration before activating it")
			}
			saved, err := decodeSourceDraft(file)
			file.Close()
			if err != nil || saved.URL != draft.URL || strings.TrimSpace(saved.YAML) == "" {
				return errors.New("download the URL configuration before activating it")
			}
			downloadedYAML = saved.YAML
		}
	}
	global.URL, global.Hours, global.DailyAt = profile.URL, profile.Hours, profile.DailyAt
	return applySourceConfig(args[0], statePath, state, global, downloadedYAML)
}

// Keep the editor text when applying router settings did not change the YAML.
func preserveManualSourceFormatting(original, candidate []byte) []byte {
	for _, marker := range []string{sourceModeBegin, sourceModeEnd, sourceRedirBegin, sourceRedirEnd, managedSubscriptionHeader} {
		if bytes.Count(original, []byte(marker)) != bytes.Count(candidate, []byte(marker)) {
			return candidate
		}
	}
	if sourceModeDescription(original) != sourceModeDescription(candidate) {
		return candidate
	}
	var before, after map[string]any
	if yaml.Unmarshal(original, &before) == nil && yaml.Unmarshal(candidate, &after) == nil && reflect.DeepEqual(before, after) {
		return original
	}
	return candidate
}

func reportSourceProgress(phase string) {
	path := os.Getenv("ASCLASH_SOURCE_JOB_STATUS")
	if path == "" {
		return
	}
	token, ok := strings.CutPrefix(filepath.Base(path), "asclash-config-source.status-")
	if !ok || token == "" {
		return
	}
	// Observability must not affect validation, activation or rollback.
	_ = writeListFile(path, func(file *os.File) error {
		_, err := fmt.Fprintf(file, "%s|queued|%s\n", token, phase)
		return err
	})
}

func applySourceConfig(action, statePath string, state configSourceState, profile configSourceProfile, downloadedYAML string) (resultErr error) {
	attempt := sourceAttempt{}
	if action == "tick" {
		attempt = sourceAttempt{Started: time.Now().Unix(), Result: "checking"}
		saveSourceAttempt(attempt)
		defer func() {
			if resultErr != nil && (attempt.Result == "checking" || attempt.Result == "unchanged" || attempt.Result == "updated") {
				attempt.Result = "failed"
			}
			saveSourceAttempt(attempt)
			if resultErr != nil {
				_ = exec.Command("logger", "-p", "daemon.err", "-t", "asclash-config-source", "Scheduled configuration update: "+attempt.Result).Run()
			}
		}()
	}
	worker := filepath.Join(configSourceDir, "bin/asclash-config-save")
	manualPath := filepath.Join(configSourceDir, ".config-source-manual.yaml")
	activePath := filepath.Join(configSourceDir, "config.yaml")
	current, linkTarget, err := readSourceConfig(activePath)
	rev := "missing"
	if err != nil {
		// A dangling symlink is not an empty installation.
		if _, inspectErr := os.Lstat(activePath); !os.IsNotExist(err) || !os.IsNotExist(inspectErr) {
			return errors.New("could not read active configuration")
		}
	} else {
		rev = sourceConfigRevision(linkTarget, current)
	}
	activeSettings := current
	if rev == "missing" {
		activeSettings = []byte("{}\n")
	}
	var candidate []byte
	if action == "preview-manual" || action == "manual" || action == "manual-save" {
		if action == "preview-manual" {
			candidate = []byte(downloadedYAML)
		} else {
			candidate, err = io.ReadAll(io.LimitReader(os.Stdin, maxListBytes+1))
		}
		if err != nil || len(candidate) == 0 || len(candidate) > maxListBytes {
			return errors.New("invalid local configuration size")
		}
		manual := candidate
		if err := checkConfigYAMLMemory(int64(len(manual)), availableConfigRAM); err != nil {
			attempt.Result = "validation-failed"
			return err
		}
		candidate, err = mergeSourceSettings(manual, activeSettings, configSourceProfile{})
		if err == nil {
			core, _ := readInstalledCore(filepath.Join(configSourceDir, "bin/clash"), filepath.Join(configSourceDir, "bin/kernel-origin.json"))
			candidate, err = prepareSubscriptionYAML(candidate, resolveSubscriptionProfile(profile).withCore(core))
		}
		if err == nil {
			candidate = preserveManualSourceFormatting(manual, candidate)
		}
	} else {
		core, coreErr := readInstalledCore(filepath.Join(configSourceDir, "bin/clash"), filepath.Join(configSourceDir, "bin/kernel-origin.json"))
		if coreErr != nil || !core.Detected {
			return errors.New("could not determine installed core")
		}
		requestProfile := resolveSubscriptionProfile(profile)
		body := []byte(downloadedYAML)
		if len(body) == 0 {
			reportSourceProgress("fetching")
			var fetchErr error
			body, fetchErr = fetchSourceCandidate(requestProfile, core, current)
			if fetchErr != nil {
				attempt.Result = "download-failed"
				return fetchErr
			}
		} else if err := requestProfile.validate(); action != "preview-remote" && err != nil {
			return err
		}
		if action == "remote" {
			reportSourceProgress("draft-loaded")
		} else {
			reportSourceProgress("downloaded")
		}
		if err := checkConfigYAMLMemory(int64(len(body)), availableConfigRAM); err != nil {
			attempt.Result = "validation-failed"
			return err
		}
		if action == "remote-download" {
			downloadedYAML = string(body)
		}
		candidate, err = mergeSourceSettings(body, activeSettings, requestProfile.withCore(core))
		if err == nil {
			candidate, err = isolateSourceProviderPaths(candidate, activeSettings)
		}
	}
	if err != nil {
		attempt.Result = "validation-failed"
		return err
	}
	core, _ := readInstalledCore(filepath.Join(configSourceDir, "bin/clash"), "")
	if core.Kind != "meow" {
		settings, err := os.ReadFile(filepath.Join(configSourceDir, "settings"))
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		candidate, err = corePreflightConfig(candidate, settings)
		if err != nil {
			attempt.Result = "validation-failed"
			return err
		}
	}
	if action == "preview-remote" || action == "preview-manual" {
		_, err = os.Stdout.Write(candidate)
		return err
	}
	stage, err := os.CreateTemp(configSourceDir, "config.yaml.tmp-source-")
	if err != nil {
		return errors.New("could not stage source configuration")
	}
	defer os.Remove(stage.Name())
	_, writeErr := stage.Write(candidate)
	if closeErr := stage.Close(); writeErr != nil || closeErr != nil {
		return errors.New("could not write source configuration")
	}
	validationScope := "full"
	var receiver string
	switch action {
	case "check", "remote-download", "manual-save":
		// Drafts and checks do not populate the persistent asset cache.
	default:
		validationScope = "full-apply"
		receiver, err = os.MkdirTemp(configSourceDir, ".core-apply.")
		if err != nil {
			return errors.New("could not create a private configuration apply directory")
		}
		defer os.RemoveAll(receiver)
	}
	if err := runSourceCommandWithAssets(receiver, worker, "validate-config", stage.Name(), validationScope); err != nil {
		attempt.Result = "validation-failed"
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			switch exit.ExitCode() {
			case 21:
				return errors.New("DNS listen port is already in use by another service; current configuration was retained")
			case 23:
				return errors.New("not enough available RAM to validate this configuration safely; current configuration was retained")
			case 24:
				return errors.New("DNS loop: Mihomo uses the main dnsmasq, which forwards queries back to Mihomo. Current configuration was retained. Set an independent upstream in dns.nameserver, or use the separate DNS via WAN address shown in Settings if enabled (default: udp://127.0.0.1:1053)")
			}
		}
		return errors.New("source rejected by core or firewall validation")
	}
	if action == "remote" || action == "remote-download" {
		reportSourceProgress("validated")
	}
	switch action {
	case "check":
		return nil
	case "remote-download":
		return writeListFile(filepath.Join(configSourceDir, sourceDraftFile), func(file *os.File) error {
			return json.NewEncoder(file).Encode(sourceDraft{URL: profile.URL, Hours: profile.Hours, DailyAt: profile.DailyAt, YAML: downloadedYAML, Downloaded: time.Now().Unix()})
		})
	case "manual-save":
		return writeSourceBytes(filepath.Join(configSourceDir, ".config-source-manual-draft.yaml"), candidate)
	}
	if state.Mode == "manual" && action != "manual" && rev != "missing" {
		// Check before overwriting the manual backup, then again at commit.
		if _, err := sourceServiceRunning(runSourceCommand); err != nil {
			return err
		}
		if err := writeSourceBytes(manualPath, current); err != nil {
			return errors.New("could not preserve manual configuration")
		}
	}
	next := state
	if action == "manual" {
		next.Mode = "manual"
	} else {
		next.Mode, next.Updated = "remote", time.Now().Unix()
		if action == "remote" {
			// Keep automatic HWID automatic across refreshes.
			next.Profile = profile
			next.Draft = nil
		}
	}
	if bytes.Equal(current, candidate) {
		err = commitSourceState(worker, statePath, rev, next, runSourceCommand)
		if err == nil {
			attempt.Result = "unchanged"
		}
	} else {
		attempt.Result = "updated"
		runApplyCommand := func(name string, args ...string) error {
			// The first restart may consume the candidate snapshot. A rollback
			// must prepare the previous YAML, never use the candidate assets.
			if receiver != "" && name == "/etc/init.d/clash" && len(args) == 1 && args[0] == "restart" {
				stagedAssets := receiver
				receiver = ""
				return runSourceCommandWithAssets(stagedAssets, name, args...)
			}
			return runSourceCommand(name, args...)
		}
		err = commitSourceTransaction(configSourceDir, worker, statePath, stage.Name(), rev,
			sourceConfigRevision(linkTarget, candidate), current, next, runApplyCommand)
	}
	if err == nil && (action == "manual" || action == "remote") {
		if action == "remote" {
			reportSourceProgress("activated")
		}
		_ = os.Remove(sourceAttemptFile)
		scheduled := runSourceCommand(worker, "source", "sync-cron") == nil
		draft := sourceDraftFile
		if action == "manual" {
			draft = ".config-source-manual-draft.yaml"
		}
		removeErr := os.Remove(filepath.Join(configSourceDir, draft))
		cleaned := removeErr == nil || os.IsNotExist(removeErr)
		switch {
		case !scheduled && !cleaned:
			return errors.New("active-both")
		case !scheduled:
			return errors.New("active-schedule")
		case !cleaned:
			return errors.New("active-draft")
		}
	}
	return err
}

func readSourceConfig(name string) (data []byte, linkTarget string, err error) {
	info, err := os.Lstat(name)
	if err != nil {
		return nil, "", err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		linkTarget, err = filepath.EvalSymlinks(name)
		if err != nil {
			return nil, "", err
		}
		name = linkTarget
	}
	data, err = os.ReadFile(name)
	return data, linkTarget, err
}

// Keep this encoding in sync with linked_revision in asclash-config-save.
func sourceConfigRevision(linkTarget string, data []byte) string {
	digest := fmt.Sprintf("%x", sha256.Sum256(data))
	if linkTarget != "" {
		return fmt.Sprintf("%x", sha256.Sum256([]byte(linkTarget+"\x00"+digest)))
	}
	return digest
}

func commitSourceState(worker, statePath, revision string, next configSourceState,
	runCommand func(string, ...string) error) error {
	stage, err := os.CreateTemp(filepath.Dir(statePath), filepath.Base(statePath)+".tmp-")
	if err != nil {
		return err
	}
	defer os.Remove(stage.Name())
	writeErr := json.NewEncoder(stage).Encode(next)
	if closeErr := stage.Close(); writeErr != nil || closeErr != nil {
		return errors.New("could not stage configuration source state")
	}
	if err := runCommand(worker, "commit-source-state", stage.Name(), revision); err != nil {
		if sourceRevisionConflict(err) {
			return errSourceRevisionChanged
		}
		return fmt.Errorf("could not record configuration source state: %w", err)
	}
	return nil
}

func sourceRevisionConflict(err error) bool {
	var exitErr *exec.ExitError
	return errors.As(err, &exitErr) && exitErr.ExitCode() == 3
}

func sourceServiceRunning(run func(string, ...string) error) (bool, error) {
	err := run("/etc/init.d/clash", "transaction_state")
	if err == nil {
		return true, nil
	}
	var status *exec.ExitError
	if errors.As(err, &status) && status.ExitCode() == 3 {
		return false, nil
	}
	return false, errors.New("service-unknown")
}

func commitSourceTransaction(dir, worker, statePath, stage, revision, nextRev string, current []byte, next configSourceState,
	runCommand func(string, ...string) error) error {
	const service = "/etc/init.d/clash"
	running, stateErr := sourceServiceRunning(runCommand)
	if stateErr != nil {
		return stateErr
	}
	if revision == "missing" && running {
		return errors.New("could not replace a missing config while Clash is running")
	}
	if err := runCommand(worker, "commit-config", stage, revision); err != nil {
		return errors.New("configuration changed before applying source")
	}
	var failure string
	if running {
		reportSourceProgress("restarting")
		switch {
		case runCommand(service, "restart") != nil:
			failure = "Clash restart failed"
		case runCommand(service, "transaction_state", "ready") != nil:
			failure = "Clash was not running after restart"
		}
	}
	if failure == "" {
		err := commitSourceState(worker, statePath, nextRev, next, runCommand)
		if err == nil || errors.Is(err, errSourceRevisionChanged) {
			return err
		}
		failure = "could not save configuration source state"
	}
	reportSourceProgress("rolling-back")
	if revision == "missing" {
		if err := runCommand(worker, "rollback-initial-source", nextRev); err != nil {
			if sourceRevisionConflict(err) {
				return errSourceRevisionChanged
			}
			return fmt.Errorf("source apply failed (%s); first configuration could not be removed", failure)
		}
		return fmt.Errorf("source apply failed (%s); no configuration was activated", failure)
	}
	restore, err := os.CreateTemp(dir, "config.yaml.tmp-restore-")
	if err != nil {
		return fmt.Errorf("source apply failed (%s); could not stage rollback", failure)
	}
	defer os.Remove(restore.Name())
	_, writeErr := restore.Write(current)
	if closeErr := restore.Close(); writeErr != nil || closeErr != nil {
		return fmt.Errorf("source apply failed (%s); configuration rollback could not be completed", failure)
	}
	if err := runCommand(worker, "commit-config", restore.Name(), nextRev); err != nil {
		if sourceRevisionConflict(err) {
			return errSourceRevisionChanged
		}
		return fmt.Errorf("source apply failed (%s); configuration rollback could not be completed", failure)
	}
	if running && (runCommand(service, "restart") != nil || runCommand(service, "transaction_state", "ready") != nil) {
		return fmt.Errorf("source apply failed (%s); previous YAML restored, but Clash could not restart", failure)
	}
	return fmt.Errorf("source apply failed (%s); previous configuration restored", failure)
}

func runSourceCommand(name string, args ...string) error {
	return runSourceCommandWithAssets("", name, args...)
}

func runSourceCommandWithAssets(receiver, name string, args ...string) error {
	cmd := exec.Command(name, args...)
	// An externally inherited stage must not leak into a check or rollback.
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "ASCLASH_APPLY_ASSETS=") {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	cmd.Env = append(cmd.Env, "ASCLASH_APPLY_ASSETS="+receiver)
	return cmd.Run()
}

func writeSourceBytes(path string, data []byte) error {
	return writeListFile(path, func(file *os.File) error {
		_, err := file.Write(data)
		return err
	})
}

func writeSourceState(path string, state configSourceState) error {
	return writeListFile(path, func(file *os.File) error { return json.NewEncoder(file).Encode(state) })
}

func automaticSourceHWID(mac string) string {
	value := strings.ReplaceAll(strings.TrimSpace(mac), ":", "")
	if _, err := strconv.ParseUint(value, 16, 64); len(value) != 12 || err != nil {
		return ""
	}
	return fmt.Sprintf("%x", md5.Sum([]byte(value)))[:14]
}
