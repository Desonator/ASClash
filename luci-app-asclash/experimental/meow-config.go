//go:build listparser

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// prepareMeowMixedConfig renders the runtime copy. Firewall planning must use
// the original YAML, including the original Fake-IP filter mode and providers.
func prepareMeowMixedConfig(data []byte) ([]byte, error) {
	root, err := sourceYAMLMapping(data)
	if err != nil {
		return nil, err
	}
	tun := sourceYAMLField(root, "tun")
	dns := sourceYAMLField(root, "dns")
	for _, node := range []*yaml.Node{root, tun, dns} {
		if node != nil && (node.Kind != yaml.MappingNode || sourceYAMLField(node, "<<") != nil) {
			return nil, errors.New("meow preparation requires explicit configuration, tun and dns mappings")
		}
	}
	var port int
	portField := sourceYAMLField(root, "tproxy-port")
	tunEnabled := sourceYAMLField(tun, "enable")
	if portField == nil || portField.Decode(&port) != nil || port < 1 || port > 65535 ||
		tunEnabled == nil || tunEnabled.Value != "true" || sourceYAMLField(root, "redir-port") != nil {
		return nil, errors.New("meow preview requires ASClash Tproxy (TCP) + Tun (UDP) settings")
	}
	stack := sourceYAMLField(tun, "stack")
	if stack != nil && (stack.Kind != yaml.ScalarNode || (stack.Value != "system" && stack.Value != "lwip")) {
		return nil, errors.New("meow TUN stack must be system or lwip")
	}
	if err := prepareMeowDNS(root, dns); err != nil {
		return nil, err
	}

	listeners := sourceYAMLField(root, "listeners")
	if listeners == nil {
		listeners = &yaml.Node{Kind: yaml.SequenceNode}
		sourceReplaceField(root, "listeners", listeners)
	}
	if listeners.Kind != yaml.SequenceNode {
		return nil, errors.New("meow preparation requires an explicit listeners sequence")
	}
	for _, listener := range listeners.Content {
		name, kind := sourceYAMLField(listener, "name"), sourceYAMLField(listener, "type")
		if listener.Kind != yaml.MappingNode || sourceYAMLField(listener, "<<") != nil ||
			(kind != nil && (kind.Kind != yaml.ScalarNode || kind.Value == "tproxy" || kind.Value == "redir" || kind.Value == "tun")) ||
			(name != nil && (name.Kind != yaml.ScalarNode || name.Value == "asclash-tproxy")) {
			return nil, errors.New("meow preview cannot combine ASClash with another transparent listener")
		}
		if err := prepareMeowListenerUsers(listener, kind); err != nil {
			return nil, err
		}
	}
	prepareMeowGroups(root)
	var listener yaml.Node
	if err := listener.Encode(map[string]any{
		"name": "asclash-tproxy", "type": "tproxy", "listen": "0.0.0.0", "port": port,
		"firewall": false, "transparent": true, "udp": false,
	}); err != nil {
		return nil, err
	}
	listeners.Content = append(listeners.Content, &listener)
	sourceReplaceField(root, "tproxy-port", nil)
	for _, field := range []struct {
		node *yaml.Node
		key  string
		tag  string
		val  string
	}{
		{root, "routing-mark", "!!int", "2"},
		{tun, "device", "!!str", "clash-tun"},
		{tun, "auto-route", "!!bool", "false"},
	} {
		sourceReplaceField(field.node, field.key, &yaml.Node{Kind: yaml.ScalarNode, Tag: field.tag, Value: field.val})
	}
	sourceReplaceField(tun, "auto-redirect", nil)
	sourceReplaceField(tun, "auto-detect-interface", nil)
	if stack == nil {
		sourceReplaceField(tun, "stack", &yaml.Node{Kind: yaml.ScalarNode, Value: "system"})
	}
	sourceReplaceField(tun, "dns-hijack", &yaml.Node{Kind: yaml.SequenceNode, Style: yaml.FlowStyle})
	return marshalSourceYAML(root)
}

func prepareMeowGroups(root *yaml.Node) {
	groups := sourceYAMLField(root, "proxy-groups")
	if groups == nil || groups.Kind != yaml.SequenceNode {
		return
	}
	for _, group := range groups.Content {
		kind := sourceYAMLField(group, "type")
		if kind == nil || kind.Value != "smart" {
			continue
		}
		sourceReplaceField(group, "type", &yaml.Node{Kind: yaml.ScalarNode, Value: "fallback"})
		for _, field := range []string{"ping-config", "uselightgbm", "collectdata", "strategy", "policy-priority"} {
			sourceReplaceField(group, field, nil)
		}
	}
}

func prepareMeowListenerUsers(listener *yaml.Node, kind *yaml.Node) error {
	if kind == nil || (kind.Value != "mixed" && kind.Value != "http" && kind.Value != "socks5") {
		return nil
	}
	users := sourceYAMLField(listener, "users")
	if users == nil || users.Kind != yaml.SequenceNode {
		return nil
	}
	mapping := &yaml.Node{Kind: yaml.MappingNode}
	seen := make(map[string]bool)
	for _, entry := range users.Content {
		name, password := sourceYAMLField(entry, "username"), sourceYAMLField(entry, "password")
		if name == nil || password == nil || name.Kind != yaml.ScalarNode || password.Kind != yaml.ScalarNode ||
			name.Tag != "!!str" || password.Tag != "!!str" || name.Value == "" || seen[name.Value] {
			return errors.New("invalid or duplicate inbound user in Meow-rs configuration")
		}
		seen[name.Value] = true
		mapping.Content = append(mapping.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: name.Value},
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: password.Value})
	}
	sourceReplaceField(listener, "users", mapping)
	return nil
}

func prepareMeowDNS(root, dns *yaml.Node) error {
	if sourceYAMLField(dns, "nftset") != nil {
		return errors.New("meow dns.nftset needs a separate ASClash policy")
	}
	enhanced := sourceYAMLField(dns, "enhanced-mode")
	if enhanced == nil {
		return nil
	}
	switch enhanced.Value {
	case "normal", "redir-host":
		return nil
	case "fake-ip":
	default:
		return errors.New("unsupported meow DNS enhanced-mode")
	}
	mode := "blacklist"
	if field := sourceYAMLField(dns, "fake-ip-filter-mode"); field != nil {
		mode = field.Value
	}
	if mode != "whitelist" && mode != "blacklist" {
		return fmt.Errorf("meow preview does not support fake-ip-filter-mode %q", mode)
	}
	if sourceYAMLField(dns, "response-rules") != nil {
		return errors.New("custom meow response-rules require an explicit ASClash firewall policy")
	}
	filter := sourceYAMLField(dns, "fake-ip-filter")
	if filter == nil {
		return nil
	}
	if filter.Kind != yaml.SequenceNode {
		return errors.New("meow preparation requires an explicit fake-ip-filter sequence")
	}
	providers := sourceYAMLField(root, "rule-providers")
	rules := make([]map[string]string, 0, len(filter.Content))
	translate := false
	for _, item := range filter.Content {
		match := item.Value
		if item.Kind != yaml.ScalarNode || item.Tag != "!!str" || match == "" {
			return errors.New("unsupported meow fake-ip-filter entry")
		}
		if name, ok := strings.CutPrefix(match, "RULE-SET:"); ok {
			behavior := sourceYAMLField(sourceYAMLField(providers, name), "behavior")
			if mode != "whitelist" || name == "" || strings.Contains(name, ",") ||
				behavior == nil || (behavior.Value != "domain" && behavior.Value != "classical") {
				return fmt.Errorf("unsupported meow Fake-IP provider %q", name)
			}
			match = "rule-set:" + name
			translate = true
		} else if strings.ContainsAny(match, ":,") || match == "*" {
			return fmt.Errorf("unsupported meow Fake-IP pattern %q", match)
		}
		rules = append(rules, map[string]string{"match": match, "action": "fake-ip"})
	}
	if !translate {
		return nil
	}
	var responseRules yaml.Node
	if err := responseRules.Encode(rules); err != nil {
		return err
	}
	sourceReplaceField(dns, "response-rules", &responseRules)
	sourceReplaceField(dns, "fake-ip-filter-mode", &yaml.Node{Kind: yaml.ScalarNode, Value: "blacklist"})
	sourceReplaceField(dns, "fake-ip-filter", &yaml.Node{Kind: yaml.SequenceNode, Style: yaml.FlowStyle,
		Content: []*yaml.Node{{Kind: yaml.ScalarNode, Tag: "!!str", Value: "+.*"}}})
	return nil
}

func previewMeowConfig(input io.Reader, output io.Writer) error {
	data, err := io.ReadAll(io.LimitReader(input, configSourceLimit+1))
	if err != nil {
		return err
	}
	if len(data) > configSourceLimit {
		return errors.New("meow preview configuration exceeds supported size")
	}
	if _, err := readFirewallConfig(bytes.NewReader(data)); err != nil {
		return fmt.Errorf("original firewall configuration: %w", err)
	}
	runtime, err := prepareMeowMixedConfig(data)
	if err != nil {
		return err
	}
	_, err = output.Write(runtime)
	return err
}

func runMeowPreview(args []string) error {
	if len(args) != 0 {
		return errors.New("usage: preview-meow-config < original.yaml")
	}
	return previewMeowConfig(os.Stdin, os.Stdout)
}

func runCoreConfigPrepare(args []string, output io.Writer) error {
	if len(args) != 3 {
		return errors.New("usage: core-config-prepare CORE SOURCE RUNTIME")
	}
	core, err := readInstalledCore(args[0], "")
	if err != nil {
		return err
	}
	if core.Kind != "meow" {
		_, err = fmt.Fprintln(output, "native")
		return err
	}
	if strings.TrimPrefix(core.Version, "v") != "0.30.0" {
		return errors.New("experimental meow integration requires v0.30.0")
	}
	source, err := os.Open(args[1])
	if err != nil {
		return err
	}
	defer source.Close()
	var runtime bytes.Buffer
	if err := previewMeowConfig(source, &runtime); err != nil {
		return err
	}
	if err := writeSourceBytes(args[2], runtime.Bytes()); err != nil {
		return err
	}
	_, err = fmt.Fprintln(output, "meow")
	return err
}
