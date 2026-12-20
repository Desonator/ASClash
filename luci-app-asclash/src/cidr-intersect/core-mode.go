//go:build listparser

package main

import (
	"bytes"
	"errors"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// Normalize only the transport fields owned by ASClash. The rest of the
// imported configuration belongs to the user or the installed core.
func normalizeCoreMode(config, settings []byte) ([]byte, error) {
	mode, stack, err := coreTransportSettings(settings)
	if err != nil {
		return nil, err
	}
	if mode == "" {
		return config, nil
	}
	root, err := sourceYAMLMapping(config)
	if err != nil {
		return nil, err
	}
	changed, err := normalizeCoreModeNode(root, config, mode, stack)
	if err != nil {
		return nil, err
	}
	if !changed {
		return config, nil
	}
	return marshalSourceYAML(root)
}

func coreTransportSettings(settings []byte) (mode, stack string, err error) {
	stack = "system"
	for _, line := range strings.Split(string(settings), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch key {
		case "PROXY_MODE":
			mode = strings.TrimSpace(value)
		case "TUN_STACK":
			switch value = strings.TrimSpace(value); value {
			case "system", "gvisor", "mixed", "mips":
				stack = value
			}
		}
	}
	if mode != "" && mode != "tproxy" && mode != "tun" && mode != "mixed" && mode != "redirect_tproxy" && mode != "redirect_tun" {
		return "", "", errors.New("invalid ASClash proxy mode")
	}
	return mode, stack, nil
}

func normalizeCoreModeNode(root *yaml.Node, config []byte, mode, stack string) (bool, error) {
	if mode == "" {
		return false, nil
	}
	changed := false
	var removed []string
	remove := func(node *yaml.Node, key string) {
		if sourceYAMLField(node, key) != nil {
			sourceReplaceField(node, key, nil)
			removed = append(removed, key)
			changed = true
		}
	}
	setScalar := func(node *yaml.Node, key, tag, value string) {
		current := sourceYAMLField(node, key)
		if current == nil || current.Kind != yaml.ScalarNode || current.Tag != tag || current.Value != value {
			valueNode := &yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: value}
			if current != nil && (node == root || node == sourceYAMLField(root, "tun")) {
				valueNode.HeadComment, valueNode.LineComment, valueNode.FootComment = current.HeadComment, current.LineComment, current.FootComment
			}
			if node == root {
				field := replaceSourceNetworkField(node, key, valueNode)
				noteReplacedSourceField(field, key, current, valueNode)
			} else {
				sourceReplaceField(node, key, valueNode)
				if node == sourceYAMLField(root, "tun") {
					node.Style &^= yaml.FlowStyle
					noteReplacedSourceField(sourceYAMLKey(node, key), "tun."+key, current, valueNode)
				}
			}
			changed = true
		}
	}
	setScalar(root, "routing-mark", "!!int", "2")
	if mode == "tproxy" || mode == "mixed" || mode == "redirect_tproxy" {
		setScalar(root, "tproxy-port", "!!int", "7894")
	} else {
		remove(root, "tproxy-port")
	}
	if mode == "tun" || mode == "mixed" || mode == "redirect_tun" {
		tun := sourceYAMLField(root, "tun")
		if tun == nil {
			tun = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			replaceSourceNetworkField(root, "tun", tun)
		}
		if tun.Kind != yaml.MappingNode {
			return false, errors.New("ASClash requires a TUN mapping")
		}
		setScalar(tun, "enable", "!!bool", "true")
		setScalar(tun, "device", "!!str", "clash-tun")
		setScalar(tun, "stack", "!!str", stack)
		for _, field := range []string{"auto-route", "auto-redirect", "auto-detect-interface"} {
			setScalar(tun, field, "!!bool", "false")
		}
	} else {
		remove(root, "tun")
	}
	list := sourceYAMLField(root, "listeners")
	redirect := mode == "redirect_tproxy" || mode == "redirect_tun"
	if list != nil || redirect {
		if list == nil {
			list = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
			replaceSourceNetworkField(root, "listeners", list)
		}
		if list.Kind != yaml.SequenceNode {
			return false, errors.New("ASClash requires a listeners sequence")
		}
		var listeners []*yaml.Node
		var managed *yaml.Node
		for _, entry := range list.Content {
			if name := sourceYAMLField(entry, "name"); name == nil || name.Value != "asclash-redir" {
				listeners = append(listeners, entry)
			} else if managed == nil {
				managed = entry
			} else {
				changed = true
			}
		}
		if redirect {
			if managed == nil {
				managed = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			}
			setScalar(managed, "name", "!!str", "asclash-redir")
			setScalar(managed, "type", "!!str", "redir")
			setScalar(managed, "listen", "!!str", "0.0.0.0")
			setScalar(managed, "port", "!!int", "17893")
			// The shell firewall consumes ASClash’s managed block. Emit it
			// for a new or imported listener even if Mihomo accepts bare YAML.
			if list.Style&yaml.FlowStyle != 0 || managed.Style&yaml.FlowStyle != 0 {
				list.Style &^= yaml.FlowStyle
				managed.Style &^= yaml.FlowStyle
				changed = true
			}
			for i := 2; i+1 < len(managed.Content); i += 2 {
				if managed.Content[i].Value == "name" {
					key, value := managed.Content[i], managed.Content[i+1]
					copy(managed.Content[2:i+2], managed.Content[:i])
					managed.Content[0], managed.Content[1] = key, value
					changed = true
					break
				}
			}
			marked := bytes.Count(config, []byte("# "+sourceRedirBegin)) == 1 &&
				bytes.Count(config, []byte("# "+sourceRedirEnd)) == 1
			if !marked {
				clearCoreRedirectComments(root)
				appendSourceComment(&managed.HeadComment, sourceRedirBegin)
				changed = true
			}
			listeners = append(listeners, managed)
		} else if managed != nil {
			removed = append(removed, "listeners.asclash-redir")
			changed = true
		}
		list.Content = listeners
	}
	markField := sourceYAMLKey(root, "routing-mark")
	for _, key := range removed {
		noteASClashYAMLField(markField, key, "removed")
	}
	for _, key := range []string{"tun", "tproxy-port"} {
		if sourceYAMLField(root, key) != nil && clearASClashYAMLNote(markField, key, "removed") {
			changed = true
		}
	}
	if redirect && clearASClashYAMLNote(markField, "listeners.asclash-redir", "removed") {
		changed = true
	}
	return changed, nil
}

// Remove stray REDIRECT markers without touching TUN or user comments.
func clearCoreRedirectComments(node *yaml.Node) {
	for _, field := range []*string{&node.HeadComment, &node.LineComment, &node.FootComment} {
		var kept []string
		for _, line := range strings.Split(*field, "\n") {
			text := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "#"))
			if text != sourceRedirBegin && text != sourceRedirEnd {
				kept = append(kept, line)
			}
		}
		*field = strings.Join(kept, "\n")
	}
	for _, child := range node.Content {
		clearCoreRedirectComments(child)
	}
}

func runPrepareNativeConfig(args []string) error {
	if len(args) != 3 {
		return errors.New("usage: prepare-native-config CONFIG SETTINGS OUTPUT")
	}
	config, err := os.ReadFile(args[0])
	if err != nil {
		return err
	}
	settings, err := os.ReadFile(args[1])
	if os.IsNotExist(err) {
		settings = nil
	} else if err != nil {
		return err
	}
	normalized, err := corePreflightConfig(config, settings)
	if err != nil {
		return err
	}
	if args[0] == args[2] && bytes.Equal(config, normalized) {
		return nil
	}
	return writeSourceBytes(args[2], normalized)
}
