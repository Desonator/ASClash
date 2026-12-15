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
	mode, stack := "", "system"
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
	if mode == "" {
		return config, nil
	}
	if mode != "tproxy" && mode != "tun" && mode != "mixed" && mode != "redirect_tproxy" && mode != "redirect_tun" {
		return nil, errors.New("invalid ASClash proxy mode")
	}
	root, err := sourceYAMLMapping(config)
	if err != nil {
		return nil, err
	}
	changed := false
	remove := func(node *yaml.Node, key string) {
		if sourceYAMLField(node, key) != nil {
			sourceReplaceField(node, key, nil)
			changed = true
		}
	}
	setScalar := func(node *yaml.Node, key, tag, value string) {
		current := sourceYAMLField(node, key)
		if current == nil || current.Kind != yaml.ScalarNode || current.Tag != tag || current.Value != value {
			sourceReplaceField(node, key, &yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: value})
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
			sourceReplaceField(root, "tun", tun)
		}
		if tun.Kind != yaml.MappingNode {
			return nil, errors.New("ASClash requires a TUN mapping")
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
			sourceReplaceField(root, "listeners", list)
		}
		if list.Kind != yaml.SequenceNode {
			return nil, errors.New("ASClash requires a listeners sequence")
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
			listeners = append(listeners, managed)
		} else if managed != nil {
			changed = true
		}
		list.Content = listeners
	}
	if !changed {
		return config, nil
	}
	return marshalSourceYAML(root)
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
