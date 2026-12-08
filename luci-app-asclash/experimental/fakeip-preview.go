//go:build listparser

package main

import (
	"encoding/json"
	"errors"
	"io"
	"strings"

	"gopkg.in/yaml.v3"
)

type fakeIPRuleProvider struct {
	Behavior string
}

func firewallCoversFakeIPRule(line string, fields []string, providers map[string]fakeIPRuleProvider) bool {
	switch fields[0] {
	case "IP-CIDR", "RULE-SET":
		if len(fields) < 3 || fields[2] == "" || excludedProviderAction(fields[2]) ||
			!destinationIPOptions(fields[3:]) {
			return false
		}
		if fields[0] == "IP-CIDR" {
			return firewallCIDR.MatchString(fields[1])
		}
		name := providerOperand(fields[:2])
		return name != "" && providers[name].Behavior == "ipcidr"
	case "AND":
		row, reason := groupedRuleRow(line)
		if reason != "" {
			return false
		}
		operands, _, _ := strings.Cut(row, "|")
		for _, operand := range strings.Split(operands, ";") {
			name, fromProvider := strings.CutPrefix(operand, "RULE-SET:")
			if fromProvider && providers[name].Behavior != "ipcidr" {
				return false
			}
		}
		return true
	}
	return false
}

type fakeIPPreviewIssue struct {
	Rule   int    `json:"rule,omitempty"`
	Reason string `json:"reason"`
}

type fakeIPPreview struct {
	CaptureRest bool                 `json:"captureRest"`
	Mode        string               `json:"mode"`
	Entries     []string             `json:"entries"`
	Issues      []fakeIPPreviewIssue `json:"issues"`
	Complete    bool                 `json:"complete"`
}

func previewFakeIPFilter(mode string, captureRest bool, input io.Reader, output io.Writer) error {
	if mode != "rule" && mode != "whitelist" {
		return errors.New("expected fake-ip filter mode: rule or whitelist")
	}
	if captureRest && mode != "rule" {
		return errors.New("capture-rest requires fake-ip filter mode rule")
	}
	data, err := io.ReadAll(io.LimitReader(input, configSourceLimit+1))
	if err != nil {
		return err
	}
	if len(data) > configSourceLimit {
		return errors.New("configuration exceeds preview size limit")
	}
	var config struct {
		Rules     []string
		Providers map[string]fakeIPRuleProvider `yaml:"rule-providers"`
	}
	if err := yaml.Unmarshal(data, &config); err != nil {
		return errors.New("could not read rules and rule-providers from YAML")
	}

	preview := fakeIPPreview{Mode: mode, CaptureRest: captureRest, Entries: []string{}, Issues: []fakeIPPreviewIssue{}, Complete: true}
	seen := make(map[string]bool)
	for i, line := range config.Rules {
		parts := strings.Split(line, ",")
		for j := range parts {
			parts[j] = strings.TrimSpace(parts[j])
		}
		if firewallCoversFakeIPRule(line, parts, config.Providers) {
			continue
		}
		direct := parts[len(parts)-1] == "DIRECT"
		if len(parts) == 2 && parts[0] == "MATCH" && parts[1] != "" {
			if mode == "rule" {
				action := "fake-ip"
				if direct && !captureRest {
					action = "real-ip"
				}
				preview.Entries = append(preview.Entries, "MATCH,"+action)
			} else if !direct {
				preview.Complete = false
				preview.Issues = append(preview.Issues, fakeIPPreviewIssue{i + 1, "whitelist-proxy-fallback"})
			}
			return json.NewEncoder(output).Encode(preview)
		}

		supported, classical := false, false
		if len(parts) == 3 && parts[1] != "" && parts[2] != "" {
			switch parts[0] {
			case "DOMAIN", "DOMAIN-SUFFIX":
				supported = !strings.ContainsAny(parts[1], "*+ \t")
			case "RULE-SET":
				behavior := config.Providers[parts[1]].Behavior
				classical = mode == "rule" && behavior == "classical"
				supported = behavior == "domain" || classical
			}
		}
		if !supported {
			preview.Issues = append(preview.Issues, fakeIPPreviewIssue{i + 1, "connection-rule"})
			if !direct {
				if mode == "rule" {
					break
				}
				preview.Complete = false
			}
			continue
		}

		entry := parts[0] + "," + parts[1]
		if mode == "rule" {
			action := "fake-ip"
			if direct {
				action = "real-ip"
			}
			entry += "," + action
		} else {
			if direct {
				preview.Issues = append(preview.Issues, fakeIPPreviewIssue{i + 1, "whitelist-direct-priority"})
				continue
			}
			switch parts[0] {
			case "DOMAIN":
				entry = parts[1]
			case "DOMAIN-SUFFIX":
				entry = "+." + parts[1]
			case "RULE-SET":
				entry = "RULE-SET:" + parts[1]
			}
		}
		if !seen[entry] {
			preview.Entries = append(preview.Entries, entry)
			seen[entry] = true
		}
		if classical {
			preview.Issues = append(preview.Issues, fakeIPPreviewIssue{i + 1, "classical-domain-only"})
			if !direct {
				// The provider can also match by IP or port. DNS lacks these
				// signals, so subsequent real-ip entries could bypass it.
				break
			}
		}
	}

	if mode == "rule" {
		preview.Entries = append(preview.Entries, "MATCH,fake-ip")
	} else {
		preview.Complete = false
	}
	return json.NewEncoder(output).Encode(preview)
}
