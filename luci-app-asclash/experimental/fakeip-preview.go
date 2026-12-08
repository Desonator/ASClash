//go:build listparser

package main

import (
	"encoding/json"
	"errors"
	"io"
	"strings"

	"gopkg.in/yaml.v3"
)

type fakeIPPreviewIssue struct {
	Rule   int    `json:"rule,omitempty"`
	Reason string `json:"reason"`
}

type fakeIPPreview struct {
	Mode     string               `json:"mode"`
	Entries  []string             `json:"entries"`
	Issues   []fakeIPPreviewIssue `json:"issues"`
	Complete bool                 `json:"complete"`
}

func previewFakeIPFilter(mode string, input io.Reader, output io.Writer) error {
	if mode != "rule" && mode != "whitelist" {
		return errors.New("expected fake-ip filter mode: rule or whitelist")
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
		Providers map[string]struct{ Behavior string } `yaml:"rule-providers"`
	}
	if err := yaml.Unmarshal(data, &config); err != nil {
		return errors.New("could not read rules and rule-providers from YAML")
	}

	preview := fakeIPPreview{Mode: mode, Entries: []string{}, Issues: []fakeIPPreviewIssue{}, Complete: true}
	seen := make(map[string]bool)
	for i, line := range config.Rules {
		parts := strings.Split(line, ",")
		for j := range parts {
			parts[j] = strings.TrimSpace(parts[j])
		}
		direct := parts[len(parts)-1] == "DIRECT"
		if len(parts) == 2 && parts[0] == "MATCH" && parts[1] != "" {
			if mode == "rule" {
				action := "fake-ip"
				if direct {
					action = "real-ip"
				}
				preview.Entries = append(preview.Entries, "MATCH,"+action)
			} else if !direct {
				preview.Complete = false
				preview.Issues = append(preview.Issues, fakeIPPreviewIssue{i + 1, "whitelist-proxy-fallback"})
			}
			return json.NewEncoder(output).Encode(preview)
		}

		supported := false
		if len(parts) == 3 && parts[1] != "" && parts[2] != "" {
			switch parts[0] {
			case "DOMAIN", "DOMAIN-SUFFIX":
				supported = !strings.ContainsAny(parts[1], "*+ \t")
			case "RULE-SET":
				supported = config.Providers[parts[1]].Behavior == "domain"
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
	}

	if mode == "rule" {
		preview.Entries = append(preview.Entries, "MATCH,fake-ip")
	} else {
		preview.Complete = false
	}
	return json.NewEncoder(output).Encode(preview)
}
