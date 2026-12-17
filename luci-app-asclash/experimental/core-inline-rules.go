//go:build listparser

package main

import (
	"bytes"
	"strings"

	"gopkg.in/yaml.v3"
)

type coreGeoHints struct{ ip, site, asn bool }

func (h *coreGeoHints) scan(value string) {
	if h.ip && h.site && h.asn {
		return
	}
	value = strings.ToLower(value)
	h.ip = h.ip || strings.Contains(value, "geoip,") || strings.HasPrefix(value, "geoip:")
	h.site = h.site || strings.Contains(value, "geosite,") || strings.HasPrefix(value, "geosite:")
	h.asn = h.asn || strings.Contains(value, "ip-asn,")
}

type plainCoreRuleBlock struct {
	reduced, original []byte
	geo               coreGeoHints
}

var emptyCoreRules = []byte("rules: []\n")

func hasUniqueEmptyRules(root *yaml.Node) bool {
	found := false
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value != "rules" {
			continue
		}
		value := root.Content[i+1]
		if found || value.Kind != yaml.SequenceNode || len(value.Content) != 0 {
			return false
		}
		found = true
	}
	return found
}

// For large plain block lists, preserve their bytes instead of allocating a
// YAML node per rule. A uniform indent and a Clash rule name followed by a
// comma make each row an unambiguous plain scalar. Anything more elaborate
// (quotes, tags, anchors, mapping items, multiline, flow form) uses yaml.v3.
func detachPlainCoreRules(config []byte) plainCoreRuleBlock {
	offset := 0
	var hints coreGeoHints
	start, end, ok := scanPlainCoreRules(len(config), func() ([]byte, int, bool) {
		line, next := coreYAMLLine(config, offset)
		consumed := next - offset
		offset = next
		return line, consumed, true
	}, &hints)
	if !ok {
		return plainCoreRuleBlock{}
	}
	reduced := make([]byte, 0, len(config)-(end-start)+len(emptyCoreRules))
	reduced = append(reduced, config[:start]...)
	reduced = append(reduced, emptyCoreRules...)
	reduced = append(reduced, config[end:]...)
	return plainCoreRuleBlock{reduced: reduced, original: config[start:end], geo: hints}
}

// next provides one LF-delimited line without its newline, and the number
// of bytes consumed. The callback may decline oversized lines or I/O errors.
func scanPlainCoreRules(size int, next func() ([]byte, int, bool), hints *coreGeoHints) (int, int, bool) {
	if size < configBudgetThreshold {
		return 0, 0, false
	}
	start, offset := -1, 0
	for offset < size {
		line, count, ok := next()
		if !ok || count <= 0 {
			return 0, 0, false
		}
		if bytes.Equal(line, []byte("rules:")) {
			start = offset
			offset += count
			break
		}
		offset += count
	}
	if start < 0 {
		return 0, 0, false
	}
	end, indent, rules := offset, 0, 0
	for offset < size {
		line, count, ok := next()
		if !ok || count <= 0 {
			return 0, 0, false
		}
		offset += count
		space := 0
		for space < len(line) && line[space] == ' ' {
			space++
		}
		if space < len(line) && space == 0 {
			// An indentless sequence or indented content after a top-level
			// comment might continue the same YAML entry. Fall back.
			if line[0] == '-' {
				return 0, 0, false
			}
			if line[0] == '#' {
				for offset < size {
					following, n, ok := next()
					if !ok || n <= 0 {
						return 0, 0, false
					}
					offset += n
					trimmed := bytes.TrimSpace(following)
					if len(trimmed) == 0 || trimmed[0] == '#' {
						continue
					}
					if len(trimmed) < len(following) || trimmed[0] == '-' {
						return 0, 0, false
					}
					break
				}
			}
			break
		}
		if space < len(line) {
			if line[space] == '#' {
				// Do not hide invalid encoding/control bytes in a comment.
				for _, ch := range line[space:] {
					if ch < 0x20 || ch > 0x7e {
						return 0, 0, false
					}
				}
			} else {
				if indent == 0 {
					indent = space
				}
				if space != indent || !bytes.HasPrefix(line[space:], []byte("- ")) {
					return 0, 0, false
				}
				rule := line[space+2:]
				if !isPlainCoreRuleScalar(rule) {
					return 0, 0, false
				}
				if hints != nil {
					hints.scan(string(rule))
				}
				rules++
			}
		}
		end = offset
	}
	return start, end, rules > 0 && end-start >= 128<<10
}

func coreYAMLLine(data []byte, start int) ([]byte, int) {
	if i := bytes.IndexByte(data[start:], '\n'); i >= 0 {
		return data[start : start+i], start + i + 1
	}
	return data[start:], len(data)
}

func isPlainCoreRuleScalar(rule []byte) bool {
	name, _, ok := bytes.Cut(rule, []byte(","))
	if !ok || len(name) == 0 || len(name) > 64 || name[0] < 'A' || name[0] > 'Z' {
		return false
	}
	for _, ch := range name {
		if !(ch >= 'A' && ch <= 'Z' || ch == '-' || ch >= '0' && ch <= '9') {
			return false
		}
	}
	for i, ch := range rule {
		if ch < 0x20 || ch > 0x7e || ch == '#' || ch == ':' && (i+1 == len(rule) || rule[i+1] == ' ') {
			return false
		}
	}
	return true
}

func (b plainCoreRuleBlock) restore(out []byte) ([]byte, bool) {
	start := -1
	for i := 0; i < len(out); {
		line, next := coreYAMLLine(out, i)
		if bytes.Equal(line, bytes.TrimSuffix(emptyCoreRules, []byte("\n"))) {
			if start != -1 {
				return nil, false
			}
			start = i
		}
		i = next
	}
	if start < 0 || start+len(emptyCoreRules) > len(out) {
		return nil, false
	}
	result := make([]byte, 0, len(out)-len(emptyCoreRules)+len(b.original))
	result = append(result, out[:start]...)
	result = append(result, b.original...)
	result = append(result, out[start+len(emptyCoreRules):]...)
	return result, true
}
