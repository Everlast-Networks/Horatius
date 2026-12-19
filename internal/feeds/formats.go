package feeds

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"net/netip"
	"regexp"
	"strings"
)

func parseFeed(feed Feed, body []byte) ([]netip.Prefix, error) {
	switch feed.Format {
	case "":
		return Parse(body)
	case "claude-outbound-md":
		return parseClaudeMarkdown(body, "Outbound IP addresses")
	case "claude-inbound-md":
		return parseClaudeMarkdown(body, "Inbound IP addresses")
	case "amazon-page":
		return parseAmazon(body)
	default:
		return nil, fmt.Errorf("Unsupported feed format %q", feed.Format)
	}
}

func normaliseProviderRanges(values []string) ([]netip.Prefix, error) {
	entries := make([]map[string]string, 0, len(values))
	for _, value := range values {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return nil, err
		}
		key := "ipv6Prefix"
		if prefix.Addr().Is4() {
			key = "ipv4Prefix"
		}
		entries = append(entries, map[string]string{key: value})
	}
	data, err := json.Marshal(map[string]any{"prefixes": entries})
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

func parseClaudeMarkdown(body []byte, heading string) ([]netip.Prefix, error) {
	var values []string
	active, fenced, family, seen := false, false, 0, 0
	for _, raw := range strings.Split(string(body), "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "## ") {
			if fenced {
				return nil, fmt.Errorf("Unclosed address block")
			}
			active = line == "## "+heading
			if active {
				seen++
			}
			family = 0
			continue
		}
		if !active {
			continue
		}
		if strings.HasPrefix(line, "### ") {
			if fenced {
				return nil, fmt.Errorf("Unclosed address block")
			}
			switch line {
			case "### IPv4":
				family = 4
			case "### IPv6":
				family = 6
			default:
				family = 0
			}
		}
		if strings.HasPrefix(line, "```") {
			if fenced {
				if line != "```" {
					return nil, fmt.Errorf("Invalid fence")
				}
				fenced = false
				continue
			}
			if family == 0 || (line != "```text" && line != "```text wrap" && line != "```") {
				return nil, fmt.Errorf("Unexpected address block")
			}
			fenced = true
			continue
		}
		if fenced && line != "" {
			prefix, err := netip.ParsePrefix(line)
			if err != nil || prefix.Addr().Is4() != (family == 4) {
				return nil, fmt.Errorf("Invalid address in %s", heading)
			}
			values = append(values, line)
		}
	}
	if fenced || seen != 1 {
		return nil, fmt.Errorf("Address section absent or ambiguous")
	}
	return normaliseProviderRanges(values)
}

var preBlock = regexp.MustCompile(`(?is)<pre(?:\s[^>]*)?>(.*?)</pre\s*>`)
var codeBlock = regexp.MustCompile(`(?is)^\s*<code(?:\s[^>]*)?>(.*?)</code\s*>\s*$`)

func parseAmazon(body []byte) ([]netip.Prefix, error) {
	candidates := [][]byte{bytes.TrimSpace(body)}
	if !json.Valid(candidates[0]) {
		candidates = nil
		for _, blockMatch := range preBlock.FindAllSubmatch(body, -1) {
			raw := blockMatch[1]
			if codeMatch := codeBlock.FindSubmatch(raw); codeMatch != nil {
				raw = codeMatch[1]
			}
			candidates = append(candidates, []byte(html.UnescapeString(string(raw))))
		}
	}
	var result []netip.Prefix
	for _, candidate := range candidates {
		var doc struct {
			Prefixes []map[string]string `json:"prefixes"`
		}
		if json.Unmarshal(candidate, &doc) != nil || len(doc.Prefixes) == 0 {
			continue
		}
		if result != nil {
			return nil, fmt.Errorf("Ambiguous Amazon prefix documents")
		}
		values := make([]string, 0, len(doc.Prefixes))
		for _, row := range doc.Prefixes {
			if len(row) != 1 {
				return nil, fmt.Errorf("Unexpected Amazon prefix fields")
			}
			for key, value := range row {
				if key != "ip_prefix" && key != "ipv4Prefix" && key != "ipv6Prefix" {
					return nil, fmt.Errorf("Unknown Amazon prefix field")
				}
				if address, err := netip.ParseAddr(value); err == nil {
					value = netip.PrefixFrom(address, address.BitLen()).String()
				}
				prefix, err := netip.ParsePrefix(value)
				if err != nil || key == "ipv4Prefix" && !prefix.Addr().Is4() || key == "ipv6Prefix" && !prefix.Addr().Is6() {
					return nil, fmt.Errorf("Invalid Amazon prefix")
				}
				values = append(values, value)
			}
		}
		var err error
		result, err = normaliseProviderRanges(values)
		if err != nil {
			return nil, err
		}
	}
	if result == nil {
		return nil, fmt.Errorf("Amazon prefix document was not found")
	}
	return result, nil
}
