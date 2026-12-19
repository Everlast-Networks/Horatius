package feeds

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"en-horatius/internal/config"
	"en-horatius/internal/sqlite"
)

const sailFormat = "sail-draft-00"
const sailSchema = "draft-kelley-webbotauth-sail-00"
const sailService = "claude-agent"
const sailMaxBytes = 512 * 1024
const sailRefresh = 30 * time.Minute

var sailIdentifier = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}$")
var sailKey = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
var sailInteger = regexp.MustCompile(`^\+?(0|[1-9][0-9]*)(_[0-9]+)*$`)

type sailValue struct {
	kind byte
	text string
	list []string
}
type sailTable map[string]sailValue
type sailSnapshot struct {
	prefixes []netip.Prefix
	expires  time.Time
}

func sailLine(line string) (string, error) {
	var quote byte
	for index := 0; index < len(line); index++ {
		character := line[index]
		if quote != 0 {
			if character == '\\' && quote == '"' {
				return "", fmt.Errorf("Unsupported SAIL string escape")
			}
			if character == quote {
				quote = 0
			}
			continue
		}
		if character == '#' {
			return strings.TrimSpace(line[:index]), nil
		}
		if character == '\'' || character == '"' {
			quote = character
		}
	}
	if quote != 0 {
		return "", fmt.Errorf("Unterminated SAIL string")
	}
	return strings.TrimSpace(line), nil
}

func sailString(text string) (string, error) {
	if len(text) < 2 || (text[0] != '"' && text[0] != '\'') || text[len(text)-1] != text[0] {
		return "", fmt.Errorf("Expected SAIL string")
	}
	value := text[1 : len(text)-1]
	if strings.ContainsRune(value, rune(text[0])) || strings.ContainsAny(value, "\r\n") || strings.IndexFunc(value, func(character rune) bool { return character < 32 || character == 127 }) >= 0 {
		return "", fmt.Errorf("Invalid SAIL string")
	}
	return value, nil
}

func sailArray(text string) ([]string, error) {
	if !strings.HasPrefix(text, "[") || !strings.HasSuffix(text, "]") {
		return nil, fmt.Errorf("Invalid SAIL array")
	}
	text = strings.TrimSpace(text[1 : len(text)-1])
	var out []string
	for text != "" {
		if text[0] != '"' && text[0] != '\'' {
			return nil, fmt.Errorf("Expected string in SAIL array")
		}
		end := strings.IndexByte(text[1:], text[0])
		if end < 0 {
			return nil, fmt.Errorf("Unterminated SAIL array string")
		}
		end += 2
		element, err := sailString(text[:end])
		if err != nil {
			return nil, err
		}
		out = append(out, element)
		if len(out) > 5000 {
			return nil, fmt.Errorf("SAIL array limit exceeded")
		}
		text = strings.TrimSpace(text[end:])
		if text == "" {
			break
		}
		if text[0] != ',' {
			return nil, fmt.Errorf("Missing SAIL array separator")
		}
		text = strings.TrimSpace(text[1:])
	}
	return out, nil
}

func sailArrayComplete(text string) bool {
	var quote byte
	for index := 0; index < len(text); index++ {
		character := text[index]
		if quote != 0 {
			if character == quote {
				quote = 0
			}
			continue
		}
		if character == '"' || character == '\'' {
			quote = character
			continue
		}
		if character == ']' {
			return true
		}
	}
	return false
}

func sailTime(text string) (time.Time, error) {
	if len(text) > 10 && (text[10] == ' ' || text[10] == 't') {
		text = text[:10] + "T" + text[11:]
	}
	if strings.HasSuffix(text, "z") {
		text = text[:len(text)-1] + "Z"
	}
	return time.Parse(time.RFC3339Nano, text)
}

func sailParseTables(body []byte) (sailTable, []sailTable, []sailTable, error) {
	if len(body) > sailMaxBytes || !utf8.Valid(body) {
		return nil, nil, nil, fmt.Errorf("Invalid SAIL document encoding or size")
	}
	for _, character := range string(body) {
		if (character < 32 && character != '\r' && character != '\n' && character != '\t') || character == 127 {
			return nil, nil, nil, fmt.Errorf("Invalid SAIL control character")
		}
	}
	root := sailTable{}
	current := root
	var sets, services []sailTable
	lines := strings.Split(strings.ReplaceAll(string(body), "\r\n", "\n"), "\n")
	for index := 0; index < len(lines); index++ {
		line, lineErr := sailLine(lines[index])
		if lineErr != nil {
			return nil, nil, nil, lineErr
		}
		if line == "" {
			continue
		}
		if line == "[[prefix_sets]]" || line == "[[services]]" {
			current = sailTable{}
			if line == "[[prefix_sets]]" {
				sets = append(sets, current)
			} else {
				services = append(services, current)
			}
			if len(sets)+len(services) > 1024 {
				return nil, nil, nil, fmt.Errorf("SAIL table limit exceeded")
			}
			continue
		}
		key, rawValue, ok := strings.Cut(line, "=")
		key = strings.TrimSpace(key)
		rawValue = strings.TrimSpace(rawValue)
		if !ok || !sailKey.MatchString(key) || rawValue == "" {
			return nil, nil, nil, fmt.Errorf("Unsupported SAIL TOML assignment at line %d", index+1)
		}
		if _, ok = current[key]; ok {
			return nil, nil, nil, fmt.Errorf("Duplicate SAIL key %s", key)
		}
		var value sailValue
		switch rawValue[0] {
		case '[':
			var array strings.Builder
			array.WriteString(rawValue)
			moreNeeded := !sailArrayComplete(rawValue)
			for moreNeeded {
				index++
				if index >= len(lines) {
					return nil, nil, nil, fmt.Errorf("Unterminated SAIL array")
				}
				more, err := sailLine(lines[index])
				if err != nil {
					return nil, nil, nil, err
				}
				array.WriteByte('\n')
				array.WriteString(more)
				moreNeeded = !sailArrayComplete(more)
			}
			value.kind = 'a'
			value.list, lineErr = sailArray(array.String())
		case '"', '\'':
			value.kind = 's'
			value.text, lineErr = sailString(rawValue)
		default:
			value.text = rawValue
			if rawValue == "true" || rawValue == "false" {
				value.kind = 'b'
			} else if sailInteger.MatchString(rawValue) {
				value.kind = 'i'
			} else if _, err := sailTime(rawValue); err == nil {
				value.kind = 't'
			} else {
				lineErr = fmt.Errorf("Unsupported SAIL TOML value for %s", key)
			}
		}
		if lineErr != nil {
			return nil, nil, nil, lineErr
		}
		current[key] = value
	}
	return root, sets, services, nil
}

func sailField(table sailTable, key string, kind byte, required bool) (sailValue, error) {
	value, ok := table[key]
	if !ok && !required {
		return sailValue{}, nil
	}
	if !ok || value.kind != kind {
		return sailValue{}, fmt.Errorf("Missing or invalid SAIL field %s", key)
	}
	return value, nil
}

func sailName(table sailTable) (string, error) {
	value, err := sailField(table, "name", 's', true)
	if err != nil || !sailIdentifier.MatchString(value.text) {
		return "", fmt.Errorf("Invalid SAIL identifier")
	}
	return strings.ToLower(value.text), nil
}

func sailPrefixes(table sailTable) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, key := range []string{"ipv4_prefixes", "ipv6_prefixes"} {
		value, err := sailField(table, key, 'a', false)
		if err != nil {
			return nil, err
		}
		for _, entry := range value.list {
			prefix, err := netip.ParsePrefix(entry)
			if err != nil {
				address, err := netip.ParseAddr(entry)
				if err != nil || address.Zone() != "" {
					return nil, fmt.Errorf("Invalid SAIL address %q", entry)
				}
				prefix = netip.PrefixFrom(address, address.BitLen())
			}
			prefix = prefix.Masked()
			if prefix.Addr().Is4() != (key == "ipv4_prefixes") || !config.PublicFeedPrefix(prefix) {
				return nil, fmt.Errorf("Unsafe or wrong-family SAIL prefix %s", prefix)
			}
			for _, excludedRange := range sailExcluded {
				if excludedRange.Overlaps(prefix) {
					return nil, fmt.Errorf("Special-purpose SAIL prefix %s", prefix)
				}
			}
			out = append(out, prefix)
		}
	}
	return out, nil
}

var sailExcluded = func() []netip.Prefix {
	var prefixes []netip.Prefix
	for _, network := range []string{"192.31.196.0/24", "192.175.48.0/24", "192.52.193.0/24", "192.88.99.0/24", "2001::/32", "2001:4:112::/48", "2620:4f:8000::/48", "2001:3::/32", "2001::/23"} {
		prefixes = append(prefixes, netip.MustParsePrefix(network))
	}
	return prefixes
}()

type sailPool struct {
	prefixes              []netip.Prefix
	exclusive, referenced bool
}
type sailNode struct {
	child           [2]*sailNode
	defined, target bool
}

func sailBit(address netip.Addr, index int) int {
	if address.Is4() {
		octets := address.As4()
		return int((octets[index/8] >> uint(7-index%8)) & 1)
	}
	octets := address.As16()
	return int((octets[index/8] >> uint(7-index%8)) & 1)
}

func sailChild(prefix netip.Prefix, bit int) netip.Prefix {
	bits := prefix.Bits()
	address := prefix.Addr()
	if address.Is4() {
		octets := address.As4()
		if bit == 1 {
			octets[bits/8] |= 1 << uint(7-bits%8)
		}
		return netip.PrefixFrom(netip.AddrFrom4(octets), bits+1)
	}
	octets := address.As16()
	if bit == 1 {
		octets[bits/8] |= 1 << uint(7-bits%8)
	}
	return netip.PrefixFrom(netip.AddrFrom16(octets), bits+1)
}

func (node *sailNode) add(prefix netip.Prefix, target bool) {
	for index := 0; index < prefix.Bits(); index++ {
		bit := sailBit(prefix.Addr(), index)
		if node.child[bit] == nil {
			node.child[bit] = &sailNode{}
		}
		node = node.child[bit]
	}
	node.defined = true
	node.target = node.target || target
}

func (node *sailNode) resolve(prefix netip.Prefix, target bool, out *[]string) error {
	if node != nil && node.defined {
		target = node.target
	}
	if node == nil || (node.child[0] == nil && node.child[1] == nil) {
		if target {
			*out = append(*out, prefix.String())
			if len(*out) > 5000 {
				return fmt.Errorf("SAIL resolved prefix limit exceeded")
			}
		}
		return nil
	}
	for index := 0; index < 2; index++ {
		if err := node.child[index].resolve(sailChild(prefix, index), target, out); err != nil {
			return err
		}
	}
	return nil
}

func parseSAIL(body []byte, received time.Time) (sailSnapshot, error) {
	var out sailSnapshot
	root, sets, services, err := sailParseTables(body)
	if err != nil {
		return out, err
	}
	schema, err := sailField(root, "schema", 's', true)
	if err != nil || schema.text != sailSchema {
		return out, fmt.Errorf("Unsupported SAIL schema")
	}
	mod, err := sailField(root, "modified", 't', true)
	if err != nil {
		return out, err
	}
	modified, err := sailTime(mod.text)
	if err != nil || modified.After(received) {
		return out, fmt.Errorf("Invalid or future SAIL modification time")
	}
	expires := received.Add(30 * 24 * time.Hour)
	absolute, hasAbs := root["expires"]
	relative, hasRel := root["expires_after"]
	if !hasAbs && !hasRel {
		return out, fmt.Errorf("SAIL expiry is missing")
	}
	if hasAbs {
		if absolute.kind != 't' {
			return out, fmt.Errorf("Invalid SAIL expiry")
		}
		timestamp, err := sailTime(absolute.text)
		if err != nil || !timestamp.After(modified) {
			return out, fmt.Errorf("Invalid SAIL expiry")
		}
		if timestamp.Before(expires) {
			expires = timestamp
		}
	}
	if hasRel {
		if relative.kind != 'i' {
			return out, fmt.Errorf("Invalid SAIL relative expiry")
		}
		number, err := strconv.ParseUint(strings.TrimPrefix(strings.ReplaceAll(relative.text, "_", ""), "+"), 10, 64)
		if err != nil || number == 0 {
			return out, fmt.Errorf("Invalid SAIL relative expiry")
		}
		if number > 2592000 {
			number = 2592000
		}
		timestamp := received.Add(time.Duration(number) * time.Second)
		if timestamp.Before(expires) {
			expires = timestamp
		}
	}
	if !expires.After(received) {
		return out, fmt.Errorf("SAIL document expired")
	}
	pools := map[string]*sailPool{}
	total := 0
	for _, table := range sets {
		name, err := sailName(table)
		if err != nil {
			return out, err
		}
		if pools[name] != nil {
			return out, fmt.Errorf("Duplicate SAIL prefix set %s", name)
		}
		prefixes, err := sailPrefixes(table)
		if err != nil {
			return out, err
		}
		value, err := sailField(table, "exclusive", 'b', false)
		if err != nil {
			return out, err
		}
		total += len(prefixes)
		pools[name] = &sailPool{prefixes: prefixes, exclusive: value.text == "true"}
	}
	roots := [2]*sailNode{{}, {}}
	add := func(prefix netip.Prefix, target bool) {
		index := 0
		if prefix.Addr().Is6() {
			index = 1
		}
		roots[index].add(prefix, target)
	}
	names := map[string]bool{}
	contributions := 0
	for _, table := range services {
		name, err := sailName(table)
		if err != nil {
			return out, err
		}
		if names[name] {
			return out, fmt.Errorf("Duplicate SAIL service %s", name)
		}
		names[name] = true
		target := name == sailService
		if _, err = sailField(table, "exhaustive", 'b', false); err != nil {
			return out, err
		}
		prefixes, err := sailPrefixes(table)
		if err != nil {
			return out, err
		}
		total += len(prefixes)
		for _, prefix := range prefixes {
			add(prefix, target)
		}
		refs, err := sailField(table, "prefix_sets", 'a', false)
		if err != nil {
			return out, err
		}
		for _, ref := range refs.list {
			pool := pools[strings.ToLower(ref)]
			if !sailIdentifier.MatchString(ref) || pool == nil {
				return out, fmt.Errorf("Unknown SAIL prefix set %q", ref)
			}
			pool.referenced = true
			contributions += len(pool.prefixes)
			if contributions > 20000 {
				return out, fmt.Errorf("SAIL reference expansion limit exceeded")
			}
			for _, prefix := range pool.prefixes {
				add(prefix, target)
			}
		}
	}
	if total > 5000 {
		return out, fmt.Errorf("SAIL document prefix limit exceeded")
	}
	if !names[sailService] {
		return out, fmt.Errorf("Claude-Agent service is absent from SAIL")
	}
	for _, pool := range pools {
		if pool.exclusive && !pool.referenced {
			for _, prefix := range pool.prefixes {
				add(prefix, false)
			}
		}
	}
	var values []string
	for index, prefix := range []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")} {
		if err := roots[index].resolve(prefix, false, &values); err != nil {
			return out, err
		}
	}
	if len(values) > 0 {
		out.prefixes, err = normaliseProviderRanges(values)
		if err != nil {
			return sailSnapshot{}, err
		}
	}
	out.expires = expires.UTC()
	return out, nil
}

func sailValid(db *sqlite.DB, id, fetched string, now time.Time) (bool, error) {
	rows, err := db.Query("SELECT expires FROM sail_validity WHERE id=? AND fetched=?", id, fetched)
	if err != nil {
		return false, err
	}
	if len(rows) != 1 {
		return false, nil
	}
	timestamp, err := time.Parse(time.RFC3339Nano, rows[0][0])
	return err == nil && timestamp.After(now), nil
}

func isSAIL(id string) bool {
	for _, feed := range Registry {
		if feed.ID == id {
			return feed.Format == sailFormat
		}
	}
	return false
}

func cachedSAIL(db *sqlite.DB, id string, now time.Time) ([]netip.Prefix, string, bool, error) {
	rows, err := db.Query("SELECT prefixes,fetched FROM feeds WHERE id=? UNION ALL SELECT prefixes,fetched FROM feed_candidates WHERE id=?", id, id)
	if err != nil {
		return nil, "", false, err
	}
	var newest time.Time
	var value, stamp string
	for _, row := range rows {
		timestamp, err := time.Parse(time.RFC3339Nano, row[1])
		if err == nil && !timestamp.After(now) && timestamp.After(newest) {
			newest = timestamp
			value = row[0]
			stamp = row[1]
		}
	}
	if stamp == "" || now.Sub(newest) >= sailRefresh {
		return nil, "", false, nil
	}
	ok, err := sailValid(db, id, stamp, now)
	if err != nil || !ok {
		return nil, "", false, err
	}
	if value == "" {
		return nil, stamp, true, nil
	}
	prefixes, err := normaliseProviderRanges(strings.Split(value, "\n"))
	if err != nil {
		return nil, "", false, err
	}
	return prefixes, stamp, true, nil
}
