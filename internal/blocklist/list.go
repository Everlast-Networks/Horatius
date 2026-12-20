// Package blocklist supplies reviewed, build-time inbound network policies.
package blocklist

import (
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"sync"
)

const (
	Combined  = "blocklist_countries"
	Selective = "blocklist"
	None      = "none"

	legacySelective = "artex"
	legacyCombined  = "artex_countries"
)

//go:embed blocklist_countries.json
var countryData string

//go:embed blocklist_selective.json
var selectiveData string

type source struct {
	Publisher string `json:"publisher"`
	Reference string `json:"reference"`
}

type group struct {
	Shortname string   `json:"shortname"`
	Enabled   *bool    `json:"enabled"`
	Sources   []source `json:"sources"`
	IPs       []string `json:"ips"`
}

type selectiveFile struct {
	Version int     `json:"version"`
	Groups  []group `json:"groups"`
}

type countryFile struct {
	Version   int                       `json:"version"`
	Source    string                    `json:"country_source"`
	Revision  string                    `json:"country_revision"`
	Countries map[string][]netip.Prefix `json:"countries"`
}

type snapshot struct {
	selective, combined, legacy, legacyCombined []netip.Prefix
}

var load = sync.OnceValues(func() (snapshot, error) { return parse(countryData, selectiveData) })

// Fingerprint binds approval to both files, including their provenance.
func Fingerprint() string { return fingerprint }

var fingerprint = fmt.Sprintf("%x", sha256.Sum256([]byte(countryData+"\x00"+selectiveData)))

func decode(data string, dst any) error {
	d := json.NewDecoder(strings.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return fmt.Errorf("trailing data in blocklist")
	}
	return nil
}

func (g group) prefixes() ([]netip.Prefix, error) {
	if len(g.Sources) == 0 || len(g.IPs) == 0 || len(g.IPs) > 4096 {
		return nil, fmt.Errorf("supply sources and 1 to 4096 IPs")
	}
	for _, src := range g.Sources {
		if strings.TrimSpace(src.Publisher) == "" || strings.TrimSpace(src.Reference) == "" {
			return nil, fmt.Errorf("missing source publisher or reference")
		}
	}
	ps := make([]netip.Prefix, 0, len(g.IPs))
	for _, v := range g.IPs {
		if a, err := netip.ParseAddr(v); err == nil && a.Zone() == "" {
			ps = append(ps, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		p, err := netip.ParsePrefix(v)
		if err != nil {
			return nil, err
		}
		ps = append(ps, p)
	}
	return ps, validate(ps, false)
}

func parse(countries, selective string) (snapshot, error) {
	var c countryFile
	if err := decode(countries, &c); err != nil {
		return snapshot{}, fmt.Errorf("blocklist_countries.json: %w", err)
	}
	if c.Version != 1 || len(c.Countries) != 3 || len(c.Revision) != 40 || strings.TrimSpace(c.Source) == "" {
		return snapshot{}, fmt.Errorf("invalid country manifest")
	}
	var countryPrefixes []netip.Prefix
	for _, code := range []string{"CN", "RU", "IR"} {
		ps := c.Countries[code]
		if err := validate(ps, true); err != nil {
			return snapshot{}, fmt.Errorf("%s: %w", code, err)
		}
		countryPrefixes = append(countryPrefixes, ps...)
	}
	var f selectiveFile
	if err := decode(selective, &f); err != nil {
		return snapshot{}, fmt.Errorf("blocklist_selective.json: %w", err)
	}
	if f.Version != 1 || len(f.Groups) == 0 {
		return snapshot{}, fmt.Errorf("invalid selective manifest")
	}
	var s snapshot
	seen := map[string]bool{}
	for _, g := range f.Groups {
		id := strings.ToLower(strings.TrimSpace(g.Shortname))
		if id == "" || seen[id] {
			return snapshot{}, fmt.Errorf("empty or duplicate shortname %q", g.Shortname)
		}
		seen[id] = true
		ps, err := g.prefixes()
		if err != nil {
			return snapshot{}, fmt.Errorf("group %q: %w", g.Shortname, err)
		}
		if g.Enabled != nil && !*g.Enabled {
			continue
		}
		s.selective = append(s.selective, ps...)
		if id == legacySelective {
			s.legacy = ps
		}
	}
	if len(s.selective) == 0 {
		return snapshot{}, fmt.Errorf("no enabled selective groups, choose none to disable blocking")
	}
	s.selective = union(s.selective)
	s.combined = union(slices.Concat(s.selective, countryPrefixes))
	if len(s.legacy) > 0 {
		s.legacy = union(s.legacy)
		s.legacyCombined = union(slices.Concat(s.legacy, countryPrefixes))
	}
	return s, nil
}

// CIDRs that overlap are necessarily nested. Prefix.Compare puts each parent
// before its descendants. Keep disjoint neighbours separate and never fill gaps.
func union(ps []netip.Prefix) []netip.Prefix {
	slices.SortFunc(ps, netip.Prefix.Compare)
	out := ps[:0]
	for _, p := range ps {
		if len(out) == 0 || !out[len(out)-1].Contains(p.Addr()) {
			out = append(out, p)
		}
	}
	return out
}

var globalIPv6 = netip.MustParsePrefix("2000::/3")

var excluded = func() []netip.Prefix {
	var result []netip.Prefix
	for _, s := range strings.Fields("0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/3 2001:db8::/32 2002::/16 3fff::/20") {
		result = append(result, netip.MustParsePrefix(s))
	}
	return result
}()

func validate(ps []netip.Prefix, country bool) error {
	var v4, v6 bool
	for _, p := range ps {
		a := p.Addr()
		if !p.IsValid() || p != p.Masked() || !a.IsGlobalUnicast() || a.IsPrivate() || a.Is4In6() ||
			a.Is4() && p.Bits() < 10 || a.Is6() && (p.Bits() < 18 || !globalIPv6.Contains(a)) ||
			!country && (a.Is4() && p.Bits() < 24 || a.Is6() && p.Bits() < 48) {
			return fmt.Errorf("invalid blocklist prefix %v", p)
		}
		for _, reserved := range excluded {
			if reserved.Overlaps(p) {
				return fmt.Errorf("reserved blocklist prefix %v", p)
			}
		}
		v4 = v4 || a.Is4()
		v6 = v6 || a.Is6()
	}
	if country && (!v4 || !v6 || len(ps) > 50000) {
		return fmt.Errorf("invalid country prefix count or missing family")
	}
	return nil
}

// SetupMode maps historical choices to the corresponding wizard position.
// Existing configurations keep their original scope until setup is confirmed.
func SetupMode(mode string) string {
	switch mode {
	case legacySelective:
		return Selective
	case legacyCombined:
		return Combined
	}
	return mode
}

// Prefixes returns a private copy of the selected inbound rules.
func Prefixes(mode string) ([]netip.Prefix, error) {
	if mode == "" || mode == None {
		return nil, nil
	}
	s, err := load()
	if err != nil {
		return nil, err
	}
	var ps []netip.Prefix
	switch mode {
	case Selective:
		ps = s.selective
	case Combined:
		ps = s.combined
	case legacySelective:
		ps = s.legacy
	case legacyCombined:
		ps = s.legacyCombined
	default:
		return nil, fmt.Errorf("unknown extended blocklist %q", mode)
	}
	if len(ps) == 0 {
		return nil, fmt.Errorf("legacy group unavailable for %q, review the new policy in setup", mode)
	}
	return slices.Clone(ps), nil
}
