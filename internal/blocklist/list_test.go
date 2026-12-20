package blocklist

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestEmbeddedModes(t *testing.T) {
	for _, mode := range []string{None, "", Selective, Combined} {
		ps, err := Prefixes(mode)
		if err != nil {
			t.Fatal(mode, err)
		}
		if mode == None || mode == "" {
			if len(ps) > 0 {
				t.Fatal("unexpected list")
			}
			continue
		}
		if len(ps) == 0 || mode == Combined && len(ps) < 10000 {
			t.Fatal("incomplete snapshot")
		}
		for i := 1; i < len(ps); i++ {
			if ps[i-1].Compare(ps[i]) >= 0 || ps[i-1].Overlaps(ps[i]) {
				t.Fatal("overlap or ordering", ps[i-1], ps[i])
			}
		}
		ps[0] = netip.Prefix{}
		again, _ := Prefixes(mode)
		if !again[0].IsValid() {
			t.Fatal("shared mutable snapshot")
		}
	}
	if _, err := Prefixes("all"); err == nil {
		t.Fatal("invalid mode")
	}
}

const nations = `{"version":1,"country_source":"review","country_revision":"1234567890123456789012345678901234567890",
  "countries":{"CN":["8.8.8.0/24","2600:1::/48"],"RU":["8.8.8.128/25","2600:1::1/128"],
  "IR":["8.8.8.0/24","2600:1::/48"]}}`
const groups = `{"version":1,"groups":[
 {"shortname":"ARTEX","sources":[{"publisher":"test","reference":"one"}],"ips":["8.8.8.1","8.8.8.1/32","2600:1::2"]},
 {"shortname":"Group B","enabled":true,"sources":[{"publisher":"test","reference":"two"}],"ips":["8.8.8.0/26","8.8.8.1","8.8.10.1","2600:1::/64"]},
 {"shortname":"Group C","enabled":false,"sources":[{"publisher":"test","reference":"three"}],"ips":["8.8.9.0/24"]}]}`

func TestOverlapsAndLegacyScope(t *testing.T) {
	s, err := parse(nations, groups)
	if err != nil {
		t.Fatal(err)
	}
	check := func(got []netip.Prefix, expected string) {
		t.Helper()
		var want []netip.Prefix
		for _, p := range strings.Fields(expected) {
			want = append(want, netip.MustParsePrefix(p))
		}
		if !slices.Equal(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
	check(s.combined, "8.8.8.0/24 8.8.10.1/32 2600:1::/48")
	check(s.selective, "8.8.8.0/26 8.8.10.1/32 2600:1::/64")
	check(s.legacy, "8.8.8.1/32 2600:1::2/128")
	check(s.legacyCombined, "8.8.8.0/24 2600:1::/48")
	if SetupMode("artex") != Selective || SetupMode("artex_countries") != Combined {
		t.Fatal("migration")
	}
	if _, err := parse(nations, strings.Replace(groups, "ARTEX", "Different group", 1)); err != nil {
		t.Fatal(err)
	}
}

func TestInvalidEntries(t *testing.T) {
	for _, bad := range []string{"0.0.0.0/0", "127.0.0.1", "8.8.8.1/24", "::ffff:8.8.8.8", "8.0.0.0/8", "bad", "2600::1%eth0", "2600::/32"} {
		if _, err := parse(nations, strings.Replace(groups, "8.8.8.1", bad, 1)); err == nil {
			t.Fatal(bad)
		}
	}
	for _, bad := range []string{groups + "{}", strings.Replace(groups, "Group B", "artex", 1), strings.Replace(groups, "one", " ", 1), strings.Replace(groups, "publisher", "misspelt", 1)} {
		if _, err := parse(nations, bad); err == nil {
			t.Fatal("accepted malformed record")
		}
	}
	if _, err := parse(strings.Replace(nations, "8.8.8.0/24", "0.0.0.0/0", 1), groups); err == nil {
		t.Fatal("accepted unsafe country")
	}
}
