package firewall

import (
	"en-horatius/internal/blocklist"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestPermanentInboundCoverage(t *testing.T) {
	now := time.Now()
	ps, err := blocklist.Prefixes(blocklist.Combined)
	if err != nil {
		t.Fatal(err)
	}
	p := Policy{Extended: ps, Protected: []netip.Prefix{ps[0]}, OutboundTCP: []uint16{443}, Bans: []Ban{{netip.MustParseAddr("9.9.9.9"), "network", now.Add(time.Minute)}}}
	rendered := Render(p, false, now)
	if strings.Contains(rendered, "daddr @extended") || !strings.Contains(rendered, "network4 { 9.9.9.9 timeout 60s }") || strings.Count(rendered, "add rule inet en_horatius input ") != 17 {
		t.Fatal("wrong direction, timing or structure")
	}
	sets := map[string]map[string]any{}
	var objects []map[string]any
	for _, kind := range []string{"ai", "protected", "extended"} {
		for _, family := range []string{"4", "6"} {
			name := kind + family
			sets[name] = map[string]any{"name": name, "type": "ipv" + family + "_addr"}
			objects = append(objects, map[string]any{"set": sets[name]})
		}
	}
	var v6 netip.Prefix
	for _, entry := range ps {
		suffix := "4"
		if entry.Addr().Is6() {
			suffix = "6"
			v6 = entry
		}
		set := sets["extended"+suffix]
		entries, _ := set["elem"].([]any)
		set["elem"] = append(entries, entry.String())
	}
	sets["protected4"]["elem"] = ps[0].String()
	for _, suffix := range []string{"4", "6"} {
		deny := strings.Index(rendered, "saddr @extended"+suffix+" counter drop")
		protect := strings.Index(rendered, "saddr @protected"+suffix+" return")
		if protect < 0 || deny < protect {
			t.Fatal("missing exception or wrong order")
		}
	}
	if err = verifyCoverage(objects, p); err != nil {
		t.Fatal(err)
	}
	if err = membership(objects, []netip.Prefix{ps[1], v6}); err != nil {
		t.Fatal(err)
	}
	if membership(objects, ps[:1]) == nil {
		t.Fatal("protected address counted as blocked")
	}
	delete(sets["extended6"], "elem")
	if verifyCoverage(objects, p) == nil {
		t.Fatal("IPv6 drift accepted")
	}
}
