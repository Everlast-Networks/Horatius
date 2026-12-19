package firewall

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestRender(test *testing.T) {
	now := time.Now()
	rules := Render(Policy{AI: []netip.Prefix{netip.MustParsePrefix("8.8.8.0/24"), netip.MustParsePrefix("2001:4860::/48")}, Protected: []netip.Prefix{netip.MustParsePrefix("8.8.8.8/32")}, Bans: []Ban{{netip.MustParseAddr("9.9.9.9"), "ssh", now.Add(time.Minute)}, {netip.MustParseAddr("1.1.1.1"), "http", now.Add(-time.Second)}}}, true, now)
	for _, fragment := range []string{"delete table inet en_horatius", "8.8.8.0/24", "2001:4860::/48", "9.9.9.9 timeout 60s", "tcp dport 22", "ip saddr @protected4 return", "ip saddr @ai4 counter drop"} {
		if !strings.Contains(rules, fragment) {
			test.Fatalf("missing %s", fragment)
		}
	}
	if strings.Contains(rules, "flush ruleset") || strings.Contains(rules, "1.1.1.1") {
		test.Fatal("unsafe or expired rule")
	}
	if strings.Index(rules, "ip saddr @protected4") > strings.Index(rules, "ip saddr @ai4") {
		test.Fatal("protected exception must precede deny")
	}
}
