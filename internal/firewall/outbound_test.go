package firewall

import (
	"strings"
	"testing"
	"time"
)

func TestOutboundPlan(test *testing.T) {
	if strings.Contains(Render(Policy{}, false, time.Time{}), "hook output") {
		test.Fatal("unexpected output chain")
	}
	policy := Policy{OutboundTCP: []uint16{80, 443}, OutboundUDP: []uint16{443}, FeedUID: 987}
	rules := Render(policy, true, time.Time{})
	for _, want := range []string{"hook output priority 10", "output ct direction reply return", "output ip daddr @protected4 return", "output ip6 daddr @protected6 return", "output meta skuid 987 tcp dport 443 return", "output ip daddr @ai4 tcp dport { 80, 443 } counter drop", "output ip6 daddr @ai6 udp dport 443 counter drop"} {
		if !strings.Contains(rules, want) {
			test.Fatal(want, rules)
		}
	}
	if strings.Index(rules, "meta skuid") > strings.Index(rules, "output ip daddr @ai4") || strings.Contains(rules, "output ip saddr") || strings.Contains(rules, "flush ruleset") {
		test.Fatal(rules)
	}
	snapshot := []map[string]any{{"chain": map[string]any{"name": "output"}}}
	for _, rule := range outboundRules(policy) {
		snapshot = append(snapshot, map[string]any{"rule": map[string]any{"chain": "output", "comment": ruleTag(rule)}})
	}
	if err := verifyOutbound(snapshot, policy); err != nil {
		test.Fatal(err)
	}
	if verifyOutbound(snapshot[1:], policy) == nil || verifyOutbound(snapshot, Policy{}) == nil || verifyOutbound(snapshot[:len(snapshot)-1], policy) == nil {
		test.Fatal("accepted an incomplete or unexpected output policy")
	}
	policy.OutboundTCP = []uint16{8080}
	policy.OutboundUDP = nil
	rules = Render(policy, false, time.Time{})
	if strings.Contains(rules, "meta skuid") || strings.Contains(rules, "output ip daddr @ai4 udp") {
		test.Fatal(rules)
	}
}
