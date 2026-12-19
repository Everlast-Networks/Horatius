package firewall

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
)

func outboundRules(policy Policy) []string {
	if len(policy.OutboundTCP)+len(policy.OutboundUDP) == 0 {
		return nil
	}
	rules := []string{`oifname "lo" return`, "ct direction reply return", "ct state related return",
		"ip daddr @protected4 return", "ip6 daddr @protected6 return"}
	if slices.Contains(policy.OutboundTCP, uint16(443)) {
		rules = append(rules, fmt.Sprintf("meta skuid %d tcp dport 443 return", policy.FeedUID))
	}
	for _, pair := range []struct{ proto, set string }{{"ip", "ai4"}, {"ip6", "ai6"}} {
		for index, list := range [][]uint16{policy.OutboundTCP, policy.OutboundUDP} {
			if len(list) == 0 {
				continue
			}
			rules = append(rules, fmt.Sprintf("%s daddr @%s %s dport %s counter drop", pair.proto, pair.set, []string{"tcp", "udp"}[index], ports(list, nil)))
		}
	}
	return rules
}

func ruleTag(rule string) string { return fmt.Sprintf("horatius-out-%x", sha256.Sum256([]byte(rule))) }

func writeOutgoingRules(builder *strings.Builder, policy Policy) {
	rules := outboundRules(policy)
	if len(rules) == 0 {
		return
	}
	fmt.Fprintf(builder, "add chain inet %s output { type filter hook output priority 10; policy accept; }\n", Table)
	for _, rule := range rules {
		fmt.Fprintf(builder, "add rule inet %s output %s comment %q\n", Table, rule, ruleTag(rule))
	}
}

func verifyOutbound(snapshot []map[string]any, policy Policy) error {
	want := outboundRules(policy)
	count, chains := 0, 0
	for _, obj := range snapshot {
		if chain, ok := obj["chain"].(map[string]any); ok && chain["name"] == "output" {
			chains++
		}
		rule, ok := obj["rule"].(map[string]any)
		if !ok || rule["chain"] != "output" {
			continue
		}
		if count >= len(want) || rule["comment"] != ruleTag(want[count]) {
			return fmt.Errorf("Unexpected outbound rule at position %d.", count+1)
		}
		count++
	}
	if count != len(want) || chains > 1 || (chains == 1) != (len(want) > 0) {
		return fmt.Errorf("The output chain differs from the selected policy.")
	}
	return nil
}
