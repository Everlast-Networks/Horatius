package feeds

import (
	"en-horatius/internal/blocklist"
	"en-horatius/internal/config"
	"net/netip"
	"strconv"
	"testing"
)

func TestApprovalReady(test *testing.T) {
	cfg := config.Config{AIEnabled: true, ApprovedAI: map[string][]netip.Prefix{"a": nil, "b": nil}}
	status := map[string]string{"ai_sync": "cycle complete: 2 accepted, 0 quarantined, 0 failed", "feed.a.health": AcceptedStatus, "feed.b.health": AcceptedStatus, "firewall_policy_prefixes": "10", "ai_eligible_prefixes": "10"}
	if err := ApprovalReady(cfg, status); err != nil {
		test.Fatal(err)
	}
	for _, key := range []string{"feed.b.health", "ai_sync", "firewall_policy_prefixes"} {
		old := status[key]
		status[key] = "unknown"
		if ApprovalReady(cfg, status) == nil {
			test.Fatal(key)
		}
		status[key] = old
	}
}

func TestLocalPrefixesCannotReplaceMissingProviders(t *testing.T) {
	cfg := config.Config{AIEnabled: true, Extended: blocklist.Combined, ApprovedAI: map[string][]netip.Prefix{"test": nil}}
	ps, err := blocklist.Prefixes(cfg.Extended)
	if err != nil {
		t.Fatal(err)
	}
	status := map[string]string{"ai_sync": "cycle complete: 1 accepted", "feed.test.health": AcceptedStatus, "ai_eligible_prefixes": "0", "firewall_policy_prefixes": strconv.Itoa(len(ps))}
	if ApprovalReady(cfg, status) == nil {
		t.Fatal("empty provider list accepted")
	}
	status["ai_eligible_prefixes"] = "1"
	if ApprovalReady(cfg, status) == nil {
		t.Fatal("missing provider prefix accepted")
	}
	status["firewall_policy_prefixes"] = strconv.Itoa(len(ps) + 1)
	if err := ApprovalReady(cfg, status); err != nil {
		t.Fatal(err)
	}
}
