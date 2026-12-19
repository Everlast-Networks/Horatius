package feeds

import (
	"en-horatius/internal/config"
	"net/netip"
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
