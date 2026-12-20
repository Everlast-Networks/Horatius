package daemon

import (
	"en-horatius/internal/config"
	"en-horatius/internal/detect"
	"en-horatius/internal/inference"
	"strings"
	"testing"
)

func TestPolicyIndependence(test *testing.T) {
	cfg := config.Config{Enforce: true, AIEnabled: true, Detection: config.DefaultDetection(), HTTPMode: "observe"}
	cfg.Detection.Identity.SSHClaims = "block"
	if allowRestriction(cfg, "http", detect.ClaimID) || !allowRestriction(cfg, "ssh", detect.SSHClaimID) {
		test.Fatal("SSH policy depends on HTTP")
	}
	cfg.HTTPMode = "direct"
	if !allowRestriction(cfg, "http", detect.ClaimID) || allowRestriction(cfg, "http", inference.ProbeMissingID) {
		test.Fatal("direct HTTP gates")
	}
	cfg.Detection.Identity.SSHClaims = "observe"
	if allowRestriction(cfg, "ssh", detect.SSHClaimID) || !allowRestriction(cfg, "ssh", "HFR-SSH-000001") {
		test.Fatal("SSH failure rule")
	}
	cfg.Detection.Inference.Mode = "disable"
	cfg.Detection.Inference.Probing.Mode = "enforce"
	if allowRestriction(cfg, "http", inference.ProbeTargetID) || !allowRestriction(cfg, "http", detect.ClaimID) {
		test.Fatal("independent rules")
	}
	cfg.Detection.Identity.Enabled = false
	if allowRestriction(cfg, "http", detect.ClaimID) || allowRestriction(cfg, "network", detect.ClaimID) || allowRestriction(cfg, "ssh", "invented") {
		test.Fatal("unsupported policy")
	}
	values := map[string]string{"http_health": "Reader connected.", "ssh_health": "Reader connected.", "ai_sync": "cycle complete: 24 accepted, 0 quarantined, 0 failed", "ai_eligible_prefixes": "1393"}
	summary := summarisePolicy(cfg, true, values)
	if !strings.Contains(summary, "1393") || !strings.Contains(summary, "HTTP restriction rules enabled") || strings.Contains(summary, "Partial") {
		test.Fatal(summary)
	}
	cfg.Enforce = false
	if allowRestriction(cfg, "ssh", "manual") || !strings.Contains(summarisePolicy(cfg, false, values), "Monitoring only") {
		test.Fatal("monitoring")
	}
}

func TestLiveDecisions(test *testing.T) {
	var stats inferenceStats
	stats.add([]inference.Decision{{Class: "unclassified"}, {Class: "insufficient_evidence"}, {Class: "declared_ai_unverified"}, {Class: "structured_exploration_suspected"}, {Class: "automation_suspected"}})
	if stats.total != 5 || stats.classified != 3 || stats.automation != 1 || stats.uncertain != 1 || stats.insufficient != 1 || stats.declared != 1 || stats.other != 1 {
		test.Fatal(stats)
	}
}

func TestOptionalRestrictionGates(t *testing.T) {
	cfg := config.Config{Enforce: true, Detection: config.DefaultDetection(), HTTPMode: "direct"}
	for _, tc := range []struct {
		scope, id string
		flag      *bool
	}{{"network", "HFR-NET-000001", &cfg.Detection.BlockPorts}, {"http", "HFR-HTTP-000004", &cfg.Detection.BlockSensitive}, {"http", "HFR-SCRAPE-000001", &cfg.Detection.BlockBulk}} {
		if allowRestriction(cfg, tc.scope, tc.id) {
			t.Fatal("unsafe default")
		}
		*tc.flag = true
		if !allowRestriction(cfg, tc.scope, tc.id) {
			t.Fatal(tc.id)
		}
		cfg.HTTPMode = "observe"
		if allowRestriction(cfg, tc.scope, tc.id) != (tc.scope == "network") {
			t.Fatal("proxy gate")
		}
		cfg.HTTPMode = "direct"
		cfg.Enforce = false
		if allowRestriction(cfg, tc.scope, tc.id) {
			t.Fatal("monitoring mode")
		}
		cfg.Enforce = true
	}
}
