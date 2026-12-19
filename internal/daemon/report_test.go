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
	values := map[string]string{"http_health": "Reader connected.", "ssh_health": "Reader connected.", "ai_sync": "cycle complete: 24 accepted, 0 quarantined, 0 failed", "firewall_policy_prefixes": "1393"}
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
