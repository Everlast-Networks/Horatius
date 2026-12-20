package daemon

import (
	"en-horatius/internal/config"
	"en-horatius/internal/detect"
	"en-horatius/internal/inference"
	"en-horatius/internal/outbound"
	"en-horatius/internal/store"
	"fmt"
	"strings"
)

type inferenceStats struct {
	total, classified, uncertain, insufficient, declared, automation, other, scored, deviations uint64
}

func (stats *inferenceStats) add(ds []inference.Decision) {
	for _, decision := range ds {
		stats.total++
		switch decision.Class {
		case "unclassified":
			stats.uncertain++
		case "insufficient_evidence":
			stats.insufficient++
		default:
			stats.classified++
			switch decision.Class {
			case "declared_ai_unverified":
				stats.declared++
			case "automation_suspected", "agent_like_activity":
				stats.automation++
			default:
				stats.other++
			}
		}
		if decision.Features.AutomationScore != nil || decision.Features.CandidateScores != nil {
			stats.scored++
		}
		if len(decision.Features.LocalAnomalies) > 0 {
			stats.deviations++
		}
	}
}

func (stats inferenceStats) publish(stateDB *store.State) {
	_ = stateDB.Status("inference_live_decisions", fmt.Sprintf("Since service start. Saved %d, classified %d, unclassified %d, insufficient evidence %d.", stats.total, stats.classified, stats.uncertain, stats.insufficient))
	_ = stateDB.Status("inference_live_classes", fmt.Sprintf("AI declarations %d, suspected automation %d, other findings %d.", stats.declared, stats.automation, stats.other))
	_ = stateDB.Status("inference_live_scores", fmt.Sprintf("Classifier scores %d, local deviations %d. Counts can overlap. Snapshots may repeat an address.", stats.scored, stats.deviations))
}

func summarisePolicy(cfg config.Config, live bool, values map[string]string) string {
	if !live {
		return "Monitoring only. No Horatius firewall restrictions are being applied."
	}
	parts := []string{"Firewall active."}
	if cfg.Extended != "" && cfg.Extended != "none" {
		parts = append(parts, "Inbound blocklist "+cfg.Extended+".")
	}
	if !cfg.AIEnabled {
		parts = append(parts, "Provider updates off.")
	} else {
		parts = append(parts, "Provider ranges "+values["ai_eligible_prefixes"]+".")
		sync := values["ai_sync"]
		if !strings.HasPrefix(sync, "cycle complete:") {
			parts = append(parts, "Provider sync pending.")
		} else if !strings.HasSuffix(sync, ", 0 quarantined, 0 failed") {
			parts = append(parts, "Check provider sync.")
		}
	}
	if cfg.AIEnabled && cfg.Outbound != "" && cfg.Outbound != "off" {
		parts = append(parts, "Outgoing connections to AI providers restricted ("+outbound.Label(cfg.Outbound)+").")
	}
	if !cfg.Detection.Enabled {
		return strings.Join(append(parts, "Detection off."), " ")
	}
	for _, service := range []string{"http", "ssh"} {
		action := "monitoring"
		reader := values[service+"_health"]
		switch {
		case !strings.HasPrefix(reader, "Reader connected."):
			action = "awaiting log data"
		case cfg.Detection.Enforcement == "automatic":
			if service == "ssh" && cfg.Detection.SSH.Enabled {
				action = "failure rules enabled"
			}
			if service == "http" && cfg.HTTPMode == "direct" && (cfg.Detection.Sensitive.Enabled && cfg.Detection.BlockSensitive || cfg.Detection.Bulk.Enabled && cfg.Detection.BlockBulk || cfg.Detection.Enumeration.Enabled || cfg.Detection.Authentication.Enabled || cfg.Detection.Access.Enabled || cfg.Detection.Identity.Enabled && (cfg.Detection.Identity.DenyClaims || cfg.Detection.Identity.DenyCanary) || canRestrictInferrenceProbes(cfg, false)) {
				action = "restriction rules enabled"
			}
		}
		parts = append(parts, strings.ToUpper(service)+" "+action+".")
	}
	if cfg.Detection.PortScan.Enabled {
		if strings.HasPrefix(values["network_health"], "Reader connected.") {
			if allowRestriction(cfg, "network", "HFR-NET-000001") {
				parts = append(parts, "Port scan restrictions active.")
			} else {
				parts = append(parts, "Port monitoring active. Alerts only.")
			}
		} else {
			parts = append(parts, "Port monitoring awaiting logs.")
		}
	}
	if strings.HasPrefix(values["detector_health"], "degraded") || strings.HasPrefix(values["inference_health"], "Degraded") {
		parts = append(parts, "Check lost observations.")
	}
	return strings.Join(parts, " ")
}

func reportCoverage(stateDB *store.State, cfg config.Config, live bool) {
	rows, err := stateDB.DB.Query("SELECT key,value FROM status WHERE key IN ('ai_eligible_prefixes','ai_sync','http_health','ssh_health','network_health','inference_health','detector_health')")
	if err != nil {
		return
	}
	values := map[string]string{}
	for _, row := range rows {
		values[row[0]] = row[1]
	}
	_ = stateDB.Status("status", summarisePolicy(cfg, live, values))
}

func allowRestriction(cfg config.Config, scope, id string) bool {
	detection := cfg.Detection
	if !cfg.Enforce || !detection.Enabled || detection.Enforcement != "automatic" || scope == "http" && cfg.HTTPMode != "direct" {
		return false
	}
	if scope == "network" {
		return id == "HFR-NET-000001" && detection.PortScan.Enabled && detection.BlockPorts
	}
	if scope != "http" && scope != "ssh" {
		return false
	}
	switch id {
	case "HFR-HTTP-000004":
		return scope == "http" && detection.Sensitive.Enabled && detection.BlockSensitive
	case "HFR-SCRAPE-000001":
		return scope == "http" && detection.Bulk.Enabled && detection.BlockBulk
	case detect.ClaimID:
		return detection.Identity.Enabled && scope == "http" && detection.Identity.DenyClaims
	case detect.SSHClaimID:
		return detection.Identity.Enabled && scope == "ssh" && detection.Identity.SSHClaims == "block"
	case detect.CanaryID:
		return scope == "http" && detection.Identity.Enabled && detection.Identity.DenyCanary
	case "HFR-SSH-000001":
		return scope == "ssh" && detection.SSH.Enabled
	case "HFR-HTTP-000001":
		return scope == "http" && detection.Enumeration.Enabled
	case "HFR-HTTP-000003":
		return scope == "http" && detection.Authentication.Enabled
	case "HFR-HTTP-000002":
		return scope == "http" && detection.Access.Enabled
	case inference.ProbeMissingID, inference.ProbeTargetID:
		return scope == "http" && canRestrictInferrenceProbes(cfg, false)
	case "manual":
		return true
	default:
		return false
	}
}
