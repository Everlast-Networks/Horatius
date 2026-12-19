package detect

import (
	"en-horatius/internal/config"
	"time"
)

const ClaimID = "HFR-AI-000001"
const SSHClaimID = "HFR-AI-000003"
const CanaryID = "HFR-AI-000002"

type Identity struct {
	policy             config.IdentityPolicy
	enabled, automatic bool
	seen               map[string]time.Time
	nextSweep          time.Time
	Saturated          uint64
}

func NewIdentity(detection config.Detection) *Identity {
	return &Identity{policy: detection.Identity, enabled: detection.Enabled && detection.Identity.Enabled, automatic: detection.Enforcement == "automatic", seen: map[string]time.Time{}}
}

func (identity *Identity) Observe(observation Observation, now time.Time) []Finding {
	if !identity.enabled || (observation.Scope != "http" && (observation.Scope != "ssh" || !observation.ClaimedAI || identity.policy.SSHClaims != "block" && identity.policy.SSHClaims != "observe")) || !observation.IP.IsGlobalUnicast() {
		return nil
	}
	if !now.Before(identity.nextSweep) {
		for key, timestamp := range identity.seen {
			if !now.Before(timestamp) {
				delete(identity.seen, key)
			}
		}
		identity.nextSweep = now.Add(time.Minute)
	}
	var out []Finding
	add := func(id, label string, deny bool) {
		key := observation.IP.String() + "/" + observation.Scope + "/" + id
		if timestamp, ok := identity.seen[key]; ok && now.Before(timestamp) {
			return
		}
		if len(identity.seen) >= 10000 {
			identity.Saturated++
			return
		}
		identity.seen[key] = now.Add(time.Hour)
		var duration time.Duration
		if deny && identity.automatic {
			duration = identity.policy.Ban
		}
		out = append(out, Finding{ID: id, Scope: observation.Scope, Classification: label, Duration: duration})
	}
	if observation.ClaimedAI {
		label := "Declared AI client identity. The claim was not authenticated."
		if observation.ClaimedProduct != "" {
			label = "Declared client product: " + observation.ClaimedProduct + ". The claim was not authenticated."
		}
		if observation.Scope == "ssh" {
			add(SSHClaimID, label, identity.policy.SSHClaims == "block")
			return out
		}
		add(ClaimID, label, identity.policy.DenyClaims)
	}
	for _, canaryPath := range identity.policy.CanaryPaths {
		if observation.Path == canaryPath {
			add(CanaryID, "A configured decoy path was requested. AI involvement was not established.", identity.policy.DenyCanary)
			break
		}
	}
	return out
}
