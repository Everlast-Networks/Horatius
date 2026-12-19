package inference

import (
	"en-horatius/internal/detect"
	"fmt"
	"time"
)

const ProbeMissingID = "HFR-INFER-000001"
const ProbeTargetID = "HFR-INFER-000002"

func freshProbe(currentSample sample, now time.Time, window time.Duration) bool {
	return currentSample.scope == "http" && currentSample.probePath && currentSample.status >= 100 && currentSample.status <= 599 && !currentSample.event.IsZero() && !currentSample.event.Before(now.Add(-window)) && !currentSample.event.After(now.Add(5*time.Second))
}

func (engine *Engine) analyseProbe(clientState *client, latest sample, now time.Time) (detect.Finding, bool) {
	policy := engine.policy.Probing
	if (latest.status != 404 && !latest.probeTarget) || !freshProbe(latest, now, policy.Window) || (!clientState.lastProbe.IsZero() && now.Sub(clientState.lastProbe) < policy.Window) {
		return detect.Finding{}, false
	}
	missing := map[[32]byte]bool{}
	targets := map[[32]byte]bool{}
	total, errors := 0, 0
	for index := 0; index < clientState.count; index++ {
		currentSample := clientState.samples[(clientState.start+index)%maxSamples]
		if !freshProbe(currentSample, now, policy.Window) {
			continue
		}
		total++
		if currentSample.status == 404 {
			errors++
			missing[currentSample.path] = true
		}
		if currentSample.probeTarget {
			targets[currentSample.path] = true
		}
	}
	var id, reason string
	switch {
	case len(targets) >= policy.MinimumTargetPaths:
		id = ProbeTargetID
		reason = fmt.Sprintf("Suspected probing. %d distinct sensitive or designated paths were requested. Response errors were not required. AI involvement was not established.", len(targets))
	case len(missing) >= policy.MinimumMissingPaths && errors*100 >= policy.MinimumMissingPercentage*total:
		id = ProbeMissingID
		reason = fmt.Sprintf("Suspected enumeration. %d distinct missing paths and %d of %d sampled requests returned HTTP 404. AI involvement was not established.", len(missing), errors, total)
	default:
		return detect.Finding{}, false
	}
	clientState.lastProbe = now
	clientState.probeReason = id + " " + reason
	duration := time.Duration(0)
	if policy.Mode == "enforce" {
		duration = policy.Ban
	}
	return detect.Finding{ID: id, Scope: "http", Classification: reason, Duration: duration}, true
}
