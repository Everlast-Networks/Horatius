package inference

import (
	"fmt"
	"math"
	"sort"
)

const LocalMetricCount = 5

var localNames = [LocalMetricCount]string{"request_rate_hz", "client_error_ratio", "endpoint_novelty", "resource_group_ratio", "document_only_ratio"}
var localFloors = [LocalMetricCount]float64{0.5, 0.15, 0.2, 0.2, 0.25}

type LocalVector [LocalMetricCount]*float64

type LocalMetric struct {
	Count  int     `json:"count"`
	Median float64 `json:"median"`
	MAD    float64 `json:"mad"`
	Upper  float64 `json:"upper"`
}
type LocalProfile struct {
	Sources  int                           `json:"sources,omitempty"`
	Networks int                           `json:"networks,omitempty"`
	Quality  string                        `json:"quality,omitempty"`
	Schema   int                           `json:"schema"`
	Samples  int                           `json:"samples"`
	Hours    int                           `json:"hours"`
	Days     int                           `json:"days"`
	Metrics  [LocalMetricCount]LocalMetric `json:"metrics"`
}

func LocalMeasurements(features Features, minimum int, expectAssets bool) (LocalVector, bool) {
	var vector LocalVector
	sequence := features.Sequence
	if features.HTTP < minimum || features.HTTP > maxSamples || features.Requests != features.HTTP || features.SampleLimit || sequence == nil || sequence.Schema != 1 || !sequence.FreshTiming || !sequence.OrderedTiming || sequence.DistinctUserAgents != 1 || sequence.UserAgentSamples != features.HTTP || features.Errors < 0 || features.Errors > features.HTTP || sequence.EndpointRequests < 1 || sequence.EndpointRequests > features.HTTP || sequence.UniqueEndpoints < 1 || sequence.UniqueEndpoints > sequence.EndpointRequests || sequence.UniqueNamespaces < 0 || sequence.UniqueNamespaces > sequence.UniqueEndpoints {
		return vector, false
	}
	val := func(index int, value float64) {
		if finite(value) && value >= 0 {
			vector[index] = &value
		}
	}
	if features.RateHz != nil {
		val(0, *features.RateHz)
	}
	val(1, float64(features.Errors)/float64(features.HTTP))
	val(2, float64(sequence.UniqueEndpoints)/float64(sequence.EndpointRequests))
	val(3, float64(sequence.UniqueNamespaces)/float64(sequence.EndpointRequests))
	if metadata := features.Metadata; expectAssets && metadata != nil && metadata.Samples == features.HTTP && metadata.DocumentTransitions >= 3 && metadata.DocumentOnlyTransitions >= 0 && metadata.DocumentOnlyTransitions <= metadata.DocumentTransitions {
		val(4, float64(metadata.DocumentOnlyTransitions)/float64(metadata.DocumentTransitions))
	}
	return vector, true
}

const (
	AdmitBelow = 0.30
	RejectAt   = 0.70
)

func LearningAdmission(decision Decision, external bool) string {
	if RejectLearning(decision) {
		return "rejected_evidence"
	}
	score := decision.Features.AutomationScore
	if external {
		score = decision.Features.LearningGen1
	}
	switch {
	case score == nil || !finite(*score) || *score < 0 || *score > 1:
		return "withheld_no_score"
	case *score >= RejectAt:
		return "rejected_gen1"
	case *score >= AdmitBelow:
		return "withheld_gen1"
	case decision.Class != "unclassified":
		return "withheld_incomplete"
	default:
		return "eligible"
	}
}

func RejectLearning(decision Decision) bool {
	features := decision.Features
	if features.LearningExcluded || features.Claims > 0 || features.Decoys > 0 || features.Headless > 0 || features.AutomationDeclarations > 0 || features.SSH > 0 || features.Network > 0 || features.ScopeTransitions > 0 {
		return true
	}
	if decision.Class != "unclassified" && decision.Class != "insufficient_evidence" {
		return true
	}
	if sequence := features.Sequence; sequence != nil && (sequence.DistinctTargetPaths > 0 || sequence.DistinctDecoyPaths > 0 || sequence.FetchConflicts > 0 || sequence.DistinctUserAgents > 1) {
		return true
	}
	if metadata := features.Metadata; metadata != nil && (metadata.WebDriver > 0 || metadata.IdentityConflicts > 0 || metadata.FetchConflicts > 0 || metadata.SparseHeaders >= 3) {
		return true
	}
	return false
}

func medianLocal(xs []float64) float64 {
	sort.Float64s(xs)
	count := len(xs)
	if count%2 != 0 {
		return xs[count/2]
	}
	return (xs[count/2-1] + xs[count/2]) / 2
}

func FitLocal(vectors []LocalVector, hours int) (LocalProfile, error) {
	profile := LocalProfile{Schema: 1, Samples: len(vectors), Hours: hours}
	if len(vectors) < 24 || len(vectors) > 4096 || hours < 6 {
		return profile, fmt.Errorf("Need at least 24 eligible source-hour samples across six distinct UTC hours.")
	}
	for index := 0; index < LocalMetricCount; index++ {
		xs := make([]float64, 0, len(vectors))
		for _, vector := range vectors {
			if vector[index] != nil && finite(*vector[index]) && *vector[index] >= 0 && (index == 0 || *vector[index] <= 1) {
				xs = append(xs, *vector[index])
			}
		}
		if len(xs) < 24 {
			continue
		}
		median := medianLocal(xs)
		for offset := range xs {
			xs[offset] = math.Abs(xs[offset] - median)
		}
		mad := medianLocal(xs)
		profile.Metrics[index] = LocalMetric{Count: len(xs), Median: median, MAD: mad, Upper: median + math.Max(localFloors[index], 3.5*mad/0.6745)}
	}
	if profile.Metrics[1].Count < 24 || profile.Metrics[2].Count < 24 || profile.Metrics[3].Count < 24 {
		return profile, fmt.Errorf("Insufficient comparable HTTP measurements.")
	}
	return profile, nil
}

func (profile LocalProfile) Anomalies(vector LocalVector) []string {
	if profile.Schema != 1 || profile.Samples < 24 || profile.Hours < 6 {
		return nil
	}
	var reasons []string
	for index, metric := range profile.Metrics {
		if metric.Count >= 24 && metric.Count <= profile.Samples && finite(metric.Upper) && metric.Upper >= 0 && vector[index] != nil && finite(*vector[index]) && *vector[index] > metric.Upper {
			reasons = append(reasons, localNames[index])
		}
	}
	return reasons
}
