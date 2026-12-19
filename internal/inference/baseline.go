package inference

import (
	"math"
	"sort"
)

type Baseline struct {
	MetadataSnapshots          int      `json:"metadata_snapshots"`
	FingerprintSnapshots       int      `json:"fingerprint_snapshots"`
	DocumentOnlySnapshots      int      `json:"document_only_snapshots"`
	BrowserAutomationSnapshots int      `json:"browser_automation_snapshots"`
	DistinctASNs               int      `json:"distinct_asns"`
	Snapshots                  int      `json:"snapshots"`
	SequenceSnapshots          int      `json:"sequence_snapshots"`
	TargetedSnapshots          int      `json:"targeted_snapshots"`
	DecoySnapshots             int      `json:"decoy_snapshots"`
	MaxResourceGroups          int      `json:"max_resource_groups"`
	MedianEndpointNovelty      *float64 `json:"median_endpoint_novelty"`
	TimingSnapshots            int      `json:"timing_snapshots"`
	MedianRateHz               *float64 `json:"median_rate_hz"`
	P90RateHz                  *float64 `json:"p90_rate_hz"`
	MedianErrorRatio           *float64 `json:"median_error_ratio"`
}

func Summarise(fs []Features) Baseline {
	baseline := Baseline{Snapshots: len(fs)}
	var rates, errors, novelty []float64
	asns := map[uint32]bool{}
	for _, features := range fs {
		if features.ASN != 0 {
			asns[features.ASN] = true
		}
		if metadata := features.Metadata; metadata != nil && metadata.Schema == 1 {
			baseline.MetadataSnapshots++
			if metadata.JA3Samples+metadata.JA4Samples+metadata.HTTP2Samples+metadata.HeaderOrderSamples > 0 {
				baseline.FingerprintSnapshots++
			}
			if metadata.DocumentTransitions >= 3 && metadata.DocumentOnlyTransitions*4 >= metadata.DocumentTransitions*3 {
				baseline.DocumentOnlySnapshots++
			}
			if metadata.WebDriver > 0 {
				baseline.BrowserAutomationSnapshots++
			}
		}
		if sequence := features.Sequence; sequence != nil && sequence.Schema == 1 {
			baseline.SequenceSnapshots++
			if sequence.DistinctTargetPaths > 0 {
				baseline.TargetedSnapshots++
			}
			if sequence.DistinctDecoyPaths > 0 {
				baseline.DecoySnapshots++
			}
			if sequence.UniqueNamespaces > baseline.MaxResourceGroups {
				baseline.MaxResourceGroups = sequence.UniqueNamespaces
			}
			if sequence.EndpointRequests > 0 && sequence.UniqueEndpoints >= 0 && sequence.UniqueEndpoints <= sequence.EndpointRequests {
				novelty = append(novelty, float64(sequence.UniqueEndpoints)/float64(sequence.EndpointRequests))
			}
		}
		if features.RateHz != nil && finite(*features.RateHz) && *features.RateHz >= 0 {
			rates = append(rates, *features.RateHz)
		}
		if features.HTTP > 0 && features.Errors >= 0 && features.Errors <= features.HTTP {
			errors = append(errors, float64(features.Errors)/float64(features.HTTP))
		}
	}
	baseline.DistinctASNs = len(asns)
	baseline.TimingSnapshots = len(rates)
	sort.Float64s(rates)
	sort.Float64s(errors)
	sort.Float64s(novelty)
	quantile := func(values []float64, probability float64) *float64 {
		if len(values) == 0 {
			return nil
		}
		position := probability * float64(len(values)-1)
		lower := int(math.Floor(position))
		upper := int(math.Ceil(position))
		estimate := values[lower] + (position-float64(lower))*(values[upper]-values[lower])
		return &estimate
	}
	baseline.MedianRateHz = quantile(rates, 0.5)
	baseline.P90RateHz = quantile(rates, 0.9)
	baseline.MedianErrorRatio = quantile(errors, 0.5)
	baseline.MedianEndpointNovelty = quantile(novelty, 0.5)
	return baseline
}
