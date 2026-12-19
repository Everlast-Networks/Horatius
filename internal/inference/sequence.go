package inference

import (
	"crypto/sha256"
	"fmt"
	"math"
	"path"
	"strings"
	"time"
)

type SequenceModel struct {
	Schema                    int     `json:"schema"`
	MinimumNamespaces         int     `json:"minimum_namespaces"`
	MinimumSuccessTransitions int     `json:"minimum_success_transitions"`
	MinimumEndpointNovelty    float64 `json:"minimum_endpoint_novelty"`
	MinimumTargetPaths        int     `json:"minimum_target_paths"`
	MinimumHeaderSamples      int     `json:"minimum_header_samples"`
	MinimumHeaderCoverage     float64 `json:"minimum_header_coverage"`
}

func (sequenceModel SequenceModel) valid() bool {
	return sequenceModel.Schema == 1 && sequenceModel.MinimumNamespaces >= 2 && sequenceModel.MinimumNamespaces <= maxSamples && sequenceModel.MinimumSuccessTransitions >= 2 && sequenceModel.MinimumSuccessTransitions < maxSamples && sequenceModel.MinimumEndpointNovelty > 0 && sequenceModel.MinimumEndpointNovelty <= 1 && sequenceModel.MinimumTargetPaths >= 2 && sequenceModel.MinimumTargetPaths <= maxSamples && sequenceModel.MinimumHeaderSamples >= 2 && sequenceModel.MinimumHeaderSamples <= maxSamples && sequenceModel.MinimumHeaderCoverage > 0 && sequenceModel.MinimumHeaderCoverage <= 1
}

type SequenceFeatures struct {
	Schema                    int  `json:"schema"`
	EndpointRequests          int  `json:"endpoint_requests"`
	UniqueEndpoints           int  `json:"unique_endpoints"`
	UniqueNamespaces          int  `json:"unique_namespaces"`
	UniqueSuccessfulEndpoints int  `json:"unique_successful_endpoints"`
	DistinctTargetPaths       int  `json:"distinct_target_paths"`
	DistinctDecoyPaths        int  `json:"distinct_decoy_paths"`
	SuccessfulTargetPaths     int  `json:"successful_target_paths"`
	NewEndpointAfterSuccess   int  `json:"new_endpoint_after_success"`
	NewEndpointAfterError     int  `json:"new_endpoint_after_error"`
	CrossNamespaceTransitions int  `json:"cross_namespace_transitions"`
	Revisits                  int  `json:"revisits"`
	MethodChanges             int  `json:"method_changes"`
	DistinctUserAgents        int  `json:"distinct_user_agents"`
	UserAgentSamples          int  `json:"user_agent_samples"`
	CombinedSamples           int  `json:"combined_samples"`
	RefererPresent            int  `json:"referer_present"`
	FetchMetadataSamples      int  `json:"fetch_metadata_samples"`
	FetchConflicts            int  `json:"fetch_conflicts"`
	OrderedTiming             bool `json:"ordered_timing"`
	FreshTiming               bool `json:"fresh_timing"`
	DistinctTimestamps        int  `json:"distinct_timestamps"`
}

func endpointNamespace(endpoint string) (bool, [32]byte) {
	var zero [32]byte
	if !strings.HasPrefix(endpoint, "/") || strings.HasPrefix(endpoint, "//") || len(endpoint) > 4096 {
		return false, zero
	}
	switch strings.ToLower(path.Ext(endpoint)) {
	case ".css", ".js", ".mjs", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".avif", ".woff", ".woff2", ".ttf", ".otf", ".mp4", ".webm", ".mp3", ".map":
		return false, zero
	}
	segment, _, _ := strings.Cut(strings.TrimPrefix(endpoint, "/"), "/")
	if segment == "" {
		return true, zero
	}
	return true, sha256.Sum256([]byte(segment))
}

func sequenceFeatures(clientState *client) *SequenceFeatures {
	sequence := &SequenceFeatures{Schema: 1, OrderedTiming: true, FreshTiming: true}
	endpoints, namespaces, successes, targets, decoys, targetSuccess, agents := map[[32]byte]bool{}, map[[32]byte]bool{}, map[[32]byte]bool{}, map[[32]byte]bool{}, map[[32]byte]bool{}, map[[32]byte]bool{}, map[[32]byte]bool{}
	var zero [32]byte
	var prev sample
	var previousHTTPTime time.Time
	times := map[time.Time]bool{}
	havePrev := false
	for index := 0; index < clientState.count; index++ {
		currentSample := clientState.samples[(clientState.start+index)%maxSamples]
		if currentSample.scope != "http" {
			continue
		}
		if currentSample.agentDigest != zero {
			agents[currentSample.agentDigest] = true
			sequence.UserAgentSamples++
		}
		if currentSample.fetchMetadata {
			sequence.FetchMetadataSamples++
			if currentSample.fetchConflict {
				sequence.FetchConflicts++
			}
		}
		if currentSample.combined {
			sequence.CombinedSamples++
			if currentSample.referrer {
				sequence.RefererPresent++
			}
		}
		if currentSample.event.IsZero() {
			sequence.OrderedTiming = false
			sequence.FreshTiming = false
		} else {
			if !previousHTTPTime.IsZero() && currentSample.event.Before(previousHTTPTime) {
				sequence.OrderedTiming = false
			}
			if currentSample.event.Before(currentSample.observed.Add(-time.Minute)) || currentSample.event.After(currentSample.observed.Add(5*time.Second)) {
				sequence.FreshTiming = false
			}
			times[currentSample.event.UTC()] = true
		}
		previousHTTPTime = currentSample.event
		if !currentSample.endpoint || currentSample.status < 100 || currentSample.status > 599 {
			continue
		}
		sequence.EndpointRequests++
		seen := endpoints[currentSample.path]
		endpoints[currentSample.path] = true
		if currentSample.namespace != zero {
			namespaces[currentSample.namespace] = true
		}
		successful := currentSample.status >= 200 && currentSample.status < 300
		if successful {
			successes[currentSample.path] = true
		}
		if currentSample.probeTarget {
			targets[currentSample.path] = true
			if successful {
				targetSuccess[currentSample.path] = true
			}
		}
		if currentSample.decoy {
			decoys[currentSample.path] = true
		}
		if havePrev && !prev.event.IsZero() && currentSample.event.After(prev.event) && prev.path != currentSample.path {
			if seen {
				sequence.Revisits++
			}
			if !seen && prev.status >= 200 && prev.status < 300 && successful {
				sequence.NewEndpointAfterSuccess++
			}
			if !seen && prev.status >= 400 && prev.status < 500 {
				sequence.NewEndpointAfterError++
			}
			if currentSample.namespace != zero && prev.namespace != zero && currentSample.namespace != prev.namespace {
				sequence.CrossNamespaceTransitions++
			}
			if prev.method != "" && currentSample.method != "" && prev.method != currentSample.method {
				sequence.MethodChanges++
			}
		}
		prev = currentSample
		havePrev = true
	}
	sequence.UniqueEndpoints = len(endpoints)
	sequence.UniqueNamespaces = len(namespaces)
	sequence.UniqueSuccessfulEndpoints = len(successes)
	sequence.DistinctTargetPaths = len(targets)
	sequence.DistinctDecoyPaths = len(decoys)
	sequence.SuccessfulTargetPaths = len(targetSuccess)
	sequence.DistinctUserAgents = len(agents)
	sequence.DistinctTimestamps = len(times)
	if sequence.EndpointRequests < 2 {
		sequence.OrderedTiming = false
	}
	return sequence
}

func (model Model) analyseSequence(features Features, minimum int) (string, []string) {
	sequence := features.Sequence
	if sequence == nil || sequence.Schema != 1 {
		return "", nil
	}
	var reasons []string
	if sequence.DistinctTargetPaths > 0 {
		reasons = append(reasons, fmt.Sprintf("Requested %d distinct sensitive or designated paths. %d returned a successful HTTP response.", sequence.DistinctTargetPaths, sequence.SuccessfulTargetPaths))
	}
	if sequence.DistinctDecoyPaths > 0 {
		reasons = append(reasons, fmt.Sprintf("Requested %d distinct configured decoy paths.", sequence.DistinctDecoyPaths))
	}
	if sequence.DistinctUserAgents > 1 {
		reasons = append(reasons, "Multiple declared user agents share this address. The source may represent several clients or a changing client. Combined agent attribution was withheld.")
	}
	if sequence.FetchConflicts > 0 {
		reasons = append(reasons, fmt.Sprintf("Observed %d conflicting Fetch Metadata declarations in %d requests with a recognised mode. This can indicate synthetic requests or intermediary modification.", sequence.FetchConflicts, sequence.FetchMetadataSamples))
	}
	if !sequence.OrderedTiming || !sequence.FreshTiming {
		return "", reasons
	}
	if features.SampleLimit || sequence.EndpointRequests < minimum || sequence.EndpointRequests == 0 {
		return "", reasons
	}
	sequenceModel := model.Sequence
	novelty := float64(sequence.UniqueEndpoints) / float64(sequence.EndpointRequests)
	breadth := sequence.UniqueNamespaces >= sequenceModel.MinimumNamespaces && sequence.CrossNamespaceTransitions >= sequenceModel.MinimumSuccessTransitions && novelty >= sequenceModel.MinimumEndpointNovelty
	successExploration := breadth && sequence.NewEndpointAfterSuccess >= sequenceModel.MinimumSuccessTransitions
	errorExploration := breadth && sequence.NewEndpointAfterError >= sequenceModel.MinimumSuccessTransitions
	exploration := successExploration || errorExploration
	if successExploration {
		reasons = append(reasons, fmt.Sprintf("Structured exploration across %d resource groups, with %d transitions to new successful endpoints. HTTP errors were not required. Ordinary automation or navigation may produce similar activity.", sequence.UniqueNamespaces, sequence.NewEndpointAfterSuccess))
	}
	if errorExploration {
		reasons = append(reasons, fmt.Sprintf("Structured exploration across %d resource groups, with %d transitions to new endpoints after HTTP client errors. This does not establish causal adaptation or AI involvement.", sequence.UniqueNamespaces, sequence.NewEndpointAfterError))
	}
	compatible := false
	if features.ExtraHeaderSamples >= sequenceModel.MinimumHeaderSamples && features.HTTP > 0 && float64(features.ExtraHeaderSamples)/float64(features.HTTP) >= sequenceModel.MinimumHeaderCoverage && float64(features.CHHeadless)/float64(features.ExtraHeaderSamples) >= 0.8 {
		ch := float64(features.CHHeadless) / float64(features.ExtraHeaderSamples)
		lang := float64(features.LanguagePresent) / float64(features.ExtraHeaderSamples)
		for _, ref := range model.Profiles {
			if (math.Abs(ch-ref.CHHeadlessRate)+math.Abs(lang-ref.LanguagePresentRate))/2 <= model.ReferenceDistance {
				compatible = true
				break
			}
		}
	}
	consistent := sequence.DistinctUserAgents == 1 && sequence.UserAgentSamples == features.HTTP
	targeted := sequence.DistinctTargetPaths >= sequenceModel.MinimumTargetPaths || sequence.DistinctDecoyPaths >= 2
	fetchPattern := sequence.FetchMetadataSamples >= sequenceModel.MinimumHeaderSamples && features.HTTP > 0 && float64(sequence.FetchMetadataSamples)/float64(features.HTTP) >= sequenceModel.MinimumHeaderCoverage && sequence.FetchConflicts*2 >= sequence.FetchMetadataSamples
	if exploration && (compatible || fetchPattern) && targeted && consistent {
		reasons = append(reasons, "Agent-like activity: compatible research header fingerprint or repeated Fetch Metadata conflicts, consistent declared user agent and targeted sequential exploration. These observations cannot establish AI involvement or hosting location. This finding does not authorise a ban.")
		return "agent_like_activity", reasons
	}
	if exploration {
		return "structured_exploration_suspected", reasons
	}
	return "", reasons
}
