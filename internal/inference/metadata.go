package inference

import (
	"fmt"
	"time"
)

type MetadataFeatures struct {
	AcceptPresent           int `json:"accept_present"`
	EncodingPresent         int `json:"encoding_present"`
	LanguagePresent         int `json:"language_present"`
	ClientHintsPresent      int `json:"client_hints_present"`
	FetchSitePresent        int `json:"fetch_site_present"`
	FetchDestPresent        int `json:"fetch_dest_present"`
	Schema                  int `json:"schema"`
	Samples                 int `json:"samples"`
	BrowserClaims           int `json:"browser_claims"`
	SparseHeaders           int `json:"sparse_headers"`
	IdentityConflicts       int `json:"identity_conflicts"`
	FetchConflicts          int `json:"fetch_conflicts"`
	JA3Samples              int `json:"ja3_samples"`
	DistinctJA3             int `json:"distinct_ja3"`
	JA4Samples              int `json:"ja4_samples"`
	DistinctJA4             int `json:"distinct_ja4"`
	HTTP2Samples            int `json:"http2_samples"`
	DistinctHTTP2           int `json:"distinct_http2"`
	HeaderOrderSamples      int `json:"header_order_samples"`
	DistinctHeaderOrders    int `json:"distinct_header_orders"`
	BrowserSamples          int `json:"browser_samples"`
	WebDriver               int `json:"webdriver"`
	SoftwareRenderer        int `json:"software_renderer"`
	ViewportAnomalies       int `json:"viewport_anomalies"`
	Documents               int `json:"documents"`
	Assets                  int `json:"assets"`
	DocumentTransitions     int `json:"document_transitions"`
	DocumentOnlyTransitions int `json:"document_only_transitions"`
	AssetFollowups          int `json:"asset_followups"`
	AssetTimingSamples      int `json:"asset_timing_samples"`
}

func metadataFeatures(clientState *client) *MetadataFeatures {
	metadata := &MetadataFeatures{Schema: 1}
	var zero [32]byte
	sets := [4]map[[32]byte]bool{}
	for index := range sets {
		sets[index] = map[[32]byte]bool{}
	}
	var lastDoc time.Time
	hadAsset := false
	for index := 0; index < clientState.count; index++ {
		currentSample := clientState.samples[(clientState.start+index)%maxSamples]
		if currentSample.scope != "http" || !currentSample.metadata.Present {
			continue
		}
		requestMetadata := currentSample.metadata
		metadata.Samples++
		if requestMetadata.Accept {
			metadata.AcceptPresent++
		}
		if requestMetadata.Encoding {
			metadata.EncodingPresent++
		}
		if requestMetadata.Language {
			metadata.LanguagePresent++
		}
		if requestMetadata.ClientHints {
			metadata.ClientHintsPresent++
		}
		if requestMetadata.Site {
			metadata.FetchSitePresent++
		}
		if requestMetadata.Dest {
			metadata.FetchDestPresent++
		}
		for _, counter := range []struct {
			present bool
			count *int
		}{{requestMetadata.BrowserClaim, &metadata.BrowserClaims}, {requestMetadata.HeaderSparse, &metadata.SparseHeaders}, {requestMetadata.IdentityConflict, &metadata.IdentityConflicts}, {requestMetadata.FetchConflict, &metadata.FetchConflicts}, {requestMetadata.BrowserSample, &metadata.BrowserSamples}, {requestMetadata.WebDriver, &metadata.WebDriver}, {requestMetadata.SoftwareRenderer, &metadata.SoftwareRenderer}, {requestMetadata.ViewportAnomaly, &metadata.ViewportAnomalies}, {requestMetadata.Document, &metadata.Documents}, {requestMetadata.Asset, &metadata.Assets}} {
			if counter.present {
				(*counter.count)++
			}
		}
		for offset, digest := range [4][32]byte{requestMetadata.JA3, requestMetadata.JA4, requestMetadata.HTTP2, requestMetadata.HeaderOrder} {
			if digest != zero {
				sets[offset][digest] = true
				switch offset {
				case 0:
					metadata.JA3Samples++
				case 1:
					metadata.JA4Samples++
				case 2:
					metadata.HTTP2Samples++
				case 3:
					metadata.HeaderOrderSamples++
				}
			}
		}
		if currentSample.event.IsZero() || currentSample.event.Before(currentSample.observed.Add(-time.Minute)) || currentSample.event.After(currentSample.observed.Add(5*time.Second)) {
			lastDoc = time.Time{}
			continue
		}
		if !lastDoc.IsZero() && currentSample.event.Before(lastDoc) {
			lastDoc = time.Time{}
		}
		if requestMetadata.Document {
			if !lastDoc.IsZero() && currentSample.event.After(lastDoc) && currentSample.event.Sub(lastDoc) <= 30*time.Second {
				metadata.DocumentTransitions++
				if !hadAsset {
					metadata.DocumentOnlyTransitions++
				}
			}
			lastDoc = currentSample.event
			hadAsset = false
		} else if requestMetadata.Asset && !lastDoc.IsZero() && currentSample.event.After(lastDoc) && currentSample.event.Sub(lastDoc) <= 10*time.Second {
			metadata.AssetTimingSamples++
			if !hadAsset {
				metadata.AssetFollowups++
				hadAsset = true
			}
		}
	}
	metadata.DistinctJA3 = len(sets[0])
	metadata.DistinctJA4 = len(sets[1])
	metadata.DistinctHTTP2 = len(sets[2])
	metadata.DistinctHeaderOrders = len(sets[3])
	if metadata.Samples == 0 {
		return nil
	}
	return metadata
}

func (model Model) analyseMetadata(features Features, expectAssets bool) []string {
	metadata := features.Metadata
	if metadata == nil {
		return nil
	}
	var reasons []string
	if metadata.JA3Samples+metadata.JA4Samples+metadata.HTTP2Samples+metadata.HeaderOrderSamples > 0 {
		reasons = append(reasons, fmt.Sprintf("Measured fingerprints: JA3 %d, JA4 %d, HTTP/2 %d, header order %d samples. Compare these fingerprints with a trusted reference to identify the client.", metadata.JA3Samples, metadata.JA4Samples, metadata.HTTP2Samples, metadata.HeaderOrderSamples))
	}
	if metadata.SparseHeaders >= 3 {
		reasons = append(reasons, "Repeated sparse HTTP metadata despite a browser declaration. Missing headers can be legitimate.")
	}
	if metadata.IdentityConflicts >= 2 {
		reasons = append(reasons, "Repeated contradictory browser declarations.")
	}
	if metadata.WebDriver > 0 {
		reasons = append(reasons, "Browser telemetry declares WebDriver automation. The client report is not authenticated.")
	}
	if metadata.SoftwareRenderer > 0 || metadata.ViewportAnomalies > 0 {
		reasons = append(reasons, "Browser environment observations require context. Virtual desktops and accessibility tools may show similar characteristics.")
	}
	if expectAssets && metadata.DocumentTransitions >= 3 && metadata.DocumentOnlyTransitions*4 >= metadata.DocumentTransitions*3 && metadata.Samples == features.HTTP && features.Sequence != nil && features.Sequence.OrderedTiming && features.Sequence.FreshTiming && !features.SampleLimit && features.Sequence.DistinctUserAgents == 1 {
		reasons = append(reasons, "Repeated document navigation without observed local asset follow-ups. Caching and external assets may explain this.")
	}
	return reasons
}

func metadataClass(class string, features Features, minimum int, expectAssets bool) (string, string) {
	metadata := features.Metadata
	sequence := features.Sequence
	if metadata == nil || sequence == nil || features.SampleLimit || features.HTTP < minimum || metadata.Samples != features.HTTP || !sequence.FreshTiming || !sequence.OrderedTiming || sequence.DistinctUserAgents != 1 || sequence.UserAgentSamples != features.HTTP {
		return class, ""
	}
	if class == "declared_ai_unverified" || class == "agent_like_activity" {
		return class, ""
	}
	contradictory := metadata.IdentityConflicts >= 3 || metadata.FetchConflicts >= 3
	automation := metadata.WebDriver >= 3 || metadata.SparseHeaders >= 3
	assetGap := expectAssets && metadata.DocumentTransitions >= 3 && metadata.DocumentOnlyTransitions*4 >= metadata.DocumentTransitions*3
	if class == "structured_exploration_suspected" && (sequence.DistinctTargetPaths >= 2 || sequence.DistinctDecoyPaths >= 2) && contradictory && (automation || assetGap) {
		return "agent_like_activity", "Targeted ordered exploration coincides with repeated client metadata contradictions and supporting automation evidence. AI identity remains unconfirmed."
	}
	if contradictory && (automation || assetGap) && (class == "unclassified" || class == "automation_suspected" || class == "activity_requires_review") {
		return "client_fingerprint_inconsistent", "Repeated client inconsistencies coincide with supporting automation evidence. Review source attribution and legitimate automation before taking action."
	}
	return class, ""
}
