package inference

import (
	"crypto/sha256"
	_ "embed"
	"en-horatius/internal/config"
	"en-horatius/internal/detect"
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strings"
	"time"
)

//go:embed model.json
var modelBytes []byte

type ReferenceProfile struct {
	Name                string  `json:"name"`
	CHHeadlessRate      float64 `json:"ch_headless_rate"`
	LanguagePresentRate float64 `json:"language_present_rate"`
}
type Model struct {
	ID                string             `json:"id"`
	Schema            int                `json:"schema"`
	Kind              string             `json:"kind"`
	Calibrated        bool               `json:"calibrated"`
	Source            string             `json:"source"`
	Profiles          []ReferenceProfile `json:"published_header_profiles"`
	ReferenceDistance float64            `json:"reference_distance_limit"`
	SourceTable       string             `json:"source_table"`
	AgentModes        []string           `json:"published_agent_ua_modes"`
	Rate              float64            `json:"minimum_automation_rate_hz"`
	Distinct          float64            `json:"minimum_distinct_ratio"`
	Error             float64            `json:"minimum_error_ratio"`
	Transitions       int                `json:"minimum_adaptive_transitions"`
	Sequence          SequenceModel      `json:"sequence_analysis"`
}

func Builtin() Model {
	var model Model
	if err := json.Unmarshal(modelBytes, &model); err != nil {
		panic(err)
	}
	if model.Schema != 1 || model.ID == "" || model.Calibrated || len(model.AgentModes) != 6 || len(model.Profiles) != 6 || !model.Sequence.valid() {
		panic("Invalid embedded inference model")
	}
	return model
}

func ModelJSON() []byte { return append([]byte(nil), modelBytes...) }

const maxSamples = 128

type sample struct {
	declaredAutomation            bool
	metadata                      detect.Metadata
	observed, event               time.Time
	scope                         string
	path                          [32]byte
	status                        int
	agent, headless, claim, decoy bool
	extra, ch, lang               bool
	probePath, probeTarget        bool
	endpoint                      bool
	namespace, agentDigest        [32]byte
	method                        string
	combined, referrer            bool
	fetchMetadata, fetchConflict  bool
}
type client struct {
	samples      [maxSamples]sample
	start, count int
	last         time.Time
	dirty        bool
	sampleLimit  bool
	lastProbe    time.Time
	lastFinding  time.Time
	probeReason  string
}
type Features struct {
	LearningAdmission      string            `json:"learning_admission,omitempty"`
	LearningGen1           *float64          `json:"learning_gen1_score_uncalibrated,omitempty"`
	AutomationDeclarations int               `json:"automation_declarations,omitempty"`
	LearningExcluded       bool              `json:"learning_excluded,omitempty"`
	LocalAnomalies         []string          `json:"local_anomalies,omitempty"`
	AutomationScore        *float64          `json:"automation_score_uncalibrated,omitempty"`
	CandidateScores        *[3]float64       `json:"candidate_scores_uncalibrated,omitempty"`
	Metadata               *MetadataFeatures `json:"metadata,omitempty"`
	ASN                    uint32            `json:"asn,omitempty"`
	SampleLimit            bool              `json:"sample_limit"`
	Requests               int               `json:"requests"`
	HTTP                   int               `json:"http"`
	SSH                    int               `json:"ssh_failures"`
	Network                int               `json:"network_records"`
	HTTPAgentSamples       int               `json:"http_agent_samples"`
	ExtraHeaderSamples     int               `json:"extra_header_samples"`
	CHHeadless             int               `json:"ch_headless"`
	LanguagePresent        int               `json:"language_present"`
	Headless               int               `json:"headless"`
	Claims                 int               `json:"claims"`
	Decoys                 int               `json:"decoys"`
	UniquePaths            int               `json:"unique_paths"`
	Errors                 int               `json:"errors"`
	AdaptiveTransitions    int               `json:"error_to_different_path"`
	ScopeTransitions       int               `json:"scope_transitions"`
	TimingSamples          int               `json:"timing_samples"`
	MeanGapSeconds         *float64          `json:"mean_gap_seconds"`
	MedianGapSeconds       *float64          `json:"median_gap_seconds"`
	GapCV                  *float64          `json:"gap_cv"`
	RateHz                 *float64          `json:"request_rate_hz"`
	Sequence               *SequenceFeatures `json:"sequence,omitempty"`
}
type Decision struct {
	IP       string    `json:"ip"`
	Observed time.Time `json:"observed"`
	Model    string    `json:"model"`
	Class    string    `json:"class"`
	Reasons  []string  `json:"reasons"`
	Features Features  `json:"features"`
}

func (model Model) Evaluate(features Features, minimum int) (string, []string) {
	var reasons []string
	if features.Claims > 0 {
		reasons = append(reasons, "Recognised AI client identity was declared. It was not authenticated.")
	}
	if features.Decoys > 0 {
		reasons = append(reasons, "A configured decoy was accessed. This does not establish AI involvement.")
	}
	if features.Headless > 0 {
		count := 0
		for _, mode := range model.AgentModes {
			if mode == "headless-chrome" {
				count++
			}
		}
		reasons = append(reasons, fmt.Sprintf("Headless browser declared. %d of %d studied AI frameworks had this modal browser family. Conventional automation can use it too.", count, len(model.AgentModes)))
	}
	automation := features.Headless > 0 || features.AutomationDeclarations > 0
	if features.AutomationDeclarations > 0 {
		reasons = append(reasons, "Recognised declared conventional client or monitor product. This is an unauthenticated automation indicator, not proof of AI involvement.")
	}
	if features.ExtraHeaderSamples >= minimum && features.ExtraHeaderSamples*5 >= features.HTTP*4 {
		ch := float64(features.CHHeadless) / float64(features.ExtraHeaderSamples)
		lang := float64(features.LanguagePresent) / float64(features.ExtraHeaderSamples)
		if ch >= 0.5 {
			automation = true
			var compatible []string
			for _, profile := range model.Profiles {
				distance := (math.Abs(ch-profile.CHHeadlessRate) + math.Abs(lang-profile.LanguagePresentRate)) / 2
				if distance <= model.ReferenceDistance {
					compatible = append(compatible, profile.Name)
				}
			}
			if len(compatible) > 0 {
				reasons = append(reasons, fmt.Sprintf("Header proportions are compatible with these published agent references: %s. No human or conventional-bot likelihood is available. Identity remains unknown.", strings.Join(compatible, ", ")))
			} else {
				reasons = append(reasons, "Repeated headless client hints indicate possible automation.")
			}
		}
	}
	if features.HTTP >= minimum {
		if features.RateHz != nil && *features.RateHz >= model.Rate {
			automation = true
			reasons = append(reasons, "High observed request rate. This is an automation indicator, not an AI-specific fingerprint.")
			if float64(features.UniquePaths)/float64(features.HTTP) >= model.Distinct {
				reasons = append(reasons, "Rapid exploration of distinct resources. Review the navigation pattern. Response errors were not required.")
			}
		}
		if float64(features.UniquePaths)/float64(features.HTTP) >= model.Distinct && float64(features.Errors)/float64(features.HTTP) >= model.Error {
			automation = true
			reasons = append(reasons, "Repeated distinct resource errors indicate systematic enumeration.")
		}
		if features.AdaptiveTransitions >= model.Transitions {
			reasons = append(reasons, "Repeated changes of resource after errors. Intent and AI involvement are unknown.")
		}
	}
	if features.ScopeTransitions > 0 {
		reasons = append(reasons, "More than one protocol was observed from this address. Shared addresses can represent multiple clients.")
	}
	advanced, evidence := model.analyseSequence(features, minimum)
	reasons = append(reasons, evidence...)
	if features.Claims > 0 {
		return "declared_ai_unverified", reasons
	}
	if advanced != "" {
		return advanced, reasons
	}
	if automation {
		return "automation_suspected", reasons
	}
	if features.Decoys > 0 || features.ScopeTransitions > 0 {
		return "activity_requires_review", reasons
	}
	if features.Requests < minimum {
		return "insufficient_evidence", reasons
	}
	return "unclassified", reasons
}

type Engine struct {
	learningGuard *AutomationModel
	candidate     *Candidate
	automation    *AutomationModel
	asn           *ASNDatabase
	policy        config.InferencePolicy
	model         Model
	clients       map[netip.Addr]*client
	Saturated     uint64
	nextSweep     time.Time
	probeTargets  map[string]bool
}

func New(policy config.InferencePolicy) *Engine {
	targets := make(map[string]bool, len(policy.Probing.TargetPaths))
	for _, path := range policy.Probing.TargetPaths {
		targets[path] = true
	}
	engine := &Engine{policy: policy, model: Builtin(), clients: make(map[netip.Addr]*client), probeTargets: targets}
	if policy.Active() && policy.Mode == "learn" && policy.CandidateModel != "" {
		guard := &Engine{}
		if ok, err := guard.LoadBundled(); ok && err == nil {
			engine.learningGuard = guard.automation
		}
	}
	return engine
}

func (engine *Engine) expire(clientState *client, now time.Time) {
	for clientState.count > 0 && now.Sub(clientState.samples[clientState.start].observed) >= engine.policy.Window {
		clientState.start = (clientState.start + 1) % maxSamples
		clientState.count--
	}
}

func (engine *Engine) Observe(observation detect.Observation, now time.Time, decoy bool) (detect.Finding, bool) {
	if !engine.policy.Active() || !observation.IP.IsGlobalUnicast() || (observation.Scope != "http" && observation.Scope != "ssh" && observation.Scope != "network") {
		return detect.Finding{}, false
	}
	if !now.Before(engine.nextSweep) {
		for ip, clientState := range engine.clients {
			if now.Sub(clientState.last) >= engine.policy.Window && !clientState.dirty {
				delete(engine.clients, ip)
			}
		}
		engine.nextSweep = now.Add(time.Minute)
	}
	ip := observation.IP.Unmap()
	currentClient := engine.clients[ip]
	if currentClient == nil {
		if len(engine.clients) >= engine.policy.MaximumClients {
			engine.Saturated++
			return detect.Finding{}, false
		}
		currentClient = &client{}
		engine.clients[ip] = currentClient
	}
	if now.Before(currentClient.last) {
		return detect.Finding{}, false
	}
	engine.expire(currentClient, now)
	if currentClient.count == 0 {
		currentClient.sampleLimit = false
	}
	if currentClient.count == maxSamples {
		currentClient.sampleLimit = true
		currentClient.start = (currentClient.start + 1) % maxSamples
		currentClient.count--
	}
	currentSample := sample{declaredAutomation: observation.AutomationDeclaration, metadata: observation.Metadata, observed: now, event: observation.EventTime, scope: observation.Scope, status: observation.Status, agent: observation.AgentPresent, headless: observation.Headless, claim: observation.ClaimedAI, decoy: decoy, extra: observation.ExtraHeaders, ch: observation.CHHeadless, lang: observation.LanguagePresent}
	if observation.Scope == "http" {
		currentSample.path = sha256.Sum256([]byte(observation.Path))
		currentSample.probePath = strings.HasPrefix(observation.Path, "/") && !strings.HasPrefix(observation.Path, "//")
		currentSample.probeTarget = currentSample.probePath && (engine.probeTargets[observation.Path] || (engine.policy.Probing.IncludeSensitivePaths && detect.SensitivePath(observation.Path)))
		currentSample.endpoint, currentSample.namespace = endpointNamespace(observation.Path)
		if currentSample.probeTarget || decoy {
			currentSample.endpoint = currentSample.probePath
		}
		currentSample.agentDigest, currentSample.method, currentSample.combined, currentSample.referrer = observation.AgentDigest, observation.Method, observation.CombinedFields, observation.ReferrerPresent
		currentSample.fetchMetadata, currentSample.fetchConflict = observation.FetchMetadata, observation.FetchConflict
	}
	currentClient.samples[(currentClient.start+currentClient.count)%maxSamples] = currentSample
	currentClient.count++
	currentClient.last = now
	currentClient.dirty = true
	return engine.analyseProbe(currentClient, currentSample, now)
}

func features(clientState *client) Features {
	features := Features{Requests: clientState.count, SampleLimit: clientState.sampleLimit}
	features.Sequence = sequenceFeatures(clientState)
	features.Metadata = metadataFeatures(clientState)
	paths := map[[32]byte]bool{}
	var prev sample
	var prevHTTP sample
	var sum, sq float64
	var gaps []float64
	ordered := true
	for index := 0; index < clientState.count; index++ {
		currentSample := clientState.samples[(clientState.start+index)%maxSamples]
		if index > 0 && prev.scope != currentSample.scope {
			features.ScopeTransitions++
		}
		prev = currentSample
		switch currentSample.scope {
		case "ssh":
			if currentSample.claim {
				features.Claims++
			} else {
				features.SSH++
			}
		case "network":
			features.Network++
		case "http":
			features.HTTP++
			if currentSample.declaredAutomation {
				features.AutomationDeclarations++
			}
			if currentSample.extra {
				features.ExtraHeaderSamples++
				if currentSample.ch {
					features.CHHeadless++
				}
				if currentSample.lang {
					features.LanguagePresent++
				}
			}
			paths[currentSample.path] = true
			if currentSample.agent {
				features.HTTPAgentSamples++
			}
			if currentSample.headless {
				features.Headless++
			}
			if currentSample.claim {
				features.Claims++
			}
			if currentSample.decoy {
				features.Decoys++
			}
			if currentSample.status >= 400 && currentSample.status < 500 {
				features.Errors++
			}
			if features.HTTP > 1 && prevHTTP.status >= 400 && prevHTTP.status < 500 && prevHTTP.path != currentSample.path {
				features.AdaptiveTransitions++
			}
			if currentSample.event.IsZero() {
				ordered = false
			} else if features.HTTP > 1 {
				if prevHTTP.event.IsZero() || currentSample.event.Before(prevHTTP.event) {
					ordered = false
				} else {
					gap := currentSample.event.Sub(prevHTTP.event).Seconds()
					gaps = append(gaps, gap)
					sum += gap
					sq += gap * gap
					features.TimingSamples++
				}
			}
			prevHTTP = currentSample
		}
	}
	features.UniquePaths = len(paths)
	if ordered && features.TimingSamples >= 9 && sum >= 5 {
		mean := sum / float64(features.TimingSamples)
		cv := math.Sqrt(math.Max(0, sq/float64(features.TimingSamples)-mean*mean)) / mean
		rate := float64(features.TimingSamples) / sum
		sort.Float64s(gaps)
		median := gaps[len(gaps)/2]
		if len(gaps)%2 == 0 {
			median = (median + gaps[len(gaps)/2-1]) / 2
		}
		features.MedianGapSeconds = &median
		features.MeanGapSeconds = &mean
		features.GapCV = &cv
		features.RateHz = &rate
	}
	return features
}

func (engine *Engine) Pending(now time.Time, limit int) []Decision {
	var ips []netip.Addr
	for ip, clientState := range engine.clients {
		if clientState.dirty {
			ips = append(ips, ip)
		}
	}
	sort.Slice(ips, func(index, offset int) bool {
		firstClient, secondClient := engine.clients[ips[index]], engine.clients[ips[offset]]
		if !firstClient.last.Equal(secondClient.last) {
			return firstClient.last.Before(secondClient.last)
		}
		return ips[index].Less(ips[offset])
	})
	if limit < 0 {
		limit = 0
	}
	if len(ips) > limit {
		ips = ips[:limit]
	}
	out := make([]Decision, 0, len(ips))
	for _, ip := range ips {
		clientState := engine.clients[ip]
		observedFeatures := features(clientState)
		class, reasons := engine.model.Evaluate(observedFeatures, engine.policy.MinimumRequests)
		reasons = append(reasons, engine.model.analyseMetadata(observedFeatures, engine.policy.ExpectLocalAssets)...)
		if next, reason := metadataClass(class, observedFeatures, engine.policy.MinimumRequests, engine.policy.ExpectLocalAssets); reason != "" {
			class = next
			reasons = append(reasons, reason)
		}
		if engine.candidate != nil && observedFeatures.Sequence != nil && observedFeatures.Sequence.FreshTiming && observedFeatures.Sequence.OrderedTiming && observedFeatures.Sequence.DistinctUserAgents == 1 && observedFeatures.Sequence.UserAgentSamples == observedFeatures.HTTP && !observedFeatures.SampleLimit {
			if scores, err := engine.candidate.Predict(observedFeatures); err == nil {
				observedFeatures.CandidateScores = &scores
				reasons = append(reasons, "Experimental supervised scores in human, conventional bot, AI agent order. Not calibrated. Advisory only.")
			}
		}
		if (engine.automation != nil || engine.learningGuard != nil) && observedFeatures.HTTP >= engine.policy.MinimumRequests {
			if featureVector, ok := automationVector(clientState, observedFeatures); ok {
				if engine.automation != nil {
					if score, err := engine.automation.Predict(featureVector); err == nil {
						observedFeatures.AutomationScore = &score
						reasons = append(reasons, fmt.Sprintf("Academic automation score: %.3f. Advisory only. This does not establish AI identity.", score))
					}
				}
				if engine.learningGuard != nil {
					if score, err := engine.learningGuard.Predict(featureVector); err == nil {
						observedFeatures.LearningGen1 = &score
					}
				}
			}
		}
		observedFeatures.LearningExcluded = !clientState.lastFinding.IsZero() && now.Sub(clientState.lastFinding) <= engine.policy.Window
		if engine.asn != nil {
			observedFeatures.ASN = engine.asn.Lookup(ip)
		}
		if clientState.probeReason != "" && now.Sub(clientState.lastProbe) <= engine.policy.Window {
			reasons = append(reasons, clientState.probeReason)
		}
		out = append(out, Decision{ip.String(), clientState.last, engine.model.ID, class, reasons, observedFeatures})
	}
	return out
}

func (engine *Engine) Ack(ip string) {
	address, err := netip.ParseAddr(ip)
	if err == nil {
		if clientState := engine.clients[address]; clientState != nil {
			clientState.dirty = false
		}
	}
}

func (engine *Engine) ExcludeLearning(ip netip.Addr, now time.Time) {
	if clientState := engine.clients[ip.Unmap()]; clientState != nil {
		clientState.lastFinding = now
		clientState.dirty = true
	}
}
