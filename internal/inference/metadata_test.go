package inference

import (
	"en-horatius/internal/config"
	"en-horatius/internal/detect"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestASNLongestPrefix(test *testing.T) {
	asnDB, err := ReadASN(strings.NewReader("203.0.113.0/24 64500\n203.0.113.128/25 64501\n2001:db8::/32 64502\n"))
	if err != nil {
		test.Fatal(err)
	}
	for ip, expected := range map[string]uint32{"203.0.113.20": 64500, "203.0.113.200": 64501, "2001:db8::1": 64502, "10.0.0.1": 0, "1.1.1.1": 0} {
		if actual := asnDB.Lookup(netip.MustParseAddr(ip)); actual != expected {
			test.Fatalf("%s: %d", ip, actual)
		}
	}
	if _, err = ReadASN(strings.NewReader("203.0.113.0/24 1\n203.0.113.0/24 2\n")); err == nil {
		test.Fatal("Accepted conflicting routes")
	}
}

func TestMetadataAssetsAndHistory(test *testing.T) {
	policy := config.DefaultInferrence()
	policy.ExpectLocalAssets = true
	engine := New(policy)
	now := time.Date(2026, 12, 15, 1, 0, 0, 0, time.UTC)
	for index := 0; index < 5; index++ {
		tm := now.Add(time.Duration(index) * time.Second)
		observation, ok := (detect.HTTPRecord{IP: "192.0.2.2", Time: tm.Format(time.RFC3339Nano), Method: "GET", Path: fmt.Sprintf("/page%d", index), Status: 200, ContentType: "text/html", UserAgent: "Mozilla Firefox/140"}).Observation(false)
		if !ok {
			test.Fatal("Invalid fixture")
		}
		engine.Observe(observation, tm, false)
	}
	decision := engine.Pending(now.Add(6*time.Second), 1)[0]
	if decision.Features.Metadata.DocumentOnlyTransitions != 4 || !strings.Contains(strings.Join(decision.Reasons, " "), "local asset follow-ups") {
		test.Fatalf("Missing asset analysis: %+v", decision)
	}
	baseline := Summarise([]Features{decision.Features})
	if baseline.DocumentOnlySnapshots != 1 || baseline.MetadataSnapshots != 1 {
		test.Fatal(baseline)
	}
}

func TestAssetFollowupDoesNotCountAsMissing(test *testing.T) {
	engine := New(config.DefaultInferrence())
	now := time.Now()
	for index, path := range []string{"/doc", "/a.css", "/doc2", "/a.js", "/doc3"} {
		tm := now.Add(time.Duration(index) * time.Second)
		ct := "text/html"
		if strings.Contains(path, ".") {
			ct = "text/css"
		}
		observation, _ := (detect.HTTPRecord{IP: "192.0.2.2", Time: tm.Format(time.RFC3339Nano), Method: "GET", Path: path, Status: 200, ContentType: ct, UserAgent: "Browser"}).Observation(false)
		engine.Observe(observation, tm, false)
	}
	metadata := engine.Pending(now.Add(5*time.Second), 1)[0].Features.Metadata
	if metadata.AssetFollowups != 2 || metadata.DocumentOnlyTransitions != 0 {
		test.Fatal(metadata)
	}
}

func TestMetadataEvidenceCorrelation(test *testing.T) {
	features := Features{HTTP: 20, Metadata: &MetadataFeatures{Samples: 20, IdentityConflicts: 6, WebDriver: 6}, Sequence: &SequenceFeatures{FreshTiming: true, OrderedTiming: true, DistinctUserAgents: 1, UserAgentSamples: 20, DistinctTargetPaths: 2}}
	category, reasons := metadataClass("structured_exploration_suspected", features, 20, false)
	if category != "agent_like_activity" || reasons == "" {
		test.Fatal(category, reasons)
	}
	features.Sequence.DistinctUserAgents = 2
	category, reasons = metadataClass("structured_exploration_suspected", features, 20, false)
	if category != "structured_exploration_suspected" || reasons != "" {
		test.Fatal("Mixed clients elevated")
	}
}
