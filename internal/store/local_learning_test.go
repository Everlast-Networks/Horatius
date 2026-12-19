package store

import (
	"en-horatius/internal/config"
	"en-horatius/internal/inference"
	"fmt"
	"strings"
	"testing"
	"time"
)

func learningDecision(ip string, now time.Time) inference.Decision {
	rate := 0.4
	score := 0.12
	return inference.Decision{IP: ip, Observed: now, Class: "unclassified", Model: inference.Builtin().ID, Features: inference.Features{AutomationScore: &score, Requests: 20, HTTP: 20, RateHz: &rate, Sequence: &inference.SequenceFeatures{Schema: 1, FreshTiming: true, OrderedTiming: true, DistinctUserAgents: 1, UserAgentSamples: 20, EndpointRequests: 20, UniqueEndpoints: 3, UniqueNamespaces: 1}}}
}

func TestLocalLearningLifecycle(test *testing.T) {
	dir := test.TempDir()
	stateDB, err := OpenState(dir)
	if err != nil {
		test.Fatal(err)
	}
	defer func() { stateDB.DB.Close() }()
	policy := config.DefaultInferrence()
	policy.Mode = "learn"
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	step := func(ds []inference.Decision, now time.Time, want string) {
		test.Helper()
		status, err := stateDB.LearnInferrence(ds, now, policy, "/var/log/http")
		if err != nil || !strings.Contains(status, want) {
			test.Fatalf("%q, %v (want %q)", status, err, want)
		}
	}
	step(nil, start, "Learning: 0")
	decision := learningDecision("192.0.2.1", start.Add(time.Minute))
	step([]inference.Decision{decision, decision}, decision.Observed, "1 eligible")
	decision.Features.Claims = 1
	step([]inference.Decision{decision}, decision.Observed.Add(time.Second), "0 eligible")
	step([]inference.Decision{learningDecision(decision.IP, start.Add(time.Hour))}, start.Add(time.Hour), "0 eligible")
	policy.FinishLearning = true
	step(nil, start.Add(time.Hour), "insufficient eligible")
	policy.FinishLearning = false
	for hour := 1; hour <= 6; hour++ {
		tm := start.Add(time.Duration(hour) * time.Hour)
		var ds []inference.Decision
		for index := 2; index <= 5; index++ {
			ds = append(ds, learningDecision(fmt.Sprintf("192.0.%d.20", index), tm))
		}
		step(ds, tm, "Learning:")
	}
	step(nil, start.Add(6*time.Hour+time.Minute), "24 eligible")
	if err = stateDB.DB.Close(); err != nil {
		test.Fatal(err)
	}
	stateDB, err = OpenState(dir)
	if err != nil {
		test.Fatal(err)
	}
	policy.FinishLearning = true
	step(nil, start.Add(6*time.Hour+2*time.Minute), "Local model active")
	novel := learningDecision("192.0.2.90", start.Add(7*time.Hour))
	novel.Features.Sequence.UniqueEndpoints = 20
	novel.Features.Sequence.UniqueNamespaces = 15
	ds := []inference.Decision{novel}
	step(ds, novel.Observed, "Local model active")
	if len(ds[0].Features.LocalAnomalies) != 2 || ds[0].Class != "unclassified" {
		test.Fatal(ds)
	}
	policy.Mode = "disable"
	ds = []inference.Decision{novel}
	step(ds, novel.Observed, "Inactive")
	if len(ds[0].Features.LocalAnomalies) != 0 {
		test.Fatal(ds)
	}
	policy.Mode = "learn"
	policy.LearningGeneration++
	policy.FinishLearning = false
	step(nil, novel.Observed, "0 eligible")
	step(nil, novel.Observed.Add(learningPeriod), "insufficient eligible")
}

func TestLocalLearningAutomaticCompletion(test *testing.T) {
	stateDB, err := OpenState(test.TempDir())
	if err != nil {
		test.Fatal(err)
	}
	defer stateDB.DB.Close()
	policy := config.DefaultInferrence()
	policy.Mode = "learn"
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	if _, err = stateDB.LearnInferrence(nil, start, policy, "http"); err != nil {
		test.Fatal(err)
	}
	for hour := 1; hour <= 6; hour++ {
		tm := start.Add(time.Duration(hour) * 24 * time.Hour)
		var ds []inference.Decision
		for index := 1; index <= 4; index++ {
			ds = append(ds, learningDecision(fmt.Sprintf("192.0.%d.20", index), tm))
		}
		if _, err = stateDB.LearnInferrence(ds, tm, policy, "http"); err != nil {
			test.Fatal(err)
		}
	}
	status, err := stateDB.LearnInferrence(nil, start.Add(learningPeriod), policy, "http")
	if err != nil || !strings.Contains(status, "Local model active") {
		test.Fatal(status, err)
	}
	rows, err := stateDB.DB.Query("SELECT profile FROM local_learning WHERE id=1")
	if err != nil || len(rows) != 1 || rows[0][0] == "" {
		test.Fatal(rows, err)
	}
	novel := learningDecision("192.0.2.90", start.Add(learningPeriod+time.Minute))
	novel.Features.Sequence.UniqueEndpoints = 20
	novel.Features.Sequence.UniqueNamespaces = 15
	ds := []inference.Decision{novel}
	status, err = stateDB.LearnInferrence(ds, novel.Observed, policy, "http")
	if err != nil || !strings.Contains(status, "Local model active") || len(ds[0].Features.LocalAnomalies) != 2 {
		test.Fatal(status, err, ds)
	}
	status, err = stateDB.LearnInferrence(nil, novel.Observed, policy, "other-http")
	if err != nil || !strings.Contains(status, "0 eligible") {
		test.Fatal(status, err)
	}
}
