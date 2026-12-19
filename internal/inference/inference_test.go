package inference

import (
	"en-horatius/internal/config"
	"en-horatius/internal/detect"
	"fmt"
	"math"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestResearchModelNoFalseAttribution(test *testing.T) {
	model := Builtin()
	if model.Calibrated || len(model.Profiles) != 6 {
		test.Fatal(model)
	}
	features := Features{Requests: 30, HTTP: 30, UniquePaths: 30, Errors: 29, Headless: 10, ExtraHeaderSamples: 30, CHHeadless: 30}
	class, reasons := model.Evaluate(features, 20)
	if class != "automation_suspected" || !strings.Contains(strings.Join(reasons, " "), "Claude, Gemini, ChatGPT") {
		test.Fatal(class, reasons)
	}
	features.Claims = 1
	class, _ = model.Evaluate(features, 20)
	if class != "declared_ai_unverified" {
		test.Fatal(class)
	}
	class, _ = model.Evaluate(Features{Requests: 30, HTTP: 30, UniquePaths: 1}, 20)
	if class != "unclassified" {
		test.Fatal(class)
	}
	class, _ = model.Evaluate(Features{Requests: 1, HTTP: 1, Decoys: 1}, 20)
	if class != "activity_requires_review" {
		test.Fatal(class)
	}
}

func TestTimestampNotReaderArrival(test *testing.T) {
	policy := config.DefaultInferrence()
	engine := New(policy)
	now := time.Now()
	ip := netip.MustParseAddr("192.0.2.1")
	for index := 0; index < 20; index++ {
		engine.Observe(detect.Observation{IP: ip, Scope: "http", Path: "/", EventTime: now, Status: 200}, now.Add(time.Duration(index)*time.Millisecond), false)
	}
	decision := engine.Pending(now, 1)[0]
	if decision.Features.RateHz != nil {
		test.Fatal("same-second timestamps must not fabricate a rate")
	}
	engine = New(policy)
	for index := 0; index < 20; index++ {
		engine.Observe(detect.Observation{IP: ip, Scope: "http", Path: fmt.Sprint(index), EventTime: now.Add(time.Duration(index) * time.Second), Status: 404}, now.Add(time.Duration(index)*time.Millisecond), false)
	}
	decision = engine.Pending(now, 1)[0]
	if decision.Features.RateHz == nil || *decision.Features.RateHz != 1 || decision.Features.AdaptiveTransitions != 19 || *decision.Features.MedianGapSeconds != 1 {
		test.Fatal(decision)
	}
}

func TestInferenceWindowAndBudget(test *testing.T) {
	policy := config.DefaultInferrence()
	policy.MaximumClients = 1
	engine := New(policy)
	now := time.Now()
	firstAddress := netip.MustParseAddr("192.0.2.1")
	secondAddress := netip.MustParseAddr("192.0.2.2")
	for index := 0; index < 150; index++ {
		engine.Observe(detect.Observation{IP: firstAddress, Scope: "http", Path: "/", Status: 200}, now, false)
	}
	engine.Observe(detect.Observation{IP: secondAddress, Scope: "ssh"}, now, false)
	if engine.Saturated != 1 {
		test.Fatal(engine.Saturated)
	}
	decision := engine.Pending(now, 1)[0]
	if decision.Features.Requests != 128 || !decision.Features.SampleLimit {
		test.Fatal(decision)
	}
	engine.Ack(decision.IP)
	engine.Observe(detect.Observation{IP: secondAddress, Scope: "ssh"}, now.Add(policy.Window+time.Minute), false)
	decision = engine.Pending(now.Add(policy.Window+time.Minute), 1)[0]
	if decision.IP != secondAddress.String() || decision.Features.SSH != 1 {
		test.Fatal(decision)
	}
}

func TestInferenceMissingAndOutOfOrder(test *testing.T) {
	engine := New(config.DefaultInferrence())
	now := time.Now()
	address := netip.MustParseAddr("192.0.2.3")
	for index := 0; index < 20; index++ {
		stamp := now.Add(time.Duration(index) * time.Second)
		if index == 15 {
			stamp = now
		}
		engine.Observe(detect.Observation{IP: address, Scope: "http", Status: 200, EventTime: stamp}, now, false)
	}
	decision := engine.Pending(now, 1)[0]
	if decision.Features.RateHz != nil || decision.Features.HTTPAgentSamples != 0 || decision.Features.ExtraHeaderSamples != 0 {
		test.Fatal(decision)
	}
}

func TestTrainingIndependentSplits(test *testing.T) {
	var rows []Labelled
	for classIndex, label := range labels {
		for index := 0; index < 15; index++ {
			split := "train"
			if index >= 10 {
				split = "test"
			}
			features := Features{Requests: 20, HTTP: 20, UniquePaths: 1, HTTPAgentSamples: 20}
			if classIndex == 1 {
				features.UniquePaths = 20
				features.Errors = 20
				features.AdaptiveTransitions = 19
			}
			if classIndex == 2 {
				features.Headless = 20
				features.ExtraHeaderSamples = 20
				features.CHHeadless = 20
			}
			rows = append(rows, Labelled{fmt.Sprintf("%d-%d", classIndex, index), split, label, features})
		}
	}
	candidate, err := Fit(rows)
	if err != nil {
		test.Fatal(err)
	}
	for classIndex := range labels {
		if candidate.Confusion[classIndex][classIndex] != 5 {
			test.Fatal(candidate.Confusion)
		}
	}
	probabilities, err := candidate.Predict(rows[0].Features)
	if err != nil || math.Abs(probabilities[0]+probabilities[1]+probabilities[2]-1) > 1e-9 || candidate.Calibrated {
		test.Fatal(probabilities, err)
	}
	rows[10].Group = rows[0].Group
	if _, err = Fit(rows); err == nil {
		test.Fatal("group leakage accepted")
	}
}

func TestBaselineMissingValues(test *testing.T) {
	first, second := 1.0, 3.0
	baseline := Summarise([]Features{{HTTP: 10, Errors: 5, RateHz: &first}, {HTTP: 10, RateHz: &second}, {SSH: 1}})
	if baseline.Snapshots != 3 || baseline.TimingSnapshots != 2 || *baseline.MedianRateHz != 2 || *baseline.MedianErrorRatio != .25 {
		test.Fatal(baseline)
	}
}
