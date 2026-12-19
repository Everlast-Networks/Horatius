package inference

import (
	"math"
	"testing"
)

func TestLocalRobustFitAndMissing(test *testing.T) {
	value := func(number float64) *float64 { return &number }
	var rows []LocalVector
	for index := 0; index < 24; index++ {
		rows = append(rows, LocalVector{value(0.3), value(0), value(0.2), value(0.1), nil})
	}
	rows[0][0] = value(100)
	profile, err := FitLocal(rows, 6)
	if err != nil {
		test.Fatal(err)
	}
	if profile.Metrics[0].Median != 0.3 || profile.Metrics[0].MAD != 0 || profile.Metrics[4].Count != 0 {
		test.Fatal(profile)
	}
	if anomalies := profile.Anomalies(LocalVector{value(3), value(0), value(0.2), value(0.1), value(1)}); len(anomalies) != 1 || anomalies[0] != "request_rate_hz" {
		test.Fatal(anomalies)
	}
	if anomalies := profile.Anomalies(LocalVector{value(math.NaN()), nil, nil, nil, nil}); len(anomalies) != 0 {
		test.Fatal(anomalies)
	}
	if _, err = FitLocal(rows, 5); err == nil {
		test.Fatal("Insufficient hours accepted")
	}
}

func TestLearningThresholdsAndExternalModel(test *testing.T) {
	for _, tc := range []struct {
		score float64
		want  string
	}{
		{math.NaN(), "withheld_no_score"}, {math.Inf(1), "withheld_no_score"},
		{-.01, "withheld_no_score"}, {1.1, "withheld_no_score"},
		{0, "eligible"}, {.299999, "eligible"}, {.3, "withheld_gen1"},
		{.699999, "withheld_gen1"}, {.7, "rejected_gen1"}, {1, "rejected_gen1"},
	} {
		decision := Decision{Class: "unclassified", Features: Features{AutomationScore: &tc.score}}
		if got := LearningAdmission(decision, false); got != tc.want {
			test.Fatalf("%v: %s", tc.score, got)
		}
		if got := LearningAdmission(decision, true); got != "withheld_no_score" {
			test.Fatal("external candidate used for admission")
		}
	}
	low, high := .01, .96
	decision := Decision{Class: "unclassified", Features: Features{AutomationScore: &low, LearningGen1: &high}}
	if LearningAdmission(decision, true) != "rejected_gen1" {
		test.Fatal("independent Gen1 guard missing")
	}
	decision.Features.Claims = 1
	if LearningAdmission(decision, false) != "rejected_evidence" {
		test.Fatal("low score overrode evidence")
	}
}
