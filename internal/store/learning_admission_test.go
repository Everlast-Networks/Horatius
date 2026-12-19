package store

import (
	"en-horatius/internal/config"
	"en-horatius/internal/inference"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestLearningAdmissionAndReset(testRun *testing.T) {
	stateDB, err := OpenState(testRun.TempDir())
	if err != nil {
		testRun.Fatal(err)
	}
	defer stateDB.DB.Close()
	policy := config.DefaultInferrence()
	policy.Mode = "learn"
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	ip := "192.0.2.1"
	step := func(minute int, score *float64, expected string) {
		testRun.Helper()
		now := start.Add(time.Duration(minute) * time.Minute)
		ds := []inference.Decision{learningDecision(ip, now)}
		ds[0].Features.AutomationScore = score
		_, err := stateDB.LearnInferrence(ds, now, policy, "http")
		if err != nil || ds[0].Features.LearningAdmission != expected {
			testRun.Fatalf("want %s, got %s, %v", expected, ds[0].Features.LearningAdmission, err)
		}
	}
	low, mid, high := .299999, .30, .70
	step(0, nil, "withheld_no_score")
	step(1, &low, "accepted")
	step(2, &mid, "withheld_gen1")
	step(60, &low, "accepted")
	step(61, &low, "withheld_limit")
	step(120, &low, "accepted")
	step(180, &high, "rejected_gen1")
	step(240, &low, "rejected_history")
	query := func(sql string) string {
		testRun.Helper()
		rows, err := stateDB.DB.Query(sql)
		if err != nil || len(rows) != 1 {
			testRun.Fatal(rows, err)
		}
		return rows[0][0]
	}
	if count := query("SELECT count(*) FROM local_learning_samples"); count != "0" {
		testRun.Fatal(count)
	}
	quality := query("SELECT value FROM status WHERE key='inference_learning_quality'")
	if !strings.Contains(quality, "Accepted 3, withheld 3, rejected 2. Removed 3") {
		testRun.Fatal(quality)
	}
	if err := stateDB.SaveInferrence(learningDecision(ip, start)); err != nil {
		testRun.Fatal(err)
	}
	if err := stateDB.DB.Exec("INSERT INTO bans VALUES('192.0.2.8','http','2030-01-01','test')"); err != nil {
		testRun.Fatal(err)
	}
	if err := stateDB.ResetLearning(); err != nil {
		testRun.Fatal(err)
	}
	for _, table := range []string{"local_learning", "local_learning_samples", "local_learning_counts", "local_learning_rejected"} {
		if query("SELECT count(*) FROM "+table) != "0" {
			testRun.Fatal(table)
		}
	}
	if query("SELECT count(*) FROM inference_history") != "1" || query("SELECT count(*) FROM bans") != "1" {
		testRun.Fatal("reset affected unrelated data")
	}
	step(300, &low, "accepted")
}

func TestLearningRejectsConcentratedTraffic(testRun *testing.T) {
	for _, test := range []struct {
		ip   func(int) string
		want int
	}{
		{func(int) string { return "192.0.2.5" }, 6},
		{func(index int) string { return fmt.Sprintf("192.0.2.%d", index+1) }, 8},
		{func(index int) string { return fmt.Sprintf("2001:db8:12:3::%x", index+1) }, 8},
	} {
		stateDB, err := OpenState(testRun.TempDir())
		if err != nil {
			testRun.Fatal(err)
		}
		policy := config.DefaultInferrence()
		policy.Mode = "learn"
		start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
		for hour := 0; hour < 30; hour++ {
			now := start.Add(time.Duration(hour) * 6 * time.Hour)
			if _, err = stateDB.LearnInferrence([]inference.Decision{learningDecision(test.ip(hour), now)}, now, policy, "http"); err != nil {
				testRun.Fatal(err)
			}
		}
		for _, early := range []bool{true, false} {
			policy.FinishLearning = early
			state, err := stateDB.LearnInferrence(nil, start.Add(8*24*time.Hour), policy, "http")
			if err != nil || !strings.Contains(state, fmt.Sprintf("Learning: %d eligible", test.want)) || !strings.Contains(state, "Waiting for more") {
				testRun.Fatal(state, err)
			}
		}
		stateDB.DB.Close()
	}
}

func TestLearningBeforeActivationAndUpgrade(testRun *testing.T) {
	stateDB, err := OpenState(testRun.TempDir())
	if err != nil {
		testRun.Fatal(err)
	}
	defer stateDB.DB.Close()
	policy := config.DefaultInferrence()
	policy.Mode = "learn"
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	if err := stateDB.DB.Exec("INSERT INTO local_learning VALUES(1, 'legacy', '2026-11-01T00:00:00Z','{}')"); err != nil {
		testRun.Fatal(err)
	}
	for hour := 0; hour < 6; hour++ {
		when := start.Add(time.Duration(hour) * 24 * time.Hour)
		var ds []inference.Decision
		for index := 1; index <= 4; index++ {
			ds = append(ds, learningDecision(fmt.Sprintf("192.0.%d.5", index), when))
		}
		if _, err := stateDB.LearnInferrence(ds, when, policy, "http"); err != nil {
			testRun.Fatal(err)
		}
	}
	now := start.Add(8 * 24 * time.Hour)
	if err := stateDB.DB.Exec("INSERT INTO bans VALUES('192.0.2.5','http','2030-01-01','test')"); err != nil {
		testRun.Fatal(err)
	}
	state, err := stateDB.LearnInferrence(nil, now, policy, "http", netip.MustParsePrefix("192.0.3.0/24"))
	if err != nil || !strings.Contains(state, "Learning: 12 eligible") {
		testRun.Fatal(state, err)
	}
	rows, err := stateDB.DB.Query("SELECT count(*) FROM local_learning_rejected")
	if err != nil || rows[0][0] != "2" {
		testRun.Fatal(rows, err)
	}
}
