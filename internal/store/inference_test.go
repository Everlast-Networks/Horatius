package store

import (
	"en-horatius/internal/inference"
	"testing"
	"time"
)

func TestInferencePersistenceAndExpiry(test *testing.T) {
	dir := test.TempDir()
	stateDB, err := OpenState(dir)
	if err != nil {
		test.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	decision := inference.Decision{IP: "192.0.2.1", Observed: now, Model: inference.Builtin().ID, Class: "automation_suspected", Features: inference.Features{Requests: 20}, Reasons: []string{"Test"}}
	if err = stateDB.SaveInferrenceBatch([]inference.Decision{decision}, now, 24*time.Hour); err != nil {
		test.Fatal(err)
	}
	decision.Features.Requests = 21
	if err = stateDB.SaveInferrenceBatch([]inference.Decision{decision}, now, 24*time.Hour); err != nil {
		test.Fatal(err)
	}
	stateDB.DB.Close()
	stateDB, err = OpenState(dir)
	if err != nil {
		test.Fatal(err)
	}
	defer stateDB.DB.Close()
	rows, err := stateDB.DB.Query("SELECT count(*),features FROM inference_history")
	if err != nil || rows[0][0] != "1" {
		test.Fatal(rows, err)
	}
	if err = stateDB.PruneInferrence(now.Add(25*time.Hour), 24*time.Hour); err != nil {
		test.Fatal(err)
	}
	rows, err = stateDB.DB.Query("SELECT count(*) FROM inference_history")
	if err != nil || rows[0][0] != "0" {
		test.Fatal(rows, err)
	}
}
