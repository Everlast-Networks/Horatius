package inference

import (
	"en-horatius/internal/config"
	"en-horatius/internal/detect"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestGenericCandidateLoader(test *testing.T) {
	modelPath := filepath.Join(test.TempDir(), "model.json")
	candidate := Candidate{Schema: 1, Kind: "experimental-softmax", Labels: labels}
	candidate.Weights[0][0] = 1
	data, err := json.Marshal(candidate)
	if err != nil {
		test.Fatal(err)
	}
	if err = os.WriteFile(modelPath, data, 0600); err != nil {
		test.Fatal(err)
	}
	engine := New(config.DefaultInferrence())
	if err = engine.LoadCandidate(modelPath); err != nil {
		test.Fatal(err)
	}
	scores, err := engine.candidate.Predict(Features{Requests: 20, HTTP: 20, UniquePaths: 1})
	if err != nil || scores[0] <= scores[1] {
		test.Fatal(scores, err)
	}
	if err = os.WriteFile(modelPath, append(data, []byte("{}")...), 0600); err != nil {
		test.Fatal(err)
	}
	if err = engine.LoadCandidate(modelPath); err == nil {
		test.Fatal("Accepted trailing content")
	}
	if err = os.WriteFile(modelPath, data, 0600); err != nil {
		test.Fatal(err)
	}
	if err = os.Chmod(modelPath, 0666); err != nil {
		test.Fatal(err)
	}
	if err = engine.LoadCandidate(modelPath); err == nil {
		test.Fatal("Accepted writable model")
	}
}

func TestDisabledInferenceWithholdsAllObservations(test *testing.T) {
	policy := config.DefaultInferrence()
	policy.Mode = "disable"
	policy.Probing.Mode = "enforce"
	engine := New(policy)
	now := time.Now()
	for index := 0; index < 20; index++ {
		if _, ok := engine.Observe(detect.Observation{IP: netip.MustParseAddr("192.0.2.1"), Scope: "http", Path: "/.env", Status: 404, EventTime: now}, now, false); ok {
			test.Fatal("Disabled inference requested a ban")
		}
	}
	if len(engine.Pending(now, 64)) != 0 {
		test.Fatal("Disabled inference retained records")
	}
}
