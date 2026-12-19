package gen2

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"en-horatius/internal/modelid"
)

const pin21 = "f4210821c32ab0ea1f80863a4dfd98f6c7c804eb4bcbf3788f7c717bb49c6a7e"
const pin22 = "4549b504796dfae79fd3c7f202977b6c310ae255eae72d14844d586cdddc602b"

func TestCatalogue(test *testing.T) {
	dir := test.TempDir()
	raw, err := os.ReadFile("../../models/ml-horatius-v2_1-prototype.json")
	if err != nil {
		test.Fatal(err)
	}
	name := "ml-horatius-v2_9-trial.json"
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		test.Fatal(err)
	}
	if err := os.Symlink(path, filepath.Join(dir, "ml-horatius-v2-link.json")); err != nil {
		test.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ml-horatius-v2-bad.json"), []byte("{}"), 0600); err != nil {
		test.Fatal(err)
	}
	ids, bad, err := Discover(dir)
	if err != nil || len(bad) != 2 || len(ids) != 1 || ids[0] != name+"@"+pin21 || !modelid.Valid(ids[0]) {
		test.Fatal(ids, bad, err)
	}
	for _, version := range []string{name, "../" + ids[0], ids[0] + "5", "ml-horatius-v1.json@" + pin21, "v2@" + pin21} {
		if modelid.Valid(version) {
			test.Fatal(version)
		}
	}
	if _, err := FromFile(path, pin22); err == nil {
		test.Fatal("accepted a changed file")
	}
	for _, pair := range [][2]string{{`"Schema":21`, `"Schema":21,"Schema":21`}, {`"Schema":21`, `"Schema":22`}, {`"Schema":21`, `"Schema":23`}, {`"Width":20`, `"Width":19`}, {`"get"`, `"post"`}, {`"L":1,`, `"L":0,`}, {`"L":1,`, ``}} {
		mutated := bytes.Replace(raw, []byte(pair[0]), []byte(pair[1]), 1)
		if bytes.Equal(raw, mutated) {
			test.Fatal("missing fixture", pair)
		}
		if _, err := candidate(mutated); err == nil {
			test.Fatal("malformed model accepted", pair)
		}
	}
	future := bytes.Replace(raw, []byte("horatius-agent-2.1"), []byte("horatius-agent-2.9"), 1)
	if _, err := candidate(future); err != nil {
		test.Fatal(err)
	}
}

func TestAgentWindow(test *testing.T) {
	var document map[string]any
	raw, err := os.ReadFile("../../examples/gen2/browser.json")
	if err != nil || json.Unmarshal(raw, &document) != nil {
		test.Fatal(err)
	}
	delete(document, "kind")
	rows := document["requests"].([]any)[:20]
	document["requests"] = rows
	document["end_ms"] = rows[19].(map[string]any)["millis"]
	for _, item := range rows {
		record := item.(map[string]any)
		delete(record, "path_key")
		record["escaped_path"] = "/private.css?secret"
	}
	raw, _ = json.Marshal(document)
	batch, err := Prepare(raw)
	if err != nil {
		test.Fatal(err)
	}
	encoded, _ := json.Marshal(batch)
	if bytes.Contains(encoded, []byte("private")) || bytes.Contains(encoded, []byte("secret")) || len(batch.Agent) != 48 || batch.Agent[37] != 1 {
		test.Fatal("invalid path handling")
	}
	for revision, pin := range map[int]string{1: pin21, 2: pin22, 3: "68c09b2bf269bdcc2ff2a6423082d70881571429187fdf46b94ade7809fb6ff7"} {
		engine, err := FromFile(fmt.Sprintf("../../models/ml-horatius-v2_%d-prototype.json", revision), pin)
		if err != nil {
			test.Fatal(err)
		}
		out := engine.Evaluate(batch, true, time.Time{}, true)
		if out.Score == nil || out.Release != fmt.Sprintf("horatius-agent-2.%d", revision) || len(engine.Kinds()) != 5 || engine.models[Botnet] == nil || engine.models[Browser] != nil {
			test.Fatal(out)
		}
		invalid := batch
		invalid.Agent = batch.Agent[:12]
		if engine.Evaluate(invalid, true, time.Time{}, true).Score != nil || engine.Evaluate(batch, false, time.Time{}, true).Score != nil || New().Evaluate(batch, true, time.Time{}, true).Score != nil {
			test.Fatal("mixed inputs")
		}
	}
	document["requests"] = rows[:19]
	raw, _ = json.Marshal(document)
	if _, err := Prepare(raw); err == nil {
		test.Fatal("accepted a partial window")
	}
}

func TestConfirmation(test *testing.T) {
	data, err := os.ReadFile("../../models/ml-horatius-v2_2-prototype.json")
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(data)) != pin22 {
		test.Fatal(err)
	}
	var cfg map[string]any
	if json.Unmarshal(data, &cfg) != nil {
		test.Fatal("model")
	}
	cfg["Trees"] = [][]map[string]any{{{"F": 0, "L": 1, "R": 2, "V": 0.5}, {"F": -1, "L": -1, "R": -1, "V": 0.1}, {"F": -1, "L": -1, "R": -1, "V": 0.90}}}
	data, _ = json.Marshal(cfg)
	engine, err := candidate(data)
	if err != nil {
		test.Fatal(err)
	}
	var tracker Tracker
	send := func(start int64, actor string, hit bool) Result {
		featureVector := make([]float64, 48)
		featureVector[4] = 1
		if hit {
			featureVector[0] = 1
		} else {
			featureVector[1] = 1
		}
		batch := Batch{Scope: Scope{"t", "s", actor, "o"}, SourceIP: "192.0.2.1", Start: start, End: start + 10, WindowID: fmt.Sprint(start), Kind: Agent, Agent: featureVector, Complete: true}
		return tracker.Evaluate(engine, batch, true, time.UnixMilli(batch.End), false, 10)
	}
	if !send(100, "a", true).Pending || send(100, "a", true).Score != nil || !send(120, "b", true).Pending || !*send(120, "a", true).Matched {
		test.Fatal("scope or replay")
	}
	if *send(140, "a", false).Matched || !send(160, "a", true).Pending || !send(2000000, "a", true).Pending {
		test.Fatal("confirmation must restart")
	}
	tracker.Expire(4000000)
	if len(tracker.pending) != 0 {
		test.Fatal("retained expired state")
	}
	if _, err := Selected(strings.Repeat("x", 40)); err == nil {
		test.Fatal("missing pin")
	}
}

func TestHybridDecision(test *testing.T) {
	for _, testCase := range []struct {
		distance           float64
		ai, pending bool
		want        string
	}{
		{0.4, true, false, "conflict"}, {0.4, false, false, "human_like"}, {0.5, false, false, "unknown"}, {0.5, true, false, "ai_agent"}, {0.1, false, true, "unknown"},
	} {
		radius := 0.4
		result := Result{Distance: &testCase.distance, Radius: &radius, Pending: testCase.pending}
		result.assess(testCase.ai)
		if result.Assessment != testCase.want || *result.Matched != (testCase.want == "ai_agent") || *result.AI != testCase.ai {
			test.Fatal(result)
		}
	}
}

func TestHybridValidation(test *testing.T) {
	data, err := os.ReadFile("../../models/ml-horatius-v2_3-prototype.json")
	if err != nil {
		test.Fatal(err)
	}
	var document map[string]any
	if err = json.Unmarshal(data, &document); err != nil {
		test.Fatal(err)
	}
	for key, bad := range map[string]any{"RadiusSquared": 0, "Centres": [][]float64{{0}}, "Support": 0, "Kind": "horatius-agent-2.2"} {
		old := document[key]
		document[key] = bad
		raw, err := json.Marshal(document)
		if err != nil {
			test.Fatal(err)
		}
		if _, err = candidate(raw); err == nil {
			test.Fatal(key)
		}
		document[key] = old
	}
}
