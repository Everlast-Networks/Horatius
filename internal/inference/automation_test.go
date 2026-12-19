package inference

import (
	"en-horatius/internal/config"
	"en-horatius/internal/detect"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAcademicAutomationFit(test *testing.T) {
	var builder strings.Builder
	fmt.Fprintln(&builder, "ID,ROBOT,NUMBER_OF_REQUESTS,TOTAL_DURATION,"+strings.Join(automationColumns[:], ","))
	for classIndex := 0; classIndex < 2; classIndex++ {
		for index := 0; index < 300; index++ {
			fraction := float64(index%100) / 100
			ref := fraction/4 + 0.7*float64(classIndex)
			fmt.Fprintf(&builder, "%d-%d,%d,20,10,%.4f,%.4f,0,0,1,0,0,0,%.4f\n", classIndex, index, classIndex, 1-fraction, fraction, ref)
		}
	}
	model, err := FitAutomation(strings.NewReader(builder.String()))
	if err != nil {
		test.Fatal(err)
	}
	model.DatasetSHA256 = strings.Repeat("a", 64)
	if !model.valid() {
		test.Fatal(model)
	}
	if model.TrainingCount[0]+model.TrainingCount[1]+model.TestCount[0]+model.TestCount[1] != 600 {
		test.Fatal(model)
	}
	human, err := model.Predict([9]float64{1, 0, 0, 0, 1, 0, 0, 0, 0})
	if err != nil {
		test.Fatal(err)
	}
	bot, err := model.Predict([9]float64{1, 0, 0, 0, 1, 0, 0, 0, 1})
	if err != nil || bot <= human {
		test.Fatal(human, bot, err)
	}
	m2, err := FitAutomation(strings.NewReader(builder.String()))
	if err != nil || model.Weights != m2.Weights || model.Confusion != m2.Confusion {
		test.Fatal("nondeterministic training", err)
	}
}

func TestAcademicAutomationFeatures(test *testing.T) {
	keys := append([]string{"NUMBER_OF_REQUESTS", "TOTAL_DURATION"}, automationColumns[:]...)
	col := map[string]int{}
	for index, key := range keys {
		col[key] = index
	}
	row := []string{"20", "12", "75", "10", "15", "0", "95", "5", "0", "0", "30"}
	featureVector, ok, err := academicVector(row, col)
	if err != nil || !ok || featureVector[0] != .75 || featureVector[2] != .15 || featureVector[4] != .95 || featureVector[8] != .3 {
		test.Fatal(featureVector, ok, err)
	}
	row = []string{"20", "12", ".75", ".10", ".15", "0", ".95", ".05", "0", "0", ".30"}
	scaledVector, ok, err := academicVector(row, col)
	if err != nil || !ok || featureVector != scaledVector {
		test.Fatal(scaledVector, ok, err)
	}
	row[8] = "NaN"
	if _, ok, _ = academicVector(row, col); ok {
		test.Fatal("accepted nonfinite input")
	}
	if _, err = academicLabel("unknown"); err == nil {
		test.Fatal("accepted unknown label")
	}
}

func TestAutomationRuntimeAdvisory(test *testing.T) {
	model := AutomationModel{Schema: 1, Kind: AutomationKind, Source: AutomationSource, Credit: AutomationCredit, Features: automationColumns, DatasetSHA256: strings.Repeat("a", 64), TrainingCount: [2]int{10, 10}, TestCount: [2]int{5, 5}, Confusion: [2][2]int{{5, 0}, {0, 5}}}
	model.Weights[0] = 5
	modelPath := filepath.Join(test.TempDir(), "model.json")
	data, err := json.Marshal(model)
	if err != nil {
		test.Fatal(err)
	}
	if err = os.WriteFile(modelPath, data, 0600); err != nil {
		test.Fatal(err)
	}
	policy := config.DefaultInferrence()
	engine := New(policy)
	if err = engine.LoadCandidate(modelPath); err != nil {
		test.Fatal(err)
	}
	now := time.Now().UTC()
	ip := netip.MustParseAddr("192.0.2.50")
	for index := 0; index < 20; index++ {
		when := now.Add(time.Duration(index) * time.Second)
		observation := detect.Observation{IP: ip, Scope: "http", Path: "/index", Status: 200, Method: "GET", EventTime: when, AgentDigest: [32]byte{1}, AgentPresent: true, CombinedFields: true, ReferrerPresent: index%2 == 0}
		if _, ban := engine.Observe(observation, when, false); ban {
			test.Fatal("unexpected restriction")
		}
	}
	ds := engine.Pending(now.Add(20*time.Second), 1)
	if len(ds) != 1 || ds[0].Features.AutomationScore == nil || *ds[0].Features.AutomationScore < .9 || ds[0].Class != "unclassified" {
		test.Fatal(ds)
	}
	clientState := engine.clients[ip]
	observedFeatures := features(clientState)
	featureVector, ok := automationVector(clientState, observedFeatures)
	if !ok || featureVector[0] != 1 || featureVector[4] != 1 || featureVector[8] != .5 {
		test.Fatal(featureVector, ok)
	}
	clientState.samples[0].combined = false
	observedFeatures = features(clientState)
	if _, ok := automationVector(clientState, observedFeatures); ok {
		test.Fatal("scored incomplete data")
	}
	if err = os.WriteFile(modelPath, append(data, []byte("{}")...), 0600); err != nil {
		test.Fatal(err)
	}
	if err = engine.LoadCandidate(modelPath); err == nil {
		test.Fatal("accepted trailing data")
	}
}
