package inference

import (
	"crypto/sha256"
	"en-horatius/internal/config"
	"en-horatius/internal/detect"
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func TestBundledAutomationModel(test *testing.T) {
	engine := New(config.DefaultInferrence())
	if ok, err := engine.loadBundledFS(fstest.MapFS{}); ok || err != nil {
		test.Fatal(ok, err)
	}
	if ok, err := engine.loadBundledFS(fstest.MapFS{bundledPath: &fstest.MapFile{Data: []byte("{}")}}); ok || err == nil {
		test.Fatal(ok, err)
	}
	model := AutomationModel{Schema: 1, Kind: AutomationKind, Source: AutomationSource, Credit: AutomationCredit, DatasetSHA256: strings.Repeat("a", 64), Features: automationColumns, TrainingCount: [2]int{10, 10}, TestCount: [2]int{5, 5}, Confusion: [2][2]int{{5, 0}, {0, 5}}}
	data, err := json.Marshal(model)
	if err != nil {
		test.Fatal(err)
	}
	if ok, err := engine.loadBundledFS(fstest.MapFS{bundledPath: &fstest.MapFile{Data: data}}); !ok || err != nil || engine.automation == nil {
		test.Fatal(ok, err)
	}
}

func TestReleaseBundle(test *testing.T) {
	data, err := releaseModels.ReadFile(bundledPath)
	if err != nil {
		test.Fatal(err)
	}
	if got := fmt.Sprintf("%x", sha256.Sum256(data)); got != "a6965522f03627f3d457e81d973699297baf3fc458776dede2547d8287ec5302" {
		test.Fatalf("Incorrect Gen1 model digest: %s", got)
	}
	engine := New(config.DefaultInferrence())
	loaded, err := engine.LoadBundled()
	if err != nil || !loaded || !BundledAvailable() || engine.automation == nil {
		test.Fatal(loaded, err)
	}
	model := engine.automation
	if model.DatasetSHA256 != "72977977ba3bda0ad35f7443aac0e5e374eded523eecf95384921d8d63fb8394" ||
		model.TrainingCount != [2]int{34353, 12863} || model.TestCount != [2]int{9752, 315} ||
		model.Confusion != [2][2]int{{9714, 38}, {91, 224}} || model.Excluded != 10069 || model.Calibrated {
		test.Fatal("Incorrect Gen1 model provenance")
	}
	for _, tt := range []struct {
		referrerMissing float64
		want            float64
	}{
		{0, 0.026214426031713735},
		{0.5, 0.33574064780147345},
		{1, 0.9046689833299033},
	} {
		got, err := model.Predict([9]float64{1, 0, 0, 0, 1, 0, 0, 0, tt.referrerMissing})
		if err != nil || math.Abs(got-tt.want) > 1e-12 {
			test.Fatalf("Gen1 prediction: got %.15f, want %.15f, error %v", got, tt.want, err)
		}
	}
}

func TestReleaseBundleAdvisory(test *testing.T) {
	for _, mode := range []string{"default", "learn", "disable"} {
		test.Run(mode, func(test *testing.T) {
			policy := config.DefaultInferrence()
			policy.Mode = mode
			engine := New(policy)
			control := New(policy)
			if policy.Active() {
				if ok, err := engine.LoadBundled(); !ok || err != nil {
					test.Fatal(ok, err)
				}
			}
			now := time.Now().UTC()
			ip := netip.MustParseAddr("192.0.2.19")
			for index := 0; index < 20; index++ {
				when := now.Add(time.Duration(index) * time.Second)
				observation := detect.Observation{IP: ip, Scope: "http", Path: "/ordinary", Status: 200,
					Method: "GET", EventTime: when, AgentDigest: [32]byte{1}, AgentPresent: true,
					CombinedFields: true}
				if _, ban := engine.Observe(observation, when, false); ban {
					test.Fatal("Gen1 requested a restriction")
				}
				if _, ban := control.Observe(observation, when, false); ban {
					test.Fatal("Unexpected control restriction")
				}
			}
			ds := engine.Pending(now.Add(20*time.Second), 1)
			cs := control.Pending(now.Add(20*time.Second), 1)
			if mode == "disable" {
				if len(ds) != 0 || len(cs) != 0 {
					test.Fatal("Disabled inference retained observations")
				}
				return
			}
			if len(ds) != 1 || len(cs) != 1 || ds[0].Features.AutomationScore == nil ||
				math.Abs(*ds[0].Features.AutomationScore-0.9046689833299033) > 1e-12 ||
				cs[0].Features.AutomationScore != nil || ds[0].Class != cs[0].Class {
				test.Fatal("Gen1 score or advisory separation incorrect", ds, cs)
			}
		})
	}
}

func TestLearningRetainsGen1WithExternalCandidate(test *testing.T) {
	policy := config.DefaultInferrence()
	policy.Mode = "learn"
	policy.CandidateModel = "/unused/model.json"
	engine := New(policy)
	now := time.Now().UTC()
	for index := 0; index < 20; index++ {
		when := now.Add(time.Duration(index) * time.Second)
		observation := detect.Observation{IP: netip.MustParseAddr("192.0.2.1"), Scope: "http", Path: "/ordinary", Status: 200, Method: "GET", EventTime: when, AgentDigest: [32]byte{1}, AgentPresent: true, CombinedFields: true}
		if _, ban := engine.Observe(observation, when, false); ban {
			test.Fatal("unexpected restriction")
		}
	}
	ds := engine.Pending(now.Add(20*time.Second), 1)
	if len(ds) != 1 || ds[0].Features.AutomationScore != nil || ds[0].Features.LearningGen1 == nil || LearningAdmission(ds[0], true) != "rejected_gen1" {
		test.Fatal(ds)
	}
}
