package daemon

import (
	"en-horatius/internal/config"
	"testing"
)

func TestInferenceProbeGate(testRun *testing.T) {
	cfg := config.Config{Enforce: true, HTTPMode: "direct", Detection: config.DefaultDetection()}
	cfg.Detection.Inference = config.DefaultInferrence()
	cfg.Detection.Inference.Probing.Mode = "enforce"
	if !canRestrictInferrenceProbes(cfg, false) || canRestrictInferrenceProbes(cfg, true) {
		testRun.Fatal("simulation gate")
	}
	for _, mutate := range []func(*config.Config){func(cfg *config.Config) { cfg.Enforce = false }, func(cfg *config.Config) { cfg.HTTPMode = "observe" }, func(cfg *config.Config) { cfg.Detection.Enabled = false }, func(cfg *config.Config) { cfg.Detection.Enforcement = "observe" }, func(cfg *config.Config) { cfg.Detection.Inference.Enabled = false }, func(cfg *config.Config) { cfg.Detection.Inference.Probing.Mode = "observe" }} {
		test := cfg
		mutate(&test)
		if canRestrictInferrenceProbes(test, false) {
			testRun.Fatal("gate bypassed", test)
		}
	}
}
