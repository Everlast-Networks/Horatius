package daemon

import (
	"en-horatius/internal/config"
	"en-horatius/internal/detect"
	"fmt"
	"testing"
	"time"
)

func TestRuleOnlyRestriction(test *testing.T) {
	detection := config.DefaultDetection()
	if detection.Inference.Active() {
		test.Fatal("unexpected ML default")
	}
	engine := detect.NewConfigured(detection)
	var finding detect.Finding
	for index := 1; index <= 20; index++ {
		line := fmt.Sprintf(`10.77.1.2 - - [14/Dec/2026:00:00:00 +0000] "GET /missing/%d HTTP/1.1" 404 100 "-" "Fixture"`, index)
		observation, ok := detect.HTTP(line)
		if !ok {
			test.Fatal("failed to parse test access log")
		}
		finding, ok = engine.Observe(observation, time.Now())
		if ok != (index == 20) {
			test.Fatal(index, finding)
		}
	}
	if finding.ID != "HFR-HTTP-000001" || finding.Scope != "http" || finding.Duration != 30*time.Minute {
		test.Fatal(finding)
	}

	cfg := config.Config{Enforce: true, Detection: detection, HTTPMode: "direct"}
	if !allowRestriction(cfg, finding.Scope, finding.ID) {
		test.Fatal("direct finding suppressed")
	}
	cfg.HTTPMode = "observe"
	if allowRestriction(cfg, finding.Scope, finding.ID) {
		test.Fatal("unsafe proxy restriction")
	}
	cfg.HTTPMode = "direct"
	cfg.Detection.Enabled = false
	if allowRestriction(cfg, finding.Scope, finding.ID) {
		test.Fatal("restrictions disabled")
	}
}
