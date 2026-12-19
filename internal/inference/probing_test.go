package inference

import (
	"en-horatius/internal/config"
	"en-horatius/internal/detect"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestProbePolicy(test *testing.T) {
	now := time.Now().UTC()
	ip := netip.MustParseAddr("192.0.2.1")
	for _, mode := range []string{"observe", "enforce"} {
		test.Run(mode, func(test *testing.T) {
			policy := config.DefaultInferrence()
			policy.Probing.Mode = mode
			policy.Probing.TargetPaths = []string{"/unused/private-check"}
			engine := New(policy)
			for index, path := range []string{"/.env", "/.git/config", "/unused/private-check"} {
				finding, hit := engine.Observe(detect.Observation{IP: ip, Scope: "http", Path: path, Status: 200, EventTime: now}, now.Add(time.Duration(index)*time.Second), false)
				if hit != (index == 2) {
					test.Fatal(index, finding, hit)
				}
				if hit && (finding.ID != ProbeTargetID || (finding.Duration > 0) != (mode == "enforce") || !strings.Contains(finding.Classification, "AI involvement was not established")) {
					test.Fatal(finding)
				}
			}
			if _, hit := engine.Observe(detect.Observation{IP: ip, Scope: "http", Path: "/etc/passwd", Status: 200, EventTime: now}, now.Add(3*time.Second), false); hit {
				test.Fatal("duplicate finding")
			}
			decision := engine.Pending(now.Add(4*time.Second), 1)[0]
			if !strings.Contains(strings.Join(decision.Reasons, " "), ProbeTargetID) || decision.Features.Errors != 0 {
				test.Fatal(decision)
			}
		})
	}
}

func TestProbeMissingDistinctAndRatio(test *testing.T) {
	now := time.Now().UTC()
	ip := netip.MustParseAddr("192.0.2.2")
	policy := config.DefaultInferrence()
	policy.Probing.Mode = "enforce"
	engine := New(policy)
	add := func(path string, status int) (detect.Finding, bool) {
		return engine.Observe(detect.Observation{IP: ip, Scope: "http", Path: path, Status: status, EventTime: now}, now, false)
	}
	for index := 0; index < 20; index++ {
		if _, hit := add("/one", 404); hit {
			test.Fatal("repeated same path")
		}
	}
	for index := 0; index < 5; index++ {
		if _, hit := add(fmt.Sprintf("/ordinary/%d", index), 200); hit {
			test.Fatal("normal requests")
		}
	}
	for index := 0; index < 4; index++ {
		finding, hit := add(fmt.Sprintf("/missing/%d", index), 404)
		if hit != (index == 3) || (hit && (finding.ID != ProbeMissingID || finding.Duration != policy.Probing.Ban)) {
			test.Fatal(index, finding, hit)
		}
	}
	engine = New(policy)
	for index := 0; index < 20; index++ {
		if _, hit := add(fmt.Sprintf("/ordinary/%d", index), 200); hit {
			test.Fatal("ordinary navigation")
		}
	}
	for index := 0; index < 5; index++ {
		if _, hit := add(fmt.Sprintf("/missing/%d", index), 404); hit {
			test.Fatal("low 404 ratio")
		}
	}
}

func TestProbeFreshnessAndExplicitTargets(test *testing.T) {
	now := time.Now().UTC()
	ip := netip.MustParseAddr("192.0.2.3")
	policy := config.DefaultInferrence()
	policy.Probing.Mode = "enforce"
	policy.Probing.IncludeSensitivePaths = false
	policy.Probing.TargetPaths = []string{"/private/a", "/private/b", "/private/c"}
	engine := New(policy)
	for _, stamp := range []time.Time{time.Time{}, now.Add(-2 * time.Minute), now.Add(time.Minute)} {
		for _, path := range policy.Probing.TargetPaths {
			if _, hit := engine.Observe(detect.Observation{IP: ip, Scope: "http", Path: path, Status: 200, EventTime: stamp}, now, false); hit {
				test.Fatal("invalid event time")
			}
		}
	}
	for _, path := range []string{"/.env", "/.git/config", "/etc/passwd", "/private/a/extra", "/private/b/extra", "/private/c/extra"} {
		if _, hit := engine.Observe(detect.Observation{IP: ip, Scope: "http", Path: path, Status: 200, EventTime: now}, now, false); hit {
			test.Fatal("non-target path")
		}
	}
	for index, path := range policy.Probing.TargetPaths {
		finding, hit := engine.Observe(detect.Observation{IP: ip, Scope: "http", Path: path, Status: 200, EventTime: now}, now, false)
		if hit != (index == 2) || (hit && finding.ID != ProbeTargetID) {
			test.Fatal(index, finding, hit)
		}
	}
}

func TestSuccessfulExplorationRemainsAdvisory(test *testing.T) {
	rate := 5.0
	class, reasons := Builtin().Evaluate(Features{Requests: 20, HTTP: 20, UniquePaths: 20, RateHz: &rate}, 20)
	if class != "automation_suspected" || !strings.Contains(strings.Join(reasons, " "), "Response errors were not required") {
		test.Fatal(class, reasons)
	}
}
