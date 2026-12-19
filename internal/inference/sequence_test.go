package inference

import (
	"en-horatius/internal/config"
	"en-horatius/internal/detect"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func sequenceFixture(test *testing.T, mode string) Decision {
	test.Helper()
	policy := config.DefaultInferrence()
	policy.Probing.TargetPaths = []string{"/private/unused-a", "/private/unused-b"}
	policy.Probing.Mode = "enforce"
	engine := New(policy)
	now := time.Now().UTC().Truncate(time.Second)
	for index := 0; index < 24; index++ {
		stamp := now.Add(time.Duration(index) * time.Second)
		recorded := stamp
		if mode == "stale" {
			recorded = stamp.Add(-2 * time.Minute)
		}
		if mode == "equal" {
			recorded = now
		}
		if mode == "out_of_order" && index == 10 {
			recorded = now
		}
		path := fmt.Sprintf("/group%d/resource-%d", index%3, index)
		if index == 1 {
			path = "/private/unused-a"
		}
		if index == 2 {
			path = "/private/unused-b"
		}
		if mode == "assets" {
			path = fmt.Sprintf("/group%d/image-%d.png", index%3, index)
		}
		if mode == "ordinary" {
			path = "/ordinary"
		}
		if mode == "no_target" {
			path = fmt.Sprintf("/group%d/resource-%d", index%3, index)
		}
		ua := "FixtureBrowser"
		if mode == "mixed" && index%2 == 0 {
			ua = "OtherBrowser"
		}
		status := 200
		if mode == "errors" {
			status = 403
		}
		suffix := ` HORATIUS/1 "\x22HeadlessChrome\x22" "-"`
		if mode == "fetch" {
			suffix = ` HORATIUS/2 "-" "en-AU" "cors" "?1"`
		}
		if mode == "no_headers" || mode == "ordinary" {
			suffix = ""
		}
		line := fmt.Sprintf(`192.0.2.81 - - [%s] "GET %s HTTP/1.1" %d 10 "-" "%s"%s`, recorded.Format("02/Jan/2006:15:04:05 -0700"), path, status, ua, suffix)
		observation, ok := detect.HTTP(line)
		if !ok {
			test.Fatal("invalid fixture", line)
		}
		if finding, hit := engine.Observe(observation, stamp, false); hit {
			test.Fatal("advisory sequence must not create restriction", finding)
		}
	}
	decision := engine.Pending(now.Add(24*time.Second), 1)[0]
	return decision
}

func TestSequenceSuccessfulTargetedExploration(test *testing.T) {
	decision := sequenceFixture(test, "success")
	sequence := decision.Features.Sequence
	if decision.Class != "agent_like_activity" || decision.Features.Errors != 0 || sequence.SuccessfulTargetPaths != 2 || sequence.UniqueSuccessfulEndpoints != 24 || sequence.NewEndpointAfterSuccess != 23 || sequence.DistinctUserAgents != 1 {
		test.Fatal(decision.Class, sequence, decision.Reasons)
	}
	raw, err := json.Marshal(decision.Features)
	if err != nil || strings.Contains(string(raw), "unused-a") || strings.Contains(string(raw), "FixtureBrowser") {
		test.Fatal("raw client fields persisted", err)
	}
}

func TestSequenceEvidenceBoundaries(test *testing.T) {
	for _, tc := range []struct{ mode, want string }{
		{"fetch", "agent_like_activity"}, {"errors", "agent_like_activity"}, {"mixed", "structured_exploration_suspected"}, {"no_headers", "structured_exploration_suspected"}, {"no_target", "structured_exploration_suspected"}, {"ordinary", "unclassified"},
	} {
		test.Run(tc.mode, func(test *testing.T) {
			decision := sequenceFixture(test, tc.mode)
			if decision.Class != tc.want {
				test.Fatal(decision.Class, decision.Reasons)
			}
		})
	}
	for _, mode := range []string{"assets", "stale", "equal", "out_of_order"} {
		test.Run(mode, func(test *testing.T) {
			decision := sequenceFixture(test, mode)
			if decision.Class == "agent_like_activity" || decision.Class == "structured_exploration_suspected" {
				test.Fatal(decision)
			}
		})
	}
}

func TestSequenceSampleLimitSuppressesElevatedClass(test *testing.T) {
	decision := sequenceFixture(test, "success")
	decision.Features.SampleLimit = true
	class, _ := Builtin().Evaluate(decision.Features, 20)
	if class == "agent_like_activity" || class == "structured_exploration_suspected" {
		test.Fatal(class)
	}
}

func TestSequenceHistoricSummary(test *testing.T) {
	decision := sequenceFixture(test, "success")
	baseline := Summarise([]Features{{HTTP: 20}, decision.Features})
	if baseline.SequenceSnapshots != 1 || baseline.TargetedSnapshots != 1 || baseline.MaxResourceGroups != 4 || baseline.MedianEndpointNovelty == nil || *baseline.MedianEndpointNovelty != 1 {
		test.Fatal(baseline)
	}
}

func TestSequenceIsolation(test *testing.T) {
	policy := config.DefaultInferrence()
	engine := New(policy)
	now := time.Now()
	firstAddress := netip.MustParseAddr("192.0.2.1")
	secondAddress := netip.MustParseAddr("192.0.2.2")
	for index := 0; index < 15; index++ {
		for _, ip := range []netip.Addr{firstAddress, secondAddress} {
			stamp := now.Add(time.Duration(index) * time.Second)
			engine.Observe(detect.Observation{IP: ip, Scope: "http", Path: fmt.Sprintf("/group%d/%d", index%3, index), Status: 200, EventTime: stamp}, stamp, false)
		}
	}
	for _, decision := range engine.Pending(now.Add(16*time.Second), 2) {
		if decision.Features.HTTP != 15 || decision.Class == "agent_like_activity" || decision.Class == "structured_exploration_suspected" {
			test.Fatal(decision)
		}
	}
}
