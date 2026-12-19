package detect

import (
	"en-horatius/internal/config"
	"net/netip"
	"testing"
	"time"
)

func TestIdentityWithoutProbe(test *testing.T) {
	detection := config.DefaultDetection()
	identity := NewIdentity(detection)
	now := time.Now()
	observation, ok := HTTP(`192.0.2.1 - - [14/Dec/2026:00:00:00 +0000] "GET / HTTP/1.1" 200 100 "-" "Claude-Agent/1.0"`)
	if !ok || !observation.ClaimedAI {
		test.Fatal(observation)
	}
	findings := identity.Observe(observation, now)
	if len(findings) != 1 || findings[0].ID != ClaimID || findings[0].Duration != time.Hour {
		test.Fatal(findings)
	}
	if findings = identity.Observe(observation, now.Add(time.Second)); len(findings) != 0 {
		test.Fatal("duplicate claim", findings)
	}
	detection.Enforcement = "observe"
	findings = NewIdentity(detection).Observe(observation, now)
	if len(findings) != 1 || findings[0].Duration != 0 {
		test.Fatal(findings)
	}
	detection.Enabled = false
	if findings = NewIdentity(detection).Observe(observation, now); len(findings) != 0 {
		test.Fatal(findings)
	}
}

func TestIdentityTokenBoundaries(test *testing.T) {
	for _, testCase := range []struct {
		ua, ref string
		want    bool
	}{{"not-claude-agent", "-", false}, {"Browser", "Claude-Agent", false}, {"Claude-Agent/1.0", "-", true}, {"Mozilla (compatible; GPTBot/1.0)", "-", true}, {"Browser", "quoted\\\" Claude-Agent", false}} {
		observation, ok := HTTP(`192.0.2.1 - - [14/Dec/2026:00:00:00 +0000] "GET / HTTP/1.1" 200 100 "` + testCase.ref + `" "` + testCase.ua + `"`)
		if !ok || observation.ClaimedAI != testCase.want {
			test.Fatalf("%q %q: %+v", testCase.ua, testCase.ref, observation)
		}
	}
}

func TestIdentityCanaryAndClaims(test *testing.T) {
	detection := config.DefaultDetection()
	detection.Identity.CanaryPaths = []string{"/private-decoy-token"}
	observation := Observation{IP: netip.MustParseAddr("192.0.2.1"), Scope: "http", Path: "/private-decoy-token", Status: 404}
	now := time.Now()
	findings := NewIdentity(detection).Observe(observation, now)
	if len(findings) != 1 || findings[0].ID != CanaryID || findings[0].Duration != 0 {
		test.Fatal(findings)
	}
	detection.Identity.DenyCanary = true
	observation.ClaimedAI = true
	findings = NewIdentity(detection).Observe(observation, now)
	if len(findings) != 2 || findings[0].ID != ClaimID || findings[1].ID != CanaryID || findings[1].Duration != time.Hour {
		test.Fatal(findings)
	}
	observation.Path += "/"
	observation.ClaimedAI = false
	if findings = NewIdentity(detection).Observe(observation, now); len(findings) != 0 {
		test.Fatal(findings)
	}
}
