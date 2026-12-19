package detect

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

func TestSuccessfulCollectionObservedNotBanned(test *testing.T) {
	detector := New()
	now := time.Now()
	hits := 0
	for index := 0; index < 1000; index++ {
		observation, ok := HTTP(fmt.Sprintf(`192.0.2.1 - - [14/Dec/2026:01:00:00 +0000] "GET /resource/%d HTTP/1.1" 200 100 "-" "GPTBot"`, index))
		if !ok {
			test.Fatal("fixture")
		}
		if finding, hit := detector.Observe(observation, now); hit {
			hits++
			if finding.Duration != 0 || finding.ID != "HFR-SCRAPE-000001" {
				test.Fatal(finding)
			}
		}
	}
	if hits != 1 {
		test.Fatalf("findings=%d", hits)
	}
}

func TestHTTPPressureDoesNotSuppressSSH(test *testing.T) {
	detector := New()
	now := time.Now()
	for index := 0; index < 10000; index++ {
		detector.Observe(Observation{IP: netip.AddrFrom4([4]byte{198, 18, byte(index >> 8), byte(index)}), Scope: "http", Status: 200}, now)
	}
	if detector.Saturated == 0 {
		test.Fatal("missing saturation signal")
	}
	for index := 0; index < 5; index++ {
		_, hit := detector.Observe(Observation{IP: netip.MustParseAddr("192.0.2.7"), Scope: "ssh", Failure: true}, now)
		if hit != (index == 4) {
			test.Fatal(index, hit)
		}
	}
	if len(detector.buckets) > 5001 {
		test.Fatal("unbounded state")
	}
}

func TestClaimedAIAloneNotEnforced(test *testing.T) {
	detector := New()
	observation := Observation{IP: netip.MustParseAddr("192.0.2.1"), Scope: "http", Status: 200, ClaimedAI: true, Path: "/"}
	for index := 0; index < 1000; index++ {
		if _, hit := detector.Observe(observation, time.Now()); hit {
			test.Fatal("claim or repeated resource alone not evidence")
		}
	}
}

func TestAccessProbingObservedNotBanned(test *testing.T) {
	detector := New()
	now := time.Now()
	ip := netip.MustParseAddr("192.0.2.9")
	hits := 0
	for index := 0; index < 30; index++ {
		finding, ok := detector.Observe(Observation{IP: ip, Scope: "http", Status: 403, Path: fmt.Sprintf("/resource/%d", index)}, now)
		if ok {
			hits++
			if finding.ID != "HFR-HTTP-000002" || finding.Duration != 0 {
				test.Fatal(finding)
			}
		}
	}
	if hits != 1 {
		test.Fatal(hits)
	}
	hit := false
	for index := 0; index < 160; index++ {
		finding, ok := detector.Observe(Observation{IP: ip, Scope: "http", Status: 404, Path: fmt.Sprintf("/missing/%d", index)}, now)
		if ok && finding.ID == "HFR-HTTP-000001" && finding.Duration > 0 {
			hit = true
		}
	}
	if !hit {
		test.Fatal("access observation suppressed later enumeration")
	}
}

func TestClaudeAgentClaimNotProof(test *testing.T) {
	observation, ok := HTTP(`8.8.8.8 - - [14/Dec/2026:01:00:00 +0000] "GET / HTTP/1.1" 200 100 "-" "Claude-Agent/1.0"`)
	if !ok || !observation.ClaimedAI {
		test.Fatal("missing agent claim")
	}
	if finding, hit := New().Observe(observation, time.Now()); hit {
		test.Fatal(finding)
	}
}
