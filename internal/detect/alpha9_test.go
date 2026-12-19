package detect

import (
	"en-horatius/internal/config"
	"fmt"
	"net/netip"
	"testing"
	"time"
)

func TestConfiguredSSHAndIndependentHTTPWindows(test *testing.T) {
	detection := config.DefaultDetection()
	detection.SSH.Count = 2
	detection.SSH.Window = 2 * time.Second
	detection.SSH.Ban = 2 * time.Hour
	detector := NewConfigured(detection)
	now := time.Now()
	observation := Observation{IP: netip.MustParseAddr("192.168.1.20"), Scope: "ssh", Failure: true}
	if _, ok := detector.Observe(observation, now); ok {
		test.Fatal("early finding")
	}
	if _, ok := detector.Observe(observation, now.Add(3*time.Second)); ok {
		test.Fatal("old window counted")
	}
	if finding, ok := detector.Observe(observation, now.Add(4*time.Second)); !ok || finding.Duration != 2*time.Hour {
		test.Fatal(finding, ok)
	}
	detection.Authentication.Count = 2
	detection.Authentication.Window = 5 * time.Minute
	detection.Enumeration.Window = time.Second
	detector = NewConfigured(detection)
	observation.Scope = "http"
	observation.Status = 401
	if _, ok := detector.Observe(observation, now); ok {
		test.Fatal("early finding")
	}
	if finding, ok := detector.Observe(observation, now.Add(2*time.Minute)); !ok || finding.ID != "HFR-HTTP-000003" {
		test.Fatal(finding, ok)
	}
}

func TestNetworkObservationOnly(test *testing.T) {
	detection := config.DefaultDetection()
	detection.PortScan.Count = 3
	detection.PortScan.Unique = 3
	detector := NewConfigured(detection)
	now := time.Now()
	for index := 0; index < 3; index++ {
		observation, ok := Network(fmt.Sprintf("kernel: [UFW BLOCK] IN=eth0 OUT= SRC=10.2.3.4 DST=10.2.3.5 PROTO=UDP DPT=%d", 123+index))
		if !ok {
			test.Fatal("record was not parsed")
		}
		finding, hit := detector.Observe(observation, now)
		if hit != (index == 2) || finding.Duration != 0 {
			test.Fatal(finding, hit)
		}
	}
	if _, ok := Network("[UFW BLOCK] IN=eth0 OUT=eth1 SRC=10.2.3.4 PROTO=TCP DPT=22 SYN"); ok {
		test.Fatal("forwarded packet accepted")
	}
}

func TestSensitivePathsAreObservationOnly(test *testing.T) {
	detector := NewConfigured(config.DefaultDetection())
	now := time.Now()
	for index, path := range []string{"/.env", "/.git/config", "/wp-config.php"} {
		finding, hit := detector.Observe(Observation{IP: netip.MustParseAddr("192.168.1.20"), Scope: "http", Status: 404, Path: path}, now)
		if hit != (index == 2) || finding.Duration != 0 {
			test.Fatal(finding, hit)
		}
	}
}

func TestDisabledAndObservationPolicies(test *testing.T) {
	detection := config.DefaultDetection()
	detection.SSH.Count = 1
	detection.Enforcement = "observe"
	observation := Observation{IP: netip.MustParseAddr("10.0.0.5"), Scope: "ssh", Failure: true}
	if finding, ok := NewConfigured(detection).Observe(observation, time.Now()); !ok || finding.Duration != 0 {
		test.Fatal(finding, ok)
	}
	detection.Enabled = false
	if _, ok := NewConfigured(detection).Observe(observation, time.Now()); ok {
		test.Fatal("disabled detector emitted")
	}
}
