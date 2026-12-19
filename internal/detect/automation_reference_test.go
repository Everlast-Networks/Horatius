package detect

import "testing"

func TestAutomationReferenceTokens(test *testing.T) {
	for _, ua := range []string{"curl/8.0", "Go-http-client/1.1", "UptimeRobot/2.0"} {
		observation, ok := (HTTPRecord{IP: "192.0.2.1", Time: "2026-12-01T00:00:00Z", Method: "GET", Path: "/", Status: 200, UserAgent: ua}).Observation(false)
		if !ok || !observation.AutomationDeclaration || observation.ClaimedAI {
			test.Fatal(ua, observation, ok)
		}
	}
	for _, ua := range []string{"Mozilla/5.0", "not-curl/1.0", "FakeUptimeRobot"} {
		observation, ok := (HTTPRecord{IP: "192.0.2.1", Time: "2026-12-01T00:00:00Z", Method: "GET", Path: "/", Status: 200, UserAgent: ua}).Observation(false)
		if !ok || observation.AutomationDeclaration {
			test.Fatal(ua, observation, ok)
		}
	}
}
