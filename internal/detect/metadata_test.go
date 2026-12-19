package detect

import (
	"encoding/json"
	"testing"
	"time"
)

func TestExtendedHTTPMetadata(test *testing.T) {
	yes := true
	no := false
	record := HTTPRecord{IP: "192.0.2.10", Time: "1780000000.123", Method: "GET", Path: "/dashboard?secret=ignored", Status: 200, UserAgent: "Mozilla/5.0 Firefox/140.0", CHUA: "\"Chromium\"", FetchMode: "navigate", FetchDest: "image", Protocol: "HTTP/2.0", ContentType: "text/html; charset=utf-8", JA3: "4b55d30307b81cc3ff4a175551ac2ab6", JA4: "t13d301000_1d37bd780c83_c3976d268853", HTTP2: "1:65536;2:0|15663105|0|m,a,s,p", HeaderOrder: []string{"Accept", "User-Agent"}, Browser: &BrowserObservation{WebDriver: &yes, Renderer: "software", Width: 1280, Height: 720, Mobile: &yes, Touch: &no}}
	data, _ := json.Marshal(record)
	observation, ok := HTTP("HORATIUS/3 " + string(data))
	if !ok || observation.Path != "/dashboard" || observation.EventTime.Nanosecond() != 123*int(time.Millisecond) || !observation.Metadata.IdentityConflict || !observation.Metadata.FetchConflict || !observation.Metadata.Document || !observation.Metadata.WebDriver || !observation.Metadata.SoftwareRenderer || !observation.Metadata.ViewportAnomaly {
		test.Fatalf("Bad observation: %+v", observation)
	}
	for _, digest := range [][32]byte{observation.Metadata.JA3, observation.Metadata.JA4, observation.Metadata.HTTP2, observation.Metadata.HeaderOrder} {
		if digest == ([32]byte{}) {
			test.Fatal("Fingerprint was not ingested")
		}
	}
}

func TestExtendedHTTPMissingAndUntrusted(test *testing.T) {
	record := HTTPRecord{IP: "192.0.2.2", Time: "2026-12-15T10:00:00Z", Method: "GET", Path: "/a", Status: 200, JA3: "forged", JA4: "forged", Protocol: "HTTP/1.1", HTTP2: "1:3|0", HeaderOrder: []string{"Cookie: secret"}}
	observation, ok := record.Observation(false)
	if !ok || observation.Metadata.JA3 != ([32]byte{}) || observation.Metadata.JA4 != ([32]byte{}) || observation.Metadata.HTTP2 != ([32]byte{}) || observation.Metadata.HeaderOrder != ([32]byte{}) || observation.Metadata.HeaderSparse || observation.Metadata.BrowserSample {
		test.Fatal("Unavailable or invalid metadata was treated as evidence")
	}
	record.Status = 0
	if _, ok = record.Observation(false); ok {
		test.Fatal("Live parser accepted missing status")
	}
	if _, ok = record.Observation(true); !ok {
		test.Fatal("Research parser rejected missing status")
	}
}

func TestExtendedDeclaredAI(test *testing.T) {
	observation, ok := (HTTPRecord{IP: "192.0.2.2", Time: "2026-12-15T10:00:00Z", Method: "GET", Path: "/", Status: 200, UserAgent: "Claude-Agent/1.0"}).Observation(false)
	if !ok || !observation.ClaimedAI {
		test.Fatal("Existing identity detection lost")
	}
}
