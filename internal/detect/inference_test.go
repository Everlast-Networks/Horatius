package detect

import (
	"testing"
	"time"
)

func TestInferenceExtendedCombinedLog(test *testing.T) {
	line := `192.0.2.1 - - [14/Dec/2026:00:00:05 +0000] "GET /abc?secret=123 HTTP/1.1" 200 100 "-" "Mozilla/5.0 HeadlessChrome/123" HORATIUS/1 "\x22HeadlessChrome\x22;v=\x22123\x22" "-"`
	observation, ok := HTTP(line)
	if !ok || !observation.Headless || !observation.AgentPresent || !observation.ExtraHeaders || !observation.CHHeadless || observation.LanguagePresent || observation.Path != "/abc" || observation.EventTime.IsZero() || observation.EventTime.UTC().Second() != 5 {
		test.Fatal(observation)
	}
	observation, ok = HTTP(`192.0.2.1 - - [not a time] "GET / HTTP/1.1" 200 100`)
	if !ok || observation.EventTime != (time.Time{}) || observation.ExtraHeaders || observation.AgentPresent {
		test.Fatal(observation)
	}
}

func TestFetchMetadataAndMethod(test *testing.T) {
	for _, tc := range []struct {
		mode, user      string
		known, conflict bool
	}{
		{"cors", "?1", true, true}, {"navigate", "?1", true, false}, {"navigate", "-", true, false}, {"cors", "-", true, false}, {"-", "?1", false, false}, {"unknown", "?1", false, false},
	} {
		line := `192.0.2.1 - - [14/Dec/2026:00:00:05 +0000] "POST /resource HTTP/1.1" 200 100 "https://example.invalid/" "FixtureBrowser" HORATIUS/2 "-" "en-AU" "` + tc.mode + `" "` + tc.user + `"`
		observation, ok := HTTP(line)
		if !ok || !observation.ExtraHeaders || !observation.CombinedFields || !observation.ReferrerPresent || observation.Method != "POST" || observation.FetchMetadata != tc.known || observation.FetchConflict != tc.conflict || observation.AgentDigest == ([32]byte{}) {
			test.Fatal(tc, observation)
		}
	}
}
