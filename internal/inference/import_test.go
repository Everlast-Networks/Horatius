package inference

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func importFixture(count int) []byte {
	var builder strings.Builder
	for index := 0; index < count; index++ {
		timestamp := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(index) * time.Second)
		fmt.Fprintf(&builder, "192.0.2.1 - - [%s] \"GET /test/%d HTTP/1.1\" 200 12 \"-\" \"TestBrowser/1.0\"\n", timestamp.Format("02/Jan/2006:15:04:05 -0700"), index)
	}
	return []byte(builder.String())
}

func TestImportHTTPWindow(test *testing.T) {
	features, err := ImportHTTPWindow(importFixture(10))
	if err != nil {
		test.Fatal(err)
	}
	if features.HTTP != 10 || features.UniquePaths != 10 || features.RateHz == nil || *features.RateHz != 1 || features.Sequence == nil || !features.Sequence.FreshTiming || features.Sequence.UserAgentSamples != 10 {
		test.Fatalf("Unexpected features: %+v", features)
	}
}

func TestImportRejectsInvalidWindows(test *testing.T) {
	valid := string(importFixture(10))
	for name, data := range map[string][]byte{
		"short": importFixture(9), "long": importFixture(129),
		"mixed":     []byte(strings.Replace(valid, "192.0.2.1", "192.0.2.2", 1)),
		"bad time":  []byte(strings.Replace(valid, "01/Jan/2026", "bad", 1)),
		"order":     []byte(strings.Replace(valid, "00:00:00", "00:00:10", 1)),
		"span":      []byte(strings.Replace(valid, "00:00:09", "00:15:00", 1)),
		"malformed": []byte(valid + "invalid\n"),
	} {
		test.Run(name, func(test *testing.T) {
			if _, err := ImportHTTPWindow(data); err == nil {
				test.Fatal("Invalid window accepted")
			}
		})
	}
}
