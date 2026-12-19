package detect

import (
	"fmt"
	"testing"
	"time"
)

func TestSSH(test *testing.T) {
	observation, ok := SSH("Dec 14 01:00:00 test sshd[19]: Failed password for invalid user test from 8.8.8.8 port 55555 ssh2")
	if !ok {
		test.Fatal("not parsed")
	}
	detector := New()
	now := time.Now()
	for index := 0; index < 5; index++ {
		finding, ok := detector.Observe(observation, now)
		if ok != (index == 4) {
			test.Fatalf("attempt %d", index)
		}
		if ok && finding.ID != "HFR-SSH-000001" {
			test.Fatal(finding)
		}
	}
	if _, ok := SSH("sshd[19]: Invalid user root from 8.8.8.8 port 55555"); ok {
		test.Fatal("double-counted invalid account event")
	}
}

func TestHTTP(test *testing.T) {
	now := time.Now()
	detector := New()
	for index := 0; index < 20; index++ {
		observation, ok := HTTP(fmt.Sprintf(`8.8.8.8 - - [14/Dec/2026:01:00:00 +0000] "GET /missing/%d?secret=redact HTTP/1.1" 404 100 "-" "GPTBot"`, index))
		if !ok || !observation.ClaimedAI {
			test.Fatal("parse")
		}
		if observation.Path != fmt.Sprintf("/missing/%d", index) {
			test.Fatal("query not stripped")
		}
		_, hit := detector.Observe(observation, now)
		if hit != (index == 19) {
			test.Fatalf("unexpected match %d", index)
		}
	}
}

func TestRepeated404NotEnumeration(test *testing.T) {
	detector := New()
	now := time.Now()
	observation, _ := HTTP(`8.8.8.8 - - [14/Dec/2026:01:00:00 +0000] "GET /missing.css HTTP/1.1" 404 100 "-" "browser"`)
	for index := 0; index < 100; index++ {
		if _, hit := detector.Observe(observation, now); hit {
			test.Fatal("repeated path false positive")
		}
	}
}
