package detect

import (
	"en-horatius/internal/config"
	"encoding/json"
	"strconv"
	"testing"
	"time"
)

func TestSSHJournalAndScopes(test *testing.T) {
	now := time.Unix(1700000000, 0)
	data := func(pid, msg string, offset int) []byte {
		eventJSON, _ := json.Marshal(sshEvent{pid, "0", "/usr/lib/openssh/sshd-session", "ssh.service", strconv.FormatInt(now.Add(time.Duration(offset)*time.Second).UnixMicro(), 10), msg})
		return eventJSON
	}
	const peer = "Connection from 192.0.2.42 port 10345 on 192.0.2.1 port 22"
	const remote = "debug1: Remote protocol version 2.0, remote software version "
	declarations := NewSSHDeclarations([]uint16{22}, []string{"qat-assistant"})
	for _, tc := range []struct {
		pid, product string
		offset       int
		ok           bool
	}{
		{"500", "GPTBot_1.0 [preauth]", 0, true}, {"500", "Claude-Agent/1.0", 0, true}, {"500", "OpenSSH_9.9 GPTBot", 0, false}, {"500", "not-GPTBot", 0, false}, {"501", "GPTBot", 0, false}, {"500", "GPTBot", -20, false}, {"500", "qat-assistant", 0, true}, {"500", "paramiko_3.1", 0, false}, {"500", "Git", 0, false},
	} {
		declarations.Observe(data("500", peer, tc.offset), now)
		observation, ok := declarations.Observe(data(tc.pid, remote+tc.product, 0), now)
		if ok != tc.ok || ok && (!observation.ClaimedAI || observation.Failure || observation.Scope != "ssh" || observation.IP.String() != "192.0.2.42") {
			test.Fatal(tc, observation)
		}
		if _, again := declarations.Observe(data(tc.pid, remote+"GPTBot", 0), now); again {
			test.Fatal("pair reused")
		}
	}
	for _, field := range []string{"_UID", "_EXE", "_SYSTEMD_UNIT", "_PID", "__REALTIME_TIMESTAMP"} {
		var fake map[string]string
		_ = json.Unmarshal(data("510", peer, 0), &fake)
		fake[field] = "invalid"
		fakeJSON, _ := json.Marshal(fake)
		declarations.Observe(fakeJSON, now)
		if _, ok := declarations.Observe(data("510", remote+"GPTBot", 0), now); ok {
			test.Fatal(field)
		}
	}
	declarations.Observe(data("521", peer+"2", 0), now)
	if _, ok := declarations.Observe(data("521", remote+"GPTBot", 0), now); ok {
		test.Fatal("wrong port")
	}
	declarations.Observe(data("511", peer, 0), now)
	observation, ok := declarations.Observe(data("511", remote+"GPTBot", 0), now)
	if !ok {
		test.Fatal("missing pair")
	}
	detection := config.DefaultDetection()
	for _, mode := range []string{"off", "observe", "block"} {
		detection.Identity.SSHClaims = mode
		identity := NewIdentity(detection)
		findings := identity.Observe(observation, now)
		if mode == "off" {
			if len(findings) != 0 {
				test.Fatal(mode)
			}
			continue
		}
		if len(findings) != 1 || findings[0].ID != SSHClaimID || findings[0].Scope != "ssh" || (findings[0].Duration > 0) != (mode == "block") {
			test.Fatal(mode, findings)
		}
		http := observation
		http.Scope = "http"
		if got := identity.Observe(http, now); len(got) != 1 || got[0].Scope != "http" {
			test.Fatal("overlapping scopes", got)
		}
	}
}

func TestConfiguredProduct(test *testing.T) {
	observation, ok := HTTPWithProducts(`192.0.2.42 - - [14/Dec/2026:00:00:00 +0000] "GET / HTTP/1.1" 200 100 "-" "QAT-Assistant/1.0"`, []string{"qat-assistant"})
	if !ok || !observation.ClaimedAI {
		test.Fatal(observation)
	}
	if observation, ok := SSH("sshd-session[501]: Failed password for GPTBot from 192.0.2.42 port 1024 ssh2"); !ok || observation.ClaimedAI || !observation.Failure {
		test.Fatal(observation)
	}
}
