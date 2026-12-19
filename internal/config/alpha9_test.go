package config

import (
	"bufio"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDetectionConfiguration(test *testing.T) {
	text := strings.Replace(Default, "maximum_failures = 5", "maximum_failures = 3", 1)
	text = strings.Replace(text, `allowed_ips = []`, `allowed_ips = ["192.168.1.12", "2001:db8::/64"]`, 1)
	text = strings.Replace(text, `ssh_ports = [22]`, `ssh_ports = [2222, 22]`, 1)
	cfg, err := Parse(bufio.NewScanner(strings.NewReader(text)))
	if err != nil {
		test.Fatal(err)
	}
	if cfg.Detection.SSH.Count != 3 || cfg.Detection.SSH.Ban != time.Hour || cfg.HTTPMode != "observe" || len(cfg.AllowedIPs) != 2 || cfg.SSHPorts[0] != 2222 {
		test.Fatalf("unexpected config: %+v", cfg)
	}
	for _, prefix := range cfg.Exceptions() {
		if prefix.Contains(netip.MustParseAddr("192.168.1.13")) || prefix.Contains(netip.MustParseAddr("fd00::1")) {
			test.Fatal("unexpected private exception", prefix)
		}
	}
	for _, source := range []string{strings.Replace(Default, "maximum_failures = 5", "maximum_failures = 0", 1), strings.Replace(Default, `ban_duration = "1h"`, `ban_duration = "169h"`, 1), strings.Replace(Default, "minimum_unique_paths = 15", "minimum_unique_paths = 101", 1), strings.Replace(Default, `ssh_ports = [22]`, `ssh_ports = [65536]`, 1)} {
		if _, err := Parse(bufio.NewScanner(strings.NewReader(source))); err == nil {
			test.Fatal("invalid settings accepted")
		}
	}
}

func TestTrustRejectsUntrustedPath(test *testing.T) {
	path := filepath.Join(test.TempDir(), "trust.db")
	if err := os.WriteFile(path, []byte("not a database"), 0600); err != nil {
		test.Fatal(err)
	}
	if _, err := ReadTrust(path); err == nil {
		test.Fatal("untrusted directory accepted")
	}
}

func TestTrustRoundTrip(test *testing.T) {
	if os.Geteuid() != 0 {
		test.Skip("requires root-owned private test directory")
	}
	dir, err := os.MkdirTemp("/run", "horatius-trust-test-")
	if err != nil {
		test.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "trust.db")
	approval := map[string][]netip.Prefix{"test.provider": {netip.MustParsePrefix("8.8.8.0/24")}}
	if err = WriteTrust(path, approval); err != nil {
		test.Fatal(err)
	}
	if err = WriteTrust(path, approval); err == nil {
		test.Fatal("existing snapshot overwritten")
	}
	cpath := filepath.Join(dir, "config")
	text := strings.Replace(Default, `trust_database = ""`, `trust_database = "`+path+`"`, 1)
	if err = os.WriteFile(cpath, []byte(text), 0600); err != nil {
		test.Fatal(err)
	}
	cfg, err := Load(cpath)
	if err != nil || !Covers(cfg.ApprovedAI["test.provider"], netip.MustParsePrefix("8.8.8.8/32")) {
		test.Fatal(cfg, err)
	}
	if err = os.Chmod(path, 0660); err != nil {
		test.Fatal(err)
	}
	if _, err = Load(cpath); err == nil {
		test.Fatal("writable trust DB accepted")
	}
}
