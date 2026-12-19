package config

import (
	"bufio"
	"strings"
	"testing"
	"time"
)

func TestIdentitySettings(test *testing.T) {
	cfg, err := Parse(bufio.NewScanner(strings.NewReader(Default)))
	if err != nil || !cfg.Detection.Identity.Enabled || !cfg.Detection.Identity.DenyClaims || cfg.HTTPMode != "observe" {
		test.Fatal(cfg.Detection.Identity, err)
	}
	text := strings.Replace(Default, `canary_paths = []`, `canary_paths = ["/private-decoy-token"]`, 1)
	text = strings.Replace(text, `history_window = "168h"`, `history_window = "48h"`, 1)
	cfg, err = Parse(bufio.NewScanner(strings.NewReader(text)))
	if err != nil || len(cfg.Detection.Identity.CanaryPaths) != 1 || cfg.Detection.Identity.HistoryWindow != 48*time.Hour {
		test.Fatal(cfg.Detection.Identity, err)
	}
	for _, setting := range []string{`["/"]`, `["/private?query"]`, `["/private-decoy","/private-decoy"]`} {
		if _, err = Parse(bufio.NewScanner(strings.NewReader(strings.Replace(Default, `canary_paths = []`, `canary_paths = `+setting, 1)))); err == nil {
			test.Fatal(setting)
		}
	}
}
