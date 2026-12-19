package config

import (
	"bufio"
	"strings"
	"testing"
)

func TestProbeConfiguration(test *testing.T) {
	cfg, err := Parse(bufio.NewScanner(strings.NewReader(Default)))
	if err != nil || cfg.Detection.Inference.Probing.Mode != "observe" {
		test.Fatal(cfg.Detection.Inference, err)
	}
	cfg, err = Parse(bufio.NewScanner(strings.NewReader("[detection.inference.probing]\nmode = \"enforce\"\nminimum_missing_paths = 3\ntarget_paths = [\"/private/a\",\"/private/b\"]\n")))
	if err != nil || cfg.Detection.Inference.Probing.Mode != "enforce" || cfg.Detection.Inference.Probing.MinimumMissingPaths != 3 || len(cfg.Detection.Inference.Probing.TargetPaths) != 2 {
		test.Fatal(cfg.Detection.Inference, err)
	}
	for _, setting := range []string{`mode = "always"`, `minimum_missing_paths = 1`, `minimum_missing_percentage = 0`, `minimum_target_paths = 129`, `observation_window = "16m"`, `ban_duration = "0s"`, `target_paths = ["/a", "/a"]`, `target_paths = ["/a?b"]`} {
		if _, err = Parse(bufio.NewScanner(strings.NewReader("[detection.inference.probing]\n" + setting))); err == nil {
			test.Fatal("accepted", setting)
		}
	}
}
