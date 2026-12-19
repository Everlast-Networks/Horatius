package config

import (
	"bufio"
	"strings"
	"testing"
)

func TestInferenceDefaultsAndLimits(test *testing.T) {
	cfg, err := Parse(bufio.NewScanner(strings.NewReader(Default)))
	if err != nil || cfg.Detection.Inference.Enabled || cfg.Detection.Inference.Mode != "disable" || cfg.Detection.Inference.MaximumClients != 1024 {
		test.Fatal(cfg.Detection.Inference, err)
	}
	for _, setting := range []string{`maximum_clients = 999999`, `minimum_requests = 1`, `retention = "10000h"`, `mode = "enforce"`} {
		if _, err = Parse(bufio.NewScanner(strings.NewReader("[detection.inference]\n" + setting))); err == nil {
			test.Fatal(setting)
		}
	}
}
