package config

import (
	"bufio"
	"strings"
	"testing"
	"time"
)

func TestDefault(test *testing.T) {
	cfg, err := Parse(bufio.NewScanner(strings.NewReader(Default)))
	if err != nil || !cfg.Enforce || cfg.Interval != time.Hour {
		test.Fatalf("%+v %v", cfg, err)
	}
}

func TestObserveAndInvalid(test *testing.T) {
	cfg, err := Parse(bufio.NewScanner(strings.NewReader(strings.Replace(Default, `profile = "default"`, `profile = "observe"`, 1))))
	if err != nil || cfg.Enforce {
		test.Fatal(cfg, err)
	}
	for _, source := range []string{Default + "\nunknown = true\n", strings.Replace(Default, `interval = "1h"`, `interval = "1s"`, 1), strings.Replace(Default, `profile = "default"`, `profile = "restricted"`, 1)} {
		if _, err = Parse(bufio.NewScanner(strings.NewReader(source))); err == nil {
			test.Fatal("invalid configuration accepted")
		}
	}
}
