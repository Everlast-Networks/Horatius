package config

import (
	"bufio"
	"strings"
	"testing"
	"time"
)

func TestActionPlan(test *testing.T) {
	const prefix = "direct automatic on observe off observe bundled week v1 off|"
	var values []string
	for _, limit := range ActionLimits() {
		values = append(values, limit.Default)
	}
	if len(values) != 33 {
		test.Fatal(len(values))
	}
	render := func() (string, error) { return RenderSetup(Default, "disable", prefix+strings.Join(values, ",")) }
	out, err := render()
	if err != nil {
		test.Fatal(err)
	}
	cfg, err := Parse(bufio.NewScanner(strings.NewReader(out)))
	if err != nil || cfg.Detection.Inference.Active() || !cfg.Detection.Enabled || cfg.Detection.Enforcement != "automatic" || cfg.Detection.Enumeration != DefaultDetection().Enumeration {
		test.Fatal(err, cfg.Detection)
	}
	values[0] = "8"
	values[1] = "90s"
	out, err = render()
	if err != nil {
		test.Fatal(err)
	}
	cfg, err = Parse(bufio.NewScanner(strings.NewReader(out)))
	if err != nil || cfg.Detection.SSH.Count != 8 || cfg.Detection.SSH.Window != 90*time.Second {
		test.Fatal(err)
	}
	for _, bad := range []string{"-1", "0", "8,9", "1h", "10\nenabled = false", "100001", "$HOME", "|"} {
		values[0] = bad
		if _, err = render(); err == nil {
			test.Fatal("accepted", bad)
		}
	}
}

func TestExtendedSettings(t *testing.T) {
	const plan = "direct automatic on observe off observe bundled week v1 custom#ports=8443:443#extended="
	for _, mode := range []string{"blocklist", "blocklist_countries", "artex", "artex_countries", "none", "wrong", "", "none#extended=artex"} {
		result, err := RenderSetup(Default, "disable", plan+mode)
		if (err == nil) != (mode == "blocklist" || mode == "blocklist_countries" || mode == "artex" || mode == "artex_countries" || mode == "none") {
			t.Fatal(mode, err)
		}
		if err == nil {
			cfg, err := Parse(bufio.NewScanner(strings.NewReader(result)))
			if err != nil || cfg.Extended != mode || cfg.OutboundTCP[0] != 8443 {
				t.Fatal(err)
			}
		}
	}
	var legacy []string
	for _, limit := range ActionLimits()[:27] {
		legacy = append(legacy, limit.Default)
	}
	if err := CheckLimits(legacy); err != nil {
		t.Fatal(err)
	}
}
