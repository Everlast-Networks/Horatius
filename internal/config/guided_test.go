package config

import (
	"bufio"
	"strings"
	"testing"
)

func TestGuidedRoundTrip(test *testing.T) {
	raw := strings.Replace(Default, `candidate_model = ""`, `candidate_model = "/etc/site/model.json"`, 1)
	raw = strings.Replace(raw, `allowed_ips = []`, `allowed_ips = ["192.168.23.1"]`, 1)
	raw = strings.Replace(raw, `observation_window = "15m"`, `observation_window = "18m"`, 1)
	raw = strings.Replace(raw, `http_source = "observe"`, `  http_source = "observe"`, 1)
	raw = strings.Replace(raw, `additional_ai_products = []`, `additional_ai_products = ["qat-ai-agent"]`, 1)
	successes := 0
	for _, mode := range []string{"default", "learn", "disable"} {
		for _, src := range []string{"observe", "direct"} {
			for _, detectionMode := range []string{"automatic", "observe", "off"} {
				for _, id := range []string{"on", "off"} {
					for _, http := range []string{"observe", "block"} {
						for _, ssh := range []string{"off", "observe", "block"} {
							for _, probe := range []string{"observe", "enforce"} {
								for _, model := range []string{"bundled", "external"} {
									for _, finish := range []string{"week", "early"} {
										choices := SetupPolicy{src, detectionMode, id, http, ssh, probe, model, finish, "v2", "off"}
										want := !(detectionMode == "off" && mode != "disable" || http == "block" && (src != "direct" || id == "off" || detectionMode != "automatic") || ssh != "off" && (id == "off" || detectionMode == "off" || ssh == "block" && detectionMode != "automatic") || probe == "enforce" && (src != "direct" || mode == "disable" || detectionMode != "automatic"))
										rendered, err := RenderSetup(raw, mode, choices.String())
										if (err == nil) != want {
											test.Fatalf("%s %s %v", mode, choices, err)
										}
										if !want {
											continue
										}
										successes++
										cfg, err := Parse(bufio.NewScanner(strings.NewReader(rendered)))
										if err != nil || GuidedDefaults(cfg) != choices || cfg.Detection.Inference.Mode != mode || cfg.Detection.Inference.Enabled != (mode != "disable") || len(cfg.AllowedIPs) != 1 || len(cfg.Detection.Identity.Products) != 1 || cfg.Detection.Inference.Window.Minutes() != 18 {
											test.Fatal(mode, choices, err)
										}
										again, err := RenderSetup(rendered, mode, choices.String())
										if err != nil || again != rendered {
											test.Fatal("unstable rewrite", err)
										}
									}
								}
							}
						}
					}
				}
			}
		}
	}
	test.Logf("confirmed %d valid setup combinations", successes)
}

func TestRejectBadPlans(test *testing.T) {
	for _, policyText := range []string{"", "direct automatic on block block enforce external week", "observe automatic on block observe observe bundled week", "direct automatic on block block enforce bundled week\nprofile=default"} {
		if _, err := RenderSetup(Default, "learn", policyText); err == nil {
			test.Fatal(policyText)
		}
	}
	for _, value := range []string{"openssh", "*", "browser/1", "paramiko", "user name"} {
		raw := strings.Replace(Default, "additional_ai_products = []", `additional_ai_products = ["`+value+`"]`, 1)
		if _, err := Parse(bufio.NewScanner(strings.NewReader(raw))); err == nil {
			test.Fatal(value)
		}
	}
}
