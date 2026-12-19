package config

import (
	"bufio"
	"slices"
	"strings"
	"testing"
)

func TestModelAndOutboundSetup(test *testing.T) {
	for _, version := range []string{"v1", "v2", "ml-horatius-v2_2-prototype.json@" + strings.Repeat("a", 64)} {
		for _, policy := range []string{"off", "web", "https", "custom"} {
			raw, err := RenderSetup(Default, "learn", "direct automatic on block observe observe bundled week "+version+" "+policy)
			if err != nil {
				test.Fatal(err)
			}
			cfg, err := Parse(bufio.NewScanner(strings.NewReader(raw)))
			if err != nil || cfg.Outbound != policy || cfg.Detection.Inference.ModelVersion != version {
				test.Fatal(err)
			}
			tcp, udp := cfg.OutboundPorts()
			if policy == "web" && (!slices.Equal(tcp, []uint16{80, 443}) || !slices.Equal(udp, []uint16{443})) {
				test.Fatal(tcp, udp)
			}
			again, err := RenderSetup(raw, "learn", GuidedDefaults(cfg).String())
			if err != nil || again != raw {
				test.Fatal("unstable settings", err)
			}
		}
	}
	for _, kv := range []string{"[firewall]\noutbound_policy = \"all\"", "[firewall]\noutbound_tcp_ports = [99999]", "[firewall]\noutbound_policy = \"custom\"\noutbound_tcp_ports = []\noutbound_udp_ports = []", "[detection.inference]\nmodel_version = \"v3\"", "[detection.inference]\ngen2_log = \"relative\""} {
		if _, err := Parse(bufio.NewScanner(strings.NewReader(kv))); err == nil {
			test.Fatal(kv)
		}
	}
}

func TestCustomPortPlan(test *testing.T) {
	const base = "direct automatic on observe off observe bundled week v1 "
	for _, bad := range []string{"web#ports=80:443", "custom#ports=:", "custom#ports=-1:", "custom#ports=443:0", "custom#ports=65536:", "custom#ports=80,80:", "custom#ports=80, :", "custom#ports=80:443:444", "custom#ports=80:443\nprofile=default", "custom#ports=" + strings.Repeat("80,", 32) + "443:"} {
		if _, err := RenderSetup(Default, "disable", base+bad); err == nil {
			test.Fatal("invalid policy accepted", bad)
		}
	}
	for _, tc := range []struct {
		spec     string
		tcp, udp []uint16
	}{
		{"custom#ports=1,65535:", []uint16{1, 65535}, nil},
		{"custom#ports=:443", nil, []uint16{443}},
		{"https", []uint16{443}, []uint16{443}},
		{"web", []uint16{80, 443}, []uint16{443}},
		{"off", nil, nil},
	} {
		raw, err := RenderSetup(Default, "disable", base+tc.spec)
		if err != nil {
			test.Fatal(tc.spec, err)
		}
		cfg, err := Parse(bufio.NewScanner(strings.NewReader(raw)))
		if err != nil {
			test.Fatal(err)
		}
		tcp, udp := cfg.OutboundPorts()
		if !slices.Equal(tc.tcp, tcp) || !slices.Equal(tc.udp, udp) {
			test.Fatal(tc.spec, tcp, udp)
		}
	}
}
