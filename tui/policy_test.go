package main

import (
	"en-horatius/internal/config"
	tea "github.com/charmbracelet/bubbletea"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestGuidedTrafficRules(test *testing.T) {
	cfg := config.Config{Detection: config.DefaultDetection(), HTTPMode: "direct"}
	cfg.Detection.Inference.Mode = "learn"
	cfg.Detection.Inference.CandidateModel = "/etc/model.json"
	cfg.Detection.Identity.SSHClaims = "block"
	cfg.Detection.Inference.Probing.Mode = "enforce"
	wizard := newSetup(cfg)
	if wizard.inferenceChoice != 0 {
		test.Fatal("unexpected ML opt-in")
	}
	wizard.startRules()
	for _, size := range []tea.WindowSizeMsg{{Width: 40, Height: 16}, {Width: 80, Height: 24}, {Width: 158, Height: 46}} {
		wizard.width, wizard.height = size.Width, size.Height
		for index := range wizard.policyRows() {
			wizard.ruleIndex = index
			checkFrame(test, wizard.View(), size, false)
		}
	}
	if wizard.policy.String() != "direct automatic on observe off observe external week v1 off" {
		test.Fatal(wizard.policy)
	}
	wizard.ruleIndex = 0
	updated, _ := wizard.Update(tea.KeyMsg{Type: tea.KeyLeft})
	wizard = updated.(setupModel)
	if wizard.policy.Source != "observe" || wizard.policy.HTTP != "observe" || wizard.policy.Probe != "observe" || wizard.policy.SSH != "off" {
		test.Fatal(wizard.policy)
	}
}

func TestResumeRestrictedToAdminMenu(test *testing.T) {
	cfg := config.Config{TrustDatabase: "/etc/saved.db", ApprovedAI: map[string][]netip.Prefix{"example": {netip.MustParsePrefix("192.0.2.1/32")}}}
	for _, admin := range []bool{false, true} {
		screenModel := newModel("", cfg)
		screenModel.admin = admin
		screenModel.menu.Select(len(screenModel.menu.Items()) - 1)
		updated, _ := screenModel.Update(tea.KeyMsg{Type: tea.KeyEnter})
		if updated.(model).resume != admin {
			test.Fatal("resume gate", admin)
		}
	}
}

func TestTrainingState(test *testing.T) {
	now := time.Now()
	values := map[string]string{"heartbeat": now.UTC().Format(time.RFC3339), "inference_mode": "learn", "inference_learning_progress": "50%", "detector_observations": "0"}
	rows := inferrenceRows(values, true, now)
	if rows[0][1] != "learn" || !strings.Contains(rows[1][1], "50%") || !strings.Contains(rows[2][1], "No new records") {
		test.Fatal(rows)
	}
	values["status"] = "stopped"
	if inferrenceRows(values, true, now)[0][0] != "Service" {
		test.Fatal("stale training should be labelled")
	}
}

func TestVersionAndDestinationChoices(test *testing.T) {
	wizard := newSetup(config.Config{Detection: config.DefaultDetection(), AIEnabled: true, Outbound: "off"})
	wizard.inferenceMode = "default"
	wizard.startPolicy()
	for _, want := range []string{"v2", "v1"} {
		wizard = pressSetup(wizard, tea.KeyRight)
		if wizard.policy.Version != want {
			test.Fatal(wizard.policy)
		}
	}
	wizard.page = "outbound"
	for _, want := range []string{"web", "https", "custom", "off"} {
		wizard = pressSetup(wizard, tea.KeyRight)
		if wizard.policy.Outbound != want || wizard.policy.Version != "v1" {
			test.Fatal(wizard.policy)
		}
		checkFrame(test, wizard.outboundView(), tea.WindowSizeMsg{Width: 80, Height: 24}, false)
	}
	wizard.startRules()
	for _, row := range wizard.policyRows() {
		if row.value == &wizard.policy.Outbound {
			test.Fatal("duplicate outgoing control")
		}
	}
}

func TestCustomDraft(test *testing.T) {
	cfg := config.Config{Detection: config.DefaultDetection(), AIEnabled: true, OutboundTCP: []uint16{80, 443}, OutboundUDP: []uint16{443}}
	wizard := pressSetup(newSetup(cfg), tea.KeyEnter, tea.KeyEnter, tea.KeyEnter, tea.KeyLeft, tea.KeyEnter)
	if wizard.page != "ports" || wizard.portInputs[1].Value() != "443" {
		test.Fatal(wizard.page)
	}
	wizard.portInputs[0].SetValue("70000")
	wizard = pressSetup(wizard, tea.KeyCtrlS)
	if wizard.page != "ports" || wizard.notice == "" {
		test.Fatal("bad draft accepted")
	}
	wizard = pressSetup(wizard, tea.KeyEsc, tea.KeyEnter)
	if wizard.portInputs[0].Value() != "80,443" {
		test.Fatal("cancelled draft retained")
	}
	wizard.portInputs[0].SetValue("8080, 8443")
	wizard = pressSetup(wizard, tea.KeyEnter)
	wizard.portInputs[1].SetValue("9443")
	wizard = pressSetup(wizard, tea.KeyEnter)
	if wizard.page != "loading" {
		test.Fatal(wizard.page)
	}
	next, _ := wizard.Update(setupLoaded{approvals: []string{"openai.gptbot=8.8.8.8/32"}})
	wizard = next.(setupModel)
	wizard.management.SetValue("192.168.1.10")
	wizard = pressSetup(wizard, tea.KeyEnter)
	next, _ = wizard.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("y")})
	wizard = pressSetup(next.(setupModel), tea.KeyEnter, tea.KeyCtrlS, tea.KeyEnter)
	if len(wizard.result) != 5 || wizard.result[1] != "disable" {
		test.Fatal(wizard.result)
	}
	rendered, err := config.RenderSetup(config.Default, wizard.result[1], wizard.result[2])
	if err != nil || !strings.Contains(rendered, "outbound_tcp_ports = [8080,8443]") || !strings.Contains(rendered, "outbound_udp_ports = [9443]") {
		test.Fatal(err, wizard.result)
	}
}
