package main

import (
	"en-horatius/internal/config"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

func checkFrame(testRun *testing.T, view string, size tea.WindowSizeMsg, pinned bool) {
	testRun.Helper()
	if height := lipgloss.Height(view); height > size.Height || pinned && height != size.Height {
		testRun.Fatalf("%dx%d frame produced %d lines\n%s", size.Width, size.Height, height, view)
	}
	for _, line := range strings.Split(view, "\n") {
		if width := ansi.StringWidth(line); width > size.Width {
			testRun.Fatalf("line uses %d columns in %dx%d frame: %q", width, size.Width, size.Height, line)
		}
	}
}

func TestStructuredRecords(testRun *testing.T) {
	for _, page := range []string{"Status", "Services", "AI providers", "Provider addresses", "Firewall", "Detection Engine", "AI evidence", "Local inference", "Inference statistics", "Training progress", "Desired bans"} {
		testRun.Run(page, func(testRun *testing.T) {
			screenModel := newModel("", config.Config{})
			screenModel.page, screenModel.sourcePage, screenModel.title = "viewer", page, page
			screenModel.rows = [][]string{{"ai_sync", "cycle complete: 24 accepted, 0 quarantined, 0 failed"}, {"a.very.long.service.key.which.exceeds.the.width.of.a.small.terminal", strings.Repeat("測試 ", 30) + "end"}, {"ip", "time", "observation", "more detail"}}
			for _, size := range []tea.WindowSizeMsg{{Width: 32, Height: 12}, {Width: 40, Height: 16}, {Width: 80, Height: 24}, {Width: 168, Height: 62}} {
				next, _ := screenModel.Update(size)
				screenModel = next.(model)
				for _, mode := range []string{"ready", "busy", "failure", "empty", "filter", "nowrap"} {
					test := screenModel
					switch mode {
					case "busy":
						test.busy = true
					case "failure":
						test.notice = "Database unavailable"
					case "empty":
						test.rows = nil
					case "filter":
						test.filtering = true
						test.filter.SetValue("no_match")
					case "nowrap":
						test.nowrap = true
					}
					test.showRows()
					view := ansi.Strip(test.View())
					checkFrame(testRun, view, size, true)
					if !strings.Contains(view, "Esc ") {
						testRun.Fatal("navigation missing", view)
					}
					if mode == "ready" && !strings.Contains(view, "AI_SYNC") {
						testRun.Fatal(view)
					}
					if mode == "ready" && size.Width >= 80 && !strings.Contains(view, "--- cycle complete: 24 accepted, 0 quarantined, 0 failed") {
						testRun.Fatal(view)
					}
				}
			}
		})
	}
}

func TestStructuredColourAndSanitisation(testRun *testing.T) {
	old := lipgloss.ColorProfile()
	lipgloss.SetColorProfile(1)
	defer lipgloss.SetColorProfile(old)
	line := formatRecord([]string{"ai_sync", "done\x1b[2J"}, 78, false)[0]
	if !strings.Contains(line, "\x1b[") || strings.Contains(line, "\x1b[2J") || ansi.StringWidth(line) != 78 || !strings.Contains(ansi.Strip(line), "AI_SYNC") {
		testRun.Fatalf("%q", line)
	}
	if !strings.Contains(line, "48;5;15") && !strings.Contains(line, "107m") && !strings.Contains(line, "107;") {
		testRun.Fatalf("no white label: %q", line)
	}
}

func TestLogsUseOriginalLayout(testRun *testing.T) {
	screenModel := newModel("", config.Config{})
	screenModel.page, screenModel.sourcePage, screenModel.title = "viewer", "logs", "Current logs"
	screenModel.rows = [][]string{{"event_key", "message"}}
	screenModel.showRows()
	if screen := screenModel.View(); !strings.Contains(screen, "event_key  message") || strings.Contains(screen, "EVENT_KEY") || lipgloss.Height(screen) >= screenModel.height {
		testRun.Fatal(screen)
	}
}

func TestSetupChoiceFrames(testRun *testing.T) {
	for _, size := range []tea.WindowSizeMsg{{Width: 40, Height: 16}, {Width: 64, Height: 19}, {Width: 68, Height: 21}, {Width: 80, Height: 24}, {Width: 150, Height: 50}} {
		for _, page := range []string{"inference", "mode", "management", "review", "welcome", "extended", "actions", "limits", "ports", "outbound"} {
			cfg := config.Config{AIEnabled: true}
			cfg.Detection.Inference.Mode = "learn"
			cfg.Detection.Inference.CandidateModel = "/local/external.json"
			wizard := newSetup(cfg)
			wizard.page = page
			if page == "ports" {
				wizard.openCustomPorts()
			}
			if page == "limits" {
				wizard.openLimits()
			}
			wizard.approvals = []string{"provider=192.0.2.4/32", "provider=192.0.2.8/32"}
			wizard.management.SetValue("10.0.0.0/8")
			updated, _ := wizard.Update(size)
			wizard = updated.(setupModel)
			screen := ansi.Strip(wizard.View())
			checkFrame(testRun, screen, size, false)
			if page == "inference" && (!strings.Contains(screen, "1. Disable") || !strings.Contains(screen, "2. Enable") || !strings.Contains(screen, "3. Train")) {
				testRun.Fatal(screen)
			}
			if page == "mode" && !strings.Contains(screen, "Monitor only") {
				testRun.Fatal(screen)
			}
			if page == "review" && !strings.Contains(screen, "Review 2 AI") {
				testRun.Fatal(screen)
			}
			if page == "management" && !strings.Contains(screen, "10.0.0.0/8") {
				testRun.Fatal(screen)
			}
		}
	}
}

func TestSetupNumericProtectionChoice(testRun *testing.T) {
	wizard := newSetup(config.Config{})
	for _, key := range []tea.KeyMsg{{Type: tea.KeyEnter}, {Type: tea.KeyRunes, Runes: []rune("2")}, {Type: tea.KeyEnter}, {Type: tea.KeyEnter}, {Type: tea.KeyCtrlS}, {Type: tea.KeyRunes, Runes: []rune("3")}, {Type: tea.KeyEnter}} {
		updated, _ := wizard.Update(key)
		wizard = updated.(setupModel)
	}
	updated, _ := wizard.Update(tea.KeyMsg{Type: tea.KeyCtrlS})
	wizard = updated.(setupModel)
	if len(wizard.result) != 3 || strings.Join(wizard.result[:2], "/") != "observe/learn" {
		testRun.Fatal(wizard.result)
	}
}
