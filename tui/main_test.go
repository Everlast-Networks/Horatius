package main

import (
	"en-horatius/internal/config"
	tea "github.com/charmbracelet/bubbletea"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
)

func TestMissingDatabaseMessage(test *testing.T) {
	cfg := config.Config{StateDir: test.TempDir()}
	loadedData := readRows(cfg, "Status", "", 1)().(loaded)
	if loadedData.err == nil || !strings.Contains(loadedData.err.Error(), filepath.Join(cfg.StateDir, "en-horatius.db")) {
		test.Fatal(loadedData.err)
	}
}

func TestPinnedEmptyAndErrorView(test *testing.T) {
	screenModel := newModel("lab.conf", config.Config{})
	screenModel.page = "viewer"
	screenModel.title = "Status"
	next, _ := screenModel.Update(tea.WindowSizeMsg{Width: 80, Height: 100})
	screenModel = next.(model)
	if screen := screenModel.View(); !strings.Contains(screen, "No records") || strings.Count(screen, "\n") != 99 {
		test.Fatal(screen)
	}
	screenModel.notice = "Database unavailable"
	if screen := screenModel.View(); !strings.Contains(screen, "Database unavailable") || strings.Count(screen, "\n") != 99 {
		test.Fatal(screen)
	}
}

func TestStaleResultIgnored(test *testing.T) {
	screenModel := newModel("lab.conf", config.Config{})
	screenModel.page = "viewer"
	screenModel.generation = 2
	screenModel.busy = true
	next, _ := screenModel.Update(loaded{generation: 1, rows: [][]string{{"old result"}}})
	if screenModel := next.(model); !screenModel.busy || len(screenModel.rows) != 0 {
		test.Fatal("stale load replaced current view")
	}
}

func TestViewerFilterAndNavigation(test *testing.T) {
	screenModel := newModel("lab.conf", config.Config{})
	screenModel.page = "viewer"
	screenModel.title = "Status"
	screenModel.sourcePage = "Status"
	next, _ := screenModel.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'/'}})
	screenModel = next.(model)
	if !screenModel.filtering {
		test.Fatal("filter not focused")
	}
	next, _ = screenModel.Update(tea.KeyMsg{Type: tea.KeyEsc})
	screenModel = next.(model)
	if screenModel.filtering || screenModel.page != "viewer" {
		test.Fatal("first Escape must leave filter mode")
	}
	next, _ = screenModel.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if next.(model).page != "menu" {
		test.Fatal("second Escape must return to menu")
	}
}

func pressSetup(wizard setupModel, keys ...tea.KeyType) setupModel {
	for _, keyType := range keys {
		next, _ := wizard.Update(tea.KeyMsg{Type: keyType})
		wizard = next.(setupModel)
	}
	return wizard
}

func TestSetupDefaultAndObserve(test *testing.T) {
	wizard := newSetup(config.Config{Detection: config.DefaultDetection()})
	if wizard.page != "welcome" || !strings.Contains(wizard.View(), "MIT") {
		test.Fatal(wizard.View())
	}
	wizard = pressSetup(wizard, tea.KeyEnter, tea.KeyDown, tea.KeyEnter, tea.KeyEnter, tea.KeyCtrlS)
	if wizard.page != "inference" || wizard.inferenceChoice != 0 {
		test.Fatal(wizard.page)
	}
	wizard = pressSetup(wizard, tea.KeyEnter)
	if len(wizard.result) != 3 || wizard.result[0] != "observe" || wizard.result[1] != "disable" {
		test.Fatal(wizard.result)
	}
	if _, err := config.RenderSetup(config.Default, wizard.result[1], wizard.result[2]); err != nil {
		test.Fatal(err)
	}
}

func TestSetupDefaultStartsApprovalReview(test *testing.T) {
	wizard := pressSetup(newSetup(config.Config{AIEnabled: true}), tea.KeyEnter, tea.KeyEnter, tea.KeyEnter)
	if wizard.page != "outbound" || wizard.policy.Outbound != "off" {
		test.Fatal(wizard.page, wizard.policy.Outbound)
	}
	next, cmd := wizard.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if wizard := next.(setupModel); wizard.page != "loading" || cmd == nil || len(wizard.result) != 0 {
		test.Fatal(wizard.page)
	}
}

func TestSetupInferenceChoices(test *testing.T) {
	for action := 0; action < 3; action++ {
		for index, want := range []string{"disable", "default", "learn"} {
			wizard := newSetup(config.Config{Detection: config.DefaultDetection()})
			wizard.choice = 1
			wizard.page = "actions"
			wizard.action = action
			wizard = pressSetup(wizard, tea.KeyEnter)
			if action == 1 {
				if wizard.page != "limits" {
					test.Fatal(wizard.page)
				}
				wizard.inputs[0].SetValue("0")
				wizard = pressSetup(wizard, tea.KeyCtrlS)
				if wizard.page != "limits" || wizard.notice == "" {
					test.Fatal("zero limit accepted")
				}
				wizard.inputs[0].SetValue("7")
				wizard = pressSetup(wizard, tea.KeyCtrlS)
			}
			if action != 2 {
				wizard = pressSetup(wizard, tea.KeyCtrlS)
			}
			if wizard.page != "inference" {
				test.Fatal(wizard.page)
			}
			wizard.inferenceChoice = index
			wizard = pressSetup(wizard, tea.KeyEnter)
			if index != 0 {
				if wizard.page != "policy" {
					test.Fatal(wizard.page)
				}
				if pressSetup(wizard, tea.KeyEsc).page != "inference" {
					test.Fatal("back")
				}
				wizard = pressSetup(wizard, tea.KeyCtrlS)
			}
			if len(wizard.result) != 3 || wizard.result[1] != want {
				test.Fatal(wizard.result)
			}
			result, err := config.RenderSetup(config.Default, want, wizard.result[2])
			if err != nil {
				test.Fatal(err)
			}
			if action == 1 && !strings.Contains(result, "maximum_failures = 7") {
				test.Fatal("lost limit")
			}
			if action == 2 && index != 0 && !strings.Contains(result, `enforcement = "observe"`) {
				test.Fatal("unexpected enforcement")
			}
		}
	}
}

func TestSetupManagementAndReview(test *testing.T) {
	wizard := newSetup(config.Config{})
	wizard.page = "management"
	wizard.approvals = []string{"openai.gptbot=8.8.8.8/32"}
	wizard.management.SetValue("192.168.1.161, 10.0.0.0/24")
	next, _ := wizard.Update(tea.KeyMsg{Type: tea.KeyEnter})
	wizard = next.(setupModel)
	if wizard.page != "review" || wizard.management.Value() != "192.168.1.161/32,10.0.0.0/24" {
		test.Fatal(wizard.page, wizard.management.Value())
	}
	next, _ = wizard.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
	wizard = next.(setupModel)
	if wizard.page != "actions" {
		test.Fatal(wizard.page)
	}
	wizard = pressSetup(wizard, tea.KeyEnter, tea.KeyCtrlS, tea.KeyEnter)
	if len(wizard.result) != 5 || wizard.result[0] != "enforce" || wizard.result[1] != "disable" || !strings.Contains(wizard.result[4], wizard.approvals[0]) {
		test.Fatal(wizard.result)
	}
}

func TestWrapRows(test *testing.T) {
	if got := wrapLine("abcdefghij", 4); len(got) != 3 || got[0] != "abcd" {
		test.Fatal(got)
	}
}

func TestViewerResponsiveSizes(test *testing.T) {
	for _, size := range []tea.WindowSizeMsg{{Width: 40, Height: 14}, {Width: 80, Height: 24}, {Width: 160, Height: 48}} {
		screenModel := newModel("config", config.Config{})
		screenModel.page = "viewer"
		screenModel.title = "Firewall"
		for index := 0; index < 100; index++ {
			screenModel.rows = append(screenModel.rows, []string{"firewall status", strings.Repeat("long address data ", 10)})
		}
		next, _ := screenModel.Update(size)
		screenModel = next.(model)
		if screenModel.view.Width != size.Width-2 || screenModel.view.Height >= size.Height || screenModel.view.Height < 1 {
			test.Fatalf("viewport %dx%d for %dx%d", screenModel.view.Width, screenModel.view.Height, size.Width, size.Height)
		}
		if got := strings.Count(screenModel.View(), "\n") + 1; got > size.Height {
			test.Fatalf("%d rows exceed %d", got, size.Height)
		}
		next, _ = screenModel.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'w'}})
		screenModel = next.(model)
		if !screenModel.nowrap {
			test.Fatal("wrap toggle ignored")
		}
	}
}

func TestSetupResponsiveAndNoPlaceholder(test *testing.T) {
	wizard := newSetup(config.Config{})
	wizard.page = "mode"
	wizard.layout(true)
	if wizard.management.Placeholder != "" || !strings.Contains(wizard.View(), "Choose how to protect this server.") {
		test.Fatal("setup wording or placeholder")
	}
	wizard.page = "management"
	wizard.layout(true)
	for _, size := range []tea.WindowSizeMsg{{Width: 40, Height: 16}, {Width: 80, Height: 24}, {Width: 120, Height: 50}} {
		next, _ := wizard.Update(size)
		wizard = next.(setupModel)
		if strings.Count(wizard.View(), "\n")+1 > size.Height {
			test.Fatalf("setup exceeds %dx%d", size.Width, size.Height)
		}
		if !strings.Contains(wizard.View(), "Management:") {
			test.Fatal("input not visible")
		}
	}
}

func TestViewerRefreshDoesNotInterruptInput(test *testing.T) {
	screenModel := newModel("config", config.Config{})
	screenModel.page = "viewer"
	screenModel.sourcePage = "Services"
	screenModel.filtering = true
	next, _ := screenModel.Update(refreshTick{})
	if next.(model).refreshing {
		test.Fatal("refresh interrupted filter")
	}
	screenModel.filtering = false
	next, cmd := screenModel.Update(refreshTick{})
	if !next.(model).refreshing || cmd == nil {
		test.Fatal("refresh did not start")
	}
}

func TestProviderAddressesSeparatedFromConfig(test *testing.T) {
	cfg := config.Config{ApprovedAI: map[string][]netip.Prefix{"provider.test": {netip.MustParsePrefix("8.8.8.0/24")}}}
	loadedData := readRows(cfg, "Provider addresses", "", 3)().(loaded)
	if loadedData.err != nil || len(loadedData.rows) != 1 || loadedData.rows[0][0] != "provider.test" || loadedData.rows[0][1] != "8.8.8.0/24" {
		test.Fatal(loadedData)
	}
}

func TestSetupControlsStayNearPrompt(test *testing.T) {
	for _, page := range []string{"inference", "mode", "management"} {
		wizard := newSetup(config.Config{})
		wizard.page = page
		next, _ := wizard.Update(tea.WindowSizeMsg{Width: 100, Height: 70})
		wizard = next.(setupModel)
		if strings.Count(wizard.View(), "\n") > 18 {
			test.Fatal(page, "excess blank space")
		}
		next, _ = wizard.Update(tea.WindowSizeMsg{Width: 40, Height: 16})
		wizard = next.(setupModel)
		if strings.Count(wizard.View(), "\n")+1 > 16 {
			test.Fatal(page, "excess rows")
		}
	}
}
