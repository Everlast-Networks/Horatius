package main

import (
	"bufio"
	"en-horatius/internal/config"
	tea "github.com/charmbracelet/bubbletea"
	"strings"
	"testing"
	"time"
)

func TestOfflineWizard(t *testing.T) {
	raw := strings.Replace(config.Default, "enabled = true", "enabled = false", 1)
	cfg, err := config.Parse(bufio.NewScanner(strings.NewReader(raw)))
	if err != nil {
		t.Fatal(err)
	}
	for index, mode := range extendedModes {
		w := pressSetup(newSetup(cfg), tea.KeyEnter, tea.KeyEnter)
		if w.page != "extended" || w.extended != 0 || !strings.Contains(w.View(), "recommended") {
			t.Fatal(w.View())
		}
		for i := 0; i < index; i++ {
			w = pressSetup(w, tea.KeyDown)
		}
		w = pressSetup(w, tea.KeyEnter)
		if w.page != "management" || pressSetup(w, tea.KeyEsc).page != "extended" {
			t.Fatal(w.page)
		}
		w.management.SetValue("10.2.3.4")
		w = pressSetup(w, tea.KeyEnter)
		if !strings.Contains(w.View(), "Offline setup") {
			t.Fatal(w.View())
		}
		next, _ := w.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
		w = pressSetup(next.(setupModel), tea.KeyDown, tea.KeyEnter)
		if w.page != "limits" {
			t.Fatal(w.page)
		}
		for j, spec := range config.ActionLimits() {
			if spec.IsAction() {
				w.field = j
				if spec.Label == "Bulk action" {
					w = pressSetup(w, tea.KeyLeft)
				} else {
					w = pressSetup(w, tea.KeyRight)
				}
			}
		}
		w = pressSetup(w, tea.KeyCtrlS, tea.KeyCtrlS, tea.KeyEnter)
		if len(w.result) != 5 || w.result[4] != "approved_ranges = []" {
			t.Fatal(w.page, w.result)
		}
		rendered, err := config.RenderSetup(raw, w.result[1], w.result[2])
		if err != nil {
			t.Fatal(err)
		}
		got, err := config.Parse(bufio.NewScanner(strings.NewReader(rendered)))
		if err != nil || got.Extended != mode || got.AIEnabled || got.Outbound != "off" || got.Detection.Bulk.Enabled || !got.Detection.BlockSensitive || !got.Detection.BlockPorts || got.Detection.PortScan.Ban != time.Hour {
			t.Fatal(mode, err, rendered)
		}
		if newSetup(got).extended != index {
			t.Fatal("lost previous choice")
		}
	}
}
