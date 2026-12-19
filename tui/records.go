package main

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

func (screenModel model) structured() bool {
	switch screenModel.sourcePage {
	case "logs", "Current logs", "Archived logs", "Configuration":
		return false
	}
	return screenModel.page == "viewer"
}

var recordKey = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("0")).Background(lipgloss.Color("15")).Padding(0, 1)
var recordLeader = lipgloss.NewStyle().Foreground(lipgloss.Color("8"))

func formatRecord(row []string, width int, nowrap bool) []string {
	if len(row) < 2 {
		return wrapLine(sanitiseText(strings.Join(row, "  ")), width)
	}
	key := strings.TrimSuffix(sanitiseText(row[0]), ":")
	if len(row) == 2 {
		key = strings.ToUpper(key)
	}
	value := sanitiseText(strings.Join(row[1:], "  "))
	if runes := []rune(value); len(runes) > 4096 {
		value = string(runes[:4096]) + " [record truncated. Use CLI for full text.]"
	}
	label := recordKey.Render(key)
	kw := lipgloss.Width(label)
	vw := ansi.StringWidth(value)
	gap := width - kw - vw - 2
	if gap >= 3 || nowrap {
		return []string{label + " " + recordLeader.Render(strings.Repeat("-", max(3, gap))) + " " + value}
	}
	if width-kw-5 < max(18, width/3) {
		var lines []string
		for _, key := range strings.Split(ansi.Wrap(key, max(1, width-2), ""), "\n") {
			label = recordKey.Render(key)
			if remaining := width - lipgloss.Width(label) - 1; remaining >= 3 {
				label += " " + recordLeader.Render(strings.Repeat("-", remaining))
			}
			lines = append(lines, label)
		}
		for _, line := range strings.Split(ansi.Wrap(value, max(1, width-2), ""), "\n") {
			lines = append(lines, "  "+line)
		}
		return lines
	}
	start := max(kw+5, width/3)
	lines := strings.Split(ansi.Wrap(value, width-start, ""), "\n")
	lines[0] = label + " " + recordLeader.Render(strings.Repeat("-", start-kw-2)) + " " + lines[0]
	for index := 1; index < len(lines); index++ {
		lines[index] = strings.Repeat(" ", start) + lines[index]
	}
	return lines
}

func (screenModel model) recordFooter() string {
	mode := "Wrap on"
	if screenModel.nowrap {
		mode = "Wrap off"
	}
	state := fmt.Sprintf("%d lines | %d%% | %s", screenModel.lineCount, int(screenModel.view.ScrollPercent()*100), mode)
	keys := "Esc Back | Arrows Scroll | r Refresh | / Filter | w Wrap"
	if screenModel.filtering {
		keys = "Type to filter | Esc Return to records"
	}
	width := max(1, screenModel.width-2)
	return lipgloss.NewStyle().Foreground(lipgloss.Color("6")).Render(ansi.Truncate(state, width, "…")) + "\n" + ansi.Wrap(keys, width, "")
}

func (screenModel model) recordView() string {
	head, foot := screenModel.viewerHeader(), screenModel.recordFooter()
	height := max(1, screenModel.height-lipgloss.Height(head)-lipgloss.Height(foot))
	var message string
	switch {
	case screenModel.busy:
		message = screenModel.spin.View() + " Loading records"
	case screenModel.notice != "":
		message = sanitiseText(screenModel.notice)
	case screenModel.lineCount == 0:
		message = "No records to display."
		if screenModel.filter.Value() != "" {
			message = "No records match this filter."
		}
	}
	body := screenModel.view.View()
	if message != "" {
		body = ansi.Wrap(message, max(1, screenModel.width-2), "")
	}
	body = resizePlainText(body, screenModel.width, height)
	return head + "\n" + body + strings.Repeat("\n", max(0, height-lipgloss.Height(body))) + "\n" + foot
}
