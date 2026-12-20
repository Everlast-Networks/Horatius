package main

import (
	"en-horatius/internal/config"
	"fmt"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
	"slices"
	"strings"
)

func (wizard *setupModel) openLimits() tea.Cmd {
	wizard.page = "limits"
	if len(wizard.inputs) == 0 {
		for _, spec := range config.ActionLimits() {
			input := textinput.New()
			input.Prompt = fmt.Sprintf("%-22s ", spec.Label)
			input.Width = 10
			input.CharLimit = 8
			input.SetValue(spec.Initial(wizard.cfg.Detection))
			wizard.inputs = append(wizard.inputs, input)
		}
	}
	return wizard.inputs[wizard.field].Focus()
}

func (wizard setupModel) values() []string {
	var values []string
	for index, limit := range config.ActionLimits() {
		value := limit.Default
		if wizard.action == 1 {
			value = wizard.inputs[index].Value()
		}
		values = append(values, value)
	}
	return values
}

func (wizard setupModel) editLimits(msg tea.Msg) (tea.Model, tea.Cmd) {
	if keyMsg, ok := msg.(tea.KeyMsg); ok {
		wizard.notice = ""
		if config.ActionLimits()[wizard.field].IsAction() {
			field := &wizard.inputs[wizard.field]
			choices := []string{"off", "observe", "block"}
			index := slices.Index(choices, field.Value())
			switch keyMsg.String() {
			case "left", "right", " ":
				delta := 1
				if keyMsg.String() == "left" {
					delta = 2
				}
				field.SetValue(choices[(index+delta)%3])
				return wizard, nil
			case "1", "2", "3":
				field.SetValue(choices[keyMsg.String()[0]-'1'])
				return wizard, nil
			case "up", "down", "tab", "shift+tab", "enter", "ctrl+s":
			default:
				return wizard, nil
			}
		}
		step := 0
		switch keyMsg.String() {
		case "up", "shift+tab":
			step = -1
		case "down", "tab":
			step = 1
		case "enter", "ctrl+s":
			if keyMsg.String() == "enter" && wizard.field < len(wizard.inputs)-1 {
				step = 1
				break
			}
			if err := config.CheckLimits(wizard.values()); err != nil {
				wizard.notice = err.Error()
				return wizard, nil
			}
			wizard.inputs[wizard.field].Blur()
			wizard.startRules()
			return wizard, nil
		}
		if step != 0 {
			wizard.inputs[wizard.field].Blur()
			wizard.field = (wizard.field + step + len(wizard.inputs)) % len(wizard.inputs)
			return wizard, wizard.inputs[wizard.field].Focus()
		}
	}
	var cmd tea.Cmd
	wizard.inputs[wizard.field], cmd = wizard.inputs[wizard.field].Update(msg)
	return wizard, cmd
}

func (wizard setupModel) limitsView() string {
	lines := []string{wizard.heading(), "Durations use s, m or h. Ctrl+U clears."}
	if config.ActionLimits()[wizard.field].IsAction() {
		lines[1] = "←→  1 Off   2 Observe   3 Block"
	}
	visible := min(len(wizard.inputs), wizard.height-8)
	start := max(0, min(wizard.field-visible/2, len(wizard.inputs)-visible))
	for _, input := range wizard.inputs[start : start+visible] {
		lines = append(lines, input.View())
	}
	lines = append(lines, ansi.Truncate(wizard.notice, wizard.width-2, "…"), "↑↓ Move   Ctrl+S Continue   Esc Back")
	return strings.Join(lines, "\n")
}

func (wizard setupModel) finish() (tea.Model, tea.Cmd) {
	wizard.normalisePolicy()
	if err := wizard.policy.Check(wizard.inferenceMode); err != nil {
		wizard.notice = err.Error()
		wizard.layout(true)
		return wizard, nil
	}
	plan := wizard.policy.String()
	if wizard.action != 2 {
		plan += "|" + strings.Join(wizard.values(), ",")
	}
	if wizard.choice == 0 && wizard.policy.Outbound == "custom" {
		plan += "#ports=" + config.PortList(wizard.cfg.OutboundTCP) + ":" + config.PortList(wizard.cfg.OutboundUDP)
	}
	if wizard.choice == 0 {
		plan += "#extended=" + extendedModes[wizard.extended]
	}
	wizard.result = []string{"observe", wizard.inferenceMode, plan}
	if wizard.choice == 0 {
		wizard.result[0] = "enforce"
		wizard.result = append(wizard.result, wizard.management.Value(), wizard.approved)
	}
	return wizard, tea.Quit
}
