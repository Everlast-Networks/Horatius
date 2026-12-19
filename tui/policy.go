package main

import (
	"fmt"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

type policyRow struct {
	title   string
	value   *string
	options []string
	hint    string
}

func (wizard *setupModel) policyRows() []policyRow {
	choices := &wizard.policy
	rows := []policyRow{}
	if wizard.page == "rules" {
		rows = append(rows, policyRow{"HTTP source", &choices.Source, []string{"observe", "direct"}, "Use direct only if the firewall and log see the same client address. Keep observe behind proxies. SSH protection works independently."},
			policyRow{"Identity checks", &choices.Identity, []string{"on", "off"}, "Record declarations and designated decoy paths."},
			policyRow{"HTTP claims", &choices.HTTP, []string{"observe", "block"}, "Restrict declared AI clients only with direct HTTP and identity checks."},
			policyRow{"SSH and SFTP", &choices.SSH, []string{"off", "observe", "block"}, "Optional SSH client declarations. Failed authentication limits work separately."})
	} else {
		rows = append(rows, policyRow{"Model version", &choices.Version, wizard.versions, "V1 uses access logs. V2 adds advisory scores only with a trusted gen2_log producer."}, policyRow{"HTTP probes", &choices.Probe, []string{"observe", "enforce"}, "Separate probe rules require automatic detection and verified direct HTTP."})
	}
	if wizard.page == "policy" && wizard.cfg.Detection.Inference.CandidateModel != "" && wizard.inferenceMode != "disable" {
		rows = append(rows, policyRow{"Gen1 source", &choices.Classifier, []string{"external", "bundled"}, "Bundled clears your external model path and selects horatius-ml-gen1."})
	}
	if wizard.page == "policy" && wizard.inferenceMode == "learn" {
		rows = append(rows, policyRow{"Learning period", &choices.Finish, []string{"week", "early"}, "Early skips the week and five dates. Minimum sample, hour and network counts still apply."})
	}
	return append(rows, policyRow{title: "Continue", hint: "Review these choices before continuing."})
}

func (wizard *setupModel) startRules() {
	wizard.page = "rules"
	wizard.ruleIndex = 0
	wizard.notice = ""
	wizard.normalisePolicy()
}

func (wizard *setupModel) startPolicy() {
	wizard.page = "policy"
	wizard.notice = ""
	wizard.ruleIndex = 0
	wizard.normalisePolicy()
}

func (wizard *setupModel) normalisePolicy() {
	choices := &wizard.policy
	if choices.Identity == "off" || choices.Detection == "off" {
		choices.SSH = "off"
	}
	if choices.SSH == "block" && choices.Detection != "automatic" {
		choices.SSH = "observe"
	}
	if choices.Identity == "off" || choices.Detection != "automatic" || choices.Source != "direct" {
		choices.HTTP = "observe"
	}
	if choices.Source != "direct" || choices.Detection != "automatic" || wizard.inferenceMode == "disable" {
		choices.Probe = "observe"
	}
}

func (wizard setupModel) policyUpdate(key string) (tea.Model, tea.Cmd) {
	rows := wizard.policyRows()
	row := rows[wizard.ruleIndex]
	wizard.notice = ""
	switch key {
	case "up", "k":
		wizard.ruleIndex = (wizard.ruleIndex + len(rows) - 1) % len(rows)
	case "down", "j":
		wizard.ruleIndex = (wizard.ruleIndex + 1) % len(rows)
	case "enter", "right", "left", " ":
		if row.value != nil {
			delta := 1
			if key == "left" {
				delta = -1
			}
			for idx, option := range row.options {
				if option == *row.value {
					next := row.options[(idx+delta+len(row.options))%len(row.options)]
					*row.value = next
					wizard.normalisePolicy()
					if *row.value != next {
						wizard.notice = "Unavailable with these settings. " + row.hint
					}
					break
				}
			}
			break
		}
		if key != "enter" {
			break
		}
		fallthrough
	case "ctrl+s":
		if wizard.page == "rules" {
			wizard.page = "inference"
			wizard.layout(true)
			return wizard, nil
		}
		return wizard.finish()
	}
	return wizard, nil
}

func (wizard setupModel) policyView() string {
	rows := wizard.policyRows()
	width := wizard.width - 2
	head := wizard.heading()
	action := "Blocking requires final approval."
	if wizard.choice == 1 {
		action = "Monitor only. Blocking stays inactive."
	}
	head += "\n" + action
	key := "↑↓ Select  ←→ Change  Esc Back\nEnter Change or continue  Ctrl+S Next"
	if width >= 75 {
		key = "↑↓ Select | ←→ Change | Enter Change or continue | Ctrl+S Next | Esc Back"
	}
	hint := rows[wizard.ruleIndex].hint
	if rows[wizard.ruleIndex].title == "Model version" {
		if name, pin, ok := strings.Cut(wizard.policy.Version, "@"); ok {
			hint = name + " (" + pin[:min(len(pin), 12)] + "). Advisory only. Requires trusted observations."
		}
	}
	if wizard.notice != "" {
		hint = wizard.notice
	}
	hint = ansi.Wrap(hint, width, "")
	avail := wizard.height - lipgloss.Height(head) - lipgloss.Height(key)
	hint = resizePlainText(hint, wizard.width, max(1, avail-3))
	visible := min(len(rows), max(1, avail-lipgloss.Height(hint)-1))
	first := max(0, min(wizard.ruleIndex-visible/2, len(rows)-visible))
	lines := []string{head}
	for offset := first; offset < first+visible; offset++ {
		row := rows[offset]
		val := ""
		if row.value != nil {
			val = ansi.Truncate(strings.SplitN(*row.value, "@", 2)[0], max(1, width-23), "…")
		}
		text := fmt.Sprintf("%-19s %s", row.title, val)
		if offset == wizard.ruleIndex {
			text = setupRenderer.NewStyle().Bold(true).Foreground(lipgloss.Color("6")).Render("│ " + text)
		} else {
			text = "  " + text
		}
		lines = append(lines, text)
	}
	return strings.Join(lines, "\n") + "\n\n" + hint + "\n" + key
}
