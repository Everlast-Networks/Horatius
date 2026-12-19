package main

import (
	"fmt"
	"slices"
	"strings"

	"en-horatius/internal/config"
	"en-horatius/internal/outbound"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

var destinations = []string{"off", "web", "https", "custom"}

func (wizard setupModel) outboundView() string {
	width := wizard.width - 2
	lines := []string{wizard.heading(), setupText("Restrict outgoing connections to AI providers", wizard.width), ""}
	for index, id := range destinations {
		label := fmt.Sprintf("%d. %s", index+1, outbound.Label(id))
		if id == "web" {
			label += " (recommended)"
		}
		if id == wizard.policy.Outbound {
			label = setupRenderer.NewStyle().Bold(true).Foreground(lipgloss.Color("6")).Render("> " + label)
		} else {
			label = "  " + label
		}
		lines = append(lines, label)
	}
	detail := map[string]string{
		"off":    "Horatius only blocks incoming connections from the AI addresses you approve.",
		"web":    "Block connections to listed AI addresses on TCP 80, TCP 443 and UDP 443, including HTTP/3.",
		"https":  "Block TCP and UDP 443 to listed AI addresses, including HTTP/3. Leave TCP 80 unchanged.",
		"custom": "Choose TCP and UDP destination ports to block on listed AI addresses.",
	}
	lines = append(lines, "", setupText(detail[wizard.policy.Outbound], wizard.width))
	hint := "↑↓ or 1–4 Select   Enter Next   Esc Back"
	if width < 42 {
		hint = "↑↓ Select   Enter Next   Esc Back"
	}
	return strings.Join(lines, "\n") + "\n" + hint
}

func (wizard setupModel) chooseOutgoingTraffic(key string) (tea.Model, tea.Cmd) {
	index := slices.Index(destinations, wizard.policy.Outbound)
	switch key {
	case "up", "left", "k":
		index = (index + len(destinations) - 1) % len(destinations)
	case "down", "right", "j":
		index = (index + 1) % len(destinations)
	case "1", "2", "3", "4":
		index = int(key[0] - '1')
	case "enter":
		if wizard.policy.Outbound == "custom" {
			cmd := wizard.openCustomPorts()
			return wizard, cmd
		}
		return wizard.loadProviders()
	default:
		return wizard, nil
	}
	wizard.policy.Outbound = destinations[index]
	return wizard, nil
}

func (wizard setupModel) loadProviders() (tea.Model, tea.Cmd) {
	wizard.page = "loading"
	wizard.notice = ""
	wizard.layout(true)
	return wizard, wizard.fetch()
}

func (wizard *setupModel) openCustomPorts() tea.Cmd {
	wizard.page = "ports"
	wizard.portIndex = 0
	wizard.notice = ""
	for index, ports := range [][]uint16{wizard.cfg.OutboundTCP, wizard.cfg.OutboundUDP} {
		input := textinput.New()
		input.Prompt = []string{"TCP   ", "UDP   "}[index]
		input.Width = wizard.width - 11
		input.SetValue(config.PortList(ports))
		input.CursorEnd()
		wizard.portInputs[index] = input
	}
	return wizard.portInputs[0].Focus()
}

func (wizard setupModel) portsView() string {
	lines := []string{wizard.heading(), setupText("Enter destination ports to block on AI provider addresses. Separate ports with commas. Leave one row blank to allow that protocol.", wizard.width), "", wizard.portInputs[0].View(), wizard.portInputs[1].View(), ""}
	if wizard.notice != "" {
		lines = append(lines, setupText(wizard.notice, wizard.width))
	} else {
		lines = append(lines, "1 to 65535, up to 32 per row.")
	}
	lines = append(lines, "Tab Move   Ctrl+U Clear   Esc Back", "Enter Next   Ctrl+S Continue")
	return strings.Join(lines, "\n")
}

func (wizard setupModel) editCustomPorts(msg tea.Msg) (tea.Model, tea.Cmd) {
	if keyMsg, ok := msg.(tea.KeyMsg); ok {
		wizard.notice = ""
		key := keyMsg.String()
		if key == "tab" || key == "shift+tab" || key == "up" || key == "down" || key == "enter" && wizard.portIndex == 0 {
			wizard.portInputs[wizard.portIndex].Blur()
			wizard.portIndex = 1 - wizard.portIndex
			cmd := wizard.portInputs[wizard.portIndex].Focus()
			return wizard, cmd
		}
		if key == "enter" || key == "ctrl+s" {
			tcp, udp, err := config.CustomPorts(wizard.portInputs[0].Value(), wizard.portInputs[1].Value())
			if err != nil {
				wizard.notice = err.Error()
				return wizard, nil
			}
			wizard.portInputs[wizard.portIndex].Blur()
			wizard.cfg.OutboundTCP, wizard.cfg.OutboundUDP = tcp, udp
			return wizard.loadProviders()
		}
	}
	var cmd tea.Cmd
	wizard.portInputs[wizard.portIndex], cmd = wizard.portInputs[wizard.portIndex].Update(msg)
	return wizard, cmd
}
