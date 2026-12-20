package main

import (
	"en-horatius/internal/blocklist"
	"en-horatius/internal/config"
	"en-horatius/internal/feeds"
	"en-horatius/internal/gen2"
	"en-horatius/internal/modelid"
	"en-horatius/internal/sqlite"
	"encoding/json"
	"fmt"
	"github.com/charmbracelet/bubbles/cursor"
	"github.com/charmbracelet/bubbles/textinput"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

var setupRenderer = lipgloss.NewRenderer(os.Stderr)

type setupLoaded struct {
	approvals []string
	err       error
}
type setupModel struct {
	extended        int
	portInputs      [2]textinput.Model
	portIndex       int
	action, field   int
	inputs          []textinput.Model
	approved        string
	versions        []string
	policy          config.SetupPolicy
	ruleIndex       int
	cfg             config.Config
	page            string
	choice          int
	inferenceChoice int
	inferenceMode   string
	management      textinput.Model
	preview         viewport.Model
	approvals       []string
	notice          string
	result          []string
	width, height   int
}

func newSetup(cfg config.Config) setupModel {
	input := textinput.New()
	input.Prompt = "Management: "
	input.Placeholder = ""
	input.Cursor.Style = setupRenderer.NewStyle().Foreground(lipgloss.Color("6")).Underline(true)
	input.Cursor.SetMode(cursor.CursorBlink)
	input.CharLimit = 8192
	input.Width = 48
	var protected []string
	for _, prefix := range cfg.Protected {
		protected = append(protected, prefix.String())
	}
	input.SetValue(strings.Join(protected, ", "))
	wizard := setupModel{cfg: cfg, page: "welcome", inferenceMode: "disable", management: input, preview: viewport.New(78, 12), width: 80, height: 24}
	wizard.policy = config.GuidedDefaults(cfg)
	wizard.extended = max(0, slices.Index(extendedModes, blocklist.SetupMode(cfg.Extended)))
	ids, _, _ := gen2.Discover(modelid.Directory)
	wizard.versions = append([]string{"v1", "v2"}, ids...)
	if !slices.Contains(wizard.versions, wizard.policy.Version) {
		wizard.versions = append(wizard.versions, wizard.policy.Version)
	}
	wizard.policy.Finish = "week"
	wizard.policy.Probe = "observe"
	wizard.policy.HTTP = "observe"
	wizard.policy.SSH = "off"
	wizard.layout(true)
	return wizard
}

func (wizard setupModel) Init() tea.Cmd { return nil }

func (wizard setupModel) fetch() tea.Cmd {
	return func() tea.Msg {
		database, err := sqlite.Open(filepath.Join(wizard.cfg.StateDir, "en-horatius.db"), true)
		if err != nil {
			return setupLoaded{err: err}
		}
		defer database.Close()
		approvals, err := feeds.ApprovalPreview(database, nil, time.Now(), min(wizard.cfg.StaleAge, 15*time.Minute))
		return setupLoaded{approvals, err}
	}
}

func (wizard setupModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch message := msg.(type) {
	case tea.WindowSizeMsg:
		wizard.width = message.Width
		wizard.height = message.Height
		wizard.management.Width = max(1, message.Width-15)
		for index := range wizard.portInputs {
			wizard.portInputs[index].Width = max(1, message.Width-11)
		}
		wizard.layout(false)
		return wizard, nil
	case setupLoaded:
		if wizard.page != "loading" {
			return wizard, nil
		}
		if message.err != nil {
			wizard.page = "mode"
			wizard.policy.Outbound = config.GuidedDefaults(wizard.cfg).Outbound
			wizard.notice = message.err.Error()
			wizard.layout(true)
			return wizard, nil
		}
		wizard.approvals = message.approvals
		wizard.page = "management"
		wizard.notice = ""
		wizard.layout(true)
		return wizard, wizard.management.Focus()
	case tea.KeyMsg:
		key := message.String()
		if key == "ctrl+c" {
			return wizard, tea.Quit
		}
		if key == "esc" {
			wizard.notice = ""
			wizard.management.Blur()
			switch wizard.page {
			case "welcome":
				return wizard, tea.Quit
			case "mode":
				wizard.page = "welcome"
			case "extended":
				wizard.page = "mode"
			case "outbound":
				wizard.policy.Outbound = config.GuidedDefaults(wizard.cfg).Outbound
				wizard.page = "extended"
			case "ports":
				wizard.portInputs[wizard.portIndex].Blur()
				wizard.page = "outbound"
			case "loading", "management":
				if !wizard.cfg.AIEnabled {
					wizard.page = "extended"
					break
				}
				if wizard.policy.Outbound == "custom" {
					cmd := wizard.openCustomPorts()
					return wizard, cmd
				}
				wizard.page = "outbound"
			case "review":
				wizard.page = "management"
				wizard.layout(true)
				return wizard, wizard.management.Focus()
			case "actions":
				if wizard.choice == 0 {
					wizard.page = "review"
				} else {
					wizard.page = "mode"
				}
			case "limits":
				wizard.inputs[wizard.field].Blur()
				wizard.page = "actions"
			case "rules":
				if wizard.action == 1 {
					cmd := wizard.openLimits()
					return wizard, cmd
				}
				wizard.page = "actions"
			case "inference":
				if wizard.action == 2 {
					wizard.page = "actions"
				} else {
					wizard.startRules()
				}
			case "policy":
				wizard.page = "inference"
			}
			wizard.layout(true)
			return wizard, nil
		}
		if wizard.width < 40 || wizard.height < 16 {
			return wizard, nil
		}
		if (wizard.page == "extended" || wizard.page == "mode" || wizard.page == "inference" || wizard.page == "actions" || wizard.page == "welcome") && (key == "pgup" || key == "pgdown") {
			var cmd tea.Cmd
			wizard.preview, cmd = wizard.preview.Update(msg)
			return wizard, cmd
		}
		switch wizard.page {
		case "welcome":
			if key == "enter" {
				wizard.page = "mode"
				wizard.layout(true)
			}
			return wizard, nil
		case "rules", "policy":
			return wizard.policyUpdate(key)
		case "actions", "inference", "extended":
			selected := &wizard.action
			if wizard.page == "extended" {
				selected = &wizard.extended
			}
			if wizard.page == "inference" {
				selected = &wizard.inferenceChoice
			}
			switch key {
			case "up", "k":
				*selected = max(0, *selected-1)
			case "down", "j":
				*selected = min(2, *selected+1)
			case "1", "2", "3":
				*selected = int(key[0] - '1')
			case "enter":
				if wizard.page == "extended" {
					if wizard.cfg.AIEnabled {
						wizard.page = "outbound"
						return wizard, nil
					}
					wizard.policy.Outbound = "off"
					wizard.approvals = []string{}
					wizard.page = "management"
					wizard.layout(true)
					return wizard, wizard.management.Focus()
				}
				if wizard.page == "actions" {
					wizard.policy.Detection = "automatic"
					if wizard.action == 1 {
						cmd := wizard.openLimits()
						return wizard, cmd
					}
					if wizard.action == 2 {
						wizard.policy.Detection = "off"
						wizard.page = "inference"
					} else {
						wizard.startRules()
					}
				} else {
					wizard.inferenceMode = []string{"disable", "default", "learn"}[wizard.inferenceChoice]
					if wizard.action == 2 {
						wizard.policy.Detection = "off"
						if wizard.inferenceMode != "disable" {
							wizard.policy.Detection = "observe"
						}
					}
					if wizard.inferenceMode == "disable" {
						return wizard.finish()
					}
					wizard.startPolicy()
				}
			}
			wizard.layout(true)
			return wizard, nil
		case "outbound":
			return wizard.chooseOutgoingTraffic(key)
		case "mode":
			switch key {
			case "1", "2", "3":
				wizard.choice = int(key[0] - '1')
				wizard.layout(false)
				return wizard, nil
			case "up", "k":
				wizard.choice = max(0, wizard.choice-1)
				wizard.layout(false)
				return wizard, nil
			case "down", "j":
				wizard.choice = min(2, wizard.choice+1)
				wizard.layout(false)
				return wizard, nil
			case "enter":
				if wizard.choice == 2 {
					return wizard, tea.Quit
				}
				if wizard.choice == 1 {
					wizard.notice = ""
					wizard.page = "actions"
					wizard.layout(true)
					return wizard, nil
				}
				wizard.page = "extended"
				wizard.layout(true)
				wizard.notice = ""
				return wizard, nil
			}
		case "management":
			if key == "enter" {
				normalized, err := config.ManagementCIDRs(wizard.management.Value())
				if err != nil {
					wizard.notice = err.Error()
					wizard.layout(true)
					return wizard, nil
				}
				wizard.management.SetValue(normalized)
				wizard.management.Blur()
				wizard.notice = ""
				wizard.page = "review"
				wizard.layout(true)
				return wizard, nil
			}
		case "review":
			if key == "y" {
				data, err := json.Marshal(wizard.approvals)
				if err != nil {
					wizard.notice = err.Error()
					wizard.layout(true)
					return wizard, nil
				}
				wizard.approved = "approved_ranges = " + string(data)
				wizard.page = "actions"
				wizard.layout(true)
				return wizard, nil
			}
		}
	}
	if wizard.page == "ports" {
		return wizard.editCustomPorts(msg)
	}
	if wizard.page == "limits" {
		return wizard.editLimits(msg)
	}
	var cmd tea.Cmd
	if wizard.page == "management" {
		if keyMsg, ok := msg.(tea.KeyMsg); ok && (keyMsg.String() == "pgup" || keyMsg.String() == "pgdown") {
			wizard.preview, cmd = wizard.preview.Update(msg)
		} else {
			wizard.management, cmd = wizard.management.Update(msg)
		}
	} else if wizard.page == "review" || wizard.page == "mode" || wizard.page == "inference" {
		wizard.preview, cmd = wizard.preview.Update(msg)
	}
	return wizard, cmd
}

func setupText(text string, width int) string {
	return strings.Join(wrapLine(text, max(1, width-2)), "\n")
}

func (wizard setupModel) heading() string {
	section := map[string]string{"extended": "Extended inbound blocklist", "outbound": "Outgoing traffic", "ports": "Custom ports", "welcome": "Welcome", "actions": "Action blocking", "limits": "Custom limits", "rules": "Log and firewall settings", "policy": "ML settings", "inference": "Optional machine learning", "mode": "Protection", "management": "Trusted addresses", "review": "Review provider ranges", "loading": "AI providers"}[wizard.page]
	title := setupRenderer.NewStyle().Bold(true).Foreground(lipgloss.Color("6")).Render("HORATIUS / Guided setup")
	badge := setupRenderer.NewStyle().Bold(true).Foreground(lipgloss.Color("15")).Background(lipgloss.Color("24")).Padding(0, 1).Render(section)
	return title + "\n" + strings.Repeat("─", max(1, wizard.width-2)) + "\n" + badge
}

func (wizard setupModel) controls() string {
	switch wizard.page {
	case "welcome":
		return "Enter Continue   Esc Exit"
	case "inference", "mode", "actions", "extended":
		hint := "↑/↓ or 1–3 Select | Enter Continue | PgUp/PgDn Read | Esc Back"
		if wizard.width < 66 {
			hint = "↑↓ Select  Enter Next  Esc Back\n1–3 Select  PgUp/PgDn Read"
		}
		if wizard.width >= 68 && wizard.height >= 21 {
			return wizard.choices() + "\n\n" + hint
		}
		return wizard.choices() + "\n" + hint
	case "management":
		return wizard.management.View() + "\n" + setupText("Enter Continue | PgUp/PgDn Read | Esc Back", wizard.width)
	case "review":
		return setupText("Arrows Scroll | y Approve | Esc Back", wizard.width)
	default:
		return "Esc Back"
	}
}

func (wizard *setupModel) layout(reset bool) {
	wizard.preview.Width = max(1, wizard.width-2)
	wizard.preview.Height = max(1, wizard.height-lipgloss.Height(wizard.heading())-lipgloss.Height(wizard.controls()))
	var body string
	switch wizard.page {
	case "welcome":
		body = "Welcome to Horatius by Everlast Networks. This experimental open-source service is supplied under the MIT licence without warranty or guarantee. Separate licences apply to third-party material, and commercial support is available on request."
	case "actions":
		body = "Use local logs to identify repeated failures. Recommended limits include 5 SSH failures in 5 minutes, 20 HTTP 404s across 15 paths at 80% in 1 minute and 15 distinct ports in 30 seconds. Custom limits include Sensitive, Bulk and Ports actions. Select Off, Observe or Block. Port blocking affects all inbound services and spoofed packets can block legitimate users. HTTP bans require verified direct addresses."
	case "inference":
		body = "Horatius includes efficient but experimental machine learning with pre-trained models, or it can learn from server logs for a week, entirely locally. This step is entirely optional, and we recommend currently leaving it disabled on infrastructure and production systems."
	case "mode":
		body = "Choose how to protect this server. Review incoming AI provider addresses and outgoing restrictions separately."
		if !wizard.cfg.AIEnabled {
			body = "Choose how to protect this server. Offline setup. The local blocklist and log rules are available. Provider downloads and outbound restrictions are off."
		}
	case "extended":
		body = "AI attacks from other regions, proxies and unlisted hosts can still reach you. Listed addresses can change hands. Use a trusted VPN or jump server for access from blocked regions."
	case "loading":
		body = "Reading AI provider addresses."
	case "management":
		body = "Please enter IP addresses or network ranges to omit from blocking, separated by commas. Include only trusted management systems, CDNs, reverse proxies or other trusted infrastructure. Horatius excludes these sources from statistical analysis and blocking. Security rules may still record events."
	case "review":
		body = fmt.Sprintf("Review %d AI provider address ranges. Horatius will block incoming connections from these addresses on all ports, except trusted sources. Other services may share these addresses.\n\nExcluded addresses: %s\n\n%s", len(wizard.approvals), wizard.management.Value(), strings.Join(wizard.approvals, "\n"))
		if !wizard.cfg.AIEnabled {
			body = "Offline setup. Provider updates and outbound restrictions are off.\nTrusted addresses: " + wizard.management.Value()
		}
		body += "\n\nExtended inbound policy: " + extendedLabels[wizard.extended]

	}
	if wizard.notice != "" {
		body = sanitiseText(wizard.notice) + "\n" + body
	}
	var lines []string
	for _, line := range strings.Split(body, "\n") {
		lines = append(lines, strings.Split(ansi.Wrap(sanitiseText(line), wizard.preview.Width, ""), "\n")...)
	}
	if wizard.page != "review" {
		if wizard.page != "management" && len(lines) < wizard.preview.Height {
			lines = append(lines, "")
		}
		wizard.preview.Height = max(1, min(wizard.preview.Height, len(lines)))
	}
	wizard.preview.SetContent(strings.Join(lines, "\n"))
	if reset {
		wizard.preview.GotoTop()
	} else {
		wizard.preview.SetYOffset(wizard.preview.YOffset)
	}
}

func (wizard setupModel) View() string {
	if wizard.width < 40 || wizard.height < 16 {
		return resizePlainText(setupText("Increase the terminal size to at least 40 columns and 16 rows. Ctrl+C exits setup.", wizard.width), wizard.width, max(1, wizard.height))
	}
	if wizard.page == "outbound" {
		return wizard.outboundView()
	}
	if wizard.page == "ports" {
		return wizard.portsView()
	}
	if wizard.page == "limits" {
		return wizard.limitsView()
	}
	if wizard.page == "policy" || wizard.page == "rules" {
		return wizard.policyView()
	}
	return wizard.heading() + "\n" + wizard.preview.View() + "\n" + wizard.controls()
}

func runSetup(path string) error {
	cfg, err := config.LoadAdmin(path)
	if err != nil {
		return err
	}
	setupRenderer.SetHasDarkBackground(true)
	lipgloss.SetDefaultRenderer(setupRenderer)
	final, err := tea.NewProgram(newSetup(cfg), tea.WithAltScreen(), tea.WithInput(os.Stdin), tea.WithOutput(os.Stderr)).Run()
	if err != nil {
		return err
	}
	wizard, ok := final.(setupModel)
	if !ok || len(wizard.result) == 0 {
		return fmt.Errorf("Setup cancelled. No live rules were installed.")
	}
	for _, line := range wizard.result {
		fmt.Fprintln(os.Stdout, line)
	}
	return nil
}
