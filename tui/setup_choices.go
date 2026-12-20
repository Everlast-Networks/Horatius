package main

import (
	"en-horatius/internal/blocklist"
	"strings"

	"github.com/charmbracelet/bubbles/list"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

var extendedModes = []string{blocklist.Combined, blocklist.Selective, blocklist.None}
var extendedLabels = []string{"Selected groups + China, Russia and Iran", "Selected groups only", "None"}

type setupOption struct{ title, description string }

func (option setupOption) Title() string { return option.title }

func (option setupOption) Description() string { return option.description }

func (option setupOption) FilterValue() string { return option.title }

func menuDelegate() list.DefaultDelegate {
	delegate := list.NewDefaultDelegate()
	delegate.ShowDescription = true
	delegate.SetHeight(2)
	delegate.SetSpacing(1)
	delegate.Styles.SelectedTitle = delegate.Styles.SelectedTitle.Foreground(lipgloss.Color("6")).Bold(true)
	return delegate
}

func (wizard setupModel) choices() string {
	width := max(1, wizard.width-2)
	compact := width < 66 || wizard.height < 21
	selected := wizard.choice
	options := []setupOption{
		{"1. Block incoming AI traffic", "Block connections from approved AI provider addresses on all ports."},
		{"2. Monitor only", "Analyse traffic and record findings without applying firewall rules."},
		{"3. Exit setup", "Leave the current settings unchanged."},
	}
	if compact {
		options[0].description = "Block listed sources on all ports."
		options[1].description = "Record findings without blocking."
		options[2].description = "Keep the current settings."
	}
	if !wizard.cfg.AIEnabled {
		options[0] = setupOption{"1. Configure offline protection", "Use local rules only."}
	}
	if wizard.page == "extended" {
		selected = wizard.extended
		options = []setupOption{
			{"1. Selected groups + CN, RU, IR (recommended)", "China, Russia and Iran."},
			{"2. Selected groups only", "Enabled groups from the local list."},
			{"3. None", "Skip this additional list."},
		}
	}
	if wizard.page == "actions" {
		selected = wizard.action
		options = []setupOption{{"1. Install recommended limits", "Use Horatius defaults."}, {"2. Custom limits and actions", "Adjust thresholds and bans."}, {"3. Disable", "No log-based bans."}}
	}
	if wizard.page == "inference" {
		selected = wizard.inferenceChoice
		options = []setupOption{{"1. Disable", "Recommended for production."}, {"2. Enable", "Select a local model."}, {"3. Train off my server logs", "Learn locally for one week."}}
	}
	delegate := menuDelegate()
	if compact {
		delegate.SetSpacing(0)
	}
	items := make([]list.Item, len(options))
	for index, opt := range options {
		opt.description = ansi.Wrap(opt.description, max(1, width-2), "")
		delegate.SetHeight(max(delegate.Height(), 1+lipgloss.Height(opt.description)))
		items[index] = opt
	}
	menu := list.New(items, delegate, width, len(items)*(delegate.Height()+delegate.Spacing()))
	menu.SetShowTitle(false)
	menu.SetFilteringEnabled(false)
	menu.SetShowStatusBar(false)
	menu.SetShowHelp(false)
	menu.SetShowPagination(false)
	menu.Select(selected)
	return strings.TrimRight(menu.View(), " \n")
}
