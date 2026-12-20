package main

import (
	"bufio"
	"en-horatius/internal/discover"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode"

	"en-horatius/internal/config"
	"en-horatius/internal/sqlite"
	"en-horatius/internal/store"

	"github.com/charmbracelet/bubbles/filepicker"
	"github.com/charmbracelet/bubbles/list"
	"github.com/charmbracelet/bubbles/spinner"
	"github.com/charmbracelet/bubbles/textarea"
	"github.com/charmbracelet/bubbles/textinput"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

type item string

func (menuItem item) Title() string { return string(menuItem) }

func (menuItem item) Description() string {
	switch string(menuItem) {
	case "Status":
		return "System health and current protection"
	case "Services":
		return "Detected services and their state"
	case "AI providers":
		return "Published provider intelligence"
	case "Provider addresses":
		return "Approved source address ranges"
	case "Firewall":
		return "Policy checks and enforcement state"
	case "Detection Engine":
		return "Behavioural detection and log sources"
	case "AI evidence":
		return "Recorded identity and behavioural findings"
	case "Inference statistics":
		return "Classified traffic, declarations and withheld observations"
	case "Training progress":
		return "Local learning requirements and sample quality"
	case "Resume protection":
		return "Review and restore saved provider approvals"
	case "Local inference":
		return "Models, learning progress and observations"
	case "Desired bans":
		return "Requested temporary restrictions"
	case "Current logs":
		return "Recent application events"
	case "Archived logs":
		return "Read retained event databases"
	case "Configuration":
		return "Inspect the current settings"
	default:
		return ""
	}
}

func (menuItem item) FilterValue() string { return string(menuItem) }

type refreshTick time.Time

func refreshTimer() tea.Cmd {
	return tea.Tick(5*time.Second, func(timestamp time.Time) tea.Msg { return refreshTick(timestamp) })
}

type loaded struct {
	rows       [][]string
	err        error
	generation uint64
}
type model struct {
	menu                   list.Model
	picker                 filepicker.Model
	editor                 textarea.Model
	filter                 textinput.Model
	spin                   spinner.Model
	view                   viewport.Model
	page, path             string
	cfg                    config.Config
	rows                   [][]string
	notice                 string
	width, height          int
	busy                   bool
	generation             uint64
	title                  string
	lineCount              int
	filtering              bool
	nowrap, refreshing     bool
	sourcePage, sourcePath string
	editOnly, readOnly     bool
	admin, resume          bool
}

func sanitiseText(text string) string {
	return strings.Map(func(character rune) rune {
		if unicode.IsControl(character) || unicode.Is(unicode.Cf, character) {
			return '?'
		}
		return character
	}, text)
}

func newModel(path string, cfg config.Config) model {
	items := []list.Item{item("Status"), item("Services"), item("AI providers"), item("Provider addresses"), item("Firewall"), item("Detection Engine"), item("AI evidence"), item("Local inference"), item("Inference statistics"), item("Training progress"), item("Desired bans"), item("Current logs"), item("Archived logs"), item("Configuration"), item("Resume protection")}
	menu := list.New(items, menuDelegate(), 70, 14)
	menu.Title = "Main menu"
	menu.SetShowTitle(true)
	menu.Styles.Title = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("15")).Background(lipgloss.Color("24")).Padding(0, 1)
	menu.SetShowStatusBar(true)
	menu.SetFilteringEnabled(true)
	menu.SetShowHelp(false)
	picker := filepicker.New()
	picker.CurrentDirectory = filepath.Join(cfg.LogDir, "archive")
	picker.AllowedTypes = []string{".db"}
	picker.Height = 12
	editor := textarea.New()
	editor.Placeholder = "en-horatius.conf"
	editor.CharLimit = 1024 * 1024
	editor.SetWidth(76)
	editor.SetHeight(17)
	input := textinput.New()
	input.Placeholder = ""
	input.Prompt = "Filter: "
	input.CharLimit = 128
	input.Cursor.Style = lipgloss.NewStyle().Foreground(lipgloss.Color("6")).Underline(true)
	sp := spinner.New()
	sp.Spinner = spinner.Line
	screenModel := model{menu: menu, picker: picker, editor: editor, filter: input, spin: sp, view: viewport.New(78, 16), path: path, cfg: cfg, page: "menu", width: 80, height: 24}
	next, _ := screenModel.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	return next.(model)
}

func (screenModel model) Init() tea.Cmd {
	if screenModel.editOnly {
		return screenModel.editor.Focus()
	}
	if screenModel.page == "picker" {
		return tea.Batch(screenModel.picker.Init(), refreshTimer())
	}
	return refreshTimer()
}

func readRows(cfg config.Config, page, path string, generation uint64) tea.Cmd {
	return func() tea.Msg {
		if page == "Provider addresses" {
			var rows [][]string
			for id, ps := range cfg.ApprovedAI {
				for _, prefix := range ps {
					rows = append(rows, []string{id, prefix.String()})
				}
			}
			sort.Slice(rows, func(index, offset int) bool {
				if rows[index][0] != rows[offset][0] {
					return rows[index][0] < rows[offset][0]
				}
				return rows[index][1] < rows[offset][1]
			})
			return loaded{rows: rows, generation: generation}
		}
		if page == "logs" {
			var rows [][]string
			var err error
			if path == filepath.Join(cfg.LogDir, "en-horatius-log.db") {
				if _, err := os.Stat(path); err != nil {
					return loaded{err: databaseError(path, err), generation: generation}
				}
				rows, err = store.ReadLogs(path, 200)
			} else {
				if os.Geteuid() == 0 {
					return loaded{err: fmt.Errorf("Open archived logs with a normal account, not root."), generation: generation}
				}
				rows, err = store.ReadArchive(path, 200)
			}
			return loaded{rows: rows, err: err, generation: generation}
		}
		dbPath := filepath.Join(cfg.StateDir, "en-horatius.db")
		if _, err := os.Stat(dbPath); err != nil {
			return loaded{err: databaseError(dbPath, err), generation: generation}
		}
		db, err := sqlite.Open(dbPath, true)
		if err != nil {
			return loaded{err: err, generation: generation}
		}
		defer db.Close()
		query := "SELECT key,value FROM status WHERE key!='services' ORDER BY key"
		switch page {
		case "Services":
			query = "SELECT key,value FROM status WHERE key IN ('services','firewall','status','heartbeat','services_checked_at')"
		case "AI providers":
			query = "SELECT key,value FROM status WHERE key LIKE 'feed.%.retrieval' OR key LIKE 'feed.%.validation' OR key LIKE 'feed.%.%snapshot_prefixes' ORDER BY key"
		case "Firewall":
			query = "SELECT key,value FROM status WHERE key IN ('firewall','extended_blocklist','extended_prefixes','firewall_policy_prefixes','firewall_packet_test','ai_eligible_prefixes','profile','status') ORDER BY key"
		case "Detection Engine":
			query = "SELECT key,value FROM status WHERE key LIKE 'detector_%' OR key IN ('ire_health','bde_health','network_health','network_log','ssh_health','http_health') ORDER BY key"
		case "Inference statistics", "Training progress":
			rows, err := inferrenceView(db, page == "Training progress")
			return loaded{rows: rows, err: err, generation: generation}
		case "Local inference":
			query = "SELECT key,value FROM status WHERE key LIKE 'inference_%' ORDER BY key"
			rows, err := db.Query(query)
			if err != nil {
				return loaded{err: err, generation: generation}
			}
			snapshots, err := db.Query("SELECT ip,observed,class,features,reasons FROM inference_history WHERE observed>=? ORDER BY observed DESC LIMIT 200", time.Now().UTC().Add(-cfg.Detection.Inference.Retention).Format(time.RFC3339))
			return loaded{rows: append(rows, snapshots...), err: err, generation: generation}
		case "AI evidence":
			rows, err := db.Query("SELECT ip,kind,scope,observed FROM ai_evidence WHERE observed>=? ORDER BY observed DESC LIMIT 1000", time.Now().UTC().Add(-cfg.Detection.Identity.HistoryWindow).Format(time.RFC3339))
			return loaded{rows: rows, err: err, generation: generation}
		case "Desired bans":
			query = "SELECT ip,scope,expiry,reason FROM bans ORDER BY expiry DESC LIMIT 1000"
		}
		rows, err := db.Query(query)
		if err == nil && page == "Services" {
			var services []discover.Service
			services, err = discover.Snapshot(rows)
			if err == nil {
				rows = nil
				for _, service := range services {
					rows = append(rows, []string{service.Name + ":", service.Status})
				}
			}
		}
		return loaded{rows: rows, err: err, generation: generation}
	}
}

func databaseError(path string, err error) error {
	if os.IsNotExist(err) {
		return fmt.Errorf("Database not initialised or path missing: %s. Start setup or initialise the databases with en-horatiusctl init.", path)
	}
	return fmt.Errorf("Cannot access database %s: %w", path, err)
}

func wrapLine(text string, width int) []string {
	width = max(1, width)
	characters := []rune(text)
	if len(characters) > 4096 {
		characters = append(characters[:4096], []rune(" [record truncated. Use CLI for full text.]")...)
	}
	return strings.Split(ansi.Hardwrap(string(characters), width, true), "\n")
}

func (screenModel *model) showRows() {
	var lines []string
	filter := strings.ToLower(screenModel.filter.Value())
	structured := screenModel.structured()
	for _, row := range screenModel.rows {
		text := sanitiseText(strings.Join(row, "  "))
		if !strings.Contains(strings.ToLower(text), filter) {
			continue
		}
		switch {
		case structured:
			lines = append(lines, formatRecord(row, screenModel.view.Width, screenModel.nowrap)...)
		case screenModel.nowrap:
			rr := []rune(text)
			lines = append(lines, string(rr[:min(len(rr), 4096)]))
		default:
			lines = append(lines, wrapLine(text, screenModel.view.Width)...)
		}
	}
	screenModel.lineCount = len(lines)
	if structured {
		screenModel.view.Height = max(1, screenModel.height-lipgloss.Height(screenModel.viewerHeader())-lipgloss.Height(screenModel.recordFooter()))
	} else {
		screenModel.view.Height = max(1, min(len(lines), screenModel.height-lipgloss.Height(screenModel.viewerHeader())-lipgloss.Height(screenModel.viewerFooter())-2))
	}
	screenModel.view.SetContent(strings.Join(lines, "\n"))
	screenModel.view.SetYOffset(screenModel.view.YOffset)
	screenModel.view.SetHorizontalStep(8)
	if !screenModel.nowrap {
		screenModel.view.SetXOffset(0)
	}
}

func (screenModel model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch message := msg.(type) {
	case tea.WindowSizeMsg:
		screenModel.width = max(1, message.Width)
		screenModel.height = max(1, message.Height)
		screenModel.menu.SetSize(max(1, screenModel.width-2), max(1, screenModel.height-4-lipgloss.Height(screenModel.menuFooter())))
		screenModel.picker.Height = max(1, screenModel.height-5)
		screenModel.editor.SetWidth(max(1, screenModel.width-2))
		screenModel.editor.SetHeight(max(1, screenModel.height-6))
		screenModel.view.Width = max(1, screenModel.width-2)
		screenModel.filter.Width = max(1, screenModel.width-12)
		screenModel.showRows()
		return screenModel, nil
	case refreshTick:
		if screenModel.page == "viewer" && !screenModel.busy && !screenModel.refreshing && !screenModel.filtering && (screenModel.sourcePage == "Status" || screenModel.sourcePage == "Services" || screenModel.sourcePage == "Firewall" || screenModel.sourcePage == "AI providers" || screenModel.sourcePage == "Local inference" || screenModel.sourcePage == "Training progress" || screenModel.sourcePage == "Inference statistics" || screenModel.sourcePage == "Detection Engine") {
			screenModel.generation++
			screenModel.refreshing = true
			return screenModel, tea.Batch(refreshTimer(), readRows(screenModel.cfg, screenModel.sourcePage, screenModel.sourcePath, screenModel.generation))
		}
		return screenModel, refreshTimer()
	case loaded:
		if screenModel.page != "viewer" || message.generation != screenModel.generation {
			return screenModel, nil
		}
		screenModel.busy = false
		screenModel.refreshing = false
		screenModel.rows = message.rows
		screenModel.notice = ""
		if message.err != nil {
			screenModel.notice = message.err.Error()
		}
		screenModel.showRows()
		return screenModel, nil
	case spinner.TickMsg:
		if screenModel.busy {
			var cmd tea.Cmd
			screenModel.spin, cmd = screenModel.spin.Update(msg)
			return screenModel, cmd
		}
		return screenModel, nil
	case tea.KeyMsg:
		if message.String() == "ctrl+c" {
			return screenModel, tea.Quit
		}
		if message.String() == "esc" && screenModel.page == "viewer" && screenModel.filtering {
			screenModel.filtering = false
			screenModel.filter.Blur()
			screenModel.showRows()
			return screenModel, nil
		}
		if message.String() == "esc" && screenModel.editOnly {
			return screenModel, tea.Quit
		}
		if message.String() == "esc" && screenModel.page != "menu" {
			screenModel.page = "menu"
			screenModel.generation++
			screenModel.notice = ""
			screenModel.busy = false
			screenModel.refreshing = false
			screenModel.filter.SetValue("")
			screenModel.filter.Blur()
			screenModel.filtering = false
			return screenModel, nil
		}
		if screenModel.page == "menu" && message.String() == "q" && screenModel.menu.FilterState() != list.Filtering {
			return screenModel, tea.Quit
		}
		if screenModel.page == "menu" && message.String() == "enter" && screenModel.menu.FilterState() != list.Filtering {
			menuItem, ok := screenModel.menu.SelectedItem().(item)
			if !ok {
				return screenModel, nil
			}
			screenModel.notice = ""
			switch string(menuItem) {
			case "Resume protection":
				switch {
				case screenModel.cfg.Enforce:
					screenModel.notice = "Protection is already configured. Check Status."
				case screenModel.cfg.AIEnabled && len(screenModel.cfg.ApprovedAI) == 0 || screenModel.cfg.TrustDatabase == "":
					screenModel.notice = "No approved snapshot. Run sudo en-horatiusctl setup."
				case !screenModel.admin:
					screenModel.notice = "Administrator approval required. Run sudo en-horatiusctl resume."
				default:
					screenModel.resume = true
					return screenModel, tea.Quit
				}
				return screenModel, nil
			case "Archived logs":
				screenModel.picker.CurrentDirectory = filepath.Join(screenModel.cfg.LogDir, "archive")
				if _, err := os.Stat(screenModel.picker.CurrentDirectory); err != nil {
					screenModel.notice = "Archive directory unavailable: " + screenModel.picker.CurrentDirectory + ". Initialise the databases first."
					return screenModel, nil
				}
				screenModel.page = "picker"
				return screenModel, screenModel.picker.Init()
			case "Configuration":
				contents, err := os.ReadFile(screenModel.path)
				if err != nil {
					screenModel.notice = err.Error()
					return screenModel, nil
				}
				screenModel.page = "config"
				screenModel.readOnly = true
				if st, err := os.Lstat(screenModel.path); err == nil {
					if stat, ok := st.Sys().(*syscall.Stat_t); ok && stat.Uid == uint32(os.Geteuid()) && st.Mode().IsRegular() && st.Mode().Perm()&0022 == 0 {
						screenModel.readOnly = false
					}
				}
				if len(contents) > screenModel.editor.CharLimit {
					screenModel.readOnly = true
					screenModel.notice = "The configuration is too large for this editor."
				}
				if screenModel.readOnly {
					screenModel.notice = "Read only. To edit the installed configuration, run en-horatiusctl config edit from your administrator account."
				}
				screenModel.editor.SetValue(string(contents))
				return screenModel, screenModel.editor.Focus()
			default:
				screenModel.page = "viewer"
				screenModel.title = string(menuItem)
				screenModel.generation++
				screenModel.busy = true
				screenModel.rows = nil
				screenModel.view.SetContent("")
				screenModel.view.GotoTop()
				screenModel.view.SetXOffset(0)
				screenModel.filter.SetValue("")
				screenModel.filter.Blur()
				screenModel.filtering = false
				page := string(menuItem)
				logPath := ""
				if page == "Current logs" {
					page = "logs"
					logPath = filepath.Join(screenModel.cfg.LogDir, "en-horatius-log.db")
				}
				screenModel.sourcePage, screenModel.sourcePath = page, logPath
				screenModel.showRows()
				return screenModel, tea.Batch(readRows(screenModel.cfg, page, logPath, screenModel.generation), screenModel.spin.Tick)
			}
		}
		if screenModel.page == "config" && message.String() == "ctrl+s" {
			if screenModel.readOnly {
				return screenModel, nil
			}
			if screenModel.editOnly {
				if err := validateEditedCopy(screenModel.cfg, screenModel.editor.Value()); err != nil {
					screenModel.notice = err.Error()
					return screenModel, nil
				}
				if err := saveEditedCopy(screenModel.path, screenModel.editor.Value()); err != nil {
					screenModel.notice = err.Error()
					return screenModel, nil
				}
				return screenModel, tea.Quit
			}
			cfg, err := config.Parse(bufio.NewScanner(strings.NewReader(screenModel.editor.Value())))
			if err != nil {
				screenModel.notice = err.Error()
				return screenModel, nil
			}
			if cfg.TrustDatabase != "" {
				loaded, err := config.ReadTrust(cfg.TrustDatabase)
				if err != nil {
					screenModel.notice = err.Error()
					return screenModel, nil
				}
				cfg.ApprovedAI = loaded
			}
			if err = save(screenModel.path, screenModel.editor.Value()); err != nil {
				screenModel.notice = err.Error()
				return screenModel, nil
			}
			screenModel.cfg = cfg
			screenModel.notice = "Your configuration was saved and checked. Restart Horatius to apply the changes."
			return screenModel, nil
		}
	}
	var cmd tea.Cmd
	switch screenModel.page {
	case "menu":
		screenModel.menu, cmd = screenModel.menu.Update(msg)
	case "picker":
		screenModel.picker, cmd = screenModel.picker.Update(msg)
		if ok, selectedPath := screenModel.picker.DidSelectFile(msg); ok {
			screenModel.page = "viewer"
			screenModel.title = filepath.Base(selectedPath)
			screenModel.generation++
			screenModel.busy = true
			screenModel.rows = nil
			screenModel.view.SetContent("")
			screenModel.view.GotoTop()
			screenModel.view.SetXOffset(0)
			screenModel.filter.SetValue("")
			screenModel.filter.Blur()
			screenModel.filtering = false
			screenModel.sourcePage, screenModel.sourcePath = "logs", selectedPath
			return screenModel, tea.Batch(readRows(screenModel.cfg, "logs", selectedPath, screenModel.generation), screenModel.spin.Tick)
		}
	case "config":
		if screenModel.readOnly {
			if key, ok := msg.(tea.KeyMsg); ok {
				switch key.String() {
				case "up", "down", "left", "right", "pgup", "pgdown", "home", "end":
				default:
					return screenModel, nil
				}
			}
		}
		screenModel.editor, cmd = screenModel.editor.Update(msg)
	case "viewer":
		if !screenModel.filtering {
			if keyMsg, ok := msg.(tea.KeyMsg); ok {
				switch keyMsg.String() {
				case "w":
					screenModel.nowrap = !screenModel.nowrap
					screenModel.showRows()
					return screenModel, nil
				case "/":
					screenModel.filtering = true
					screenModel.showRows()
					return screenModel, screenModel.filter.Focus()
				case "r":
					if !screenModel.busy && !screenModel.refreshing {
						screenModel.generation++
						screenModel.busy = true
						screenModel.notice = ""
						return screenModel, tea.Batch(readRows(screenModel.cfg, screenModel.sourcePage, screenModel.sourcePath, screenModel.generation), screenModel.spin.Tick)
					}
					return screenModel, nil
				}
			}
			screenModel.view, cmd = screenModel.view.Update(msg)
		} else {
			old := screenModel.filter.Value()
			screenModel.filter, cmd = screenModel.filter.Update(msg)
			if old != screenModel.filter.Value() {
				screenModel.showRows()
				screenModel.view.GotoTop()
			}
		}
	}
	return screenModel, cmd
}

func panelTitle(title string, width int) string {
	return lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("6")).Render(setupText(title, width))
}

func (screenModel model) header() string {
	return panelTitle("HORATIUS / Everlast Networks", screenModel.width) + "\n" + strings.Repeat("─", max(1, screenModel.width-2))
}

func (screenModel model) menuFooter() string {
	return setupText("Enter Open | / Search | Arrows Navigate | q Quit", screenModel.width)
}

func (screenModel model) viewerHeader() string {
	filter := "/ Filter records"
	if screenModel.filtering || screenModel.filter.Value() != "" {
		filter = screenModel.filter.View()
	}
	if screenModel.structured() {
		filter = ansi.Truncate(filter, max(1, screenModel.width-2), "")
	}
	return screenModel.header() + "\n" + panelTitle(sanitiseText(screenModel.title), screenModel.width) + "\n" + filter
}

func (screenModel model) viewerFooter() string {
	mode := "Wrap on"
	if screenModel.nowrap {
		mode = "Wrap off"
	}
	return lipgloss.NewStyle().Foreground(lipgloss.Color("6")).Render(setupText(fmt.Sprintf("%d lines | %d%% | %s", screenModel.lineCount, int(screenModel.view.ScrollPercent()*100), mode), screenModel.width)) + "\n" + setupText("Esc Back | Arrows Scroll | r Refresh | / Filter | w Wrap", screenModel.width)
}

func (screenModel model) View() string {
	if screenModel.width < 32 || screenModel.height < 12 {
		return resizePlainText(setupText("Increase the terminal size to at least 32 columns and 12 rows. Ctrl+C exits.", screenModel.width), screenModel.width, screenModel.height)
	}
	header := screenModel.header() + "\n"
	switch screenModel.page {
	case "menu":
		footer := screenModel.menuFooter() + noticeText(screenModel.notice, screenModel.width)
		return header + resizePlainText(screenModel.menu.View(), screenModel.width, max(1, screenModel.height-lipgloss.Height(header)-lipgloss.Height(footer))) + "\n" + footer
	case "picker":
		return header + resizePlainText(screenModel.picker.View(), screenModel.width, max(1, screenModel.height-4)) + "\n" + setupText("Enter Open | Esc Back", screenModel.width)
	case "config":
		keys := "Ctrl+S Save and validate | Esc Back"
		if screenModel.editOnly {
			keys = "Ctrl+S Save and exit | Esc Discard"
		} else if screenModel.readOnly {
			keys = "Read only | Esc Back"
		}
		footer := setupText(keys, screenModel.width) + noticeText(screenModel.notice, screenModel.width)
		return header + resizePlainText(screenModel.editor.View(), screenModel.width, max(1, screenModel.height-lipgloss.Height(header)-lipgloss.Height(footer))) + "\n" + footer
	default:
		if screenModel.structured() {
			return screenModel.recordView()
		}
		if screenModel.busy {
			return header + screenModel.spin.View() + " Loading records. Esc Back"
		}
		if screenModel.notice != "" {
			return screenModel.viewerHeader() + "\n" + resizePlainText(setupText(sanitiseText(screenModel.notice), screenModel.width), screenModel.width, max(1, screenModel.height-lipgloss.Height(screenModel.viewerHeader())-2)) + "\nEsc Back | r Refresh"
		}
		if screenModel.lineCount == 0 {
			return screenModel.viewerHeader() + "\nNo records to display.\nEsc Back | r Refresh"
		}
		return screenModel.viewerHeader() + "\n" + screenModel.view.View() + "\n" + screenModel.viewerFooter()
	}
}

func resizePlainText(text string, width, height int) string {
	lines := strings.Split(text, "\n")
	if len(lines) > height {
		lines = lines[:height]
	}
	for index, line := range lines {
		lines[index] = ansi.Truncate(line, max(1, width-2), "")
	}
	return strings.Join(lines, "\n")
}

func noticeText(text string, width int) string {
	if text == "" {
		return ""
	}
	return "\n" + setupText(sanitiseText(text), width)
}

func save(path, value string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("configuration must be a regular file")
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || st.Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0022 != 0 {
		return fmt.Errorf("The configuration must belong to the current user and must not be writable by other users. Use sudoedit for the installed configuration.")
	}
	original, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	backup, err := os.CreateTemp(filepath.Dir(path), ".horatius-config-backup-*")
	if err != nil {
		return err
	}
	if _, err = backup.Write(original); err != nil {
		backup.Close()
		return err
	}
	if err = backup.Sync(); err != nil {
		backup.Close()
		return err
	}
	if err = backup.Close(); err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".horatius-config-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if st, ok := info.Sys().(*syscall.Stat_t); ok && os.Geteuid() == 0 {
		if err = file.Chown(int(st.Uid), int(st.Gid)); err != nil {
			return err
		}
	}
	if err = file.Chmod(info.Mode().Perm() & 0640); err != nil {
		return err
	}
	if _, err = file.WriteString(value + "\n"); err != nil {
		return err
	}
	if err = file.Sync(); err != nil {
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}

func validateEditedCopy(original config.Config, value string) error {
	cfg, err := config.Parse(bufio.NewScanner(strings.NewReader(value)))
	if err != nil {
		return err
	}
	if cfg.TrustDatabase != original.TrustDatabase || !reflect.DeepEqual(cfg.ApprovedAI, original.ApprovedAI) {
		return fmt.Errorf("Use setup to change provider approvals or the trust database.")
	}
	return nil
}

func saveEditedCopy(path, value string) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	uid, ok := st.Sys().(*syscall.Stat_t)
	if !ok || uid.Uid != uint32(os.Geteuid()) || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("The editor requires a private file owned by your account.")
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".horatius-edit-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if _, err = file.WriteString(strings.TrimRight(value, "\n") + "\n"); err != nil {
		return err
	}
	if err = file.Sync(); err != nil {
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}

func runConfigEditor(path string) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	uid, ok := st.Sys().(*syscall.Stat_t)
	if !ok || uid.Uid != uint32(os.Geteuid()) || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() > 1024*1024 {
		return fmt.Errorf("The editor requires a private configuration copy owned by your account.")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	cfg, err := config.Parse(bufio.NewScanner(strings.NewReader(string(data))))
	if err != nil {
		return err
	}
	screenModel := newModel(path, cfg)
	screenModel.editOnly = true
	screenModel.page = "config"
	screenModel.editor.SetValue(string(data))
	screenModel.editor.Focus()
	if screenModel.editor.Value() != strings.TrimRight(string(data), "\n") && screenModel.editor.Value() != string(data) {
		return fmt.Errorf("The editor could not load the complete configuration. Use sudoedit instead.")
	}
	_, err = tea.NewProgram(screenModel, tea.WithAltScreen()).Run()
	return err
}

func main() {
	if os.Geteuid() == 0 {
		fmt.Fprintln(os.Stderr, "Open Horatius using sudo -u en-horatius en-horatiusctl tui.")
		os.Exit(1)
	}
	if len(os.Args) == 3 && os.Args[1] == "--edit-config" {
		if err := runConfigEditor(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "--setup" {
		if err := runSetup(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	path := ""
	if len(os.Args) > 1 {
		path = os.Args[1]
	}
	path, err := config.AdminPath(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	cfg, err := config.LoadAdmin(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	screenModel := newModel(path, cfg)
	screenModel.admin = len(os.Args) == 3 && os.Args[2] == "--admin" && path == config.SystemPath
	if len(os.Args) > 2 && os.Args[2] == "archive" {
		if _, err := os.Stat(screenModel.picker.CurrentDirectory); err != nil {
			screenModel.notice = "Archive directory unavailable: " + screenModel.picker.CurrentDirectory
		} else {
			screenModel.page = "picker"
		}
	}
	final, err := tea.NewProgram(screenModel, tea.WithAltScreen()).Run()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if screenModel.admin && final.(model).resume {
		os.Exit(21)
	}
}
