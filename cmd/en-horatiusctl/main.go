package main

import (
	"bufio"
	"context"
	"en-horatius/internal/blocklist"
	"en-horatius/internal/config"
	"en-horatius/internal/discover"
	"en-horatius/internal/feeds"
	"en-horatius/internal/firewall"
	"en-horatius/internal/gen2"
	"en-horatius/internal/helper"
	"en-horatius/internal/inference"
	"en-horatius/internal/modelid"
	"en-horatius/internal/outbound"
	"en-horatius/internal/setup"
	"en-horatius/internal/sqlite"
	"en-horatius/internal/store"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
)

func safe(text string) string {
	return strings.Map(func(character rune) rune {
		if unicode.IsControl(character) || unicode.Is(unicode.Cf, character) {
			return '?'
		}
		return character
	}, text)
}

func fail(err error) { fmt.Fprintln(os.Stderr, err); os.Exit(1) }

func adminConfigPath(explicit string, args []string, resolve func(string) (string, error)) (string, error) {
	if len(args) != 0 {
		switch args[0] {
		case "config":
			if len(args) == 2 && args[1] == "edit" {
				return explicit, nil
			}
		case "gen2-replay", "models", "gen2-prepare", "gen2-score", "inference-model", "version", "defaults", "discover", "management-normalise", "resume", "setup", "deactivate", "uninstall", "firewall-verify", "firewall-contains":
			return explicit, nil
		case "init":
			if len(args) == 3 && args[1] == "--local" {
				return explicit, nil
			}
		case "emergency-remove":
			if explicit == "" {
				return "", nil
			}
		}
	}
	return resolve(explicit)
}

func main() {
	flags := flag.NewFlagSet("en-horatiusctl", flag.ExitOnError)
	path := flags.String("config", "", "configuration path")
	flags.Parse(os.Args[1:])
	explicit := *path
	resolved, err := adminConfigPath(explicit, flags.Args(), config.AdminPath)
	if err != nil {
		fail(err)
	}
	*path = resolved
	arguments := flags.Args()
	if len(arguments) == 0 {
		arguments = []string{"status"}
	}
	if len(arguments) == 2 && arguments[0] == "config" && arguments[1] == "edit" {
		if os.Geteuid() == 0 || explicit != "" {
			fail(fmt.Errorf("Run en-horatiusctl config edit from your ordinary administrator account."))
		}
		if _, err := os.Stat("/usr/local/bin/en-horatius-tui"); err != nil {
			fail(fmt.Errorf("The installed configuration editor is unavailable. Use sudoedit %s.", config.SystemPath))
		}
		cmd := exec.Command("/usr/bin/sudoedit", "--", config.SystemPath)
		cmd.Env = append(os.Environ(), "SUDO_EDITOR=/usr/local/bin/en-horatius-tui --edit-config")
		cmd.Stdin = os.Stdin
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			fail(err)
		}
		fmt.Println("The editor has closed. Run sudo en-horatiusctl config validate before restarting Horatius.")
		return
	}
	switch arguments[0] {
	case "setup-render":
		if len(arguments) != 3 || explicit == "" {
			fail(fmt.Errorf("Supply a configuration, inference mode and setup choices."))
		}
		raw, err := os.ReadFile(*path)
		if err != nil {
			fail(err)
		}
		result, err := config.RenderSetup(string(raw), arguments[1], arguments[2])
		if err != nil {
			fail(err)
		}
		fmt.Print(result)
		return
	case "models":
		dir := modelid.Directory
		if len(arguments) == 2 {
			dir = arguments[1]
		} else if len(arguments) != 1 {
			fail(fmt.Errorf("usage: models [DIRECTORY]"))
		}
		ids, rejected, err := gen2.Discover(dir)
		if err != nil {
			fail(err)
		}
		fmt.Println("v1")
		fmt.Println("v2")
		for _, providerID := range ids {
			fmt.Println(providerID)
		}
		for _, rejectedID := range rejected {
			fmt.Fprintln(os.Stderr, "Rejected", rejectedID)
		}
		if len(rejected) > 0 {
			os.Exit(1)
		}
		return
	case "gen2-prepare":
		if len(arguments) != 1 {
			fail(fmt.Errorf("supply one verified session on standard input"))
		}
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, 131073))
		if err != nil {
			fail(err)
		}
		batch, err := gen2.Prepare(raw)
		if err != nil {
			fail(err)
		}
		if err = json.NewEncoder(os.Stdout).Encode(batch); err != nil {
			fail(err)
		}
		return
	case "gen2-replay":
		if len(arguments) != 3 {
			fail(fmt.Errorf("usage: gen2-replay FILE SHA256"))
		}
		engine, err := gen2.FromFile(arguments[1], arguments[2])
		if err != nil {
			fail(err)
		}
		var tracker gen2.Tracker
		scan := bufio.NewScanner(os.Stdin)
		scan.Buffer(nil, 131073)
		enc := json.NewEncoder(os.Stdout)
		for scan.Scan() {
			batch, err := gen2.Prepare(scan.Bytes())
			if err != nil {
				fail(err)
			}
			result := tracker.Evaluate(engine, batch, true, time.Time{}, true, 4096)
			if err := enc.Encode(result); err != nil {
				fail(err)
			}
		}
		if err := scan.Err(); err != nil {
			fail(err)
		}
		return
	case "gen2-score":
		engine := gen2.New()
		if len(arguments) == 3 {
			engine, err = gen2.FromFile(arguments[1], arguments[2])
			if err != nil {
				fail(err)
			}
		} else if len(arguments) != 1 {
			fail(fmt.Errorf("usage: gen2-score [FILE SHA256]"))
		}
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, 65536))
		if err != nil {
			fail(err)
		}
		batch, err := gen2.Decode(raw)
		if err != nil {
			fail(err)
		}
		if err = json.NewEncoder(os.Stdout).Encode(engine.Evaluate(batch, true, time.Time{}, true)); err != nil {
			fail(err)
		}
		return
	case "inference-model":
		fmt.Println(string(inference.ModelJSON()))
		return
	case "management-normalise":
		if len(arguments) != 2 {
			fail(fmt.Errorf("Usage: management-normalise ADDRESS[,ADDRESS]"))
		}
		result, err := config.ManagementCIDRs(arguments[1])
		if err != nil {
			fail(err)
		}
		fmt.Println(result)
		return
	case "resume":
		if os.Geteuid() != 0 || explicit != "" || len(arguments) != 1 {
			fail(fmt.Errorf("Use sudo en-horatiusctl resume."))
		}
		if err := resumeProtection(); err != nil {
			fail(err)
		}
		return
	case "setup", "deactivate", "uninstall":
		if os.Geteuid() != 0 || explicit != "" {
			fail(fmt.Errorf("Use sudo en-horatiusctl %s on the installed system.", arguments[0]))
		}
		if len(arguments) != 1 && !(arguments[0] == "setup" && len(arguments) == 2 && arguments[1] == "--offline") && !(arguments[0] == "uninstall" && len(arguments) == 2 && arguments[1] == "--purge") {
			fail(fmt.Errorf("Invalid administration command arguments."))
		}
		cmd := exec.Command("/usr/local/libexec/en-horatius-admin/scripts/"+arguments[0]+".sh", arguments[1:]...)
		cmd.Stdin = os.Stdin
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			fail(err)
		}
		return
	case "tui":
		if os.Geteuid() == 0 {
			if explicit != "" || len(arguments) != 1 {
				fail(fmt.Errorf("Use sudo en-horatiusctl tui with the installed settings."))
			}
			if err := adminMenu(); err != nil {
				fail(err)
			}
			return
		}
		self, err := os.Executable()
		if err != nil {
			fail(err)
		}
		tool := filepath.Join(filepath.Dir(self), "en-horatius-tui")
		cmd := exec.Command(tool, *path)
		cmd.Stdin = os.Stdin
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err = cmd.Run(); err != nil {
			fail(err)
		}
		return
	case "version":
		fmt.Println("Horatius 0.1.0-beta.1")
		return
	case "defaults":
		fmt.Print(config.Default)
		return
	case "init":
		syscall.Umask(0077)
		if len(arguments) == 3 && arguments[1] == "--local" {
			if explicit != "" {
				fail(fmt.Errorf("--local creates its own configuration. Omit -config."))
			}
			configPath, err := setup.InitLocal(arguments[2])
			if err != nil {
				fail(err)
			}
			fmt.Printf("Offline workspace created. Configuration: %s\n", configPath)
			return
		}
		if len(arguments) != 1 {
			fail(fmt.Errorf("usage: init [--local NEW_DIRECTORY]"))
		}
		cfg, err := config.LoadAdmin(*path)
		if err != nil {
			fail(err)
		}
		if err = setup.Init(cfg); err != nil {
			fail(err)
		}
		fmt.Println("Your databases are ready. Horatius has not started. Your firewall has not changed.")
		return
	case "doctor":
		for _, service := range discover.Scan() {
			fmt.Printf("%-20s %s\n", service.Name, service.Status)
		}
		fmt.Printf("Configuration: %s\n", safe(*path))
		cfg, err := config.LoadAdmin(*path)
		if err != nil {
			fmt.Println(safe(err.Error()))
			return
		}
		for _, databasePath := range []string{filepath.Join(cfg.StateDir, "en-horatius.db"), filepath.Join(cfg.LogDir, "en-horatius-log.db")} {
			db, err := sqlite.Open(databasePath, true)
			if err != nil {
				fmt.Println(safe(err.Error()))
				continue
			}
			db.Close()
			fmt.Printf("Readable database: %s\n", safe(databasePath))
		}
		return
	case "discover":
		for _, service := range discover.Scan() {
			fmt.Printf("%-20s %s\n", service.Name, service.Status)
		}
		return
	case "firewall-verify":
		if os.Geteuid() != 0 || len(arguments) != 1 {
			fail(fmt.Errorf("usage: sudo en-horatiusctl firewall-verify"))
		}
		nftPath, err := firewall.NativePath()
		if err != nil {
			fail(err)
		}
		backend := firewall.Backend{Path: nftPath}
		exists, err := backend.Owned(context.Background())
		if err != nil {
			fail(err)
		}
		if !exists {
			fail(fmt.Errorf("The Horatius firewall table is not installed."))
		}
		digest, err := backend.Digest(context.Background())
		if err != nil {
			fail(err)
		}
		cfg, err := config.LoadAdmin(config.SystemPath)
		if err != nil {
			fail(err)
		}
		extended, err := blocklist.Prefixes(cfg.Extended)
		if err != nil {
			fail(err)
		}
		if err := backend.VerifyExtended(context.Background(), extended, cfg.Exceptions()); err != nil {
			fail(err)
		}
		fmt.Printf("Verified %d extended prefixes and management exceptions. ", len(extended))
		fmt.Printf("Horatius table structure check passed: %x. This command checks rules, not live packets.\n", digest)
		return
	case "firewall-contains":
		if os.Geteuid() != 0 || len(arguments) < 2 || len(arguments) > 12001 {
			fail(fmt.Errorf("Use sudo en-horatiusctl firewall-contains CIDR [CIDR ...]."))
		}
		var ps []netip.Prefix
		for _, argument := range arguments[1:] {
			prefix, err := netip.ParsePrefix(argument)
			if err != nil {
				fail(fmt.Errorf("Invalid IP prefix: %s", safe(argument)))
			}
			ps = append(ps, prefix)
		}
		path, err := firewall.NativePath()
		if err != nil {
			fail(err)
		}
		if err = (firewall.Backend{Path: path}).CheckMembership(context.Background(), ps); err != nil {
			fail(err)
		}
		fmt.Printf("All %d requested prefixes are present in the permanent inbound address sets and do not overlap management exceptions.\n", len(ps))
		return
	case "emergency-remove":
		if os.Geteuid() != 0 {
			fail(fmt.Errorf("root required"))
		}
		if len(arguments) != 2 || arguments[1] != "--confirm" {
			fail(fmt.Errorf("Stop the daemon first. Use --confirm to remove only the Horatius-owned firewall table."))
		}
		stateDir := "/var/lib/en-horatius"
		if explicit != "" {
			cfg, err := config.Load(*path)
			if err != nil {
				fail(err)
			}
			stateDir = cfg.StateDir
		}
		lock, err := os.OpenFile(filepath.Join(stateDir, "daemon.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
		if err != nil && !os.IsNotExist(err) {
			fail(err)
		}
		if err == nil {
			defer lock.Close()
			st, err := lock.Stat()
			if err != nil || !st.Mode().IsRegular() {
				fail(fmt.Errorf("invalid daemon lock"))
			}
			if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
				fail(fmt.Errorf("stop daemon before emergency removal: %w", err))
			}
		}
		nftPath, err := firewall.NativePath()
		if err != nil {
			fail(err)
		}
		if err = (firewall.Backend{Path: nftPath}).Apply(context.Background(), firewall.Policy{}, false); err != nil {
			fail(err)
		}
		fmt.Println("The Horatius firewall table is absent.")
		return
	}
	cfg, commandErr := config.LoadAdmin(*path)
	if commandErr != nil {
		fail(commandErr)
	}
	switch arguments[0] {
	case "config-applied":
		if os.Geteuid() == 0 {
			fail(fmt.Errorf("Run config-applied as the service account."))
		}
		if err := appliedConfig(cfg); err != nil {
			fail(err)
		}
		return
	case "policy-summary":
		choices := config.GuidedDefaults(cfg)
		extended, err := blocklist.Prefixes(cfg.Extended)
		if err != nil {
			fail(err)
		}
		fmt.Printf("Extended inbound blocklist %q. %d prefixes. Provider updates %t.\n", cfg.Extended, len(extended), cfg.AIEnabled)
		if len(extended) > 0 {
			fmt.Printf("Blocklist SHA-256 %s. Historical addresses can change hands. Other regions and proxies remain outside this list.\n", blocklist.Fingerprint())
		}
		fmt.Printf("Profile %s. HTTP source %s. Detection %s. Identity checks %s.\n", cfg.Profile, choices.Source, choices.Detection, choices.Identity)
		if cfg.Detection.Enabled {
			detection := cfg.Detection
			fmt.Printf("SSH %d failures in %s, ban %s. HTTP 401 %d in %s, ban %s.\n", detection.SSH.Count, detection.SSH.Window, detection.SSH.Ban, detection.Authentication.Count, detection.Authentication.Window, detection.Authentication.Ban)
			for _, entry := range []struct {
				name string
				rule config.Rule
			}{{"HTTP 404", detection.Enumeration}, {"Access probes", detection.Access}} {
				rule := entry.rule
				fmt.Printf("%s %d errors across %d paths, %d%% in %s, ban %s.\n", entry.name, rule.Count, rule.Unique, rule.Percent, rule.Window, rule.Ban)
			}
			fmt.Printf("Sensitive files %s, %d requests across %d paths in %s, ban %s.\n", config.Action(detection.Sensitive, detection.BlockSensitive), detection.Sensitive.Count, detection.Sensitive.Unique, detection.Sensitive.Window, detection.Sensitive.Ban)
			fmt.Printf("Bulk collection %s, %d requests across %d paths in %s, ban %s.\n", config.Action(detection.Bulk, detection.BlockBulk), detection.Bulk.Count, detection.Bulk.Unique, detection.Bulk.Window, detection.Bulk.Ban)
			fmt.Printf("Port scans %s, %d distinct ports in %s, ban %s. Check network_health for log coverage.\n", config.Action(detection.PortScan, detection.BlockPorts), detection.PortScan.Unique, detection.PortScan.Window, detection.PortScan.Ban)
			if detection.PortScan.Enabled && detection.BlockPorts {
				fmt.Println("Warning! Spoofed packets can trigger bans on all inbound ports.")
			}
			if cfg.HTTPMode != "direct" {
				fmt.Println("HTTP restrictions are off. Direct client addresses have not been confirmed.")
			}
			if !cfg.Enforce || detection.Enforcement != "automatic" {
				fmt.Println("Observation only. Log findings cannot trigger restrictions.")
			}
		}
		fmt.Printf("HTTP declarations %s. SSH and SFTP declarations %s. Probing %s.\n", choices.HTTP, choices.SSH, choices.Probe)
		fmt.Printf("Inference %s. Enabled %t. Classifier %s. Learning completion %s.\n", cfg.Detection.Inference.Mode, cfg.Detection.Inference.Enabled, choices.Classifier, choices.Finish)
		fmt.Printf("Trusted addresses %v. Additional exceptions %v. Approved providers %d.\n", cfg.Protected, cfg.AllowedIPs, len(cfg.ApprovedAI))
		fmt.Printf("SSH TCP %v. HTTP TCP %v and UDP %v.\n", cfg.SSHPorts, cfg.HTTPPorts, cfg.HTTPUDPPorts)
		tcp, udp := cfg.OutboundPorts()
		fmt.Printf("Model %s. Restrict outgoing connections to AI providers (%s). Blocked destination ports TCP %v and UDP %v.\n", choices.Version, outbound.Label(cfg.Outbound), tcp, udp)
		if cfg.Outbound != "off" {
			fmt.Println("The Horatius feed account can use TCP 443 to the approved networks. Other firewall rules still apply.")
		}
		if !cfg.Enforce {
			fmt.Println("Monitoring only. All firewall actions are inactive.")
		}
		return
	case "provider-active":
		if len(arguments) != 2 || os.Geteuid() == 0 {
			fail(fmt.Errorf("Run provider-active PROVIDER as the Horatius service user."))
		}
		if !cfg.AIEnabled || !cfg.Enforce {
			fail(fmt.Errorf("AI firewall protection is not enabled in this configuration."))
		}
		approved := cfg.ApprovedAI[arguments[1]]
		if len(approved) == 0 {
			fail(fmt.Errorf("No approved addresses are configured for this provider."))
		}
		database, err := sqlite.Open(filepath.Join(cfg.StateDir, "en-horatius.db"), true)
		if err != nil {
			fail(err)
		}
		defer database.Close()
		ps, err := feeds.ActiveApproved(&store.State{DB: database}, cfg.StaleAge, map[string][]netip.Prefix{arguments[1]: approved})
		if err != nil {
			fail(err)
		}
		if len(ps) == 0 {
			fail(fmt.Errorf("No current approved prefixes are available for this provider."))
		}
		for _, prefix := range ps {
			fmt.Println(prefix.String())
		}
	case "approval-ready":
		if len(arguments) != 1 || os.Geteuid() == 0 {
			fail(fmt.Errorf("Run approval-ready as the database owner."))
		}
		database, err := sqlite.Open(filepath.Join(cfg.StateDir, "en-horatius.db"), true)
		if err != nil {
			fail(err)
		}
		defer database.Close()
		rows, err := database.Query("SELECT key,value FROM status")
		if err != nil {
			fail(err)
		}
		values := map[string]string{}
		for _, row := range rows {
			values[row[0]] = row[1]
		}
		if err = feeds.ApprovalReady(cfg, values); err != nil {
			fail(err)
		}
		fmt.Println("All selected provider feeds passed the current synchronisation cycle.")
	case "approval-preview":
		if os.Geteuid() == 0 {
			fail(fmt.Errorf("run preview as the unprivileged database owner"))
		}
		database, err := sqlite.Open(filepath.Join(cfg.StateDir, "en-horatius.db"), true)
		if err != nil {
			fail(err)
		}
		defer database.Close()
		approvals, err := feeds.ApprovalPreview(database, arguments[1:], time.Now(), cfg.StaleAge)
		if err != nil {
			fail(err)
		}
		approvalData, err := json.Marshal(approvals)
		if err != nil {
			fail(err)
		}
		fmt.Printf("approved_ranges = %s\n", approvalData)
	case "firewall-preview":
		if os.Geteuid() == 0 {
			fail(fmt.Errorf("run preview as the unprivileged database owner"))
		}
		var ai []netip.Prefix
		if cfg.AIEnabled {
			database, err := sqlite.Open(filepath.Join(cfg.StateDir, "en-horatius.db"), true)
			if err != nil {
				fail(err)
			}
			defer database.Close()
			ai, err = feeds.ActiveApproved(&store.State{DB: database}, cfg.StaleAge, cfg.ApprovedAI)
			if err != nil {
				fail(err)
			}
		}
		if len(cfg.Protected) == 0 {
			fail(fmt.Errorf("configure protected management CIDRs first"))
		}
		policy, err := helper.Validate(firewall.Policy{AI: ai}, cfg, time.Now())
		if err != nil {
			fail(err)
		}
		fmt.Println("# Preview only: Approved AI prefixes, extended inbound prefixes and protected addresses. Temporary bans are excluded.")
		fmt.Print(firewall.Render(policy, false, time.Now()))
	case "trust-export":
		if len(arguments) != 2 || os.Geteuid() != 0 {
			fail(fmt.Errorf("Use trust-export PATH as administrator."))
		}
		if err := config.WriteTrust(arguments[1], cfg.ApprovedAI); err != nil {
			fail(err)
		}
		fmt.Println("Provider approvals saved in a separate trust database.")

	case "approval-check":
		known := map[string]bool{}
		for _, feed := range feeds.Registry {
			known[feed.ID] = feed.Enforce
		}
		var all []netip.Prefix
		for id, ranges := range cfg.ApprovedAI {
			if !known[id] {
				fail(fmt.Errorf("unknown or observation-only provider: %s", id))
			}
			all = append(all, ranges...)
		}
		if cfg.AIEnabled && len(all) == 0 || len(cfg.Protected) == 0 {
			fail(fmt.Errorf("explicit provider approvals and protected management ranges required"))
		}
		policy, err := helper.Validate(firewall.Policy{AI: all}, cfg, time.Now())
		if err != nil {
			fail(err)
		}
		if len(arguments) > 1 {
			if len(arguments) != 2 || (arguments[1] != "--native-check" && arguments[1] != "--all-native-check") || os.Geteuid() != 0 {
				fail(fmt.Errorf("Usage: approval-check [--native-check | --all-native-check] (root)."))
			}
			if arguments[1] == "--all-native-check" && cfg.AIEnabled {
				for id, eligible := range known {
					if eligible && len(cfg.ApprovedAI[id]) == 0 {
						fail(fmt.Errorf("The all-provider setup is missing %s.", id))
					}
				}
			}
			nftPath, err := firewall.NativePath()
			if err != nil {
				fail(err)
			}
			if err = (firewall.Backend{Path: nftPath}).Check(context.Background(), policy, cfg.ApproveFirewall); err != nil {
				fail(err)
			}
			fmt.Println("The native nftables check passed. This preview uses the approved upper bounds. No rules were modified.")
		}
		fmt.Printf("Approved %d provider prefixes. %d explicit management exceptions.\n", len(all), len(cfg.Protected))
	case "config":
		if len(arguments) != 2 || arguments[1] != "validate" {
			fail(fmt.Errorf("usage: config validate"))
		}
		fmt.Println("Configuration check passed.")
	case "inference-reset":
		if len(arguments) != 2 || arguments[1] != "--confirm" || os.Geteuid() == 0 {
			fail(fmt.Errorf("Run as the database owner. Use inference-reset --confirm to discard the local profile and all training samples."))
		}
		dbPath := filepath.Join(cfg.StateDir, "en-horatius.db")
		st, err := os.Lstat(dbPath)
		if err != nil {
			fail(err)
		}
		owner, ok := st.Sys().(*syscall.Stat_t)
		if !st.Mode().IsRegular() || !ok || owner.Uid != uint32(os.Geteuid()) {
			fail(fmt.Errorf("Use the account that owns the Horatius database."))
		}
		db, err := sqlite.Open(dbPath, false)
		if err != nil {
			fail(err)
		}
		defer db.Close()
		rows, err := db.Query("PRAGMA application_id")
		if err != nil || len(rows) != 1 || rows[0][0] != store.StateID {
			fail(fmt.Errorf("Cannot identify the Horatius state database."))
		}
		state := &store.State{DB: db}
		if err = state.ResetLearning(); err != nil {
			fail(err)
		}
		fmt.Println("Local profile and training samples cleared. Learn will start again on its next update. Firewall settings and inference history are unchanged.")
	case "ban", "unban":
		add := arguments[0] == "ban"
		if os.Geteuid() == 0 || (add && len(arguments) != 4) || (!add && len(arguments) != 3) {
			fail(fmt.Errorf("Run as the database owner. Usage: ban IP ssh|http DURATION or unban IP ssh|http|network"))
		}
		ip, err := netip.ParseAddr(arguments[1])
		scope := arguments[2]
		if err != nil || !ip.IsGlobalUnicast() || ip.Zone() != "" || ip.Is4In6() || (scope != "ssh" && scope != "http" && (add || scope != "network")) {
			fail(fmt.Errorf("Choose SSH or HTTP. Network is available for unban only."))
		}
		if add {
			if !cfg.Enforce || !cfg.Detection.Enabled || cfg.Detection.Enforcement != "automatic" || (scope == "http" && cfg.HTTPMode != "direct") {
				fail(fmt.Errorf("This restriction is disabled by the current protection settings."))
			}
			for _, prefix := range cfg.Exceptions() {
				if prefix.Contains(ip) {
					fail(fmt.Errorf("This address is protected by an exception."))
				}
			}
		}
		path := filepath.Join(cfg.StateDir, "en-horatius.db")
		st, err := os.Lstat(path)
		if err != nil {
			fail(err)
		}
		if !st.Mode().IsRegular() {
			fail(fmt.Errorf("State database is not a regular file."))
		}
		database, err := sqlite.Open(path, false)
		if err != nil {
			fail(err)
		}
		defer database.Close()
		rows, err := database.Query("PRAGMA application_id")
		if err != nil || len(rows) != 1 || rows[0][0] != store.StateID {
			fail(fmt.Errorf("State database was not recognised."))
		}
		if add {
			dur, err := time.ParseDuration(arguments[3])
			if err != nil || dur < time.Minute || dur > 7*24*time.Hour {
				fail(fmt.Errorf("Enter a restriction duration from 1 minute to 7 days."))
			}
			expiry := time.Now().Add(dur).UTC().Format("2006-01-02T15:04:05.000000000Z")
			err = database.Exec("INSERT INTO bans VALUES(?,?,?,?) ON CONFLICT(ip,scope) DO UPDATE SET expiry=max(bans.expiry,excluded.expiry),reason=excluded.reason", ip.String(), scope, expiry, "manual")
			if err != nil {
				fail(err)
			}
			fmt.Println("Restriction requested. Horatius applies it during the next firewall update. Check the installed firewall to confirm.")
		} else {
			if err = database.Exec("DELETE FROM bans WHERE ip=? AND scope=?", ip.String(), scope); err != nil {
				fail(err)
			}
			fmt.Println("Removal requested. Horatius applies it during the next firewall update. New findings may restrict this address again.")
		}

	case "status", "providers", "provider-candidates", "bans", "services", "ai-evidence", "inference-history", "inference-baseline", "inference-local-profile":
		database, queryErr := sqlite.Open(filepath.Join(cfg.StateDir, "en-horatius.db"), true)
		if queryErr != nil {
			fail(queryErr)
		}
		defer database.Close()
		query := "SELECT key,value FROM status ORDER BY key"
		switch arguments[0] {
		case "inference-local-profile":
			if len(arguments) != 1 {
				fail(fmt.Errorf("Usage: en-horatiusctl inference-local-profile"))
			}
			rows, err := database.Query("SELECT started,profile FROM local_learning WHERE id=1")
			if err != nil {
				fail(err)
			}
			if len(rows) == 0 || rows[0][1] == "" {
				fmt.Println("No local profile has been trained yet.")
				return
			}
			fmt.Println("Retained local baseline. Check inference_learning for current activation state.")
			fmt.Printf("Started: %s\n%s\n", safe(rows[0][0]), safe(rows[0][1]))
			return
		case "inference-baseline":
			if len(arguments) != 2 {
				fail(fmt.Errorf("Usage: en-horatiusctl inference-baseline ADDRESS"))
			}
			ip, err := netip.ParseAddr(arguments[1])
			if err != nil {
				fail(err)
			}
			fmt.Println("Historical observed behaviour. This is not a trusted normal-traffic baseline.")
			for _, period := range []time.Duration{24 * time.Hour, 7 * 24 * time.Hour, 30 * 24 * time.Hour} {
				if period > cfg.Detection.Inference.Retention {
					continue
				}
				rows, err := database.Query("SELECT features FROM inference_history WHERE ip=? AND observed>=? ORDER BY observed DESC LIMIT 1000", ip.Unmap().String(), time.Now().UTC().Add(-period).Format(time.RFC3339))
				if err != nil {
					fail(err)
				}
				var fs []inference.Features
				for _, row := range rows {
					var features inference.Features
					if err := json.Unmarshal([]byte(row[0]), &features); err != nil {
						fail(err)
					}
					fs = append(fs, features)
				}
				data, err := json.Marshal(inference.Summarise(fs))
				if err != nil {
					fail(err)
				}
				fmt.Printf("%s  %s\n", period, data)
			}
			return
		case "inference-history":
			if len(arguments) > 2 {
				fail(fmt.Errorf("Usage: en-horatiusctl inference-history [address]"))
			}
			cutoff := time.Now().UTC().Add(-cfg.Detection.Inference.Retention).Format(time.RFC3339)
			query = "SELECT ip,observed,model,class,features,reasons FROM inference_history WHERE observed>=? ORDER BY observed DESC LIMIT 1000"
			args := []string{cutoff}
			if len(arguments) == 2 {
				ip, err := netip.ParseAddr(arguments[1])
				if err != nil {
					fail(err)
				}
				query = "SELECT ip,observed,model,class,features,reasons FROM inference_history WHERE observed>=? AND ip=? ORDER BY observed DESC LIMIT 1000"
				args = append(args, ip.Unmap().String())
			}
			rows, err := database.Query(query, args...)
			if err != nil {
				fail(err)
			}
			for _, row := range rows {
				fmt.Println(safe(strings.Join(row, "  ")))
			}
			return
		case "ai-evidence":
			query = "SELECT ip,kind,scope,observed FROM ai_evidence WHERE observed>=? ORDER BY observed DESC LIMIT 1000"
			rows, err := database.Query(query, time.Now().UTC().Add(-cfg.Detection.Identity.HistoryWindow).Format(time.RFC3339))
			if err != nil {
				fail(err)
			}
			for _, row := range rows {
				fmt.Println(safe(strings.Join(row, "  ")))
			}
			return
		case "providers":
			query = "SELECT id,fetched FROM feeds ORDER BY id"
		case "provider-candidates":
			query = "SELECT id,prefixes,fetched FROM feed_candidates ORDER BY id"
		case "bans":
			fmt.Println("Requested temporary restrictions (recorded in the database).")
			query = "SELECT ip,scope,expiry,reason FROM bans ORDER BY expiry DESC"
		case "services":
			query = "SELECT key,value FROM status WHERE key IN ('services','firewall','status','heartbeat','services_checked_at')"
		}
		rows, queryErr := database.Query(query)
		if queryErr != nil {
			fail(queryErr)
		}
		if arguments[0] == "services" {
			services, err := discover.Snapshot(rows)
			if err != nil {
				queryErr = err
				fail(queryErr)
			}
			for _, service := range services {
				fmt.Printf("%-20s %s\n", service.Name, service.Status)
			}
			return
		}
		for _, row := range rows {
			if arguments[0] == "status" && row[0] == "services" {
				continue
			}
			fmt.Println(safe(strings.Join(row, "  ")))
		}
	case "logs":
		logPath := filepath.Join(cfg.LogDir, "en-horatius-log.db")
		limit := 200
		if len(arguments) > 1 {
			switch arguments[1] {
			case "archive":
				if os.Geteuid() == 0 {
					fail(fmt.Errorf("run archive picker as an unprivileged database reader"))
				}
				self, err := os.Executable()
				if err != nil {
					fail(err)
				}
				cmd := exec.Command(filepath.Join(filepath.Dir(self), "en-horatius-tui"), *path, "archive")
				cmd.Stdin = os.Stdin
				cmd.Stdout = os.Stdout
				cmd.Stderr = os.Stderr
				if err = cmd.Run(); err != nil {
					fail(err)
				}
				return
			case "verify":
				if len(arguments) != 3 {
					fail(fmt.Errorf("logs verify <path>"))
				}
				if commandErr = store.VerifyArchive(arguments[2]); commandErr != nil {
					fail(commandErr)
				}
				fmt.Println("Archive checksum matches.")
				return
			case "list":
				entries, err := os.ReadDir(filepath.Join(cfg.LogDir, "archive"))
				if err != nil {
					fail(err)
				}
				for _, entry := range entries {
					if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".db") {
						fmt.Println(entry.Name())
					}
				}
				return
			case "open":
				if len(arguments) < 3 {
					fail(fmt.Errorf("logs open <path> [limit]"))
				}
				logPath = arguments[2]
				if len(arguments) > 3 {
					limit, commandErr = strconv.Atoi(arguments[3])
					if commandErr != nil {
						fail(commandErr)
					}
				}
			default:
				fail(fmt.Errorf("logs [list|open <path> [limit]]"))
			}
		}
		var rows [][]string
		if len(arguments) > 1 && arguments[1] == "open" {
			if os.Geteuid() == 0 {
				fail(fmt.Errorf("open historical archives as an unprivileged user"))
			}
			rows, commandErr = store.ReadArchive(logPath, limit)
		} else {
			rows, commandErr = store.ReadLogs(logPath, limit)
		}
		if commandErr != nil {
			fail(commandErr)
		}
		for _, row := range rows {
			fmt.Println(safe(strings.Join(row, "  ")))
		}
	default:
		fail(fmt.Errorf("commands: setup, resume, policy-summary, config-applied, deactivate, uninstall, init, doctor, tui, approval-ready, management-normalise, status, services, discover, providers, provider-candidates, approval-preview, approval-check, firewall-preview, firewall-verify, firewall-contains, provider-active, ban, unban, bans, logs, defaults, config edit, config validate, ai-evidence, gen2-score, inference-model, inference-history, inference-baseline, inference-local-profile, inference-reset, emergency-remove, version"))
	}
}
