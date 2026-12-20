package daemon

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"en-horatius/internal/blocklist"
	"en-horatius/internal/config"
	"en-horatius/internal/detect"
	"en-horatius/internal/discover"
	"en-horatius/internal/feeds"
	"en-horatius/internal/firewall"
	"en-horatius/internal/helper"
	"en-horatius/internal/inference"
	"en-horatius/internal/sqlite"
	"en-horatius/internal/store"
)

func Run(ctx context.Context, cfg config.Config, simulate bool) error {
	if err := os.MkdirAll(cfg.StateDir, 0700); err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Join(cfg.StateDir, "daemon.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fmt.Errorf("daemon already running or lock unavailable: %w", err)
	}
	stateDB, err := store.OpenState(cfg.StateDir)
	if err != nil {
		return err
	}
	defer stateDB.DB.Close()
	logger, err := store.OpenLogger(cfg)
	if err != nil {
		return err
	}
	defer logger.Close()
	defer stateDB.Status("status", "stopped")
	defer stateDB.Status("runtime_mode", "stopped")
	defer stateDB.Status("inference_health", "Stopped. Displayed counts are from the last run.")
	defer stateDB.Status("inference_local_profile", "Inactive. The service is stopped.")
	defer stateDB.Status("detector_ai_policy", "Stopped.")
	defer stateDB.Status("detector_ssh_declarations", "Stopped.")
	defer stateDB.Status("detector_ssh_claim_policy", "Stopped.")
	defer stateDB.Status("detector_http_policy", "Stopped.")
	defer stateDB.Status("inference_probing_policy", "Stopped.")
	defer stateDB.Status("ai_sync", "stopped")
	defer stateDB.Status("firewall_policy_prefixes", "Horatius is stopped. Check the firewall.")
	defer stateDB.Status("firewall", "Horatius is stopped. Firewall rules may remain.")
	events := make(chan store.Event, 1024)
	rotate := make(chan struct{}, 1)
	logStop := make(chan struct{})
	logDone := make(chan struct{})
	var lost atomic.Uint64
	go func() {
		defer close(logDone)
		write := func(ev store.Event) {
			if err := logger.Write(ev); err != nil {
				lost.Add(1)
				log.Printf("logging degraded: %v", err)
			}
		}
		for {
			select {
			case ev := <-events:
				write(ev)
			case <-rotate:
				if err := logger.RotateIfDue(); err != nil {
					log.Printf("rotation failed: %v", err)
				}
			case <-logStop:
				for {
					select {
					case ev := <-events:
						write(ev)
					default:
						return
					}
				}
			}
		}
	}()
	defer func() { close(logStop); <-logDone }()
	record := func(engine, level, action, ip, msg string) {
		if len(msg) > 8192 {
			msg = msg[:8192]
		}
		select {
		case events <- store.Event{Time: time.Now(), Engine: engine, Level: level, Action: action, IP: ip, Message: msg}:
		default:
			lostCount := lost.Add(1)
			if lostCount == 1 || lostCount%100 == 0 {
				log.Printf("The log queue is full. %d records were lost.", lostCount)
			}
		}
	}

	services := discover.Scan()
	data, _ := json.Marshal(services)
	_ = stateDB.Status("services", string(data))
	_ = stateDB.Status("services_checked_at", time.Now().UTC().Format(time.RFC3339))
	_ = stateDB.Status("heartbeat", time.Now().UTC().Format(time.RFC3339))
	_ = stateDB.Status("profile", cfg.Profile)
	_ = stateDB.Status("configuration_digest", cfg.Fingerprint())
	runtimeMode := "monitor"
	if cfg.Enforce && !simulate {
		runtimeMode = "live"
	}
	_ = stateDB.Status("runtime_mode", runtimeMode)
	_ = stateDB.Status("detector_protected_ranges", fmt.Sprint(len(cfg.Protected)))
	_ = stateDB.Status("detector_ssh_claim_policy", "Off.")
	_ = stateDB.Status("detector_ssh_claims_seen", "0")
	_ = stateDB.Status("detector_http_claims_seen", "0")
	_ = stateDB.Status("status", "starting")
	_ = stateDB.Status("ai_sync", "starting")
	_ = stateDB.Status("firewall_policy_prefixes", "Unavailable")
	_ = stateDB.Status("ai_eligible_prefixes", "0")
	_ = stateDB.Status("firewall_packet_test", "Horatius does not run live packet tests. Use the isolated native test suite.")
	if !cfg.AIEnabled {
		_ = stateDB.Status("ai_sync", "disabled by configuration")
	}
	for _, feed := range feeds.Registry {
		for _, field := range []string{"retrieval", "validation", "health"} {
			_ = stateDB.Status("feed."+feed.ID+"."+field, "not checked this run")
		}
	}
	backend := helper.Client{}
	available := !simulate
	if available {
		if _, err := backend.Owned(ctx); err != nil {
			available = false
			record("UEE", "error", "unavailable", "", err.Error())
		}
	}
	if available {
		_ = stateDB.Status("firewall", "Firewall helper connected. Waiting for the policy check.")
		for index := range services {
			if services[index].Name == "nftables" {
				services[index].Status = "Firewall helper connected. Waiting for the policy check."
			}
		}
		data, _ = json.Marshal(services)
		_ = stateDB.Status("services", string(data))
	} else {
		_ = stateDB.Status("firewall", "Live firewall unavailable or simulation active. No live policy check was performed.")
	}
	extended, err := blocklist.Prefixes(cfg.Extended)
	if err != nil {
		return err
	}
	_ = stateDB.Status("extended_blocklist", cfg.Extended)
	_ = stateDB.Status("extended_prefixes", fmt.Sprint(len(extended)))
	protected := cfg.Exceptions()
	var last, nativeDigest [32]byte
	var nativeVerified bool
	var applied bool
	reconcile := func(force bool) bool {
		var ai []netip.Prefix
		var err error
		if cfg.AIEnabled {
			ai, err = feeds.ActiveApproved(stateDB, cfg.StaleAge, cfg.ApprovedAI)
		}
		_ = stateDB.Status("ai_eligible_prefixes", fmt.Sprint(len(ai)))
		if err != nil {
			nativeVerified = false
			_ = stateDB.Status("firewall_policy_prefixes", "Unavailable")
			_ = stateDB.Status("firewall", "Horatius could not prepare the firewall policy. Previous rules may remain.")
			_ = stateDB.Status("status", "Firewall update failed. Check the saved approvals and restrictions.")
			record("UEE", "error", "policy_failed", "", err.Error())
			return false
		}
		rows, err := stateDB.DB.Query("SELECT ip,scope,expiry,reason FROM bans ORDER BY ip,scope")
		if err != nil {
			nativeVerified = false
			_ = stateDB.Status("firewall_policy_prefixes", "Unavailable")
			_ = stateDB.Status("firewall", "Horatius could not prepare the firewall policy. Previous rules may remain.")
			_ = stateDB.Status("status", "Firewall update failed. Check the saved approvals and restrictions.")
			record("UEE", "error", "policy_failed", "", err.Error())
			return false
		}
		tcpOut, udpOut := cfg.OutboundPorts()
		policy := firewall.Policy{OutboundTCP: tcpOut, OutboundUDP: udpOut, AI: ai, Protected: protected, SSHPorts: cfg.SSHPorts, HTTPPorts: cfg.HTTPPorts, HTTPUDPPorts: cfg.HTTPUDPPorts}
		now := time.Now()
		for _, row := range rows {
			ip, err := netip.ParseAddr(row[0])
			if err != nil {
				continue
			}
			timestamp, err := time.Parse(time.RFC3339Nano, row[2])
			if err == nil && timestamp.After(now) && allowRestriction(cfg, row[1], row[3]) {
				policy.Bans = append(policy.Bans, firewall.Ban{IP: ip, Scope: row[1], Expiry: timestamp})
			}
		}
		_ = stateDB.DB.Exec("DELETE FROM bans WHERE expiry <= ?", now.UTC().Format("2006-01-02T15:04:05.000000000Z"))
		policyData, _ := json.Marshal(policy)
		digest := sha256.Sum256(policyData)
		if applied && digest == last && !force && (nativeVerified || !cfg.Enforce) {
			return nativeVerified || !cfg.Enforce
		}
		if simulate {
			_ = stateDB.Status("firewall", "Monitoring only. No firewall request was made.")
			_ = stateDB.Status("firewall_policy_prefixes", "0")
			reportCoverage(stateDB, cfg, false)
			return false
		}
		if !available {
			_ = stateDB.Status("firewall_policy_prefixes", "Unavailable")
			_ = stateDB.Status("status", "degraded: observation only")
			return false
		}
		if err = backend.Apply(ctx, policy, cfg.Enforce); err != nil {
			applied = false
			nativeVerified = false
			_ = stateDB.Status("firewall_policy_prefixes", "Unavailable")
			_ = stateDB.Status("firewall", "The firewall transaction failed. Previous rules may remain.")
			record("UEE", "error", "apply_failed", "", err.Error())
			_ = stateDB.Status("status", "degraded: enforcement failed")
			return false
		}
		last = digest
		applied = true
		mode := "observe"
		if cfg.Enforce {
			mode = "Firewall active. Checking log readers."
			nativeDigest, err = backend.Digest(ctx)
			nativeVerified = err == nil
			if !nativeVerified {
				mode = "degraded: native verification failed"
				_ = stateDB.Status("firewall_policy_prefixes", "Unavailable")
				_ = stateDB.Status("firewall", "The installed firewall table could not be checked.")
			} else {
				_ = stateDB.Status("firewall_policy_prefixes", fmt.Sprint(len(policy.AI)+len(extended)))
				_ = stateDB.Status("firewall", "Firewall policy applied. Table structure and permanent address sets passed their checks.")
			}
		} else {
			_ = stateDB.Status("firewall_policy_prefixes", "0")
			_ = stateDB.Status("firewall", "Observation mode. The Horatius-owned table was removed.")
		}
		_ = stateDB.Status("status", mode)
		if nativeVerified || !cfg.Enforce {
			reportCoverage(stateDB, cfg, cfg.Enforce)
		}
		record("UEE", "info", "reconciled", "", fmt.Sprintf("profile=%s AI prefixes=%d desired temporary restrictions=%d", cfg.Profile, len(policy.AI), len(policy.Bans)))
		return nativeVerified || !cfg.Enforce
	}
	tcpOut, udpOut := cfg.OutboundPorts()
	_ = stateDB.Status("firewall_outbound_policy", fmt.Sprintf("Selected %s. TCP %v and UDP %v. Rules require active provider protection.", cfg.Outbound, tcpOut, udpOut))
	reconcile(true)
	obs := make(chan detect.Observation, 256)
	done := make(chan struct{})
	syncResult := make(chan struct{}, 1)
	workerCtx, cancel := context.WithCancel(ctx)
	var readers sync.WaitGroup
	defer func() { cancel(); <-done; readers.Wait() }()
	startReader := func(fn func()) { readers.Add(1); go func() { defer readers.Done(); fn() }() }
	go func() {
		defer close(done)
		if !cfg.AIEnabled {
			_ = stateDB.Status("ai_sync", "disabled by configuration")
			<-workerCtx.Done()
			return
		}
		client := feeds.Client()
		for {
			_ = stateDB.Status("ai_sync", "synchronising")
			accepted, quarantined, failed := 0, 0, 0
			for _, feed := range feeds.Registry {
				if workerCtx.Err() != nil {
					return
				}
				key := "feed." + feed.ID
				_ = stateDB.Status(key+".attempt", time.Now().UTC().Format(time.RFC3339))
				msg, err := feeds.SyncApproved(workerCtx, client, stateDB, feed, cfg.ApprovedAI)
				var quarantine *feeds.Quarantine
				switch {
				case errors.As(err, &quarantine):
					quarantined++
					retrieval := "retrieved and parsed"
					if (quarantine != nil && quarantine.Cached) || strings.HasPrefix(msg, "Cached SAIL receipt.") {
						retrieval = "Using the cached SAIL document until it expires."
					}
					_ = stateDB.Status(key+".retrieval", retrieval)
					_ = stateDB.Status(key+".validation", "The IP ranges are quarantined. A previously approved snapshot may remain.")
					_ = stateDB.Status(key+".health", "quarantined")
					if retrieval == "retrieved and parsed" {
						_ = stateDB.Status(key+".success", time.Now().UTC().Format(time.RFC3339))
					}
					record("AIE", "warning", "feed_quarantined", "", feed.ID+": "+err.Error())
				case err != nil:
					failed++
					_ = stateDB.Status(key+".retrieval", "failed or invalid response")
					_ = stateDB.Status(key+".validation", "not updated")
					_ = stateDB.Status(key+".health", "Failed. See the event log.")
					record("AIE", "warning", "feed_failed", "", feed.ID+": "+err.Error())
				default:
					accepted++
					retrieval := "retrieved and parsed"
					if (quarantine != nil && quarantine.Cached) || strings.HasPrefix(msg, "Cached SAIL receipt.") {
						retrieval = "Using the cached SAIL document until it expires."
					}
					_ = stateDB.Status(key+".retrieval", retrieval)
					validation := feeds.AcceptedStatus
					if !feed.Enforce {
						validation = "observation only"
					}
					_ = stateDB.Status(key+".validation", validation)
					_ = stateDB.Status(key+".health", validation)
					if retrieval == "retrieved and parsed" {
						_ = stateDB.Status(key+".success", time.Now().UTC().Format(time.RFC3339))
					}
					record("AIE", "info", "feed_synced", "", feed.ID+": "+msg)
					select {
					case syncResult <- struct{}{}:
					default:
					}
				}
				for _, table := range []string{"feeds", "feed_candidates"} {
					rows, err := stateDB.DB.Query("SELECT prefixes FROM "+table+" WHERE id=?", feed.ID)
					count := "unavailable"
					if err == nil {
						count = "0"
						if len(rows) > 0 && rows[0][0] != "" {
							count = fmt.Sprint(len(strings.Split(rows[0][0], "\n")))
						}
					}
					field := "accepted_snapshot_prefixes"
					if table == "feed_candidates" {
						field = "quarantined_snapshot_prefixes"
					}
					_ = stateDB.Status(key+"."+field, count)
				}
			}
			_ = stateDB.Status("ai_sync", fmt.Sprintf("cycle complete: %d accepted, %d quarantined, %d failed", accepted, quarantined, failed))
			_ = stateDB.Status("last_sync_attempt", time.Now().UTC().Format(time.RFC3339))
			select {
			case syncResult <- struct{}{}:
			default:
			}
			select {
			case <-workerCtx.Done():
				return
			case <-time.After(cfg.Interval + time.Duration(rand.Int63n(int64(5*time.Minute)))):
			}
		}
	}()
	ssh := cfg.SSHLog
	if ssh == "" && discover.Installed("sshd") != "" {
		ssh = discover.FirstLog("/var/log/auth.log", "/var/log/secure")
	}
	http := cfg.HTTPLog
	if http == "" {
		http = discover.FirstLog("/var/log/nginx/access.log", "/var/log/apache2/access.log", "/var/log/httpd/access_log")
	}
	_ = stateDB.Status("detector_ssh_declarations", "Off. SSH authentication rules are independent.")
	if cfg.Detection.Enabled && cfg.Detection.Identity.Enabled && cfg.Detection.Identity.SSHClaims != "off" {
		report := func(message string) { _ = stateDB.Status("detector_ssh_declarations", message) }
		if _, err := os.Stat("/run/systemd/journal/socket"); err != nil || cfg.StateDir != "/var/lib/en-horatius" {
			report("Unavailable. A local system journal and the installed service are required.")
		} else {
			startReader(func() { sshDeclarations(workerCtx, cfg, obs, report) })
		}
	}
	if ssh != "" {
		_ = stateDB.Status("ssh_health", "Configured. Waiting for the log reader.")
		startReader(func() {
			tail(workerCtx, ssh, detect.SSH, obs, func(msg string) {
				record("IRE", "warning", "ssh_reader", "", msg)
				_ = stateDB.Status("ssh_health", msg)
			})
		})
	} else {
		if _, err := os.Stat("/run/systemd/journal/socket"); err == nil && discover.Installed("sshd") != "" && discover.Installed("journalctl") != "" {
			ssh = "journal:sshd"
			_ = stateDB.Status("ssh_health", "Configured. Waiting for the log reader.")
			startReader(func() {
				journal(workerCtx, obs, func(msg string) {
					if strings.HasPrefix(msg, "Reader connected.") {
						_ = stateDB.Status("ssh_health", msg)
						return
					}
					record("IRE", "warning", "journal_unavailable", "", msg)
					_ = stateDB.Status("ssh_health", "degraded: journal reader failed")
				})
			})
		} else {
			if discover.Installed("sshd") == "" {
				_ = stateDB.Status("ssh_health", "SSH was not detected. No SSH source is configured.")
			} else {
				record("IRE", "warning", "unavailable", "", "no SSH log source")
				_ = stateDB.Status("ssh_health", "unavailable")
			}
		}
	}
	if http != "" {
		_ = stateDB.Status("http_health", "Configured. Waiting for the log reader.")
		startReader(func() {
			tail(workerCtx, http, func(line string) (detect.Observation, bool) {
				return detect.HTTPWithProducts(line, cfg.Detection.Identity.Products)
			}, obs, func(msg string) {
				record("IRE", "warning", "http_reader", "", msg)
				_ = stateDB.Status("http_health", msg)
			})
		})
	} else {
		record("IRE", "warning", "unavailable", "", "no combined HTTP access log discovered")
		_ = stateDB.Status("http_health", "unavailable")
	}
	_ = stateDB.Status("ssh_log", ssh)
	_ = stateDB.Status("http_log", http)
	_ = stateDB.Status("http_source", cfg.HTTPMode)
	_ = stateDB.Status("bde_health", "Behavioural analysis is running. Bulk collection and sensitive file rules follow the HTTP source policy. Behavioural findings alone do not establish AI identity.")
	engine := detect.NewConfigured(cfg.Detection)
	identity := detect.NewIdentity(cfg.Detection)
	inferencePolicy := cfg.Detection.Inference
	inferencePolicy.Enabled = inferencePolicy.Active() && cfg.Detection.Enabled
	infer := inference.New(inferencePolicy)
	startResearch(workerCtx, cfg, simulate, stateDB, startReader)
	asnStatus := "Not configured. No remote ASN queries are made."
	if inferencePolicy.Enabled && inferencePolicy.ASNDatabase != "" {
		if err := infer.LoadASN(inferencePolicy.ASNDatabase); err != nil {
			asnStatus = "Local ASN database could not be loaded."
			record("BDE", "warning", "asn_unavailable", "", err.Error())
		} else {
			asnStatus = "Local ASN database loaded."
		}
	}
	_ = stateDB.Status("inference_asn", asnStatus)
	candidateStatus := "No supervised model supplied. Research-informed analysis is available."
	candidateName := "None"
	candidateOrigin := "none"
	if inferencePolicy.Enabled && inferencePolicy.CandidateModel != "" {
		if err := infer.LoadCandidate(inferencePolicy.CandidateModel); err != nil {
			candidateStatus = "Candidate could not be loaded."
			record("BDE", "warning", "candidate_unavailable", "", err.Error())
		} else {
			candidateStatus = infer.CandidateDescription()
			candidateName = strings.TrimSuffix(filepath.Base(inferencePolicy.CandidateModel), ".json")
			candidateOrigin = "external"
		}
	} else if inferencePolicy.Enabled {
		loaded, err := infer.LoadBundled()
		if err != nil {
			candidateStatus = "The supplied model could not be loaded. Research-informed analysis remains active."
			record("BDE", "warning", "candidate_unavailable", "", err.Error())
		} else if loaded {
			candidateStatus = infer.CandidateDescription()
			candidateName = inference.BundledModelName
			candidateOrigin = "bundled"
		}
	} else {
		candidateStatus = "Statistical inference is disabled."
	}
	_ = stateDB.Status("inference_candidate_name", candidateName)
	_ = stateDB.Status("inference_candidate_origin", candidateOrigin)
	_ = stateDB.DB.Exec("DELETE FROM status WHERE key=?", "inference_mark")
	_ = stateDB.Status("inference_candidate", candidateStatus)
	_ = stateDB.Status("inference_fingerprints", "Optional HORATIUS/3 metadata. Missing fingerprints do not imply automation.")
	_ = stateDB.DB.Exec("DELETE FROM status WHERE key='inference_model'")
	rules := "Off"
	if inferencePolicy.Enabled {
		rules = inference.Builtin().ID
	}
	_ = stateDB.Status("inference_rules_model", rules)
	_ = stateDB.Status("inference_automation_model", candidateName+" ("+candidateOrigin+")")
	_ = stateDB.Status("inference_local_profile", "Inactive.")
	_ = stateDB.Status("inference_learning_progress", "Inactive.")
	_ = stateDB.Status("inference_learning_requirements", "Inactive.")
	inferenceStats{}.publish(stateDB)
	_ = stateDB.Status("inference_mode", inferencePolicy.Mode)
	if !inferencePolicy.Enabled {
		_ = stateDB.Status("inference_mode", "disable")
	}
	_ = stateDB.Status("inference_learning", "Inactive. Retained local profiles are not used.")
	_ = stateDB.Status("inference_learning_quality", "Inactive.")
	if inferencePolicy.Enabled && inferencePolicy.Mode == "learn" {
		_ = stateDB.Status("inference_learning", "Waiting for the first learning update.")
		_ = stateDB.Status("inference_local_profile", "Waiting for learning state.")
		_ = stateDB.Status("inference_learning_quality", "Waiting for the first learning update.")
	}
	_ = stateDB.Status("inference_analysis", "Ordered exploration, client declarations, optional transport fingerprints and asset observations. These observations can indicate automation. AI identity requires separate evidence.")
	probeStatus := "Observation only. Probing findings do not cause bans."
	if !inferencePolicy.Enabled {
		probeStatus = "Disabled."
	} else if inferencePolicy.Probing.Mode == "enforce" {
		if canRestrictInferrenceProbes(cfg, simulate) {
			probeStatus = "Temporary HTTP restrictions are enabled for probing findings. Firewall availability and exceptions still apply."
		} else {
			probeStatus = "Enforcement requested. Observation only until direct HTTP and live automatic protection are enabled."
		}
	}
	_ = stateDB.Status("inference_probing_policy", probeStatus)
	_ = stateDB.Status("inference_probing_thresholds", fmt.Sprintf("%d distinct missing paths with %d percent HTTP 404 responses, or %d distinct sensitive or designated paths, in %s. Restriction duration %s.", inferencePolicy.Probing.MinimumMissingPaths, inferencePolicy.Probing.MinimumMissingPercentage, inferencePolicy.Probing.MinimumTargetPaths, inferencePolicy.Probing.Window, inferencePolicy.Probing.Ban))
	var probeFindings uint64
	_ = stateDB.Status("inference_probing_findings", "0")
	inferenceHealth := "Running. Local inference uses inbound log records only."
	if !inferencePolicy.Enabled {
		inferenceHealth = "Disabled in the configuration."
	}
	_ = stateDB.Status("inference_health", inferenceHealth)
	var inferenceSaved, inferenceLost atomic.Uint64
	inferenceQueue := make(chan []inference.Decision, 4)
	inferenceDone := make(chan struct{})
	go func() {
		defer close(inferenceDone)
		db, err := sqlite.Open(filepath.Join(cfg.StateDir, "en-horatius.db"), false)
		if err != nil {
			record("BDE", "warning", "inference_storage_failed", "", err.Error())
			for ds := range inferenceQueue {
				inferenceLost.Add(uint64(max(1, len(ds))))
			}
			return
		}
		defer db.Close()
		history := &store.State{DB: db}
		var live inferenceStats
		for ds := range inferenceQueue {
			if inferencePolicy.Enabled && inferencePolicy.Mode == "learn" {
				known, err := feeds.Active(history, cfg.StaleAge)
				if err == nil {
					known = append(known, protected...)
					for index := range ds {
						ip, _ := netip.ParseAddr(ds[index].IP)
						for _, prefix := range known {
							if prefix.Contains(ip) {
								ds[index].Features.LearningExcluded = true
								break
							}
						}
					}
					_, err = history.LearnInferrence(ds, time.Now(), inferencePolicy, http, known...)
				}
				if err != nil {
					_ = history.Status("inference_learning", "Learning unavailable: "+err.Error())
					_ = history.Status("inference_local_profile", "Learning unavailable. Check the learning status.")
				}
			}
			if err := history.SaveInferrenceBatch(ds, time.Now(), inferencePolicy.Retention); err != nil {
				inferenceLost.Add(uint64(max(1, len(ds))))
				record("BDE", "warning", "inference_storage_failed", "", err.Error())
			} else {
				inferenceSaved.Add(uint64(len(ds)))
				if len(ds) > 0 {
					live.add(ds)
					live.publish(history)
				}
			}
		}
	}()
	flushInference := func(now time.Time, budget int) {
		if !inferencePolicy.Enabled {
			return
		}
		ds := infer.Pending(now, budget)
		if len(ds) > 0 {
			select {
			case inferenceQueue <- ds:
				for _, decision := range ds {
					infer.Ack(decision.IP)
				}
			default:
			}
		}
	}
	inferenceStatus := func() {
		_ = stateDB.Status("inference_snapshots_saved", fmt.Sprint(inferenceSaved.Load()))
		_ = stateDB.Status("inference_storage_failures", fmt.Sprint(inferenceLost.Load()))
		_ = stateDB.Status("inference_observations_withheld", fmt.Sprint(infer.Saturated))
		if inferencePolicy.Enabled && (inferenceLost.Load() > 0 || infer.Saturated > 0) {
			_ = stateDB.Status("inference_health", "Degraded. Some observations or snapshots were not retained.")
		}
	}
	_ = stateDB.Status("inference_source_policy", "IP-based grouping. Proxies, shared addresses and unauthenticated claims can affect classification.")
	defer func() {
		flushInference(time.Now(), 64)
		if pending := infer.Pending(time.Now(), inferencePolicy.MaximumClients); len(pending) > 0 {
			inferenceLost.Add(uint64(len(pending)))
		}
		close(inferenceQueue)
		<-inferenceDone
		inferenceStatus()
		_ = stateDB.Status("inference_health", "Stopped.")
	}()
	select {
	case inferenceQueue <- nil:
	default:
	}
	inferenceTick := time.NewTicker(10 * time.Second)
	defer inferenceTick.Stop()
	_ = stateDB.Status("detector_ai_policy", "AI identity claims and configured decoy paths are monitored. Claims are not authenticated.")
	if !cfg.Detection.Enabled || !cfg.Detection.Identity.Enabled {
		_ = stateDB.Status("detector_ai_policy", "Disabled in the configuration.")
	} else if cfg.HTTPMode == "direct" && cfg.Detection.Identity.DenyClaims && cfg.Detection.Enforcement == "automatic" && cfg.Enforce && !simulate {
		_ = stateDB.Status("detector_ai_policy", "Declared AI clients are eligible for HTTP restrictions. Claims are not authenticated.")
	}
	_ = stateDB.Status("detector_decoy_paths", fmt.Sprint(len(cfg.Detection.Identity.CanaryPaths)))
	if cfg.Detection.Enabled && cfg.Detection.Identity.Enabled && cfg.Detection.Identity.SSHClaims != "off" {
		policy := "Monitor SSH client declarations only."
		if allowRestriction(cfg, "ssh", detect.SSHClaimID) && !simulate {
			policy = "Block recognised declarations on configured SSH ports, including SFTP. Requires paired journal records."
		}
		_ = stateDB.Status("detector_ssh_claim_policy", policy)
	}
	network := cfg.NetworkLog
	if network == "" && cfg.StateDir == "/var/lib/en-horatius" {
		network = discover.FirstLog("/var/log/ufw.log", "/var/log/kern.log")
	}
	_ = stateDB.Status("network_log", network)
	_ = stateDB.Status("detector_allowed_ip_ranges", fmt.Sprint(len(cfg.AllowedIPs)))
	if network != "" && cfg.Detection.Enabled && cfg.Detection.PortScan.Enabled {
		networkPolicy := "Observation only. Local firewall log coverage is limited."
		if !simulate && allowRestriction(cfg, "network", "HFR-NET-000001") {
			networkPolicy = "Port scans can trigger temporary restrictions on all inbound ports. Source addresses may be spoofed."
		}
		_ = stateDB.Status("detector_network_policy", networkPolicy)
		startReader(func() {
			tail(workerCtx, network, detect.Network, obs, func(msg string) {
				record("IRE", "warning", "network_reader", "", msg)
				_ = stateDB.Status("network_health", msg)
			})
		})
	} else {
		_ = stateDB.Status("detector_network_policy", "No active network log source. Port reconnaissance is not monitored.")
		_ = stateDB.Status("network_health", "No active network reader.")
	}
	_ = stateDB.Status("detector_rule_ssh", fmt.Sprintf("%d failures in %s. Ban duration %s.", cfg.Detection.SSH.Count, cfg.Detection.SSH.Window, cfg.Detection.SSH.Ban))
	_ = stateDB.Status("detector_rule_http", fmt.Sprintf("%d missing responses in %s. At least %d distinct missing paths and %d percent errors.", cfg.Detection.Enumeration.Count, cfg.Detection.Enumeration.Window, cfg.Detection.Enumeration.Unique, cfg.Detection.Enumeration.Percent))
	_ = stateDB.Status("ire_health", "Running. SSH, HTTP and optional network log detection depend on configured sources.")
	var observations, findings, httpClaims, sshClaims uint64
	defer func() {
		_ = stateDB.Status("detector_health", "Stopped.")
		_ = stateDB.Status("ire_health", "Stopped.")
		_ = stateDB.Status("bde_health", "Stopped.")
		_ = stateDB.Status("detector_observations", fmt.Sprint(observations))
		_ = stateDB.Status("detector_findings", fmt.Sprint(findings))
	}()
	_ = stateDB.Status("detector_health", "Running. Coverage depends on the configured log sources.")
	if !cfg.Detection.Enabled {
		_ = stateDB.Status("detector_health", "Disabled in the configuration.")
		_ = stateDB.Status("ire_health", "Disabled in the configuration.")
		_ = stateDB.Status("bde_health", "Disabled in the configuration.")
	}
	_ = stateDB.Status("detector_observations", "0")
	_ = stateDB.Status("detector_findings", "0")
	httpDetection := "Observation only. HTTP findings do not cause firewall bans."
	if cfg.Detection.Enabled && cfg.Detection.Enforcement == "automatic" && cfg.Enforce && !simulate && cfg.HTTPMode == "direct" {
		httpDetection = "Temporary HTTP restrictions are enabled for configured detection rules. Native firewall access is required."
	}
	_ = stateDB.Status("detector_http_policy", httpDetection)
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	health := time.NewTicker(5 * time.Minute)
	defer health.Stop()
	for {
		select {
		case <-ctx.Done():
			record("core", "info", "shutdown", "", "Daemon stopped. Temporary native bans retain their kernel expiry.")
			return nil
		case <-syncResult:
			reconcile(false)
		case <-tick.C:
			_ = stateDB.Status("heartbeat", time.Now().UTC().Format(time.RFC3339))
			_ = stateDB.Status("detector_observations", fmt.Sprint(observations))
			_ = stateDB.Status("detector_findings", fmt.Sprint(findings))
			select {
			case rotate <- struct{}{}:
			default:
			}
			_ = stateDB.Status("logging_lost", fmt.Sprint(lost.Load()))
			if !available && !simulate {
				if _, err := backend.Owned(ctx); err == nil {
					available = true
					_ = stateDB.Status("firewall", "Firewall helper connected. Waiting for the policy check.")
				}
			}
			reconcile(false)
		case <-inferenceTick.C:
			if simulate || nativeVerified {
				reportCoverage(stateDB, cfg, !simulate && cfg.Enforce)
			}
			_ = stateDB.Status("detector_observations", fmt.Sprint(observations))
			_ = stateDB.Status("detector_ssh_claims_seen", fmt.Sprint(sshClaims))
			_ = stateDB.Status("detector_http_claims_seen", fmt.Sprint(httpClaims))
			flushInference(time.Now(), 32)
			inferenceStatus()
		case <-health.C:
			select {
			case inferenceQueue <- nil:
			default:
			}
			if err := stateDB.PruneEvidence(time.Now()); err != nil {
				record("BDE", "warning", "evidence_history_failed", "", err.Error())
			}
			fresh := discover.Scan()
			snapshotData, _ := json.Marshal(fresh)
			_ = stateDB.Status("services", string(snapshotData))
			_ = stateDB.Status("services_checked_at", time.Now().UTC().Format(time.RFC3339))
			if available {
				exists, err := backend.Owned(ctx)
				if err != nil {
					record("UEE", "error", "health_failed", "", err.Error())
					_ = stateDB.Status("status", "Firewall check failed. Horatius could not establish ownership of the firewall table.")
					_ = stateDB.Status("firewall", "The firewall policy check failed. Previous rules may remain.")
					_ = stateDB.Status("firewall_policy_prefixes", "Unavailable")
					nativeVerified = false
				} else if exists != cfg.Enforce {
					reconcile(true)
				} else if exists && !nativeVerified {
					reconcile(true)
				} else if exists && nativeVerified {
					digest, err := backend.Digest(ctx)
					if err != nil || digest != nativeDigest {
						record("UEE", "warning", "drift_or_expiry", "", "The native table digest changed. Reconciliation started.")
						reconcile(true)
					}
				}
			}
		case observation := <-obs:
			observations++
			if observation.ClaimedAI {
				if observation.Scope == "ssh" {
					sshClaims++
				} else if observation.Scope == "http" {
					httpClaims++
				}
			}
			before := engine.Saturated
			nowObserved := time.Now()
			var probeFinding detect.Finding
			var probeHit bool
			if inferencePolicy.Enabled {
				decoy := false
				for _, canaryPath := range cfg.Detection.Identity.CanaryPaths {
					if observation.Scope == "http" && observation.Path == canaryPath {
						decoy = true
						break
					}
				}
				excluded := false
				for _, prefix := range protected {
					if prefix.Contains(observation.IP) {
						excluded = true
						break
					}
				}
				if !excluded {
					probeFinding, probeHit = infer.Observe(observation, nowObserved, decoy)
					if !canRestrictInferrenceProbes(cfg, simulate) {
						probeFinding.Duration = 0
					}
				}
			}
			finding, ok := engine.Observe(observation, nowObserved)
			priorIdentitySaturation := identity.Saturated
			matches := identity.Observe(observation, nowObserved)
			if probeHit {
				probeFindings++
				_ = stateDB.Status("inference_probing_findings", fmt.Sprint(probeFindings))
				matches = append(matches, probeFinding)
			}
			if ok {
				matches = append(matches, finding)
			}
			if identity.Saturated > priorIdentitySaturation && (priorIdentitySaturation == 0 || identity.Saturated%100 == 0) {
				record("AIE", "warning", "saturation", "", "AI identity observation budget exhausted.")
				_ = stateDB.Status("detector_ai_policy", "Degraded. AI identity observation budget exhausted.")
			}
			if engine.Saturated > before {
				if before == 0 || engine.Saturated%100 == 0 {
					record("IRE", "warning", "saturation", "", fmt.Sprintf("%d observations withheld due to protocol budget", engine.Saturated))
				}
				if before == 0 || engine.Saturated%100 == 0 {
					_ = stateDB.Status("detector_health", "degraded: observation budget exhausted")
				}
			}
			if len(matches) > 0 {
				infer.ExcludeLearning(observation.IP, nowObserved)
			}
			offenceCounted := false
			offenceCount := 0
			for _, finding := range matches {
				findings++
				_ = stateDB.Status("detector_observations", fmt.Sprint(observations))
				_ = stateDB.Status("detector_findings", fmt.Sprint(findings))
				ip := observation.IP.String()
				msg := finding.ID + " " + finding.Classification
				if observation.ClaimedAI && finding.ID != detect.ClaimID && finding.ID != detect.SSHClaimID {
					msg = strings.TrimRight(msg, ".") + ". The client declares an AI identity. Authentication is unavailable."
				}
				eventEngine := "IRE"
				if finding.ID == inference.ProbeMissingID || finding.ID == inference.ProbeTargetID {
					eventEngine = "BDE"
				}
				if finding.ID == "HFR-HTTP-000002" || finding.ID == "HFR-SCRAPE-000001" || finding.ID == "HFR-HTTP-000004" {
					eventEngine = "BDE"
				}
				if finding.ID == detect.ClaimID || finding.ID == detect.SSHClaimID {
					eventEngine = "AIE"
				} else if finding.ID == detect.CanaryID {
					eventEngine = "BDE"
				}
				record(eventEngine, "warning", "detected", ip, msg)
				if cfg.Detection.Identity.Enabled {
					evidence, err := stateDB.RecordEvidence(ip, finding.ID, finding.Scope, nowObserved, cfg.Detection.Identity.HistoryWindow)
					if err != nil {
						record("BDE", "warning", "evidence_history_failed", ip, err.Error())
					} else if evidence.Added {
						if evidence.Claim && (evidence.Canary || evidence.ProbeKinds > 0) {
							record("BDE", "warning", "ai_claim_correlated", ip, fmt.Sprintf("A declared AI identity is associated with other findings. These findings do not establish AI involvement. %d probe types across %d hourly periods.", evidence.ProbeKinds, evidence.Hours))
						}
						if evidence.ProbeKinds >= cfg.Detection.Identity.MinimumProbeKinds && evidence.Hours >= 2 {
							record("BDE", "warning", "correlated_probes", ip, fmt.Sprintf("%d probe types across %d hourly periods and %d protocols. The source may be automated. AI involvement was not established.", evidence.ProbeKinds, evidence.Hours, evidence.Scopes))
						}
					}
				}
				if finding.Duration <= 0 || simulate || !cfg.Enforce || !available || !allowRestriction(cfg, finding.Scope, finding.ID) {
					continue
				}
				skip := false
				for _, prefix := range protected {
					if prefix.Contains(observation.IP) {
						skip = true
						break
					}
				}
				if skip {
					record("UEE", "info", "withheld", ip, "protected source")
					continue
				}
				now := time.Now().UTC()
				duration := finding.Duration
				if cfg.Detection.Repeat.Enabled {
					if !offenceCounted {
						offenceCounted = true
						count, err := stateDB.RecordOffence(ip, finding.Scope, now, cfg.Detection.Repeat.Window)
						if err != nil {
							record("BDE", "warning", "offence_history_failed", ip, err.Error())
						} else {
							offenceCount = count
						}
					}
					if offenceCount >= cfg.Detection.Repeat.Count && cfg.Detection.Repeat.Ban > duration {
						duration = cfg.Detection.Repeat.Ban
						record("BDE", "warning", "repeat_offender", ip, "Repeated eligible findings increased the restriction duration.")
					}
				}
				expiry := now.Add(duration).UTC().Format("2006-01-02T15:04:05.000000000Z")
				if err := stateDB.DB.Exec("INSERT INTO bans VALUES(?,?,?,?) ON CONFLICT(ip,scope) DO UPDATE SET expiry=max(bans.expiry,excluded.expiry),reason=excluded.reason", ip, finding.Scope, expiry, finding.ID); err != nil {
					record("UEE", "error", "ban_failed", ip, err.Error())
					continue
				}
				record("UEE", "info", "ban_pending", ip, finding.ID)
				if reconcile(false) {
					record("UEE", "info", "ban_transaction_verified", ip, finding.ID+". Native structure verification only.")
				} else {
					record("UEE", "error", "ban_not_verified", ip, finding.ID)
				}
			}
		}
	}
}

func tail(ctx context.Context, path string, parse func(string) (detect.Observation, bool), out chan<- detect.Observation, report func(string)) {
	followLines(ctx, path, nil, func(line string) {
		if observation, ok := parse(line); ok {
			select {
			case out <- observation:
			case <-ctx.Done():
			}
		}
	}, report, nil)
}

func followLines(ctx context.Context, path string, check func(os.FileInfo) bool, consume func(string), report func(string), onTick func()) {
	var lastError time.Time
	var file *os.File
	var reader *bufio.Reader
	first := true
	var pending string
	dropping := false
	defer func() {
		if file != nil {
			file.Close()
		}
	}()
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if onTick != nil {
				onTick()
			}
		}
		if file == nil {
			var readErr error
			file, readErr = os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
			if readErr == nil {
				st, err := file.Stat()
				if err != nil || !st.Mode().IsRegular() || (check != nil && !check(st)) {
					file.Close()
					file = nil
					readErr = fmt.Errorf("log is not a regular file")
				}
			}
			if readErr != nil {
				if time.Since(lastError) > time.Minute {
					report("degraded: log cannot be opened")
					lastError = time.Now()
				}
				continue
			}

			if first {
				if _, err := file.Seek(0, io.SeekEnd); err != nil {
					file.Close()
					file = nil
					report("The reader cannot locate the end of the log.")
					continue
				}
				first = false
			}
			reader = bufio.NewReaderSize(file, 64*1024)
			report("Reader connected. Monitoring is limited to the configured logs.")
		}
		if check != nil {
			if st, err := file.Stat(); err != nil || !check(st) {
				file.Close()
				file = nil
				pending = ""
				dropping = false
				report("The observation file no longer meets the access requirements.")
				continue
			}
		}
		drained := false
		for attempt := 0; attempt < 1000; attempt++ {
			part, err := reader.ReadSlice('\n')
			if err == bufio.ErrBufferFull {
				dropping = true
				pending = ""
				continue
			}
			if len(part) > 0 && !dropping {
				if len(pending)+len(part) > 65536 {
					dropping = true
					pending = ""
				} else {
					pending += string(part)
				}
			}
			if err == nil {
				if !dropping {
					consume(strings.TrimSuffix(pending, "\n"))
				} else if check != nil {
					consume("")
				}
				pending = ""
				dropping = false
				continue
			}
			if err == io.EOF {
				drained = true
			}
			if err != io.EOF {
				file.Close()
				file = nil
				pending = ""
				dropping = false
			}
			break
		}
		if file == nil {
			continue
		}
		openFileInfo, fileStatErr := file.Stat()
		pathInfo, pathStatErr := os.Stat(path)
		if check != nil && (fileStatErr != nil || !check(openFileInfo)) {
			file.Close()
			file = nil
			pending = ""
			dropping = false
			report("The file no longer meets the access requirements.")
			continue
		}
		if fileStatErr == nil && pathStatErr == nil {
			pos, _ := file.Seek(0, io.SeekCurrent)
			if (!os.SameFile(openFileInfo, pathInfo) && drained) || (os.SameFile(openFileInfo, pathInfo) && pathInfo.Size() < pos-int64(reader.Buffered())) {
				file.Close()
				file = nil
				pending = ""
				dropping = false
			}
		}
	}
}

func journal(ctx context.Context, out chan<- detect.Observation, report func(string)) {
	for ctx.Err() == nil {
		cmd := exec.CommandContext(ctx, "/usr/bin/journalctl", "--follow", "--lines=0", "--output=short-iso", "--identifier=sshd", "--identifier=sshd-session", "--identifier=sshd-auth", "--no-pager")
		pipe, err := cmd.StdoutPipe()
		if err == nil {
			err = cmd.Start()
		}
		if err == nil {
			report("Reader connected. Monitoring SSH journal records.")
			scan := bufio.NewScanner(pipe)
			scan.Buffer(make([]byte, 4096), 65536)
			for scan.Scan() {
				if observation, ok := detect.SSH(scan.Text()); ok {
					select {
					case out <- observation:
					case <-ctx.Done():
						_ = cmd.Wait()
						return
					}
				}
			}
			err = cmd.Wait()
		}
		if ctx.Err() != nil {
			return
		}
		report(fmt.Sprintf("journal reader stopped: %v", err))
		select {
		case <-ctx.Done():
			return
		case <-time.After(10 * time.Second):
		}
	}
}

func canRestrictInferrenceProbes(cfg config.Config, simulate bool) bool {
	return cfg.Detection.Enabled && cfg.Detection.Inference.Active() && cfg.Detection.Inference.Probing.Mode == "enforce" && cfg.Detection.Enforcement == "automatic" && cfg.Enforce && !simulate && cfg.HTTPMode == "direct"
}
