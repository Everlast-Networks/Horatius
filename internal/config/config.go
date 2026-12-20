package config

import (
	"bufio"
	"en-horatius/internal/blocklist"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Extended                                                       string
	Outbound                                                       string
	OutboundTCP, OutboundUDP                                       []uint16
	Profile, StateDir, LogDir, Rotation, HTTPLog, SSHLog, HTTPMode string
	Interval, StaleAge                                             time.Duration
	MaxMiB, RetentionDays                                          int
	Protected                                                      []netip.Prefix
	Enforce, ApproveFirewall, AIEnabled                            bool
	MaxTotalMiB                                                    int
	ApprovedAI                                                     map[string][]netip.Prefix
	TrustDatabase, NetworkLog                                      string
	AllowedIPs                                                     []netip.Prefix
	SSHPorts, HTTPPorts, HTTPUDPPorts                              []uint16
	Detection                                                      Detection
}

const Default = `# Everlast Networks | Horatius
[general]
profile = "default"
state_directory = "/var/lib/en-horatius"
log_directory = "/var/log/en-horatius"

[ai]
enabled = true
interval = "1h"
maximum_stale_age = "168h"
# Independently reviewed provider-specific CIDR boundaries.
# Use approval-preview to export a candidate snapshot for review.
# Setup stores approved addresses in a separate root-controlled database.
trust_database = ""

[firewall]
# Inbound only. Setup recommends blocklist_countries. Omitted means inactive.
# Choose blocklist_countries, blocklist (enabled groups only) or none.
# extended_blocklist = "none"
# Explicit management networks, trusted proxies and administrative exceptions.
protected = []
# Select off, https, web or custom for connections to approved provider networks.
outbound_policy = "off"
outbound_tcp_ports = [80, 443, 8443]
outbound_udp_ports = [443]
# Explicit acknowledgement of existing firewall interactions, after console testing.
approve_existing_policy = false

[monitoring]
# Supply direct-client combined access logs only. Reverse proxy deployments
# should remain in observe mode until source identity has been verified.
http_log = ""
http_source = "observe"
# Add trusted reverse proxy and CDN addresses before enabling direct mode.
allowed_ips = []
# Local kernel firewall log. Empty selects an available UFW or kernel log on installed systems.
network_log = ""
ssh_log = ""
# Destination ports covered by temporary restrictions.
ssh_ports = [22]
http_ports = [80, 443]
http_udp_ports = [443]

[logging]
rotation = "combined-daily"
maximum_size_mib = 256
retention_days = 90
maximum_total_size_mib = 10240
` + DetectionDefaults

func Load(path string) (Config, error) {
	file, openErr := os.Open(path)
	if openErr != nil {
		return Config{}, openErr
	}
	defer file.Close()
	cfg, err := Parse(bufio.NewScanner(file))
	if err == nil && cfg.TrustDatabase != "" {
		cfg.ApprovedAI, err = ReadTrust(cfg.TrustDatabase)
	}
	return cfg, err
}

func Parse(scanner *bufio.Scanner) (Config, error) {
	scanner.Buffer(make([]byte, 4096), 1024*1024)
	cfg := Config{Outbound: "off", OutboundTCP: []uint16{80, 443, 8443}, OutboundUDP: []uint16{443}, Profile: "default", StateDir: "/var/lib/en-horatius", LogDir: "/var/log/en-horatius", Interval: time.Hour, StaleAge: 168 * time.Hour, Rotation: "combined-daily", MaxMiB: 256, RetentionDays: 90, HTTPMode: "observe", MaxTotalMiB: 10240, ApprovedAI: map[string][]netip.Prefix{}, AIEnabled: true, Detection: DefaultDetection(), SSHPorts: []uint16{22}, HTTPPorts: []uint16{80, 443}, HTTPUDPPorts: []uint16{443}}
	seen := map[string]bool{}
	section := ""
	line := 0
	for scanner.Scan() {
		line++
		trimmedLine := strings.TrimSpace(scanner.Text())
		if trimmedLine == "" || strings.HasPrefix(trimmedLine, "#") {
			continue
		}
		if strings.HasPrefix(trimmedLine, "[") && strings.HasSuffix(trimmedLine, "]") {
			section = trimmedLine[1 : len(trimmedLine)-1]
			switch section {
			case "general", "ai", "firewall", "monitoring", "logging", "detection", "detection.ssh", "detection.http.enumeration", "detection.http.authentication", "detection.http.access_probing", "detection.http.bulk_collection", "detection.http.sensitive_paths", "detection.network.port_scan", "detection.repeat_offender", "detection.ai_identity", "detection.inference", "detection.inference.probing":
			default:
				return cfg, fmt.Errorf("line %d: unknown section", line)
			}
			continue
		}
		key, val, ok := strings.Cut(trimmedLine, "=")
		if !ok {
			return cfg, fmt.Errorf("line %d: expected assignment", line)
		}
		key = section + "." + strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		if seen[key] {
			return cfg, fmt.Errorf("line %d: duplicate %s", line, key)
		}
		seen[key] = true
		var err error
		str := func() string { var unquoted string; unquoted, err = strconv.Unquote(val); return unquoted }
		switch key {
		case "general.profile":
			cfg.Profile = str()
		case "general.state_directory":
			cfg.StateDir = str()
		case "general.log_directory":
			cfg.LogDir = str()
		case "ai.enabled":
			cfg.AIEnabled, err = strconv.ParseBool(val)
		case "ai.interval":
			cfg.Interval, err = time.ParseDuration(str())
		case "ai.maximum_stale_age":
			cfg.StaleAge, err = time.ParseDuration(str())
		case "ai.trust_database":
			cfg.TrustDatabase = str()
		case "monitoring.network_log":
			cfg.NetworkLog = str()
		case "monitoring.ssh_ports":
			cfg.SSHPorts, err = parseCommaSeperatedPorts(val)
		case "monitoring.http_ports":
			cfg.HTTPPorts, err = parseCommaSeperatedPorts(val)
		case "monitoring.http_udp_ports":
			cfg.HTTPUDPPorts, err = parseCommaSeperatedPorts(val)
		case "monitoring.http_log":
			cfg.HTTPLog = str()
		case "monitoring.ssh_log":
			cfg.SSHLog = str()
		case "monitoring.http_source":
			cfg.HTTPMode = str()
		case "logging.rotation":
			cfg.Rotation = str()
		case "logging.maximum_size_mib":
			cfg.MaxMiB, err = strconv.Atoi(val)
		case "logging.retention_days":
			cfg.RetentionDays, err = strconv.Atoi(val)
		case "firewall.extended_blocklist":
			cfg.Extended = str()
			if cfg.Extended == "" {
				return cfg, fmt.Errorf("empty extended blocklist mode")
			}
			if err == nil {
				_, err = blocklist.Prefixes(cfg.Extended)
			}
		case "firewall.outbound_policy":
			cfg.Outbound = str()
		case "firewall.outbound_tcp_ports":
			cfg.OutboundTCP, err = optionalPortList(val)
		case "firewall.outbound_udp_ports":
			cfg.OutboundUDP, err = optionalPortList(val)
		case "firewall.approve_existing_policy":
			cfg.ApproveFirewall, err = strconv.ParseBool(val)
		case "logging.maximum_total_size_mib":
			cfg.MaxTotalMiB, err = strconv.Atoi(val)
		case "ai.approved_ranges", "firewall.protected", "monitoring.allowed_ips":
			if !strings.HasPrefix(val, "[") || !strings.HasSuffix(val, "]") {
				err = fmt.Errorf("expected array")
				break
			}
			raw := strings.TrimSpace(val[1 : len(val)-1])
			if raw != "" {
				for _, item := range strings.Split(raw, ",") {
					decoded, unquoteErr := strconv.Unquote(strings.TrimSpace(item))
					if unquoteErr != nil {
						err = unquoteErr
						break
					}
					id := ""
					if key == "ai.approved_ranges" {
						var ok bool
						id, decoded, ok = strings.Cut(decoded, "=")
						if !ok || id == "" || len(id) > 128 {
							err = fmt.Errorf("expected provider.id=CIDR")
							break
						}
					}
					prefix, unquoteErr := netip.ParsePrefix(decoded)
					if unquoteErr != nil && key != "ai.approved_ranges" {
						if address, addressErr := netip.ParseAddr(decoded); addressErr == nil && address.Zone() == "" {
							address = address.Unmap()
							prefix = netip.PrefixFrom(address, address.BitLen())
							unquoteErr = nil
						}
					}
					if unquoteErr != nil {
						err = unquoteErr
						break
					}
					if prefix.Addr().Is4In6() || prefix.Bits() == 0 {
						err = fmt.Errorf("unsafe prefix")
						break
					}
					if id != "" {
						if !prefix.Addr().IsGlobalUnicast() || prefix.Addr().IsPrivate() || prefix.Addr().Is4() && prefix.Bits() < 16 || prefix.Addr().Is6() && prefix.Bits() < 40 {
							err = fmt.Errorf("unsafe approval range")
							break
						}
						cfg.ApprovedAI[id] = append(cfg.ApprovedAI[id], prefix.Masked())
					} else if key == "monitoring.allowed_ips" {
						cfg.AllowedIPs = append(cfg.AllowedIPs, prefix.Masked())
					} else {
						cfg.Protected = append(cfg.Protected, prefix.Masked())
					}
				}
			}
		default:
			if strings.HasPrefix(key, "detection.") {
				err = cfg.Detection.setting(key, val)
			} else {
				err = fmt.Errorf("unknown setting %s", key)
			}
		}
		if err != nil {
			return cfg, fmt.Errorf("line %d: %w", line, err)
		}
	}
	if err := scanner.Err(); err != nil {
		return cfg, err
	}
	if err := cfg.checkOutgoingTraffic(); err != nil {
		return cfg, err
	}
	if err := cfg.Detection.validate(); err != nil {
		return cfg, err
	}
	if cfg.TrustDatabase != "" && (!filepath.IsAbs(cfg.TrustDatabase) || len(cfg.ApprovedAI) > 0) {
		return cfg, fmt.Errorf("Use one absolute trust database path or legacy inline approvals, not both.")
	}
	switch cfg.Profile {
	case "default":
		cfg.Enforce = true
	case "observe":
	default:
		return cfg, fmt.Errorf("unsupported profile %q (strict and restricted not implemented)", cfg.Profile)
	}
	if cfg.Interval < time.Hour || cfg.Interval > 24*time.Hour || cfg.StaleAge < cfg.Interval {
		return cfg, fmt.Errorf("invalid feed timing")
	}
	switch cfg.Rotation {
	case "daily", "weekly", "monthly", "size", "combined-daily", "combined-weekly", "combined-monthly", "manual":
	default:
		return cfg, fmt.Errorf("invalid rotation")
	}
	if cfg.MaxTotalMiB < cfg.MaxMiB || cfg.MaxTotalMiB > 1048576 {
		return cfg, fmt.Errorf("invalid total log quota")
	}
	if cfg.MaxMiB < 1 || cfg.MaxMiB > 4096 || cfg.RetentionDays < 1 {
		return cfg, fmt.Errorf("invalid retention or size")
	}
	if cfg.HTTPMode != "direct" && cfg.HTTPMode != "observe" {
		return cfg, fmt.Errorf("invalid http_source")
	}
	for _, directory := range []string{cfg.StateDir, cfg.LogDir} {
		if !filepath.IsAbs(directory) {
			return cfg, fmt.Errorf("directories must be absolute")
		}
	}
	return cfg, nil
}

func Covers(ranges []netip.Prefix, prefix netip.Prefix) bool {
	for _, permittedRange := range ranges {
		if permittedRange.Addr().BitLen() == prefix.Addr().BitLen() && permittedRange.Bits() <= prefix.Bits() && permittedRange.Contains(prefix.Addr()) {
			return true
		}
	}
	return false
}

func PublicFeedPrefix(prefix netip.Prefix) bool {
	address := prefix.Addr()
	if !prefix.IsValid() || prefix != prefix.Masked() || address.Is4In6() || !address.IsGlobalUnicast() || address.IsPrivate() || address.Is4() && prefix.Bits() < 16 || address.Is6() && prefix.Bits() < 40 {
		return false
	}
	for _, raw := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001:db8::/32", "2001:2::/48", "2001:10::/28", "2001:20::/28", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2002::/16", "3fff::/20"} {
		if netip.MustParsePrefix(raw).Overlaps(prefix) {
			return false
		}
	}
	return true
}

func parseCommaSeperatedPorts(rawPorts string) ([]uint16, error) {
	if !strings.HasPrefix(rawPorts, "[") || !strings.HasSuffix(rawPorts, "]") {
		return nil, fmt.Errorf("Expected a port array")
	}
	parts := strings.Split(rawPorts[1:len(rawPorts)-1], ",")
	if len(parts) > 32 {
		return nil, fmt.Errorf("Too many ports")
	}
	out := []uint16{}
	seen := map[uint16]bool{}
	for _, part := range parts {
		number, err := strconv.ParseUint(strings.TrimSpace(part), 10, 16)
		if err != nil || number == 0 {
			return nil, fmt.Errorf("Invalid port. Enter 1 to 65535.")
		}
		port := uint16(number)
		if !seen[port] {
			out = append(out, port)
			seen[port] = true
		}
	}
	return out, nil
}
