package config

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

type Rule struct {
	Enabled                bool
	Count, Unique, Percent int
	Window, Ban            time.Duration
}
type Detection struct {
	BlockBulk, BlockSensitive, BlockPorts                                       bool
	Identity                                                                    IdentityPolicy
	Inference                                                                   InferencePolicy
	Enabled                                                                     bool
	Enforcement                                                                 string
	SSH, Enumeration, Authentication, Access, PortScan, Repeat, Bulk, Sensitive Rule
}

func DefaultDetection() Detection {
	policy := DefaultInferrence()
	policy.Enabled, policy.Mode = false, "disable"
	return Detection{Identity: DefaultIdentity(), Inference: policy, Enabled: true, Enforcement: "automatic",
		SSH: Rule{true, 5, 0, 0, 5 * time.Minute, time.Hour}, Enumeration: Rule{true, 20, 15, 80, time.Minute, 30 * time.Minute}, Authentication: Rule{true, 10, 0, 0, 5 * time.Minute, time.Hour}, Access: Rule{true, 20, 12, 70, time.Minute, 30 * time.Minute}, PortScan: Rule{true, 15, 15, 0, 30 * time.Second, time.Hour}, Repeat: Rule{true, 3, 0, 0, 24 * time.Hour, 24 * time.Hour}, Bulk: Rule{true, 300, 100, 0, time.Minute, 30 * time.Minute}, Sensitive: Rule{true, 3, 3, 0, time.Minute, 30 * time.Minute}}

}

const DetectionDefaults = `
[detection]
enabled = true
enforcement = "automatic"

[detection.ssh]
enabled = true
maximum_failures = 5
observation_window = "5m"
ban_duration = "1h"

[detection.http.enumeration]
enabled = true
maximum_errors = 20
minimum_unique_paths = 15
minimum_error_percentage = 80
observation_window = "1m"
ban_duration = "30m"

[detection.http.authentication]
enabled = true
maximum_failures = 10
observation_window = "5m"
ban_duration = "1h"

[detection.http.access_probing]
enabled = true
maximum_errors = 20
minimum_unique_paths = 12
minimum_error_percentage = 70
observation_window = "1m"
ban_duration = "30m"

[detection.http.bulk_collection]
enabled = true
block = false
ban_duration = "30m"
minimum_requests = 300
minimum_unique_paths = 100
observation_window = "1m"

[detection.http.sensitive_paths]
# Only block when logs contain verified direct client addresses.
block = false
ban_duration = "30m"
enabled = true
minimum_requests = 3
minimum_unique_paths = 3
observation_window = "1m"

[detection.network.port_scan]
# Spoofed packets can trigger false positives. Blocking affects all inbound ports.
block = false
enabled = true
minimum_unique_ports = 15
observation_window = "30s"
ban_duration = "1h"

[detection.repeat_offender]
enabled = true
maximum_offences = 3
observation_window = "24h"
ban_duration = "24h"
` + IdentityDefaults + InferenceDefaults

func (detection *Detection) setting(key, value string) error {
	if key == "detection.enabled" {
		enabled, err := strconv.ParseBool(value)
		detection.Enabled = enabled
		return err
	}
	if key == "detection.enforcement" {
		decoded, err := strconv.Unquote(value)
		detection.Enforcement = decoded
		return err
	}
	index := strings.LastIndex(key, ".")
	if index < 0 {
		return fmt.Errorf("invalid detection setting")
	}
	if key[:index] == "detection.inference.probing" {
		return detection.Inference.Probing.setting(key[index+1:], value)
	}
	if key[:index] == "detection.inference" {
		return detection.Inference.setting(key[index+1:], value)
	}
	if key[:index] == "detection.ai_identity" {
		return detection.Identity.setting(key[index+1:], value)
	}
	var rule *Rule
	switch key[:index] {
	case "detection.ssh":
		rule = &detection.SSH
	case "detection.http.enumeration":
		rule = &detection.Enumeration
	case "detection.http.authentication":
		rule = &detection.Authentication
	case "detection.http.access_probing":
		rule = &detection.Access
	case "detection.http.bulk_collection":
		rule = &detection.Bulk
	case "detection.http.sensitive_paths":
		rule = &detection.Sensitive
	case "detection.network.port_scan":
		rule = &detection.PortScan
	case "detection.repeat_offender":
		rule = &detection.Repeat
	default:
		return fmt.Errorf("unknown detection setting %s", key)
	}
	var err error
	switch key[index+1:] {
	case "block":
		switch rule {
		case &detection.Bulk:
			detection.BlockBulk, err = strconv.ParseBool(value)
		case &detection.Sensitive:
			detection.BlockSensitive, err = strconv.ParseBool(value)
		case &detection.PortScan:
			detection.BlockPorts, err = strconv.ParseBool(value)
		default:
			return fmt.Errorf("unsupported block setting %s", key)
		}
	case "enabled":
		rule.Enabled, err = strconv.ParseBool(value)
	case "maximum_failures", "maximum_errors", "minimum_requests", "maximum_offences":
		rule.Count, err = strconv.Atoi(value)
	case "minimum_unique_paths":
		rule.Unique, err = strconv.Atoi(value)
	case "minimum_unique_ports":
		rule.Unique, err = strconv.Atoi(value)
		rule.Count = rule.Unique
	case "minimum_error_percentage":
		rule.Percent, err = strconv.Atoi(value)
	case "observation_window", "ban_duration":
		var durationText string
		durationText, err = strconv.Unquote(value)
		if err != nil {
			return err
		}
		var duration time.Duration
		duration, err = time.ParseDuration(durationText)
		if key[index+1:] == "observation_window" {
			rule.Window = duration
		} else {
			rule.Ban = duration
		}
	default:
		return fmt.Errorf("unknown detection setting %s", key)
	}
	return err
}

func (detection Detection) validate() error {
	if err := detection.Inference.validate(); err != nil {
		return err
	}
	if err := detection.Identity.validate(); err != nil {
		return err
	}
	if detection.Enforcement != "automatic" && detection.Enforcement != "observe" {
		return fmt.Errorf("invalid detection enforcement")
	}
	for _, rule := range []Rule{detection.SSH, detection.Enumeration, detection.Authentication, detection.Access, detection.PortScan, detection.Repeat, detection.Bulk, detection.Sensitive} {
		if rule.Count < 1 || rule.Count > 100000 || rule.Unique < 0 || rule.Unique > 100 || rule.Percent < 0 || rule.Percent > 100 || rule.Window < time.Second || rule.Window > 7*24*time.Hour || rule.Ban < 0 || rule.Ban > 7*24*time.Hour {
			return fmt.Errorf("detection threshold outside supported limits")
		}
	}
	if detection.BlockPorts && detection.PortScan.Ban < time.Second || detection.BlockSensitive && detection.Sensitive.Ban < time.Second || detection.BlockBulk && detection.Bulk.Ban < time.Second {
		return fmt.Errorf("blocking needs a positive ban duration of at least one second")
	}
	if detection.Enumeration.Unique < 1 || detection.Access.Unique < 1 || detection.PortScan.Unique < 2 || detection.Bulk.Unique < 1 || detection.Sensitive.Unique < 1 || detection.Enumeration.Percent < 1 || detection.Access.Percent < 1 {
		return fmt.Errorf("invalid detection path or percentage threshold")
	}
	return nil
}

func (cfg Config) Exceptions() []netip.Prefix {
	prefixes := append([]netip.Prefix{}, cfg.Protected...)
	prefixes = append(prefixes, cfg.AllowedIPs...)
	for _, network := range []string{"127.0.0.0/8", "::1/128", "169.254.0.0/16", "fe80::/10"} {
		prefixes = append(prefixes, netip.MustParsePrefix(network))
	}
	return prefixes
}
