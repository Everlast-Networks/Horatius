package config

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
)

type IdentityPolicy struct {
	Products                        []string
	SSHClaims                       string
	Enabled, DenyClaims, DenyCanary bool
	CanaryPaths                     []string
	HistoryWindow, Ban              time.Duration
	MinimumProbeKinds               int
}

func DefaultIdentity() IdentityPolicy {
	return IdentityPolicy{SSHClaims: "off", Enabled: true, DenyClaims: true, HistoryWindow: 7 * 24 * time.Hour, Ban: time.Hour, MinimumProbeKinds: 3}
}

const IdentityDefaults = `
[detection.ai_identity]
# AI client identity claims are recorded even without suspicious requests.
# In direct HTTP mode, restrict clients that declare a recognised AI identity.
# A declared identity is not proof of the client's identity.
enabled = true
deny_claimed_ai = true
# Direct OpenSSH connections only. Choices are off, observe and block.
ssh_claims = "off"
# Optional exact product names for internal agents. No wildcards or generic clients.
additional_ai_products = []
ban_duration = "1h"
# Set only exact, unused paths that you control. Do not list real services.
canary_paths = []
deny_canary_access = false
# Keep a bounded history of inbound findings. Related probes are not proof of AI.
history_window = "168h"
minimum_probe_kinds = 3
`

func (policy *IdentityPolicy) setting(key, value string) error {
	var err error
	switch key {
	case "enabled":
		policy.Enabled, err = strconv.ParseBool(value)
	case "ssh_claims":
		policy.SSHClaims, err = strconv.Unquote(value)
	case "deny_claimed_ai":
		policy.DenyClaims, err = strconv.ParseBool(value)
	case "deny_canary_access":
		policy.DenyCanary, err = strconv.ParseBool(value)
	case "minimum_probe_kinds":
		policy.MinimumProbeKinds, err = strconv.Atoi(value)
	case "ban_duration", "history_window":
		var durationText string
		durationText, err = strconv.Unquote(value)
		if err != nil {
			return err
		}
		var duration time.Duration
		duration, err = time.ParseDuration(durationText)
		if key == "ban_duration" {
			policy.Ban = duration
		} else {
			policy.HistoryWindow = duration
		}
	case "additional_ai_products":
		if !strings.HasPrefix(value, "[") || !strings.HasSuffix(value, "]") {
			return fmt.Errorf("Expected a list of declared products.")
		}
		policy.Products = nil
		if raw := strings.TrimSpace(value[1 : len(value)-1]); raw != "" {
			for _, item := range strings.Split(raw, ",") {
				product, err := strconv.Unquote(strings.TrimSpace(item))
				if err != nil {
					return err
				}
				policy.Products = append(policy.Products, strings.ToLower(product))
			}
		}
	case "canary_paths":
		if !strings.HasPrefix(value, "[") || !strings.HasSuffix(value, "]") {
			return fmt.Errorf("Expected a list of exact decoy paths.")
		}
		paths := strings.TrimSpace(value[1 : len(value)-1])
		policy.CanaryPaths = nil
		if paths != "" {
			for _, item := range strings.Split(paths, ",") {
				path, err := strconv.Unquote(strings.TrimSpace(item))
				if err != nil {
					return err
				}
				policy.CanaryPaths = append(policy.CanaryPaths, path)
			}
		}
	default:
		return fmt.Errorf("Unknown AI identity setting %s", key)
	}
	return err
}

var productPattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{3,63}$`)

func (policy IdentityPolicy) validate() error {
	if len(policy.Products) > 32 {
		return fmt.Errorf("Use at most 32 additional agent products.")
	}
	seenProducts := map[string]bool{"openssh": true, "libssh": true, "libssh2": true, "paramiko": true, "putty": true, "winscp": true, "curl": true, "mozilla": true, "chrome": true, "python": true, "wget": true, "sftp": true, "git": true}
	for _, name := range policy.Products {
		if seenProducts[name] || !productPattern.MatchString(name) {
			return fmt.Errorf("Use unique, specific AI product names of 4 to 64 letters, digits, hyphens or underscores.")
		}
		seenProducts[name] = true
	}
	if policy.SSHClaims != "off" && policy.SSHClaims != "observe" && policy.SSHClaims != "block" {
		return fmt.Errorf("Choose off, observe or block for ssh_claims.")
	}
	if policy.HistoryWindow < time.Hour || policy.HistoryWindow > 7*24*time.Hour || policy.Ban < time.Hour || policy.Ban > 7*24*time.Hour || policy.MinimumProbeKinds < 2 || policy.MinimumProbeKinds > 7 || len(policy.CanaryPaths) > 32 {
		return fmt.Errorf("AI identity settings are outside supported limits.")
	}
	seen := map[string]bool{}
	for _, path := range policy.CanaryPaths {
		if len(path) < 8 || len(path) > 256 || !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "?#%\\") || strings.Contains(path, "//") || strings.Contains(path, "/../") || strings.HasSuffix(path, "/..") || strings.IndexFunc(path, func(character rune) bool { return unicode.IsSpace(character) || unicode.IsControl(character) }) >= 0 || seen[path] {
			return fmt.Errorf("Use unique, exact decoy paths with no query or encoded characters.")
		}
		seen[path] = true
	}
	return nil
}
