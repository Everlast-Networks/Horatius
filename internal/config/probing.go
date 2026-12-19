package config

import (
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"
)

type ProbePolicy struct {
	Mode                                                              string
	Window, Ban                                                       time.Duration
	MinimumMissingPaths, MinimumMissingPercentage, MinimumTargetPaths int
	IncludeSensitivePaths                                             bool
	TargetPaths                                                       []string
}

func DefaultProbing() ProbePolicy {
	return ProbePolicy{Mode: "observe", Window: time.Minute, Ban: 30 * time.Minute, MinimumMissingPaths: 5, MinimumMissingPercentage: 80, MinimumTargetPaths: 3, IncludeSensitivePaths: true}
}

const ProbingDefaults = `
[detection.inference.probing]
# Report systematic probing. Select enforce only after reviewing source addresses.
mode = "observe"
observation_window = "1m"
minimum_missing_paths = 5
minimum_missing_percentage = 80
minimum_target_paths = 3
# Detect requests for common sensitive files, regardless of response status.
include_sensitive_paths = true
# List exact paths that ordinary clients should not request.
target_paths = []
ban_duration = "30m"
`

func (policy *ProbePolicy) setting(key, value string) error {
	var err error
	switch key {
	case "mode":
		policy.Mode, err = strconv.Unquote(value)
	case "observation_window", "ban_duration":
		var durationText string
		durationText, err = strconv.Unquote(value)
		if err != nil {
			return err
		}
		duration, err := time.ParseDuration(durationText)
		if err != nil {
			return err
		}
		if key == "observation_window" {
			policy.Window = duration
		} else {
			policy.Ban = duration
		}
	case "minimum_missing_paths":
		policy.MinimumMissingPaths, err = strconv.Atoi(value)
	case "minimum_missing_percentage":
		policy.MinimumMissingPercentage, err = strconv.Atoi(value)
	case "minimum_target_paths":
		policy.MinimumTargetPaths, err = strconv.Atoi(value)
	case "include_sensitive_paths":
		policy.IncludeSensitivePaths, err = strconv.ParseBool(value)
	case "target_paths":
		if !strings.HasPrefix(value, "[") || !strings.HasSuffix(value, "]") {
			return fmt.Errorf("Expected a list of exact probe target paths.")
		}
		policy.TargetPaths = nil
		if paths := strings.TrimSpace(value[1 : len(value)-1]); paths != "" {
			for _, item := range strings.Split(paths, ",") {
				path, err := strconv.Unquote(strings.TrimSpace(item))
				if err != nil {
					return err
				}
				policy.TargetPaths = append(policy.TargetPaths, path)
			}
		}
	default:
		return fmt.Errorf("Unknown probing setting %s", key)
	}
	return err
}

func (policy ProbePolicy) validate(parent time.Duration) error {
	if (policy.Mode != "observe" && policy.Mode != "enforce") || policy.Window < time.Second || policy.Window > parent || policy.Ban < time.Minute || policy.Ban > 24*time.Hour || policy.MinimumMissingPaths < 2 || policy.MinimumMissingPaths > 128 || policy.MinimumMissingPercentage < 1 || policy.MinimumMissingPercentage > 100 || policy.MinimumTargetPaths < 2 || policy.MinimumTargetPaths > 128 || len(policy.TargetPaths) > 32 {
		return fmt.Errorf("Probing settings are outside supported limits.")
	}
	seen := map[string]bool{}
	for _, target := range policy.TargetPaths {
		if len(target) < 2 || len(target) > 256 || !strings.HasPrefix(target, "/") || strings.ContainsAny(target, "?#%\\") || strings.Contains(target, "//") || strings.Contains(target, "/../") || strings.HasSuffix(target, "/..") || strings.Contains(target, "/./") || strings.HasSuffix(target, "/.") || strings.IndexFunc(target, func(character rune) bool { return unicode.IsSpace(character) || unicode.IsControl(character) }) >= 0 || seen[target] {
			return fmt.Errorf("Use unique, exact probe target paths without query strings or encoded characters.")
		}
		seen[target] = true
	}
	return nil
}
