package config

import (
	"fmt"
	"strconv"
	"strings"
)

type Limit struct {
	Label, Default string
	section, key   string
}

func ActionLimits() []Limit {
	names := map[string]string{"detection.ssh": "SSH", "detection.http.enumeration": "404", "detection.http.authentication": "401", "detection.http.access_probing": "Access", "detection.http.bulk_collection": "Bulk", "detection.http.sensitive_paths": "Sensitive", "detection.network.port_scan": "Ports", "detection.repeat_offender": "Repeat"}
	labels := map[string]string{"maximum_failures": "failures", "maximum_errors": "errors", "minimum_unique_paths": "distinct paths", "minimum_error_percentage": "error %", "observation_window": "window", "ban_duration": "ban", "minimum_unique_ports": "distinct ports", "minimum_requests": "requests", "maximum_offences": "offences"}
	var out []Limit
	section := ""
	for _, line := range strings.Split(DetectionDefaults, "\n") {
		if strings.HasPrefix(line, "[") {
			section = strings.Trim(line, "[]")
			continue
		}
		key, value, ok := strings.Cut(line, " = ")
		if !ok || names[section] == "" || labels[key] == "" || section == "detection.network.port_scan" && key == "ban_duration" {
			continue
		}
		out = append(out, Limit{names[section] + " " + labels[key], strings.Trim(value, "\""), section, key})
	}
	return out
}

func CheckLimits(values []string) error {
	detection := DefaultDetection()
	return applyLimits(&detection, values, map[string]map[string]string{})
}

func applyLimits(detection *Detection, values []string, fields map[string]map[string]string) error {
	specs := ActionLimits()
	if len(values) != len(specs) {
		return fmt.Errorf("Incomplete action limits")
	}
	for offset, limit := range specs {
		text := values[offset]
		duration := limit.key == "observation_window" || limit.key == "ban_duration"
		digits := text
		if duration && len(text) > 1 && strings.ContainsAny(text[len(text)-1:], "smh") {
			digits = text[:len(text)-1]
		} else if duration {
			return fmt.Errorf("%s needs s, m or h", limit.Label)
		}
		number, err := strconv.Atoi(digits)
		if err != nil || number <= 0 || strconv.Itoa(number) != digits || number > 604800 {
			return fmt.Errorf("Check %s", limit.Label)
		}
		if duration {
			text = strconv.Quote(text)
		}
		if fields[limit.section] == nil {
			fields[limit.section] = map[string]string{"enabled": "true"}
			if err := detection.setting(limit.section+".enabled", "true"); err != nil {
				return err
			}
		}
		fields[limit.section][limit.key] = text
		if err := detection.setting(limit.section+"."+limit.key, text); err != nil {
			return fmt.Errorf("Check %s", limit.Label)
		}
	}
	return detection.validate()
}
