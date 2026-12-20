package config

import (
	"fmt"
	"strconv"
	"strings"
	"time"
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
		if !ok || names[section] == "" || labels[key] == "" || (section == "detection.network.port_scan" || section == "detection.http.bulk_collection" || section == "detection.http.sensitive_paths") && key == "ban_duration" {
			continue
		}
		out = append(out, Limit{names[section] + " " + labels[key], strings.Trim(value, "\""), section, key})
	}
	for _, section := range []string{"detection.http.sensitive_paths", "detection.http.bulk_collection", "detection.network.port_scan"} {
		duration := "30m"
		if section == "detection.network.port_scan" {
			duration = "1h"
		}
		out = append(out, Limit{names[section] + " action", "observe", section, "action"}, Limit{names[section] + " ban", duration, section, "ban_duration"})
	}
	return out
}

func (l Limit) IsAction() bool { return l.key == "action" }

func Action(r Rule, block bool) string {
	if !r.Enabled {
		return "off"
	}
	if block {
		return "block"
	}
	return "observe"
}

// Initial preserves the three optional rules when reopening Custom.
func (l Limit) Initial(d Detection) string {
	var r Rule
	var block bool
	switch l.section {
	case "detection.http.sensitive_paths":
		r, block = d.Sensitive, d.BlockSensitive
	case "detection.http.bulk_collection":
		r, block = d.Bulk, d.BlockBulk
	case "detection.network.port_scan":
		r, block = d.PortScan, d.BlockPorts
	default:
		return l.Default
	}
	if r.Window == 0 {
		return l.Default
	}
	var duration time.Duration
	switch l.key {
	case "action":
		return Action(r, block)
	case "ban_duration":
		duration = r.Ban
	case "observation_window":
		duration = r.Window
	case "minimum_requests":
		return strconv.Itoa(r.Count)
	case "minimum_unique_paths", "minimum_unique_ports":
		return strconv.Itoa(r.Unique)
	}
	if duration > 0 {
		for _, unit := range []struct {
			d      time.Duration
			suffix string
		}{{time.Hour, "h"}, {time.Minute, "m"}, {time.Second, "s"}} {
			if duration%unit.d == 0 {
				return strconv.Itoa(int(duration/unit.d)) + unit.suffix
			}
		}
	}
	return l.Default
}

func CheckLimits(values []string) error {
	detection := DefaultDetection()
	return applyLimits(&detection, values, map[string]map[string]string{})
}

func applyLimits(detection *Detection, values []string, fields map[string]map[string]string) error {
	specs := ActionLimits()
	// Older setup plans contain only the original numeric limits.
	if len(values) == len(specs)-6 {
		specs = specs[:len(values)]
	}
	if len(values) != len(specs) {
		return fmt.Errorf("Incomplete action limits")
	}
	for offset, limit := range specs {
		text := values[offset]
		if limit.IsAction() {
			if text != "block" && text != "observe" && text != "off" {
				return fmt.Errorf("Choose off, observe or block for %s", limit.Label)
			}
			for key, value := range map[string]bool{"enabled": text != "off", "block": text == "block"} {
				fields[limit.section][key] = strconv.FormatBool(value)
				if err := detection.setting(limit.section+"."+key, strconv.FormatBool(value)); err != nil {
					return err
				}
			}
			continue
		}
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
