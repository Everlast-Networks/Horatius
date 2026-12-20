package config

import (
	"bufio"
	"en-horatius/internal/blocklist"
	"en-horatius/internal/modelid"
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"strings"
)

type SetupPolicy struct {
	Source, Detection, Identity, HTTP, SSH, Probe, Classifier, Finish, Version, Outbound string
}

func GuidedDefaults(cfg Config) SetupPolicy {
	detection := cfg.Detection
	choices := SetupPolicy{cfg.HTTPMode, detection.Enforcement, "on", "observe", detection.Identity.SSHClaims, detection.Inference.Probing.Mode, "bundled", "week", detection.Inference.ModelVersion, cfg.Outbound}
	if choices.Version == "" {
		choices.Version = "v1"
	}
	if choices.Outbound == "" {
		choices.Outbound = "off"
	}
	if choices.Source == "" {
		choices.Source = "observe"
	}
	if choices.Detection == "" {
		choices.Detection = "automatic"
	} else if !detection.Enabled {
		choices.Detection = "off"
	}
	if !detection.Identity.Enabled {
		choices.Identity = "off"
	}
	if detection.Identity.DenyClaims {
		choices.HTTP = "block"
	}
	if choices.SSH == "" {
		choices.SSH = "off"
	}
	if choices.Probe == "" {
		choices.Probe = "observe"
	}
	if detection.Inference.CandidateModel != "" {
		choices.Classifier = "external"
	}
	if detection.Inference.FinishLearning {
		choices.Finish = "early"
	}
	return choices
}

func (choices SetupPolicy) String() string {
	return strings.Join([]string{choices.Source, choices.Detection, choices.Identity, choices.HTTP, choices.SSH, choices.Probe, choices.Classifier, choices.Finish, choices.Version, choices.Outbound}, " ")
}

func ParseSetupPolicy(text string) (SetupPolicy, error) {
	fields := strings.Split(text, " ")
	if len(fields) == 8 {
		fields = append(fields, "v1", "off")
	}
	if len(fields) != 10 {
		return SetupPolicy{}, fmt.Errorf("Incomplete setup choices.")
	}
	choices := SetupPolicy{fields[0], fields[1], fields[2], fields[3], fields[4], fields[5], fields[6], fields[7], fields[8], fields[9]}
	if !modelid.Valid(choices.Version) || (choices.Outbound != "off" && choices.Outbound != "https" && choices.Outbound != "web" && choices.Outbound != "custom") || (choices.Source != "direct" && choices.Source != "observe") || (choices.Detection != "automatic" && choices.Detection != "observe" && choices.Detection != "off") ||
		(choices.Identity != "on" && choices.Identity != "off") || (choices.HTTP != "block" && choices.HTTP != "observe") ||
		(choices.SSH != "off" && choices.SSH != "observe" && choices.SSH != "block") || (choices.Probe != "observe" && choices.Probe != "enforce") ||
		(choices.Classifier != "external" && choices.Classifier != "bundled") || (choices.Finish != "early" && choices.Finish != "week") {
		return SetupPolicy{}, fmt.Errorf("Unsupported setup choice.")
	}
	return choices, nil
}

func (choices SetupPolicy) Check(mode string) error {
	if _, err := ParseSetupPolicy(choices.String()); err != nil {
		return err
	}
	if mode != "default" && mode != "learn" && mode != "disable" {
		return fmt.Errorf("Unknown inference mode.")
	}
	if choices.Detection == "off" && mode != "disable" {
		return fmt.Errorf("Enable detection to run inference.")
	}
	if choices.HTTP == "block" && (choices.Source != "direct" || choices.Detection != "automatic" || choices.Identity != "on") {
		return fmt.Errorf("HTTP blocking needs direct addresses, automatic detection and identity checks.")
	}
	if choices.SSH != "off" && (choices.Identity != "on" || choices.Detection == "off" || choices.SSH == "block" && choices.Detection != "automatic") {
		return fmt.Errorf("SSH declarations need identity checks. Blocking also needs automatic detection.")
	}
	if choices.Probe == "enforce" && (mode == "disable" || choices.Source != "direct" || choices.Detection != "automatic") {
		return fmt.Errorf("Probe restrictions need direct addresses, automatic detection and inference.")
	}
	return nil
}

func RenderSetup(raw, mode, choices string) (string, error) {
	parse := func(source string) (Config, error) { return Parse(bufio.NewScanner(strings.NewReader(source))) }
	cfg, err := parse(raw)
	if err != nil {
		return "", err
	}
	choices, extended, hasExtended := strings.Cut(choices, "#extended=")
	if hasExtended {
		switch blocklist.SetupMode(extended) {
		case blocklist.Combined, blocklist.Selective, blocklist.None:
			cfg.Extended = extended
		default:
			return "", fmt.Errorf("Invalid extended blocklist choice.")
		}
	}
	choices, portSpec, hasPorts := strings.Cut(choices, "#ports=")
	choices, limits, hasLimits := strings.Cut(choices, "|")
	selections, err := ParseSetupPolicy(choices)
	if err != nil {
		return "", err
	}
	if err = selections.Check(mode); err != nil {
		return "", err
	}
	if len(strings.Split(choices, " ")) == 8 {
		selections.Version = cfg.Detection.Inference.ModelVersion
		selections.Outbound = cfg.Outbound
	}
	cfg.Outbound = selections.Outbound
	cfg.Detection.Inference.ModelVersion = selections.Version
	detection := &cfg.Detection
	cfg.HTTPMode = selections.Source
	detection.Enabled = selections.Detection != "off"
	if detection.Enabled {
		detection.Enforcement = selections.Detection
	}
	detection.Identity.Enabled = selections.Identity == "on"
	detection.Identity.DenyClaims = selections.HTTP == "block"
	detection.Identity.SSHClaims = selections.SSH
	policy := &detection.Inference
	policy.Mode = mode
	policy.Enabled = mode != "disable"
	policy.Probing.Mode = selections.Probe
	policy.FinishLearning = selections.Finish == "early"
	if selections.Classifier == "bundled" {
		policy.CandidateModel = ""
	} else if policy.CandidateModel == "" {
		return "", fmt.Errorf("No external model has been configured.")
	}
	formatFlag, formatText := strconv.FormatBool, strconv.Quote
	fields := map[string]map[string]string{
		"firewall":                    {"outbound_policy": formatText(cfg.Outbound)},
		"monitoring":                  {"http_source": formatText(cfg.HTTPMode)},
		"detection":                   {"enabled": formatFlag(detection.Enabled), "enforcement": formatText(detection.Enforcement)},
		"detection.ai_identity":       {"enabled": formatFlag(detection.Identity.Enabled), "deny_claimed_ai": formatFlag(detection.Identity.DenyClaims), "ssh_claims": formatText(detection.Identity.SSHClaims)},
		"detection.inference":         {"model_version": formatText(policy.ModelVersion), "enabled": formatFlag(policy.Enabled), "mode": formatText(policy.Mode), "candidate_model": formatText(policy.CandidateModel), "finish_learning": formatFlag(policy.FinishLearning)},
		"detection.inference.probing": {"mode": formatText(policy.Probing.Mode)},
	}
	if hasExtended {
		fields["firewall"]["extended_blocklist"] = formatText(cfg.Extended)
	}
	if hasPorts {
		tcp, udp, ok := strings.Cut(portSpec, ":")
		if !ok || selections.Outbound != "custom" || len(strings.Split(choices, " ")) != 10 {
			return "", fmt.Errorf("Unexpected custom port settings")
		}
		cfg.OutboundTCP, cfg.OutboundUDP, err = CustomPorts(tcp, udp)
		if err != nil {
			return "", err
		}
	}
	fields["firewall"]["outbound_tcp_ports"] = "[" + PortList(cfg.OutboundTCP) + "]"
	fields["firewall"]["outbound_udp_ports"] = "[" + PortList(cfg.OutboundUDP) + "]"
	if hasLimits {
		if err := applyLimits(detection, strings.Split(limits, ","), fields); err != nil {
			return "", err
		}
	}
	var out strings.Builder
	section := ""
	written := map[string]bool{}
	emit := func(name string) {
		keys := []string{}
		for key := range fields[name] {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			fmt.Fprintf(&out, "%s = %s\n", key, fields[name][key])
		}
		written[name] = true
	}
	for _, line := range strings.Split(strings.TrimSuffix(raw, "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			section = trimmed[1 : len(trimmed)-1]
			out.WriteString(line + "\n")
			if !written[section] {
				emit(section)
			}
			continue
		}
		key, _, ok := strings.Cut(trimmed, "=")
		if ok && fields[section][strings.TrimSpace(key)] != "" {
			continue
		}
		out.WriteString(line + "\n")
	}
	var sections []string
	for name := range fields {
		sections = append(sections, name)
	}
	sort.Strings(sections)
	for _, name := range sections {
		if !written[name] {
			fmt.Fprintf(&out, "\n[%s]\n", name)
			emit(name)
		}
	}
	actual, err := parse(out.String())
	if err != nil {
		return "", err
	}
	if !reflect.DeepEqual(actual, cfg) {
		return "", fmt.Errorf("The saved configuration differs from the selected settings.")
	}
	return out.String(), nil
}
