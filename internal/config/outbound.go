package config

import (
	"en-horatius/internal/outbound"
	"fmt"
	"strconv"
	"strings"
)

func (cfg Config) OutboundPorts() (tcp, udp []uint16) {
	return outbound.Ports(cfg.Outbound, cfg.OutboundTCP, cfg.OutboundUDP)
}

func (cfg Config) checkOutgoingTraffic() error {
	switch cfg.Outbound {
	case "off":
		return nil
	case "custom", "https", "web":
		if !cfg.AIEnabled {
			return fmt.Errorf("Enable provider updates before you select outbound restrictions.")
		}
		tcp, udp := cfg.OutboundPorts()
		if len(tcp)+len(udp) == 0 {
			return fmt.Errorf("Select at least one outbound destination port.")
		}
		return nil
	}
	return fmt.Errorf("Select off, https, web or custom for outbound traffic.")
}

func optionalPortList(raw string) ([]uint16, error) {
	if raw == "[]" {
		return nil, nil
	}
	return parseCommaSeperatedPorts(raw)
}

func PortList(ports []uint16) string {
	items := make([]string, len(ports))
	for index, port := range ports {
		items[index] = strconv.Itoa(int(port))
	}
	return strings.Join(items, ",")
}

func CustomPorts(tcp, udp string) ([]uint16, []uint16, error) {
	var result [2][]uint16
	for index, text := range []string{tcp, udp} {
		if len(text) > 512 || strings.ContainsAny(text, "\n\r") {
			return nil, nil, fmt.Errorf("Enter one short list per protocol")
		}
		text = strings.TrimSpace(text)
		if text == "" {
			continue
		}
		ports, err := parseCommaSeperatedPorts("[" + text + "]")
		if err != nil || len(ports) != strings.Count(text, ",")+1 {
			return nil, nil, fmt.Errorf("%s needs 1 to 32 different ports from 1 to 65535", []string{"TCP", "UDP"}[index])
		}
		result[index] = ports
	}
	if len(result[0])+len(result[1]) == 0 {
		return nil, nil, fmt.Errorf("Enter at least one TCP or UDP port")
	}
	return result[0], result[1], nil
}
