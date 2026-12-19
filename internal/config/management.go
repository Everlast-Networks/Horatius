package config

import (
	"fmt"
	"net/netip"
	"strings"
)

func ManagementCIDRs(value string) (string, error) {
	if len(value) > 8192 {
		return "", fmt.Errorf("Management address input is too long.")
	}
	if strings.TrimSpace(value) == "" {
		return "", fmt.Errorf("Enter an IP address or network range for the devices you use to manage this system.")
	}
	var out []string
	seen := map[netip.Prefix]bool{}
	for _, raw := range strings.Split(value, ",") {
		raw = strings.TrimSpace(raw)
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			address, err := netip.ParseAddr(raw)
			if err != nil || address.Zone() != "" || address.Is4In6() {
				return "", fmt.Errorf("Invalid management address: %q", raw)
			}
			prefix = netip.PrefixFrom(address, address.BitLen())
		}
		if prefix.Bits() == 0 || prefix.Addr().Is4In6() || prefix.Addr().Zone() != "" {
			return "", fmt.Errorf("Unsafe management range: %q", raw)
		}
		prefix = prefix.Masked()
		if !seen[prefix] {
			out = append(out, prefix.String())
			seen[prefix] = true
		}
	}
	if len(out) == 0 || len(out) > 128 {
		return "", fmt.Errorf("Enter 1 to 128 management addresses or ranges.")
	}
	return strings.Join(out, ","), nil
}
