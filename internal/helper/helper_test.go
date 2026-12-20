package helper

import (
	"en-horatius/internal/blocklist"
	"en-horatius/internal/config"
	"en-horatius/internal/firewall"
	"net/netip"
	"testing"
	"time"
)

func TestBrokerRejectsUnapprovedAndMalformedPolicy(test *testing.T) {
	now := time.Now()
	cfg := config.Config{AIEnabled: true, ApprovedAI: map[string][]netip.Prefix{"provider.test": {netip.MustParsePrefix("8.8.8.0/24")}}}
	for _, network := range []string{"9.9.9.0/24", "0.0.0.0/0", "8.8.0.0/16"} {
		if _, err := Validate(firewall.Policy{AI: []netip.Prefix{netip.MustParsePrefix(network)}}, cfg, now); err == nil {
			test.Fatal(network)
		}
	}
	policy, err := Validate(firewall.Policy{AI: []netip.Prefix{netip.MustParsePrefix("8.8.8.0/25")}, Protected: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}}, cfg, now)
	if err != nil {
		test.Fatal(err)
	}
	for _, prefix := range policy.Protected {
		if prefix.Bits() == 0 {
			test.Fatal("caller exception accepted")
		}
	}
	if _, err = Validate(firewall.Policy{Bans: []firewall.Ban{{IP: netip.MustParseAddr("8.8.8.8"), Scope: "arbitrary", Expiry: now.Add(time.Hour)}}}, cfg, now); err == nil {
		test.Fatal("invalid scope")
	}
}

func TestBrokerRejectsSpecialUseEvenIfApproved(test *testing.T) {
	prefix := netip.MustParsePrefix("192.0.2.0/24")
	cfg := config.Config{AIEnabled: true, ApprovedAI: map[string][]netip.Prefix{"test": {prefix}}}
	if _, err := Validate(firewall.Policy{AI: []netip.Prefix{prefix}}, cfg, time.Now()); err == nil {
		test.Fatal("special-use prefix accepted")
	}
}

func TestPrivateBanAndTrustedPorts(test *testing.T) {
	cfg := config.Config{Detection: config.DefaultDetection(), HTTPMode: "observe", SSHPorts: []uint16{2222}, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("192.168.1.5/32")}}
	now := time.Now()
	policy, err := Validate(firewall.Policy{SSHPorts: []uint16{1}, Bans: []firewall.Ban{{IP: netip.MustParseAddr("192.168.1.6"), Scope: "ssh", Expiry: now.Add(time.Hour)}}}, cfg, now)
	if err != nil {
		test.Fatal(err)
	}
	if len(policy.SSHPorts) != 1 || policy.SSHPorts[0] != 2222 {
		test.Fatal("caller ports trusted")
	}
	for _, prefix := range policy.Protected {
		if prefix.Contains(netip.MustParseAddr("192.168.1.6")) {
			test.Fatal("blanket private exemption")
		}
	}
	if _, err = Validate(firewall.Policy{Bans: []firewall.Ban{{IP: netip.MustParseAddr("192.168.1.6"), Scope: "http", Expiry: now.Add(time.Hour)}}}, cfg, now); err == nil {
		test.Fatal("observe-mode HTTP ban accepted")
	}
}

func TestOutboundAuthority(test *testing.T) {
	request := firewall.Policy{OutboundTCP: []uint16{443}, OutboundUDP: []uint16{53}, FeedUID: 1234}
	cfg := config.Config{AIEnabled: true, Outbound: "off"}
	policy, err := Validate(request, cfg, time.Now())
	if err != nil || len(policy.OutboundTCP)+len(policy.OutboundUDP) != 0 || policy.FeedUID != 0 {
		test.Fatal(policy, err)
	}
	cfg.Outbound = "custom"
	cfg.OutboundTCP = []uint16{8443}
	policy, err = Validate(request, cfg, time.Now())
	if err != nil || len(policy.OutboundTCP) != 1 || policy.OutboundTCP[0] != 8443 || len(policy.OutboundUDP) != 0 || policy.FeedUID != 0 {
		test.Fatal(policy, err)
	}
}

func TestOnlyTrustedExtendedPolicy(t *testing.T) {
	now := time.Now()
	request := firewall.Policy{Extended: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}}
	cfg := config.Config{Enforce: true, Detection: config.DefaultDetection()}
	for _, mode := range []string{"none", "blocklist", "blocklist_countries", "artex", "artex_countries"} {
		cfg.Extended = mode
		expected, err := blocklist.Prefixes(mode)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Validate(request, cfg, now)
		if err != nil || len(got.Extended) != len(expected) || len(got.AI) != 0 {
			t.Fatal(mode, err)
		}
	}
	request.Bans = []firewall.Ban{{IP: netip.MustParseAddr("8.8.8.8"), Scope: "network", Expiry: now.Add(time.Minute)}}
	if _, err := Validate(request, cfg, now); err == nil {
		t.Fatal("unexpected network ban")
	}
	cfg.Detection.BlockPorts = true
	if _, err := Validate(request, cfg, now); err != nil {
		t.Fatal(err)
	}
	cfg.Detection.Enforcement = "observe"
	if _, err := Validate(request, cfg, now); err == nil {
		t.Fatal("ignored observation mode")
	}
}
