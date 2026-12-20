package firewall

import (
	"encoding/json"
	"net/netip"
	"testing"
)

func TestNativeCoverageMergedAndDrift(test *testing.T) {
	const fixture = `[{"set":{"name":"ai4","type":"ipv4_addr","elem":[{"range":["8.8.8.0","8.8.8.255"]}]}},{"set":{"name":"ai6","type":"ipv6_addr","elem":[{"prefix":{"addr":"2001:4860::","len":48}}]}},{"set":{"name":"protected4","type":"ipv4_addr","elem":["192.168.1.2"]}},{"set":{"name":"protected6","type":"ipv6_addr"}},{"set":{"name":"extended4","type":"ipv4_addr"}},{"set":{"name":"extended6","type":"ipv6_addr"}}]`
	var objects []map[string]any
	if err := json.Unmarshal([]byte(fixture), &objects); err != nil {
		test.Fatal(err)
	}
	policy := Policy{AI: []netip.Prefix{netip.MustParsePrefix("8.8.8.0/25"), netip.MustParsePrefix("8.8.8.128/25"), netip.MustParsePrefix("2001:4860::/48")}, Protected: []netip.Prefix{netip.MustParsePrefix("192.168.1.2/32")}}
	if err := verifyCoverage(objects, policy); err != nil {
		test.Fatal(err)
	}
	policy.AI = policy.AI[1:]
	if err := verifyCoverage(objects, policy); err == nil {
		test.Fatal("unexpected addresses accepted")
	}
}

func TestNativeCoverageMissingAndInvalid(test *testing.T) {
	for _, raw := range []string{`[]`, `[{"set":{"name":"ai4","type":"ipv4_addr","elem":[{"range":["8.8.8.8","8.8.8.7"]}]}}]`} {
		var objects []map[string]any
		_ = json.Unmarshal([]byte(raw), &objects)
		if verifyCoverage(objects, Policy{}) == nil {
			test.Fatal(raw)
		}
	}
}

func TestMembershipProtectedAndMissing(test *testing.T) {
	var objects []map[string]any
	_ = json.Unmarshal([]byte(`[{"set":{"name":"ai4","elem":[{"prefix":{"addr":"8.8.8.0","len":24}}]}},{"set":{"name":"ai6"}},{"set":{"name":"protected4","elem":"8.8.8.8"}},{"set":{"name":"protected6"}}]`), &objects)
	if err := membership(objects, []netip.Prefix{netip.MustParsePrefix("8.8.8.9/32")}); err != nil {
		test.Fatal(err)
	}
	for _, network := range []string{"8.8.8.8/32", "8.8.8.0/24", "1.1.1.1/32"} {
		if membership(objects, []netip.Prefix{netip.MustParsePrefix(network)}) == nil {
			test.Fatal(network)
		}
	}
}
