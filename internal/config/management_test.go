package config

import "testing"

func TestManagementCIDRs(test *testing.T) {
	got, err := ManagementCIDRs("192.168.1.161, 192.168.0.1/24, 2001:db8::1,192.168.1.161")
	if err != nil || got != "192.168.1.161/32,192.168.0.0/24,2001:db8::1/128" {
		test.Fatal(got, err)
	}
	for _, source := range []string{"", "0.0.0.0/0", "::/0", "fe80::1%eth0", "x.example", "192.168.1.1,", "::ffff:192.168.1.1"} {
		if _, err := ManagementCIDRs(source); err == nil {
			test.Fatal(source)
		}
	}
}
