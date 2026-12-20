package detect

import (
	"en-horatius/internal/config"
	"net/netip"
	"testing"
	"time"
)

func TestOptionalActions(t *testing.T) {
	for _, mode := range []string{"off", "observe", "block"} {
		d := config.DefaultDetection()
		d.Bulk.Enabled, d.Sensitive.Enabled, d.PortScan.Enabled = mode != "off", mode != "off", mode != "off"
		d.BlockBulk, d.BlockSensitive, d.BlockPorts = mode == "block", mode == "block", mode == "block"
		d.Bulk.Count, d.Bulk.Unique = 3, 3
		d.PortScan.Count, d.PortScan.Unique = 3, 3
		for _, tc := range []struct {
			id, scope string
			paths     []string
			ban       time.Duration
		}{
			{"HFR-HTTP-000004", "http", []string{"/.env", "/.git/config", "/id_rsa"}, d.Sensitive.Ban},
			{"HFR-SCRAPE-000001", "http", []string{"/a", "/b", "/c"}, d.Bulk.Ban},
			{"HFR-NET-000001", "network", []string{"", "", ""}, d.PortScan.Ban},
		} {
			engine := NewConfigured(d)
			for i, path := range tc.paths {
				status := 200
				if tc.id == "HFR-HTTP-000004" {
					status = 403
				}
				f, hit := engine.Observe(Observation{Scope: tc.scope, IP: netip.MustParseAddr("8.8.8.8"), Port: 20 + i, Protocol: "TCP", Status: status, Path: path}, time.Now())
				if hit != (mode != "off" && i == 2) || hit && (f.ID != tc.id || mode == "block" && f.Duration != tc.ban || mode == "observe" && f.Duration != 0) {
					t.Fatal(mode, tc.id, i, hit, f)
				}
			}
		}
	}
}
