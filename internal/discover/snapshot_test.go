package discover

import (
	"strings"
	"testing"
)

func TestSnapshotUsesCurrentFirewallState(test *testing.T) {
	rows := [][]string{{"services", `[{"Name":"nftables","Status":"Firewall helper connected. Waiting for the policy check."}]`}, {"firewall", "The Horatius firewall table was verified."}, {"status", "running"}}
	got, err := Snapshot(rows)
	if err != nil || len(got) != 1 || got[0].Status != rows[1][1] {
		test.Fatal(got, err)
	}
	rows[2][1] = "stopped"
	got, err = Snapshot(rows)
	if err != nil || !strings.Contains(got[0].Status, "stopped") {
		test.Fatal(got, err)
	}
}
