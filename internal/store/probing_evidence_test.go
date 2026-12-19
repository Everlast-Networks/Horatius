package store

import (
	"testing"
	"time"
)

func TestProbeEvidenceNoDoubleCounting(test *testing.T) {
	stateDB, err := OpenState(test.TempDir())
	if err != nil {
		test.Fatal(err)
	}
	defer stateDB.DB.Close()
	now := time.Now().UTC()
	ip := "192.0.2.50"
	for _, id := range []string{"HFR-HTTP-000001", "HFR-INFER-000001", "HFR-HTTP-000004", "HFR-INFER-000002"} {
		if _, err := stateDB.RecordEvidence(ip, id, "http", now, 24*time.Hour); err != nil {
			test.Fatal(err)
		}
	}
	evidenceSummary, err := stateDB.RecordEvidence(ip, "HFR-INFER-000002", "http", now, 24*time.Hour)
	if err != nil || evidenceSummary.ProbeKinds != 2 {
		test.Fatal(evidenceSummary, err)
	}
}
