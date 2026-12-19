package store

import (
	"testing"
	"time"
)

func TestEvidencePersistenceAndCorrelation(test *testing.T) {
	dir := test.TempDir()
	stateDB, err := OpenState(dir)
	if err != nil {
		test.Fatal(err)
	}
	now := time.Date(2026, 12, 14, 1, 0, 0, 0, time.UTC)
	ip := "192.0.2.1"
	duration := 7 * 24 * time.Hour
	evidenceSummary, err := stateDB.RecordEvidence(ip, "HFR-HTTP-000001", "http", now, duration)
	if err != nil || evidenceSummary.ProbeKinds != 1 || evidenceSummary.Claim || !evidenceSummary.Added {
		test.Fatal(evidenceSummary, err)
	}
	evidenceSummary, err = stateDB.RecordEvidence(ip, "HFR-HTTP-000001", "http", now.Add(time.Minute), duration)
	if err != nil || evidenceSummary.Added {
		test.Fatal(evidenceSummary, err)
	}
	stateDB.DB.Close()
	stateDB, err = OpenState(dir)
	if err != nil {
		test.Fatal(err)
	}
	defer stateDB.DB.Close()
	evidenceSummary, err = stateDB.RecordEvidence(ip, "HFR-SSH-000001", "ssh", now.Add(time.Hour), duration)
	if err != nil || evidenceSummary.ProbeKinds != 2 || evidenceSummary.Hours != 2 || evidenceSummary.Scopes != 2 || evidenceSummary.Claim {
		test.Fatal(evidenceSummary, err)
	}
	evidenceSummary, err = stateDB.RecordEvidence(ip, "HFR-AI-000002", "http", now.Add(time.Hour), duration)
	if err != nil || !evidenceSummary.Canary || evidenceSummary.Claim {
		test.Fatal(evidenceSummary, err)
	}
	evidenceSummary, err = stateDB.RecordEvidence(ip, "HFR-AI-000001", "http", now.Add(2*time.Hour), duration)
	if err != nil || !evidenceSummary.Canary || !evidenceSummary.Claim || evidenceSummary.ProbeKinds != 2 {
		test.Fatal(evidenceSummary, err)
	}
	evidenceSummary, err = stateDB.RecordEvidence("192.0.2.2", "HFR-HTTP-000002", "http", now.Add(2*time.Hour), duration)
	if err != nil || evidenceSummary.Claim || evidenceSummary.Canary || evidenceSummary.ProbeKinds != 1 {
		test.Fatal(evidenceSummary, err)
	}
	evidenceSummary, err = stateDB.RecordEvidence(ip, "HFR-HTTP-000002", "http", now.Add(8*24*time.Hour), duration)
	if err != nil || evidenceSummary.Claim || evidenceSummary.Canary || evidenceSummary.ProbeKinds != 1 {
		test.Fatal(evidenceSummary, err)
	}
}
