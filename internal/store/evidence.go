package store

import (
	"fmt"
	"net/netip"
	"strconv"
	"time"
)

type EvidenceSummary struct {
	ProbeKinds, Hours, Scopes int
	Claim, Canary, Added      bool
}

func (stateDB *State) PruneEvidence(now time.Time) error {
	return stateDB.DB.Exec("DELETE FROM ai_evidence WHERE observed < ?", now.UTC().Add(-7*24*time.Hour).Format(time.RFC3339))
}

func (stateDB *State) RecordEvidence(ip, id, scope string, now time.Time, window time.Duration) (EvidenceSummary, error) {
	var out EvidenceSummary
	address, err := netip.ParseAddr(ip)
	if err != nil || !address.IsGlobalUnicast() {
		return out, fmt.Errorf("Invalid evidence address")
	}
	switch id {
	case "HFR-AI-000001", "HFR-AI-000002", "HFR-AI-000003", "HFR-SSH-000001", "HFR-HTTP-000001", "HFR-HTTP-000002", "HFR-HTTP-000003", "HFR-HTTP-000004", "HFR-SCRAPE-000001", "HFR-NET-000001", "HFR-INFER-000001", "HFR-INFER-000002":
	default:
		return out, fmt.Errorf("Unknown evidence identifier")
	}
	if scope != "http" && scope != "ssh" && scope != "network" {
		return out, fmt.Errorf("Invalid evidence scope")
	}
	if window < time.Hour || window > 7*24*time.Hour {
		return out, fmt.Errorf("Invalid evidence window")
	}
	ip = address.Unmap().String()
	hour := now.UTC().Truncate(time.Hour).Format(time.RFC3339)
	cutoff := now.UTC().Add(-window).Format(time.RFC3339)
	if err = stateDB.PruneEvidence(now); err != nil {
		return out, err
	}
	rows, err := stateDB.DB.Query("INSERT OR IGNORE INTO ai_evidence(ip,kind,scope,hour,observed) VALUES(?,?,?,?,?) RETURNING kind", ip, id, scope, hour, now.UTC().Format(time.RFC3339))
	if err != nil {
		return out, err
	}
	out.Added = len(rows) > 0
	if out.Added {
		if err = stateDB.DB.Exec("DELETE FROM ai_evidence WHERE rowid IN (SELECT rowid FROM ai_evidence ORDER BY observed DESC,rowid DESC LIMIT -1 OFFSET 50000)"); err != nil {
			return out, err
		}
	}
	rows, err = stateDB.DB.Query("SELECT count(DISTINCT CASE WHEN kind='HFR-INFER-000001' THEN 'HFR-HTTP-000001' WHEN kind='HFR-INFER-000002' THEN 'HFR-HTTP-000004' WHEN kind NOT LIKE 'HFR-AI-%' THEN kind END),count(DISTINCT CASE WHEN kind NOT LIKE 'HFR-AI-%' THEN hour END),count(DISTINCT CASE WHEN kind NOT LIKE 'HFR-AI-%' THEN scope END),coalesce(max(kind IN ('HFR-AI-000001','HFR-AI-000003')),0),coalesce(max(kind='HFR-AI-000002'),0) FROM ai_evidence WHERE ip=? AND observed>=? AND observed<=?", ip, cutoff, now.UTC().Format(time.RFC3339))
	if err != nil {
		return out, err
	}
	if len(rows) != 1 || len(rows[0]) != 5 {
		return out, fmt.Errorf("Invalid evidence summary")
	}
	out.ProbeKinds, _ = strconv.Atoi(rows[0][0])
	out.Hours, _ = strconv.Atoi(rows[0][1])
	out.Scopes, _ = strconv.Atoi(rows[0][2])
	out.Claim = rows[0][3] == "1"
	out.Canary = rows[0][4] == "1"
	return out, nil
}
