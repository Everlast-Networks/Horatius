package store

import (
	"en-horatius/internal/config"
	"en-horatius/internal/inference"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

type learningCounts struct {
	Accepted, Withheld, Rejected, Removed int
	Missing, Uncertain, High, Limited     int
}

func (learningTotals learningCounts) summary(retained, ips, networks int) string {
	return fmt.Sprintf("Accepted %d, withheld %d, rejected %d. Removed %d. Retained IP-hours %d, IPs %d, networks %d. Missing scores %d, uncertain scores %d, high scores %d, duplicate or capped %d.",
		learningTotals.Accepted, learningTotals.Withheld, learningTotals.Rejected, learningTotals.Removed, retained, ips, networks, learningTotals.Missing, learningTotals.Uncertain, learningTotals.High, learningTotals.Limited)
}

func (stateDB *State) clearLearning() error {
	for _, table := range []string{"local_learning_samples", "local_learning_rejected", "local_learning_counts", "local_learning"} {
		if err := stateDB.DB.Exec("DELETE FROM " + table); err != nil {
			return err
		}
	}
	return nil
}

func (stateDB *State) ResetLearning() error {
	if err := stateDB.DB.Exec("BEGIN IMMEDIATE"); err != nil {
		return err
	}
	defer stateDB.DB.Exec("ROLLBACK")
	if err := stateDB.clearLearning(); err != nil {
		return err
	}
	if err := stateDB.Status("inference_learning", "Local profile cleared. Learn will start a new baseline on its next update."); err != nil {
		return err
	}
	if err := stateDB.Status("inference_learning_quality", "No retained training samples."); err != nil {
		return err
	}
	if err := stateDB.Status("inference_learning_progress", "0%"); err != nil {
		return err
	}
	if err := stateDB.Status("inference_learning_requirements", "Waiting for a new run."); err != nil {
		return err
	}
	if err := stateDB.Status("inference_local_profile", "Cleared."); err != nil {
		return err
	}
	return stateDB.DB.Exec("COMMIT")
}

func (stateDB *State) removeLearningSamples(ip, hour string, learningTotals *learningCounts) error {
	query := "DELETE FROM local_learning_samples WHERE ip=?"
	args := []string{ip}
	if hour != "" {
		query += " AND hour=?"
		args = append(args, hour)
	}
	rows, err := stateDB.DB.Query(query+" RETURNING 1", args...)
	if err != nil {
		return err
	}
	learningTotals.Removed += len(rows)
	return nil
}

func (stateDB *State) rejectSource(ip string, learningTotals *learningCounts) error {
	if err := stateDB.DB.Exec(`INSERT OR IGNORE INTO local_learning_rejected
        SELECT ? WHERE (SELECT count(*) FROM local_learning_rejected)<4096`, ip); err != nil {
		return err
	}
	return stateDB.removeLearningSamples(ip, "", learningTotals)
}

func (stateDB *State) considerSample(decision *inference.Decision, start, now time.Time, policy config.InferencePolicy, learningTotals *learningCounts) error {
	features := &decision.Features
	addr, err := netip.ParseAddr(decision.IP)
	if err != nil || !addr.IsGlobalUnicast() || addr.Is4In6() || addr.Zone() != "" || addr.String() != decision.IP ||
		decision.Observed.Before(start) || decision.Observed.After(now.Add(5*time.Second)) {
		features.LearningAdmission = "withheld_invalid"
		learningTotals.Withheld++
		return nil
	}
	hour := decision.Observed.UTC().Truncate(time.Hour).Format(time.RFC3339)
	reason := inference.LearningAdmission(*decision, policy.CandidateModel != "")
	hits, err := stateDB.DB.Query(`SELECT 1 FROM local_learning_rejected WHERE ip=?
        UNION ALL SELECT 1 FROM ai_evidence WHERE ip=? AND observed>=?
        UNION ALL SELECT 1 FROM bans WHERE ip=? LIMIT 1`, decision.IP, decision.IP, start.Format(time.RFC3339), decision.IP)
	if err != nil {
		return err
	}
	if len(hits) > 0 {
		reason = "rejected_history"
	}
	features.LearningAdmission = reason
	switch {
	case strings.HasPrefix(reason, "rejected_"):
		learningTotals.Rejected++
		if reason == "rejected_gen1" {
			learningTotals.High++
		}
		features.LearningExcluded = true
		return stateDB.rejectSource(decision.IP, learningTotals)
	case reason != "eligible":
		learningTotals.Withheld++
		if reason == "withheld_no_score" {
			learningTotals.Missing++
		}
		if reason == "withheld_gen1" {
			learningTotals.Uncertain++
			return stateDB.removeLearningSamples(decision.IP, hour, learningTotals)
		}
		return nil
	}
	vector, ok := inference.LocalMeasurements(*features, policy.MinimumRequests, policy.ExpectLocalAssets)
	if !ok {
		features.LearningAdmission = "withheld_incomplete"
		learningTotals.Withheld++
		return nil
	}
	data, err := json.Marshal(vector)
	if err != nil {
		return err
	}
	bits := 64
	if addr.Is4() {
		bits = 24
	}
	network := netip.PrefixFrom(addr, bits).Masked().String()
	added, err := stateDB.DB.Query(`INSERT OR IGNORE INTO local_learning_samples(ip,hour,vector,network)
        SELECT ?,?,?,?
        WHERE (SELECT count(*) FROM local_learning_samples)<4096
          AND (SELECT count(*) FROM local_learning_samples WHERE ip=?)<6
          AND (SELECT count(*) FROM local_learning_samples WHERE network=?)<8
          AND (SELECT count(*) FROM local_learning_samples WHERE hour=?)<24
          AND (SELECT count(*) FROM local_learning_rejected)<4096
        RETURNING 1`, decision.IP, hour, string(data), network, decision.IP, network, hour)
	if err != nil {
		return err
	}
	if len(added) == 0 {
		features.LearningAdmission = "withheld_limit"
		learningTotals.Withheld++
		learningTotals.Limited++
	} else {
		features.LearningAdmission = "accepted"
		learningTotals.Accepted++
	}
	return nil
}
