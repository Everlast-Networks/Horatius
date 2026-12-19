package store

import (
	"crypto/sha256"
	"en-horatius/internal/config"
	"en-horatius/internal/inference"
	"encoding/json"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const learningPeriod = 7 * 24 * time.Hour

func (stateDB *State) initialiseLocalLearning() error {
	for _, query := range []string{
		"CREATE TABLE IF NOT EXISTS local_learning(id INTEGER PRIMARY KEY CHECK(id=1),key TEXT NOT NULL,started TEXT NOT NULL,profile TEXT NOT NULL)",
		"CREATE TABLE IF NOT EXISTS local_learning_samples(ip TEXT NOT NULL,hour TEXT NOT NULL,vector TEXT NOT NULL,PRIMARY KEY(ip,hour))",
		"CREATE INDEX IF NOT EXISTS local_learning_hour ON local_learning_samples(hour)",
		"CREATE TABLE IF NOT EXISTS local_learning_rejected(ip TEXT PRIMARY KEY)",
		"CREATE TABLE IF NOT EXISTS local_learning_counts(id INTEGER PRIMARY KEY CHECK(id=1), counters TEXT NOT NULL)",
	} {
		if err := stateDB.DB.Exec(query); err != nil {
			return err
		}
	}
	columns, err := stateDB.DB.Query("PRAGMA table_info(local_learning_samples)")
	if err != nil {
		return err
	}
	hasNetwork := false
	for _, row := range columns {
		if row[1] == "network" {
			hasNetwork = true
		}
	}
	if !hasNetwork {
		if err = stateDB.DB.Exec("ALTER TABLE local_learning_samples ADD COLUMN network TEXT NOT NULL DEFAULT ''"); err != nil {
			return err
		}
	}
	return stateDB.DB.Exec("CREATE INDEX IF NOT EXISTS local_learning_network ON local_learning_samples(network)")
}

func (stateDB *State) LearnInferrence(ds []inference.Decision, now time.Time, policy config.InferencePolicy, source string, excluded ...netip.Prefix) (string, error) {
	if !policy.Active() || policy.Mode != "learn" {
		return "Inactive.", nil
	}
	if source == "" {
		const state = "Waiting for an HTTP log source."
		_ = stateDB.Status("inference_local_profile", state)
		_ = stateDB.Status("inference_learning_progress", "0%")
		_ = stateDB.Status("inference_learning_requirements", state)
		return state, stateDB.Status("inference_learning", state)
	}
	if len(ds) > 64 {
		return "", fmt.Errorf("Learning batch exceeds limit.")
	}
	now = now.UTC()
	stamp := now.Format(time.RFC3339Nano)
	key := fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("local-v2-gen1\n%s\n%s\n%d\n%d\n%s\n%t", inference.Builtin().ID, source, policy.LearningGeneration, policy.MinimumRequests, policy.Window, policy.ExpectLocalAssets))))
	if err := stateDB.DB.Exec("BEGIN IMMEDIATE"); err != nil {
		return "", err
	}
	defer stateDB.DB.Exec("ROLLBACK")
	rows, err := stateDB.DB.Query("SELECT key,started,profile FROM local_learning WHERE id=1")
	if err != nil {
		return "", err
	}
	start := now
	frozen := ""
	if len(rows) == 0 || rows[0][0] != key {
		if err = stateDB.clearLearning(); err != nil {
			return "", err
		}
		if err = stateDB.DB.Exec("INSERT INTO local_learning VALUES(1,?,?,?)", key, stamp, ""); err != nil {
			return "", err
		}
	} else {
		start, err = time.Parse(time.RFC3339Nano, rows[0][1])
		if err != nil || now.Before(start) {
			return "", fmt.Errorf("Invalid learning clock or start time.")
		}
		frozen = rows[0][2]
	}
	if frozen != "" {
		var profile inference.LocalProfile
		if err = json.Unmarshal([]byte(frozen), &profile); err != nil || profile.Schema != 1 || profile.Samples < 24 || profile.Hours < 6 || profile.Sources < 4 || profile.Networks < 3 {
			return "", fmt.Errorf("Invalid local profile.")
		}
		for index := range ds {
			if vector, ok := inference.LocalMeasurements(ds[index].Features, policy.MinimumRequests, policy.ExpectLocalAssets); ok {
				anomalies := profile.Anomalies(vector)
				ds[index].Features.LocalAnomalies = anomalies
				if len(anomalies) > 0 {
					ds[index].Reasons = append(ds[index].Reasons, "Local baseline deviation: "+strings.Join(anomalies, ", ")+". This is an advisory anomaly, not AI attribution or a firewall decision.")
				}
			}
		}
		if err = stateDB.Status("inference_learning_quality", profile.Quality); err != nil {
			return "", err
		}
		if err = stateDB.learningProgress(profile.Samples, profile.Sources, profile.Networks, profile.Hours, profile.Days, now.Sub(start), policy.FinishLearning, true, false); err != nil {
			return "", err
		}
		return stateDB.commitLearning(summariseLocalLearning(profile, policy))
	}
	var learningTotals learningCounts
	stats, err := stateDB.DB.Query("SELECT counters FROM local_learning_counts WHERE id=1")
	if err != nil {
		return "", err
	}
	if len(stats) > 0 {
		if err = json.Unmarshal([]byte(stats[0][0]), &learningTotals); err != nil {
			return "", err
		}
	}
	for index := range ds {
		if err = stateDB.considerSample(&ds[index], start, now, policy, &learningTotals); err != nil {
			return "", err
		}
	}
	hits, err := stateDB.DB.Query(`SELECT DISTINCT ip FROM local_learning_samples
        WHERE ip IN (SELECT ip FROM ai_evidence WHERE observed>=? UNION SELECT ip FROM bans)`, start.Format(time.RFC3339))
	if err != nil {
		return "", err
	}
	for _, hit := range hits {
		if err = stateDB.rejectSource(hit[0], &learningTotals); err != nil {
			return "", err
		}
	}
	deadline := start.Add(learningPeriod)
	due := policy.FinishLearning || !now.Before(deadline)
	if due && len(excluded) != 0 {
		clients, queryErr := stateDB.DB.Query("SELECT DISTINCT ip FROM local_learning_samples")
		if queryErr != nil {
			return "", queryErr
		}
		for _, row := range clients {
			addr, addressErr := netip.ParseAddr(row[0])
			if addressErr != nil {
				return "", addressErr
			}
			for _, prefix := range excluded {
				if prefix.Contains(addr) {
					if err = stateDB.rejectSource(row[0], &learningTotals); err != nil {
						return "", err
					}
					break
				}
			}
		}
	}
	counts, err := stateDB.DB.Query(`SELECT count(*), count(DISTINCT hour), count(DISTINCT substr(hour,1,10)),
        (SELECT count(*) FROM local_learning_rejected), count(DISTINCT ip), count(DISTINCT network)
        FROM local_learning_samples`)
	if err != nil {
		return "", err
	}
	sampleCount, _ := strconv.Atoi(counts[0][0])
	hourCount, _ := strconv.Atoi(counts[0][1])
	days, _ := strconv.Atoi(counts[0][2])
	rejectedCount, _ := strconv.Atoi(counts[0][3])
	sources, _ := strconv.Atoi(counts[0][4])
	networks, _ := strconv.Atoi(counts[0][5])
	counters, err := json.Marshal(learningTotals)
	if err != nil {
		return "", err
	}
	if err = stateDB.DB.Exec("INSERT OR REPLACE INTO local_learning_counts VALUES(1,?)", string(counters)); err != nil {
		return "", err
	}
	quality := learningTotals.summary(sampleCount, sources, networks)
	if err = stateDB.Status("inference_learning_quality", quality); err != nil {
		return "", err
	}
	status := fmt.Sprintf("Learning: %d eligible of 24 required IP-hour samples. IPs %d/4, networks %d/3, UTC hours %d/6.", sampleCount, sources, networks, hourCount)
	if policy.FinishLearning {
		status += " Early completion requested."
	} else {
		status += fmt.Sprintf(" Days observed %d/5. Earliest automatic completion %s.", days, deadline.Format(time.RFC3339))
	}
	if rejectedCount >= 4096 {
		status = "Learning paused. The rejected address limit was reached. Review traffic and reset the local profile."
	} else if (policy.FinishLearning || (due && days >= 5)) && sampleCount >= 24 && hourCount >= 6 && sources >= 4 && networks >= 3 {
		raw, profileErr := stateDB.DB.Query("SELECT vector FROM local_learning_samples ORDER BY hour,ip")
		if profileErr != nil {
			return "", profileErr
		}
		vs := make([]inference.LocalVector, 0, len(raw))
		for _, row := range raw {
			var vector inference.LocalVector
			if profileErr = json.Unmarshal([]byte(row[0]), &vector); profileErr != nil {
				return "", profileErr
			}
			vs = append(vs, vector)
		}
		profile, profileErr := inference.FitLocal(vs, hourCount)
		if profileErr != nil {
			return "", profileErr
		}
		profile.Days = days
		profile.Sources, profile.Networks, profile.Quality = sources, networks, quality
		profileData, profileErr := json.Marshal(profile)
		if profileErr != nil {
			return "", profileErr
		}
		if err = stateDB.DB.Exec("UPDATE local_learning SET profile=? WHERE id=1", string(profileData)); err != nil {
			return "", err
		}
		for _, query := range []string{"DELETE FROM local_learning_samples", "DELETE FROM local_learning_rejected"} {
			if err = stateDB.DB.Exec(query); err != nil {
				return "", err
			}
		}
		status = summariseLocalLearning(profile, policy)
	} else if due {
		status += " Still learning due to insufficient eligible observations."
		if sources < 4 || networks < 3 {
			status += " Waiting for more independent source addresses and networks."
		}
	}
	if err = stateDB.learningProgress(sampleCount, sources, networks, hourCount, days, now.Sub(start), policy.FinishLearning, strings.HasPrefix(status, "Local model active."), rejectedCount >= 4096); err != nil {
		return "", err
	}
	return stateDB.commitLearning(status)
}

func summariseLocalLearning(profile inference.LocalProfile, policy config.InferencePolicy) string {
	return fmt.Sprintf("Local model active. Training complete. IP-hour samples %d, UTC hours %d, days %d. Generation %d. Advisory only.", profile.Samples, profile.Hours, profile.Days, policy.LearningGeneration)
}

func (stateDB *State) commitLearning(status string) (string, error) {
	if err := stateDB.Status("inference_learning", status); err != nil {
		return "", err
	}
	if err := stateDB.DB.Exec("COMMIT"); err != nil {
		return "", err
	}
	return status, nil
}

func (stateDB *State) learningProgress(samples, ips, networks, hours, days int, elapsed time.Duration, early, active, paused bool) error {
	pct := min(100, samples*100/24, ips*100/4, networks*100/3, hours*100/6)
	message := fmt.Sprintf("IP-hour samples %d/24, addresses %d/4, networks %d/3, UTC hours %d/6.", samples, ips, networks, hours)
	state := "Learning typical HTTP behaviour."
	if active {
		pct = 100
		state = "Active. Saved local HTTP profile."
		message += fmt.Sprintf(" Observed days %d.", days)
	} else {
		if early {
			message += " Early completion requested."
		} else {
			elapsedPct := int(min(elapsed, learningPeriod) * 100 / learningPeriod)
			pct = min(pct, days*100/5, elapsedPct)
			message += fmt.Sprintf(" UTC dates %d/5. Week elapsed %d%%.", days, elapsedPct)
		}
		pct = min(pct, 99)
		if paused {
			state = "Paused. Review the rejected sources."
		}
	}
	if err := stateDB.Status("inference_local_profile", state); err != nil {
		return err
	}
	if err := stateDB.Status("inference_learning_progress", fmt.Sprintf("%d%%", pct)); err != nil {
		return err
	}
	return stateDB.Status("inference_learning_requirements", message)
}
