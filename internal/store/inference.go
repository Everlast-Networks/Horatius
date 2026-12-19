package store

import (
	"en-horatius/internal/inference"
	"encoding/json"
	"fmt"
	"time"
)

func (stateDB *State) InitialiseInferrence() error {
	for _, query := range []string{
		"CREATE TABLE IF NOT EXISTS inference_history(ip TEXT NOT NULL,hour TEXT NOT NULL,observed TEXT NOT NULL,model TEXT NOT NULL,class TEXT NOT NULL,features TEXT NOT NULL,reasons TEXT NOT NULL,PRIMARY KEY(ip,hour))",
		"CREATE INDEX IF NOT EXISTS inference_history_time ON inference_history(observed)",
	} {
		if err := stateDB.DB.Exec(query); err != nil {
			return err
		}
	}
	return stateDB.initialiseLocalLearning()
}

func (stateDB *State) SaveInferrence(decision inference.Decision) error {
	featuresJSON, err := json.Marshal(decision.Features)
	if err != nil {
		return err
	}
	reasonsJSON, err := json.Marshal(decision.Reasons)
	if err != nil {
		return err
	}
	if len(featuresJSON) > 8192 || len(reasonsJSON) > 8192 {
		return fmt.Errorf("Inference snapshot exceeded its storage limit.")
	}
	return stateDB.DB.Exec("INSERT INTO inference_history VALUES(?,?,?,?,?,?,?) ON CONFLICT(ip,hour) DO UPDATE SET observed=excluded.observed,model=excluded.model,class=excluded.class,features=excluded.features,reasons=excluded.reasons WHERE excluded.observed>=inference_history.observed", decision.IP, decision.Observed.UTC().Truncate(time.Hour).Format(time.RFC3339), decision.Observed.UTC().Format(time.RFC3339), decision.Model, decision.Class, string(featuresJSON), string(reasonsJSON))
}

func (stateDB *State) PruneInferrence(now time.Time, retention time.Duration) error {
	if err := stateDB.DB.Exec("DELETE FROM inference_history WHERE observed<?", now.UTC().Add(-retention).Format(time.RFC3339)); err != nil {
		return err
	}
	return stateDB.DB.Exec("DELETE FROM inference_history WHERE rowid IN (SELECT rowid FROM inference_history ORDER BY observed DESC,rowid DESC LIMIT -1 OFFSET 16384)")
}

func (stateDB *State) SaveInferrenceBatch(ds []inference.Decision, now time.Time, retention time.Duration) error {
	if len(ds) > 64 {
		return fmt.Errorf("Inference batch exceeds its limit.")
	}
	if err := stateDB.DB.Exec("BEGIN IMMEDIATE"); err != nil {
		return err
	}
	defer stateDB.DB.Exec("ROLLBACK")
	for _, decision := range ds {
		if err := stateDB.SaveInferrence(decision); err != nil {
			return err
		}
	}
	if err := stateDB.PruneInferrence(now, retention); err != nil {
		return err
	}
	return stateDB.DB.Exec("COMMIT")
}
