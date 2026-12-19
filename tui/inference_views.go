package main

import (
	"en-horatius/internal/sqlite"
	"fmt"
	"strconv"
	"strings"
	"time"
)

func inferrenceView(db *sqlite.DB, training bool) ([][]string, error) {
	rows, err := db.Query("SELECT key,value FROM status WHERE key LIKE 'inference_%' OR key IN ('status','heartbeat','http_health','detector_http_claims_seen','detector_ssh_claims_seen','detector_observations')")
	if err != nil {
		return nil, err
	}
	values := map[string]string{}
	for _, row := range rows {
		values[row[0]] = row[1]
	}
	return inferrenceRows(values, training, time.Now()), nil
}

func inferrenceRows(values map[string]string, training bool, now time.Time) [][]string {
	var out [][]string
	add := func(name, key string) {
		if values[key] != "" {
			out = append(out, []string{name, values[key]})
		}
	}
	timestamp, err := time.Parse(time.RFC3339, values["heartbeat"])
	stopped := values["status"] == "stopped" || err != nil || now.Sub(timestamp) > 90*time.Second || timestamp.After(now.Add(5*time.Second))
	if stopped {
		out = append(out, []string{"Service", "No recent running service report. These are the last saved figures."})
	}
	add("Mode", "inference_mode")
	if training {
		if values["inference_mode"] != "learn" {
			out = append(out, []string{"Training", "Inactive. Select LEARN in guided setup to collect a local profile."})
			return out
		}
		if count, err := strconv.Atoi(strings.TrimSuffix(values["inference_learning_progress"], "%")); err == nil && count >= 0 && count <= 100 {
			out = append(out, []string{"Progress", fmt.Sprintf("%d%%  %s%s", count, strings.Repeat("■", count/5), strings.Repeat("·", 20-count/5))})
		}
		add("Local profile", "inference_local_profile")
		add("Requirements", "inference_learning_requirements")
		add("Training", "inference_learning")
		add("Sample quality", "inference_learning_quality")
		add("HTTP reader", "http_health")
		if !stopped && values["detector_observations"] == "0" {
			out = append(out, []string{"Waiting", "No new records parsed. The reader starts at the end of the log."})
		}
		out = append(out, []string{"Percentage", "Shows the least complete requirement. Removing suspect samples can reduce progress."})
	} else {
		add("Model version", "inference_model_version")
		add("Gen2 models", "inference_gen2_models")
		add("Agent windows", "inference_gen2_indications")
		add("Agent forest", "inference_gen2_horatius_agent")
		add("Browser", "inference_gen2_browser_agent_v2")
		add("Argus flow", "inference_gen2_argus_botnet_v2")
		add("Port sequence", "inference_gen2_argus_port_sequence_v2")
		add("Gen2 data", "inference_gen2_health")
		add("Gen2 scores", "inference_gen2_summary")
		add("Rules", "inference_rules_model")
		add("Gen1 baseline", "inference_automation_model")
		add("Local profile", "inference_local_profile")
		add("Decisions", "inference_live_decisions")
		add("Classifications", "inference_live_classes")
		add("Model scores", "inference_live_scores")
		add("HTTP claims", "detector_http_claims_seen")
		add("SSH claims", "detector_ssh_claims_seen")
		add("Withheld", "inference_observations_withheld")
		add("Storage failures", "inference_storage_failures")
		add("Training quality", "inference_learning_quality")
		add("Health", "inference_health")
	}
	return out
}
