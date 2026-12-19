package config

import (
	"en-horatius/internal/modelid"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type InferencePolicy struct {
	ModelVersion, Gen2Log           string
	CandidateModel                  string
	Mode                            string
	LearningGeneration              int
	FinishLearning                  bool
	ASNDatabase                     string
	ExpectLocalAssets               bool
	Probing                         ProbePolicy
	Enabled                         bool
	MinimumRequests, MaximumClients int
	Window, Retention               time.Duration
}

func DefaultInferrence() InferencePolicy {
	return InferencePolicy{ModelVersion: "v1", Enabled: true, Mode: "default", LearningGeneration: 1, MinimumRequests: 20, MaximumClients: 1024, Window: 15 * time.Minute, Retention: 7 * 24 * time.Hour, Probing: DefaultProbing()}
}

const InferenceDefaults = `
[detection.inference]
# Classify inbound activity locally. Experimental AI classification is advisory.
enabled = false
# default, learn, or disable
mode = "disable"
# V1 is the default. Select a verified V2 model for advisory scores. Gen1 continues to protect the training pool.
model_version = "v1"
# Supply complete windows from a trusted local producer only.
gen2_log = ""
learning_generation = 1
finish_learning = false
minimum_requests = 20
maximum_clients = 1024
observation_window = "15m"
retention = "168h"
# Optional local routing prefix database. No remote lookups.
asn_database = ""
# Empty uses the embedded Gen1 automation model. Optional absolute path overrides it.
# All model scores are advisory.
candidate_model = ""
# Enable only for web applications that normally load local assets.
expect_local_assets = false
` + ProbingDefaults

func (policy *InferencePolicy) setting(key, value string) error {
	var err error
	switch key {
	case "model_version":
		policy.ModelVersion, err = strconv.Unquote(value)
	case "gen2_log":
		policy.Gen2Log, err = strconv.Unquote(value)
	case "candidate_model":
		policy.CandidateModel, err = strconv.Unquote(value)
	case "mode":
		policy.Mode, err = strconv.Unquote(value)
	case "learning_generation":
		policy.LearningGeneration, err = strconv.Atoi(value)
	case "finish_learning":
		policy.FinishLearning, err = strconv.ParseBool(value)
	case "asn_database":
		policy.ASNDatabase, err = strconv.Unquote(value)
	case "expect_local_assets":
		policy.ExpectLocalAssets, err = strconv.ParseBool(value)
	case "enabled":
		policy.Enabled, err = strconv.ParseBool(value)
	case "minimum_requests":
		policy.MinimumRequests, err = strconv.Atoi(value)
	case "maximum_clients":
		policy.MaximumClients, err = strconv.Atoi(value)
	case "observation_window", "retention":
		var durationText string
		durationText, err = strconv.Unquote(value)
		if err != nil {
			return err
		}
		duration, err := time.ParseDuration(durationText)
		if err != nil {
			return err
		}
		if key == "retention" {
			policy.Retention = duration
		} else {
			policy.Window = duration
		}
	default:
		return fmt.Errorf("Unknown inference setting %s", key)
	}
	return err
}

func (policy InferencePolicy) Active() bool { return policy.Enabled && policy.Mode != "disable" }

func (policy InferencePolicy) validate() error {
	if !modelid.Valid(policy.ModelVersion) {
		return fmt.Errorf("Select v1, v2 or a verified catalogue entry.")
	}
	if path := policy.Gen2Log; path != "" && (!filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsAny(path, "\r\n\x00") || len(path) > 4096) {
		return fmt.Errorf("Use an absolute path for the Gen2 log.")
	}
	if policy.Mode != "default" && policy.Mode != "learn" && policy.Mode != "disable" {
		return fmt.Errorf("Choose default, learn or disable inference.")
	}
	if policy.LearningGeneration < 1 || policy.LearningGeneration > 1000000 {
		return fmt.Errorf("Invalid learning generation.")
	}
	if policy.CandidateModel != "" && (!filepath.IsAbs(policy.CandidateModel) || filepath.Clean(policy.CandidateModel) != policy.CandidateModel || strings.ContainsAny(policy.CandidateModel, "\r\n\x00")) {
		return fmt.Errorf("Use an absolute candidate model path.")
	}
	if policy.ASNDatabase != "" && (!filepath.IsAbs(policy.ASNDatabase) || filepath.Clean(policy.ASNDatabase) != policy.ASNDatabase || strings.ContainsAny(policy.ASNDatabase, "\r\n\x00")) {
		return fmt.Errorf("Use an absolute ASN database path.")
	}
	if policy.MinimumRequests < 10 || policy.MinimumRequests > 128 || policy.MaximumClients < 16 || policy.MaximumClients > 2048 || policy.Window < time.Minute || policy.Window > time.Hour || policy.Retention < time.Hour || policy.Retention > 30*24*time.Hour {
		return fmt.Errorf("Inference settings are outside supported limits.")
	}
	return policy.Probing.validate(policy.Window)
}
