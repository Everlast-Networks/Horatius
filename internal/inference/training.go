package inference

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
)

var labels = [3]string{"human", "conventional_bot", "ai_agent"}

const FeatureCount = 13

type Labelled struct {
	Group    string   `json:"group"`
	Split    string   `json:"split"`
	Label    string   `json:"label"`
	Features Features `json:"features"`
}
type Candidate struct {
	DatasetSHA256 string                       `json:"dataset_sha256,omitempty"`
	Schema        int                          `json:"schema"`
	Kind          string                       `json:"kind"`
	Labels        [3]string                    `json:"labels"`
	Weights       [3][FeatureCount + 1]float64 `json:"weights"`
	Calibrated    bool                         `json:"calibrated"`
	TrainingCount [3]int                       `json:"training_count"`
	TestCount     [3]int                       `json:"test_count"`
	Confusion     [3][3]int                    `json:"confusion_actual_predicted"`
}

func finite(value float64) bool { return !math.IsNaN(value) && !math.IsInf(value, 0) }

func vector(features Features) ([FeatureCount + 1]float64, error) {
	var featureVector [FeatureCount + 1]float64
	if features.HTTP < 10 || features.HTTP > 128 || features.Requests != features.HTTP || features.SSH != 0 || features.Network != 0 || features.UniquePaths < 1 || features.UniquePaths > features.HTTP || features.Errors < 0 || features.Errors > features.HTTP || features.Headless < 0 || features.HTTPAgentSamples < 0 || features.HTTPAgentSamples > features.HTTP || features.Headless > features.HTTPAgentSamples || features.AdaptiveTransitions < 0 || features.AdaptiveTransitions >= features.HTTP || features.TimingSamples < 0 || features.TimingSamples >= features.HTTP {
		return featureVector, fmt.Errorf("Training requires a valid HTTP-only window of 10 to 128 requests.")
	}
	featureVector[0] = 1
	featureVector[1] = float64(features.UniquePaths) / float64(features.HTTP)
	featureVector[2] = float64(features.Errors) / float64(features.HTTP)
	featureVector[3] = float64(features.AdaptiveTransitions) / float64(features.HTTP-1)
	if features.HTTPAgentSamples > 0 {
		featureVector[4] = float64(features.Headless) / float64(features.HTTPAgentSamples)
		featureVector[5] = 1
	}
	if features.RateHz != nil && features.GapCV != nil {
		if !finite(*features.RateHz) || !finite(*features.GapCV) || *features.RateHz <= 0 || *features.GapCV < 0 || features.TimingSamples < 9 {
			return featureVector, fmt.Errorf("Invalid timing features.")
		}
		featureVector[6] = math.Min(math.Log1p(*features.RateHz)/math.Log(101), 1)
		featureVector[7] = math.Min(*features.GapCV/5, 1)
		featureVector[8] = 1
	} else if features.RateHz != nil || features.GapCV != nil {
		return featureVector, fmt.Errorf("Incomplete timing features.")
	}
	if features.ExtraHeaderSamples < 0 || features.ExtraHeaderSamples > features.HTTP || features.CHHeadless < 0 || features.CHHeadless > features.ExtraHeaderSamples || features.LanguagePresent < 0 || features.LanguagePresent > features.ExtraHeaderSamples {
		return featureVector, fmt.Errorf("Invalid extended header features.")
	}
	if features.ExtraHeaderSamples > 0 {
		featureVector[11] = float64(features.CHHeadless) / float64(features.ExtraHeaderSamples)
		featureVector[12] = float64(features.LanguagePresent) / float64(features.ExtraHeaderSamples)
		featureVector[13] = 1
	}
	featureVector[9] = float64(features.HTTP) / 128
	if features.SampleLimit {
		featureVector[10] = 1
	}
	return featureVector, nil
}

func labelIndex(label string) int {
	for index, candidate := range labels {
		if label == candidate {
			return index
		}
	}
	return -1
}

func scores(weights [3][FeatureCount + 1]float64, featureVector [FeatureCount + 1]float64) [3]float64 {
	var logits [3]float64
	for classIndex := range logits {
		for offset, value := range featureVector {
			logits[classIndex] += weights[classIndex][offset] * value
		}
	}
	max := math.Max(logits[0], math.Max(logits[1], logits[2]))
	sum := 0.0
	for classIndex := range logits {
		logits[classIndex] = math.Exp(logits[classIndex] - max)
		sum += logits[classIndex]
	}
	for classIndex := range logits {
		logits[classIndex] /= sum
	}
	return logits
}

func (candidate Candidate) Predict(features Features) ([3]float64, error) {
	var zero [3]float64
	if candidate.Schema != 1 || candidate.Kind != "experimental-softmax" || candidate.Labels != labels || candidate.Calibrated {
		return zero, fmt.Errorf("Unsupported candidate model.")
	}
	for _, row := range candidate.Weights {
		for _, value := range row {
			if !finite(value) || math.Abs(value) > 100 {
				return zero, fmt.Errorf("Invalid model weights.")
			}
		}
	}
	featureVector, err := vector(features)
	if err != nil {
		return zero, err
	}
	return scores(candidate.Weights, featureVector), nil
}

func Fit(rows []Labelled) (Candidate, error) {
	candidate := Candidate{Schema: 1, Kind: "experimental-softmax", Labels: labels}
	if len(rows) > 20000 {
		return candidate, fmt.Errorf("Training input exceeds 20,000 observations.")
	}
	type item struct {
		features    [FeatureCount + 1]float64
		label    int
		test bool
	}
	xs := make([]item, 0, len(rows))
	groups := map[string]string{}
	var trainGroups, testGroups [3]map[string]bool
	for classIndex := range labels {
		trainGroups[classIndex] = map[string]bool{}
		testGroups[classIndex] = map[string]bool{}
	}
	for _, labelledRow := range rows {
		if labelledRow.Group == "" || len(labelledRow.Group) > 128 || (labelledRow.Split != "train" && labelledRow.Split != "test") {
			return candidate, fmt.Errorf("Each record needs an independent group and explicit train or test split.")
		}
		if split, ok := groups[labelledRow.Group]; ok && split != labelledRow.Split {
			return candidate, fmt.Errorf("A group occurs in both splits.")
		}
		groups[labelledRow.Group] = labelledRow.Split
		labelID := labelIndex(labelledRow.Label)
		if labelID < 0 {
			return candidate, fmt.Errorf("Unknown class.")
		}
		featureVector, err := vector(labelledRow.Features)
		if err != nil {
			return candidate, err
		}
		test := labelledRow.Split == "test"
		xs = append(xs, item{featureVector, labelID, test})
		if test {
			candidate.TestCount[labelID]++
			testGroups[labelID][labelledRow.Group] = true
		} else {
			candidate.TrainingCount[labelID]++
			trainGroups[labelID][labelledRow.Group] = true
		}
	}
	for classIndex := range labels {
		if candidate.TrainingCount[classIndex] < 10 || candidate.TestCount[classIndex] < 5 || len(trainGroups[classIndex]) < 2 || len(testGroups[classIndex]) < 2 {
			return candidate, fmt.Errorf("Each class requires at least 10 training and five held-out observations, with at least two independent groups in each split. More groups are needed for meaningful validation.")
		}
	}
	for iter := 0; iter < 300; iter++ {
		var grad [3][FeatureCount + 1]float64
		for _, trainingRow := range xs {
			if trainingRow.test {
				continue
			}
			probabilities := scores(candidate.Weights, trainingRow.features)
			probabilities[trainingRow.label]--
			weight := 1 / (3 * float64(candidate.TrainingCount[trainingRow.label]))
			for classIndex := range probabilities {
				for offset, value := range trainingRow.features {
					grad[classIndex][offset] += weight * probabilities[classIndex] * value
				}
			}
		}
		for classIndex := range grad {
			for offset, gradient := range grad[classIndex] {
				if offset > 0 {
					gradient += 0.01 * candidate.Weights[classIndex][offset]
				}
				candidate.Weights[classIndex][offset] -= 0.2 * gradient
			}
		}
	}
	for _, trainingRow := range xs {
		if !trainingRow.test {
			continue
		}
		probabilities := scores(candidate.Weights, trainingRow.features)
		prediction := 0
		for offset := 1; offset < len(probabilities); offset++ {
			if probabilities[offset] > probabilities[prediction] {
				prediction = offset
			}
		}
		candidate.Confusion[trainingRow.label][prediction]++
	}
	return candidate, nil
}

func (engine *Engine) LoadCandidate(path string) error {
	file, err := openLocalData(path, 1<<20)
	if err != nil {
		return err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, (1<<20)+1))
	if err != nil || len(data) > 1<<20 {
		return fmt.Errorf("Cannot read candidate model")
	}
	return engine.loadCandidateData(data)
}

func (engine *Engine) loadCandidateData(data []byte) error {
	if len(data) == 0 || len(data) > 1<<20 {
		return fmt.Errorf("Candidate model size is outside supported limits.")
	}
	var err error
	var tag struct {
		Kind string `json:"kind"`
	}
	if err = json.Unmarshal(data, &tag); err != nil {
		return err
	}
	if tag.Kind == AutomationKind {
		var model AutomationModel
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.DisallowUnknownFields()
		if err = decoder.Decode(&model); err != nil {
			return err
		}
		if !model.valid() {
			return fmt.Errorf("Invalid automation candidate model")
		}
		engine.automation = &model
		engine.candidate = nil
		return nil
	}
	var candidate Candidate
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&candidate); err != nil {
		return err
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return fmt.Errorf("Unexpected candidate data.")
	}
	if candidate.Schema != 1 || candidate.Kind != "experimental-softmax" || candidate.Labels != labels || candidate.Calibrated {
		return fmt.Errorf("Unsupported candidate model.")
	}
	for _, row := range candidate.Weights {
		for _, weight := range row {
			if !finite(weight) || math.Abs(weight) > 100 {
				return fmt.Errorf("Invalid model weights.")
			}
		}
	}
	engine.candidate = &candidate
	engine.automation = nil
	return nil
}

func (engine *Engine) CandidateDescription() string {
	if engine.automation != nil {
		return "Academic automation model loaded. Scores indicate possible automation, not AI identity."
	}
	if engine.candidate != nil {
		return "Local supervised candidate loaded. Scores are advisory."
	}
	return "No candidate loaded."
}
