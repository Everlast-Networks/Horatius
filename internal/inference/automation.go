package inference

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/csv"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
)

const AutomationKind = "aristotle-automation-logistic-v1"
const AutomationSource = "https://doi.org/10.5281/zenodo.3477932"
const AutomationCredit = "Athanasios Lagopoulos and Grigorios Tsoumakas, Aristotle University of Thessaloniki; Web robot detection - Server logs (CC BY 4.0)."
const automationN = 9

var automationColumns = [automationN]string{"HTTP_RESPONSE_2XX", "HTTP_RESPONSE_3XX", "HTTP_RESPONSE_4XX", "HTTP_RESPONSE_5XX", "GET_METHOD", "POST_METHOD", "HEAD_METHOD", "OTHER_METHOD", "UNASSIGNED"}

type AutomationModel struct {
	Schema        int                      `json:"schema"`
	Kind          string                   `json:"kind"`
	Source        string                   `json:"source"`
	Credit        string                   `json:"credit"`
	DatasetSHA256 string                   `json:"dataset_sha256"`
	Features      [automationN]string      `json:"features"`
	Weights       [automationN + 1]float64 `json:"weights"`
	TrainingCount [2]int                   `json:"training_count_nonrobot_robot"`
	TestCount     [2]int                   `json:"test_count_nonrobot_robot"`
	Confusion     [2][2]int                `json:"confusion_actual_predicted"`
	Excluded      int                      `json:"excluded_rows"`
	Calibrated    bool                     `json:"calibrated"`
}

func (model AutomationModel) valid() bool {
	if model.Schema != 1 || model.Kind != AutomationKind || model.Source != AutomationSource || model.Credit != AutomationCredit || model.Features != automationColumns || model.Calibrated || len(model.DatasetSHA256) != 64 {
		return false
	}
	for _, character := range model.DatasetSHA256 {
		if !strings.ContainsRune("0123456789abcdef", character) {
			return false
		}
	}
	for index := 0; index < 2; index++ {
		if model.TrainingCount[index] < 10 || model.TestCount[index] < 5 || model.Confusion[index][0] < 0 || model.Confusion[index][1] < 0 || model.Confusion[index][0]+model.Confusion[index][1] != model.TestCount[index] {
			return false
		}
	}
	for _, weight := range model.Weights {
		if !finite(weight) || math.Abs(weight) > 100 {
			return false
		}
	}
	return true
}

func automationScore(weights [automationN + 1]float64, featureVector [automationN]float64) float64 {
	score := weights[0]
	for index, value := range featureVector {
		score += weights[index+1] * value
	}
	return 1 / (1 + math.Exp(-score))
}

func (model AutomationModel) Predict(featureVector [automationN]float64) (float64, error) {
	if !model.valid() {
		return 0, fmt.Errorf("Invalid automation model")
	}
	for _, value := range featureVector {
		if !finite(value) || value < 0 || value > 1 {
			return 0, fmt.Errorf("Invalid automation features")
		}
	}
	for _, start := range []int{0, 4} {
		total := 0.0
		for _, value := range featureVector[start : start+4] {
			total += value
		}
		if math.Abs(total-1) > 1e-6 {
			return 0, fmt.Errorf("Incomplete feature group")
		}
	}
	return automationScore(model.Weights, featureVector), nil
}

func automationVector(clientState *client, features Features) ([automationN]float64, bool) {
	var featureVector [automationN]float64
	if features.HTTP < 10 || features.HTTP != features.Requests || features.SampleLimit || features.Sequence == nil || !features.Sequence.FreshTiming || !features.Sequence.OrderedTiming || features.Sequence.DistinctUserAgents != 1 || features.Sequence.UserAgentSamples != features.HTTP || features.Sequence.CombinedSamples != features.HTTP {
		return featureVector, false
	}
	if features.HTTP != clientState.count || clientState.samples[(clientState.start+clientState.count-1)%maxSamples].event.Sub(clientState.samples[clientState.start].event).Seconds() > 900 {
		return featureVector, false
	}
	for index := 0; index < clientState.count; index++ {
		currentSample := clientState.samples[(clientState.start+index)%maxSamples]
		if currentSample.status < 200 || currentSample.status >= 600 || currentSample.method == "" || !currentSample.combined {
			return featureVector, false
		}
		featureVector[currentSample.status/100-2]++
		switch currentSample.method {
		case "GET":
			featureVector[4]++
		case "POST":
			featureVector[5]++
		case "HEAD":
			featureVector[6]++
		default:
			featureVector[7]++
		}
		if !currentSample.referrer {
			featureVector[8]++
		}
	}
	for index := range featureVector {
		featureVector[index] /= float64(features.HTTP)
	}
	return featureVector, true
}

type automationRow struct {
	features    [automationN]float64
	label    int
	test bool
}

func academicLabel(label string) (int, error) {
	switch strings.ToLower(strings.TrimSpace(label)) {
	case "0", "0.0", "false", "human", "nonrobot", "non-robot":
		return 0, nil
	case "1", "1.0", "true", "robot", "bot":
		return 1, nil
	}
	return 0, fmt.Errorf("Unrecognised ROBOT value %q", label)
}

func academicVector(row []string, col map[string]int) ([automationN]float64, bool, error) {
	var featureVector [automationN]float64
	number := func(key string) (float64, error) {
		value, err := strconv.ParseFloat(strings.TrimSpace(row[col[key]]), 64)
		if err != nil || !finite(value) || value < 0 {
			return 0, fmt.Errorf("Invalid %s", key)
		}
		return value, nil
	}
	requestCount, err := number("NUMBER_OF_REQUESTS")
	if err != nil || requestCount != math.Trunc(requestCount) {
		return featureVector, false, fmt.Errorf("Invalid request count")
	}
	if requestCount < 10 || requestCount > 128 {
		return featureVector, false, nil
	}
	duration, err := number("TOTAL_DURATION")
	if err != nil {
		return featureVector, false, nil
	}
	if duration > 900 {
		return featureVector, false, nil
	}
	for index, key := range automationColumns {
		value, err := number(key)
		if err != nil {
			return featureVector, false, nil
		}
		featureVector[index] = value
	}
	statusTotal, methodTotal := 0.0, 0.0
	for index := 0; index < 4; index++ {
		statusTotal += featureVector[index]
		methodTotal += featureVector[index+4]
	}
	scale := 0.0
	for _, candidateScale := range []float64{1, 100} {
		if math.Abs(statusTotal-candidateScale) <= candidateScale*0.01 && math.Abs(methodTotal-candidateScale) <= candidateScale*0.01 {
			scale = candidateScale
		}
	}
	if scale == 0 || featureVector[8] > scale {
		return featureVector, false, nil
	}
	for index := 0; index < 4; index++ {
		featureVector[index] /= statusTotal
		featureVector[index+4] /= methodTotal
	}
	featureVector[8] /= scale
	return featureVector, true, nil
}

func FitAutomation(reader io.Reader) (AutomationModel, error) {
	model := AutomationModel{Schema: 1, Kind: AutomationKind, Source: AutomationSource, Credit: AutomationCredit, Features: automationColumns}
	csvReader := csv.NewReader(reader)
	header, err := csvReader.Read()
	if err != nil {
		return model, err
	}
	col := map[string]int{}
	for index, key := range header {
		key = strings.TrimPrefix(strings.TrimSpace(key), "\ufeff")
		if _, ok := col[key]; ok {
			return model, fmt.Errorf("Duplicate CSV column")
		}
		col[key] = index
	}
	required := append([]string{"ID", "ROBOT", "NUMBER_OF_REQUESTS", "TOTAL_DURATION"}, automationColumns[:]...)
	for _, key := range required {
		if _, ok := col[key]; !ok {
			return model, fmt.Errorf("Missing column %s", key)
		}
	}
	var rows []automationRow
	ids := map[string]bool{}
	total := 0
	for {
		row, err := csvReader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return model, err
		}
		total++
		if total > 100000 {
			return model, fmt.Errorf("Too many CSV rows")
		}
		id := strings.TrimSpace(row[col["ID"]])
		if id == "" || ids[id] {
			return model, fmt.Errorf("Missing or repeated session ID at row %d", total)
		}
		ids[id] = true
		label, err := academicLabel(row[col["ROBOT"]])
		if err != nil {
			return model, err
		}
		featureVector, ok, err := academicVector(row, col)
		if err != nil {
			return model, err
		}
		if !ok {
			model.Excluded++
			continue
		}
		var key [automationN * 8]byte
		for index, value := range featureVector {
			binary.LittleEndian.PutUint64(key[index*8:], uint64(math.Round(value*1e6)))
		}
		digest := sha256.Sum256(key[:])
		test := binary.LittleEndian.Uint64(digest[:8])%5 == 0
		rows = append(rows, automationRow{featureVector, label, test})
		if test {
			model.TestCount[label]++
		} else {
			model.TrainingCount[label]++
		}
	}
	for classIndex := 0; classIndex < 2; classIndex++ {
		if model.TrainingCount[classIndex] < 10 || model.TestCount[classIndex] < 5 {
			return model, fmt.Errorf("Insufficient accepted observations for class %d: train=%d test=%d excluded=%d", classIndex, model.TrainingCount[classIndex], model.TestCount[classIndex], model.Excluded)
		}
	}
	for iter := 0; iter < 350; iter++ {
		var gradients [automationN + 1]float64
		for _, trainingRow := range rows {
			if trainingRow.test {
				continue
			}
			delta := (automationScore(model.Weights, trainingRow.features) - float64(trainingRow.label)) / (2 * float64(model.TrainingCount[trainingRow.label]))
			gradients[0] += delta
			for offset, value := range trainingRow.features {
				gradients[offset+1] += delta * value
			}
		}
		for offset, gradient := range gradients {
			if offset > 0 {
				gradient += 0.005 * model.Weights[offset]
			}
			model.Weights[offset] -= 0.3 * gradient
		}
	}
	for _, trainingRow := range rows {
		if trainingRow.test {
			predictedClass := 0
			if automationScore(model.Weights, trainingRow.features) >= 0.5 {
				predictedClass = 1
			}
			model.Confusion[trainingRow.label][predictedClass]++
		}
	}
	return model, nil
}
