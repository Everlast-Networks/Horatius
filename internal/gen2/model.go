package gen2

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
)

const (
	Flow         = "iot-scan-v2"
	Browser      = "browser-agent-v2"
	Historical   = "historical-robot-v2"
	Botnet       = "argus-botnet-v2"
	PortSequence = "argus-port-sequence-v2"
)

var flowNames = [...]string{"forward_packets", "reverse_packets", "forward_data", "reverse_data", "fin_count", "syn_count", "reset_count", "ack_count", "duration_us", "forward_payload", "reverse_payload"}
var browserNames = [...]string{"get", "post", "head", "other", "unique_paths", "adjacent_repeat", "method_change", "burst_100ms", "pause_2s", "gap_log_mean", "gap_log_sd", "span_log"}
var botnetNames = [...]string{"duration_us", "total_packets", "total_wire_bytes", "source_byte_fraction", "tcp", "udp", "other_protocol"}
var portSequenceNames = [...]string{"unique_ports", "adjacent_port_repeat", "tcp_ratio", "burst_100ms", "pause_2s", "gap_log_mean", "short_flow_ratio", "span_log"}
var historicalNames = [...]string{"HTTP_RESPONSE_2XX", "HTTP_RESPONSE_3XX", "HTTP_RESPONSE_4XX", "HTTP_RESPONSE_5XX", "GET_METHOD", "POST_METHOD", "HEAD_METHOD", "OTHER_METHOD", "UNASSIGNED"}

type modelFile struct {
	Schema    int       `json:"schema"`
	Kind      string    `json:"kind"`
	Mode      string    `json:"mode"`
	Features  []string  `json:"features"`
	Weights   []float64 `json:"weights"`
	Intercept *float64  `json:"intercept"`
	Threshold *float64  `json:"threshold"`
	Manifest  string    `json:"manifest_sha256"`
}

type Model struct {
	kind    string
	weights []float64
	bias    float64
}

func invalid() error { return errors.New("invalid Horatius research candidate") }

func Load(data []byte, expected [32]byte) (*Model, error) {
	if len(data) > 100*1024 || sha256.Sum256(data) != expected {
		return nil, invalid()
	}
	fields := json.NewDecoder(bytes.NewReader(data))
	if !uniqueFields(fields, 0) {
		return nil, invalid()
	}
	var encodedModel modelFile
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&encodedModel) != nil || decoder.Decode(new(any)) != io.EOF {
		return nil, invalid()
	}
	if encodedModel.Schema != 2 || encodedModel.Mode != "research" || encodedModel.Intercept == nil || encodedModel.Threshold == nil {
		return nil, invalid()
	}
	if *encodedModel.Threshold <= 0 || *encodedModel.Threshold >= 1 || math.Abs(*encodedModel.Intercept) > 1e8 {
		return nil, invalid()
	}
	if manifestDigest, err := hex.DecodeString(encodedModel.Manifest); err != nil || len(manifestDigest) != 32 {
		return nil, invalid()
	}
	var names []string
	switch encodedModel.Kind {
	case Flow:
		names = flowNames[:]
	case Browser:
		names = browserNames[:]
	case Historical:
		names = historicalNames[:]
	case Botnet:
		names = botnetNames[:]
	case PortSequence:
		names = portSequenceNames[:]
	default:
		return nil, invalid()
	}
	if len(encodedModel.Features) != len(names) || len(encodedModel.Weights) != len(names) {
		return nil, invalid()
	}
	for index, name := range names {
		if encodedModel.Features[index] != name || math.Abs(encodedModel.Weights[index]) > 1e8 {
			return nil, invalid()
		}
	}
	return &Model{encodedModel.Kind, encodedModel.Weights, *encodedModel.Intercept}, nil
}

func (model *Model) Score(kind string, featureVector []float64) (float64, bool) {
	if model == nil || kind != model.kind || len(featureVector) != len(model.weights) {
		return 0, false
	}
	score := model.bias
	for index, value := range featureVector {
		if !(value >= 0 && value <= 1) {
			return 0, false
		}
		score += model.weights[index] * value
	}

	if ((kind == Browser || kind == Historical) && !unitSum(featureVector[:4])) || (kind == Historical && !unitSum(featureVector[4:8])) {
		return 0, false
	}
	if kind == Botnet && math.Abs(featureVector[4]+featureVector[5]+featureVector[6]-1) > 0.001 {
		return 0, false
	}
	if score < 0 {
		exponential := math.Exp(score)
		return exponential / (1 + exponential), true
	}
	return 1 / (1 + math.Exp(-score)), true
}

func unitSum(values []float64) bool { return math.Abs(values[0]+values[1]+values[2]+values[3]-1) <= 0.001 }

func (model *Model) Kind() string { return model.kind }
