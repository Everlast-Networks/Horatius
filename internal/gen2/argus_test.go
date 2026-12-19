package gen2

import (
	"crypto/sha256"
	"encoding/json"
	"math"
	"testing"
)

func TestArgusParity(test *testing.T) {
	var want []float64
	if err := json.Unmarshal(file(test, "argus.json"), &want); err != nil || len(want) != 7 {
		test.Fatal(err)
	}
	featureVector, ok := ArgusFeatures(1234567, 34, 56789, 12345, 6)
	if !ok {
		test.Fatal("invalid feature extraction")
	}
	for index := range featureVector {
		if math.Abs(featureVector[index]-want[index]) > 1e-12 {
			test.Fatal(index, featureVector[index], want[index])
		}
	}
	if _, ok := ArgusFeatures(1, 2, 3, 4, 6); ok {
		test.Fatal("accepted inconsistent source bytes")
	}
	if _, ok := ArgusFeatures(1, 0, 3, 2, 6); ok {
		test.Fatal("accepted empty flow")
	}
}

func TestArgusModel(test *testing.T) {
	data := []byte(`{"schema":2,"kind":"argus-botnet-v2","mode":"research","features":["duration_us","total_packets","total_wire_bytes","source_byte_fraction","tcp","udp","other_protocol"],"weights":[0,0,0,0,1,0,0],"intercept":0,"threshold":0.8,"manifest_sha256":"0000000000000000000000000000000000000000000000000000000000000000"}`)
	model, err := Load(data, sha256.Sum256(data))
	if err != nil {
		test.Fatal(err)
	}
	featureVector, _ := ArgusFeatures(1, 2, 3, 2, 6)
	score, ok := model.Score(Botnet, featureVector[:])
	if !ok || math.Abs(score-1/(1+math.Exp(-1))) > 1e-12 {
		test.Fatal(score, ok)
	}
	featureVector[5] = 1
	if _, ok := model.Score(Botnet, featureVector[:]); ok {
		test.Fatal("accepted an invalid protocol")
	}
	if _, ok := model.Score(Flow, featureVector[:]); ok {
		test.Fatal("accepted an incorrect kind")
	}
}

func TestPortWindow(test *testing.T) {
	var want []float64
	if err := json.Unmarshal(file(test, "port-window.json"), &want); err != nil || len(want) != 8 {
		test.Fatal(err)
	}
	events := make([]PortObservation, 20)
	for index := range events {
		proto := uint8(17)
		if index%2 == 1 {
			proto = 6
		}
		events[index] = PortObservation{1710000000000 + int64(index*index*15), uint16(index % 7), proto, uint64(index * 10000)}
	}
	featureVector, ok := PortWindow(events)
	if !ok {
		test.Fatal("window")
	}
	for index := range featureVector {
		if math.Abs(featureVector[index]-want[index]) > 1e-12 {
			test.Fatal(index, featureVector[index], want[index])
		}
	}
	events[1].Millis = events[0].Millis - 1
	if _, ok := PortWindow(events); ok {
		test.Fatal("accepted reverse time order")
	}
}
