package gen2

import (
	"encoding/json"
	"math"
	"testing"
)

func TestFlowParity(test *testing.T) {
	var want []float64
	if err := json.Unmarshal(file(test, "flow.json"), &want); err != nil || len(want) != 11 {
		test.Fatal(err)
	}
	featureVector, ok := FlowFeatures([8]uint64{100000, 20, 17, 3, 1, 2, 0, 20}, 250025, 50000, 1<<42)
	if !ok {
		test.Fatal("flow rejected")
	}
	for index := range featureVector {
		if math.Abs(featureVector[index]-want[index]) > 1e-12 {
			test.Fatalf("field %d got %g want %g", index, featureVector[index], want[index])
		}
	}
}
