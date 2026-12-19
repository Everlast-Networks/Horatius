package gen2

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"math"
	"os"
	"testing"
)

func file(testRun testing.TB, path string) []byte {
	testRun.Helper()
	data, err := os.ReadFile("testdata/" + path)
	if err != nil {
		testRun.Fatal(err)
	}
	return data
}

func TestPythonParity(test *testing.T) {
	for dir, kind := range map[string]string{"browser-full": Browser, "flow": Flow, "botnet": Botnet, "port-sequence": PortSequence, "historical": Historical} {
		data := file(test, "../../../research/gen2-r3/"+dir+"/candidate.json")
		model, err := Load(data, sha256.Sum256(data))
		if err != nil {
			test.Fatal(err)
		}
		var vectors []struct {
			X     []float64
			Score float64
		}
		if err = json.Unmarshal(file(test, "../../../research/gen2-r3/"+dir+"/vectors.json"), &vectors); err != nil || len(vectors) < 1 {
			test.Fatal(err)
		}
		for _, testCase := range vectors {
			got, ok := model.Score(kind, testCase.X)
			if !ok || math.Abs(got-testCase.Score) > 1e-12 {
				test.Fatalf("%s: %.16g vs %.16g", dir, got, testCase.Score)
			}
			if _, ok = model.Score("wrong-kind", testCase.X); ok {
				test.Fatal("kind mismatch")
			}
			testCase.X[0] = math.NaN()
			if _, ok = model.Score(kind, testCase.X); ok {
				test.Fatal("accepted NaN")
			}
		}
	}
}

func TestReject(test *testing.T) {
	data := file(test, "../../../research/gen2-r3/browser-full/candidate.json")
	if _, err := Load(data, [32]byte{}); err == nil {
		test.Fatal("untrusted digest")
	}
	for _, bad := range [][]byte{bytes.Replace(data, []byte(`"schema":2`), []byte(`"schema":2,"schema":2`), 1), bytes.Replace(data, []byte(`"weights":[`), []byte(`"weights":[null,`), 1), append(bytes.Clone(data), []byte("{}")...), bytes.Replace(data, []byte("research"), []byte("enforce"), 1), bytes.Replace(data, []byte("get"), []byte("other"), 1), bytes.Replace(data, []byte(`"schema":2`), []byte(`"schema":1`), 1), []byte("{}")} {
		if _, err := Load(bad, sha256.Sum256(bad)); err == nil {
			test.Fatal("accepted invalid model")
		}
	}
}

func events(count int) []Request {
	requests := make([]Request, count)
	for index := range requests {
		requests[index] = Request{1700000000000 + int64(index*index*18), []string{"GET", "POST", "HEAD", "OPTIONS"}[index%4], [16]byte{byte(index%6 + 1)}}
	}
	return requests
}

func TestWindow(test *testing.T) {
	var want []float64
	if err := json.Unmarshal(file(test, "window.json"), &want); err != nil || len(want) != 12 {
		test.Fatal(err)
	}
	requests := events(20)
	featureVector, ok := Window(requests)
	if !ok {
		test.Fatal("window")
	}
	for index := range featureVector {
		if math.Abs(featureVector[index]-want[index]) > 1e-12 {
			test.Fatal(index, featureVector[index], want[index])
		}
	}
	for _, count := range []int{0, 19, 129} {
		if _, ok := Window(events(count)); ok {
			test.Fatal(count)
		}
	}
	requests[1].Millis = requests[0].Millis - 1
	if _, ok := Window(requests); ok {
		test.Fatal("out of order")
	}
	if _, ok := FlowFeatures([8]uint64{}, 0, 0, 0); ok {
		test.Fatal("empty flow")
	}
}

func BenchmarkWindowAndScore(benchmark *testing.B) {
	data := file(benchmark, "../../../research/gen2-r3/browser-full/candidate.json")
	model, err := Load(data, sha256.Sum256(data))
	if err != nil {
		benchmark.Fatal(err)
	}
	requests := events(128)
	benchmark.ReportAllocs()
	benchmark.ResetTimer()
	for index := 0; index < benchmark.N; index++ {
		featureVector, ok := Window(requests)
		if !ok {
			benchmark.Fatal("window")
		}
		if _, ok := model.Score(Browser, featureVector[:]); !ok {
			benchmark.Fatal("score")
		}
	}
}
