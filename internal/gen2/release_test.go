package gen2

import (
	"bytes"
	"encoding/json"
	"math"
	"os"
	"sync"
	"testing"
	"testing/fstest"
	"time"
)

func TestReleaseParity(test *testing.T) {
	engine := New()
	if len(engine.Kinds()) != 5 {
		test.Fatal(engine.Kinds())
	}
	for _, dir := range []string{"browser-full", "flow", "botnet", "port-sequence", "historical"} {
		base := "../../research/gen2-r3/" + dir + "/"
		var meta struct{ Kind string }
		data, err := os.ReadFile(base + "candidate.json")
		if err != nil || json.Unmarshal(data, &meta) != nil {
			test.Fatal(dir, err)
		}
		release, err := embedded.ReadFile("embedded/" + meta.Kind + ".json")
		if err != nil || !bytes.Equal(data, release) {
			test.Fatal("wrong release", dir)
		}
		var vectors []struct {
			X     []float64
			Score float64
		}
		vectorData, err := os.ReadFile(base + "vectors.json")
		if err != nil || json.Unmarshal(vectorData, &vectors) != nil || len(vectors) == 0 {
			test.Fatal(dir, err)
		}
		for _, row := range vectors {
			got, ok := engine.ScoreGen2(meta.Kind, row.X, true)
			if !ok || math.Abs(got-row.Score) > 1e-12 {
				test.Fatal(dir, row.Score, got)
			}
			if meta.Kind == Historical || meta.Kind == Flow {
				if _, ok := engine.ScoreGen2(meta.Kind, row.X, false); ok {
					test.Fatal("offline model accepted a live record")
				}
			}
		}
	}
}

func TestDamagedSlot(test *testing.T) {
	fs := fstest.MapFS{}
	for kind := range pins {
		name := "embedded/" + kind + ".json"
		raw, _ := embedded.ReadFile(name)
		fs[name] = &fstest.MapFile{Data: raw}
	}
	fs["embedded/"+Browser+".json"] = fs["embedded/"+Flow+".json"]
	delete(fs, "embedded/"+Botnet+".json")
	fs["embedded/"+Historical+".json"] = &fstest.MapFile{Data: []byte("{}")}
	engine := loadBundle(fs)
	if len(engine.models) != 2 || engine.models[PortSequence] == nil || engine.models[Flow] == nil {
		test.Fatal(engine.Kinds())
	}
}

func TestClosedWindows(test *testing.T) {
	now := time.UnixMilli(1750000000000)
	engine := New()
	pathKey := "0123456789abcdef0123456789abcdef"
	batch := Batch{Kind: Browser, Complete: true, Scope: Scope{"tenant", "service", "actor", "origin"}, End: now.UnixMilli()}
	for index := 0; index < 20; index++ {
		batch.HTTP = append(batch.HTTP, HTTPEvent{batch.End - 19000 + int64(index*1000), "GET", pathKey})
	}
	first := engine.Evaluate(batch, true, now, false)
	if first.Score == nil {
		test.Fatal(first)
	}
	var wg sync.WaitGroup
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			result := engine.Evaluate(batch, true, now, false)
			if result.Score == nil || *result.Score != *first.Score {
				test.Error(result)
			}
		}()
	}
	wg.Wait()
	if engine.Evaluate(batch, false, now, false).Score != nil || engine.Evaluate(batch, true, now.Add(61*time.Second), false).Score != nil || engine.Evaluate(batch, true, now.Add(-6*time.Second), false).Score != nil {
		test.Fatal("untrusted or stale window")
	}
	batch.Complete = false
	if engine.Evaluate(batch, true, now, false).Score != nil {
		test.Fatal("partial")
	}
	batch.Complete = true
	batch.HTTP = batch.HTTP[:19]
	if engine.Evaluate(batch, true, now, false).Score != nil {
		test.Fatal("short")
	}
	for _, raw := range []string{`{"kind":"x","kind":"y"}`, `{"kind":"x","Kind":"y"}`, `{"counts":[null]}`, `{"complete":true}{}`, `{"extra":"x"}`} {
		if _, err := Decode([]byte(raw)); err == nil {
			test.Fatal(raw)
		}
	}
}

func TestTransportChecks(test *testing.T) {
	engine := New()
	zero := uint64(0)
	count := uint64(100)
	batch := Batch{Kind: Flow, End: 12345, Scope: Scope{"a", "b", "c", "d"}, Complete: true, Flow: &FlowRecord{[]uint64{2, 1, 1, 0, 0, 1, 0, 1}, &count, &count, &zero}}
	if engine.Evaluate(batch, true, time.Time{}, true).Score == nil {
		test.Fatal("valid flow")
	}
	batch.Flow.Reverse = nil
	if engine.Evaluate(batch, true, time.Time{}, true).Score != nil {
		test.Fatal("invented zero")
	}
	batch.Flow = nil
	batch.Kind = Botnet
	proto := uint8(6)
	batch.Argus = &Argus{&count, 3, 150, &count, &proto}
	if engine.Evaluate(batch, true, time.Time{}, true).Score == nil {
		test.Fatal("valid Argus")
	}
	batch.Argus = nil
	batch.Kind = PortSequence
	for index := 0; index < 20; index++ {
		batch.Ports = append(batch.Ports, Port{int64(1000 + index), 443, 6, &count})
	}
	if engine.Evaluate(batch, true, time.Time{}, true).Score == nil {
		test.Fatal("valid port sequence")
	}
	batch.Ports[1].Duration = nil
	if engine.Evaluate(batch, true, time.Time{}, true).Score != nil {
		test.Fatal("missing duration")
	}
}
