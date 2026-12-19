package daemon

import (
	"en-horatius/internal/config"
	"en-horatius/internal/gen2"
	"encoding/json"
	"net/netip"
	"os"
	"testing"
	"time"
)

func TestResearchIsolation(test *testing.T) {
	cfg := config.Config{Detection: config.DefaultDetection(), Protected: []netip.Prefix{netip.MustParsePrefix("192.0.2.5/32")}}
	reader := newResearchReader(cfg)
	reader.limit = 2
	now := time.Now()
	input := func(tenant, ip string) {
		batch := gen2.Batch{WindowID: "same", Kind: gen2.Botnet, End: now.UnixMilli(), Complete: true, SourceIP: ip,
			Scope: gen2.Scope{Tenant: tenant, Service: "web", Actor: "job", Origin: "example.invalid"}}
		duration, src, proto := uint64(1200), uint64(1), uint8(6)
		batch.Argus = &gen2.Argus{Duration: &duration, Packets: 2, Total: 120, Source: &src, Protocol: &proto}
		raw, _ := json.Marshal(batch)
		reader.consume(string(raw), now)
	}
	input("ci", "192.0.2.5")
	input("ci", "192.0.2.1")
	input("ci", "192.0.2.1")
	input("backup", "192.0.2.1")
	input("monitor", "192.0.2.1")
	if reader.used != 2 || reader.duplicates != 1 || reader.overflow != 1 || reader.withheld != 3 {
		test.Fatal(reader)
	}
	now = now.Add(71 * time.Second)
	input("monitor", "192.0.2.1")
	if reader.used != 3 || reader.expired != 2 {
		test.Fatal(reader)
	}
}

func BenchmarkGen2Input(benchmark *testing.B) {
	raw, err := os.ReadFile("../../examples/gen2/browser.json")
	if err != nil {
		benchmark.Fatal(err)
	}
	reader := newResearchReader(config.Config{Detection: config.DefaultDetection()})
	now := time.UnixMilli(1750000000000)
	line := string(raw)
	benchmark.ReportAllocs()
	for benchmark.Loop() {
		clear(reader.seen)
		reader.consume(line, now)
	}
	if reader.used != uint64(benchmark.N) {
		benchmark.Fatal(reader.used)
	}
}

func TestSelectedForest(test *testing.T) {
	cfg := config.Config{Detection: config.DefaultDetection(), Protected: []netip.Prefix{netip.MustParsePrefix("192.0.2.8/32")}}
	now := time.UnixMilli(1750000000000)
	for name, pin := range map[string]string{
		"ml-horatius-v2_1-prototype.json": "f4210821c32ab0ea1f80863a4dfd98f6c7c804eb4bcbf3788f7c717bb49c6a7e",
		"ml-horatius-v2_3-prototype.json": "68c09b2bf269bdcc2ff2a6423082d70881571429187fdf46b94ade7809fb6ff7",
		"ml-horatius-v2_2-prototype.json": "4549b504796dfae79fd3c7f202977b6c310ae255eae72d14844d586cdddc602b",
	} {
		reader := newResearchReader(cfg)
		engine, err := gen2.FromFile("../../models/"+name, pin)
		if err != nil {
			test.Fatal(err)
		}
		reader.engine = engine
		featureVector := make([]float64, 48)
		featureVector[0], featureVector[4] = 1, 1
		batch := gen2.Batch{WindowID: "one", Kind: gen2.Agent, Start: now.UnixMilli() - 1000, End: now.UnixMilli(), Complete: true, Scope: gen2.Scope{Tenant: "lab", Service: "web", Actor: "session", Origin: "demo"}, SourceIP: "192.0.2.8", Agent: featureVector}
		send := func() { raw, _ := json.Marshal(batch); reader.consume(string(raw), now) }
		send()
		batch.SourceIP = "192.0.2.9"
		batch.Complete = false
		send()
		batch.Complete = true
		send()
		send()
		if (name == "ml-horatius-v2_3-prototype.json") != (len(reader.states) == 1) {
			test.Fatal(name, reader.states)
		}
		if reader.used != 1 || reader.withheld != 3 || reader.duplicates != 1 || reader.last[gen2.Agent] == "" {
			test.Fatal(name, reader)
		}
	}
}
