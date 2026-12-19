package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"time"

	"en-horatius/internal/config"
	"en-horatius/internal/gen2"
	"en-horatius/internal/store"
)

type researchReader struct {
	tracker                                       gen2.Tracker
	states                                        map[string]uint64
	indications, confirmed                        uint64
	engine                                        *gen2.Engine
	protected                                     []netip.Prefix
	seen                                          map[[32]byte]time.Time
	nextSweep                                     time.Time
	used, withheld, duplicates, overflow, expired uint64
	last                                          map[string]string
	limit                                         int
}

func newResearchReader(cfg config.Config) *researchReader {
	return &researchReader{states: make(map[string]uint64), engine: gen2.New(), protected: cfg.Exceptions(), seen: make(map[[32]byte]time.Time), last: make(map[string]string), limit: cfg.Detection.Inference.MaximumClients}
}

func (reader *researchReader) expire(now time.Time) {
	if !now.Before(reader.nextSweep) {
		for key, expiry := range reader.seen {
			if !now.Before(expiry) {
				delete(reader.seen, key)
				reader.expired++
			}
		}
		reader.tracker.Expire(now.UnixMilli())
		reader.nextSweep = now.Add(time.Second)
	}
}

func (reader *researchReader) consume(line string, now time.Time) {
	reader.withheld++
	batch, err := gen2.Decode([]byte(line))
	if err != nil || len(batch.WindowID) < 1 || len(batch.WindowID) > 128 || strings.TrimSpace(batch.WindowID) == "" {
		return
	}
	addr, err := netip.ParseAddr(batch.SourceIP)
	if err != nil || !addr.Unmap().IsGlobalUnicast() || addr.Zone() != "" {
		return
	}
	for _, prefix := range reader.protected {
		if prefix.Contains(addr.Unmap()) {
			return
		}
	}
	reader.expire(now)
	keyData, _ := json.Marshal([]any{batch.Scope, batch.Kind, batch.WindowID})
	key := sha256.Sum256(keyData)
	if _, ok := reader.seen[key]; ok {
		reader.duplicates++
		return
	}
	if len(reader.seen) >= reader.limit {
		reader.overflow++
		return
	}
	result := reader.tracker.Evaluate(reader.engine, batch, true, now, false, reader.limit)
	if result.Score == nil {
		return
	}
	reader.seen[key] = now.Add(70 * time.Second)
	reader.used++
	if result.Matched != nil {
		if *result.Score >= *result.Threshold {
			reader.indications++
		}
		if *result.Matched {
			reader.confirmed++
		}
	}
	reader.withheld--
	reader.last[batch.Kind] = fmt.Sprintf("%.12g at %s", *result.Score, now.UTC().Format(time.RFC3339))
	if result.Assessment != "" {
		reader.states[result.Assessment]++
		reader.last[batch.Kind] += " (" + result.Assessment + ")"
	}
	if result.Pending {
		reader.last[batch.Kind] += " (awaiting confirmation)"
	} else if result.Matched != nil {
		reader.last[batch.Kind] += fmt.Sprintf(" (%s, agent evidence %t)", result.Release, *result.Matched)
	}
}

func (reader *researchReader) publish(stateDB *store.State) {
	_ = stateDB.Status("inference_gen2_summary", fmt.Sprintf("Scored %d. Withheld %d. Repeated records %d. Over capacity %d. Expired identifiers %d.", reader.used, reader.withheld, reader.duplicates, reader.overflow, reader.expired))
	if _, ok := reader.last[gen2.Agent]; ok {
		_ = stateDB.Status("inference_gen2_indications", fmt.Sprintf("%d windows above the lower threshold. %d met the selected evidence rule.", reader.indications, reader.confirmed))
	}
	if len(reader.states) > 0 {
		_ = stateDB.Status("inference_gen2_hybrid", fmt.Sprintf("Windows since start. Human-like %d. AI agent %d. Conflict %d. Unknown %d. Observation only.", reader.states["human_like"], reader.states["ai_agent"], reader.states["conflict"], reader.states["unknown"]))
	}
	for kind, value := range reader.last {
		_ = stateDB.Status("inference_gen2_"+strings.ReplaceAll(kind, "-", "_"), value)
	}
}

func trustedResearchFile(st os.FileInfo, simulate bool) bool {
	sys, ok := st.Sys().(*syscall.Stat_t)
	return ok && st.Mode().IsRegular() && st.Mode().Perm()&0022 == 0 && (sys.Uid == 0 || simulate && sys.Uid == uint32(os.Geteuid()))
}

func startResearch(ctx context.Context, cfg config.Config, simulate bool, stateDB *store.State, start func(func())) {
	policy := cfg.Detection.Inference
	_ = stateDB.DB.Exec("DELETE FROM status WHERE key GLOB 'inference_gen2_*'")
	version := policy.ModelVersion
	if !cfg.Detection.Enabled || !policy.Active() {
		version = "disabled"
	}
	_ = stateDB.Status("inference_model_version", version)
	if version == "v1" || version == "disabled" {
		_ = stateDB.Status("inference_gen2_health", "Gen2 evaluation is off.")
		return
	}
	engine, err := gen2.Selected(version)
	if err != nil {
		_ = stateDB.Status("inference_gen2_health", "Selected model unavailable. Check the file, ownership, schema and SHA-256. Gen1 remains active.")
		return
	}
	reader := newResearchReader(cfg)
	reader.engine = engine
	kinds := reader.engine.Kinds()
	_ = stateDB.Status("inference_gen2_models", fmt.Sprintf("%d/5 loaded. %s. Historical and IoT comparisons run offline.", len(kinds), strings.Join(kinds, ", ")))
	reader.publish(stateDB)
	if policy.Gen2Log == "" {
		_ = stateDB.Status("inference_gen2_health", "No trusted Gen2 input configured. Standard access logs still use the existing baseline.")
		return
	}
	_ = stateDB.Status("inference_gen2_health", "Waiting for the trusted observation file.")
	start(func() {
		next := time.Time{}
		followLines(ctx, policy.Gen2Log, func(st os.FileInfo) bool { return trustedResearchFile(st, simulate) }, func(line string) {
			now := time.Now()
			reader.consume(line, now)
			if !now.Before(next) {
				reader.publish(stateDB)
				next = now.Add(time.Second)
			}
		}, func(msg string) { _ = stateDB.Status("inference_gen2_health", msg) }, func() {
			old := reader.expired
			reader.expire(time.Now())
			if old != reader.expired || (!next.IsZero() && time.Now().After(next)) {
				reader.publish(stateDB)
				next = time.Time{}
			}
		})
		reader.publish(stateDB)
		_ = stateDB.Status("inference_gen2_health", "The Gen2 reader has stopped.")
	})
}
