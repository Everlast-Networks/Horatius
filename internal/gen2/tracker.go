package gen2

import (
	"crypto/sha256"
	"encoding/json"
	"time"
)

type prior struct {
	strong bool
	end    int64
	id     [32]byte
}

type Tracker struct {
	pending map[[32]byte]prior
}

func (tracker *Tracker) Expire(now int64) {
	for key, prior := range tracker.pending {
		if now-prior.end > 1800000 {
			delete(tracker.pending, key)
		}
	}
}

func (tracker *Tracker) Evaluate(engine *Engine, batch Batch, verified bool, now time.Time, offline bool, limit int) Result {
	result := engine.Evaluate(batch, verified, now, offline)
	if !verified || batch.Kind != Agent || engine == nil || engine.agent == nil || engine.agent.Schema < 22 {
		return result
	}
	data, _ := json.Marshal([]any{batch.Scope, batch.SourceIP})
	key := sha256.Sum256(data)
	if result.Score == nil || batch.WindowID == "" || len(batch.WindowID) > 128 || batch.SourceIP == "" {
		delete(tracker.pending, key)
		return Result{Version: result.Version, Release: result.Release, Kind: batch.Kind, Perspective: result.Perspective, Reason: "incomplete or invalid confirmation window"}
	}
	id := sha256.Sum256([]byte(batch.WindowID))
	prev, exists := tracker.pending[key]
	if exists && (prev.id == id || batch.Start < prev.end) {
		return Result{Version: result.Version, Release: result.Release, Kind: batch.Kind, Perspective: result.Perspective, Reason: "overlapping or repeated window"}
	}
	support := engine.agent.Support
	if support == 0 {
		support = *result.Threshold
	}
	strong := *result.Score >= *result.Threshold
	if *result.Score < support {
		delete(tracker.pending, key)
		return result
	}
	if exists && (strong || prev.strong) && batch.Start > prev.end && batch.Start-prev.end <= 1800000 {
		result.Pending = false
		result.assess(true)
	}
	if tracker.pending == nil {
		tracker.pending = make(map[[32]byte]prior)
	}
	if exists || len(tracker.pending) < limit {
		tracker.pending[key] = prior{strong, batch.End, id}
	}
	return result
}
