package gen2

import (
	"encoding/hex"
	"strings"
	"time"
)

type Scope struct {
	Tenant  string `json:"tenant"`
	Service string `json:"service"`
	Actor   string `json:"actor"`
	Origin  string `json:"origin"`
}
type HTTPEvent struct {
	Millis  int64  `json:"millis"`
	Method  string `json:"method"`
	PathKey string `json:"path_key"`
}
type Port struct {
	Millis   int64   `json:"millis"`
	Port     uint16  `json:"destination_port"`
	Protocol uint8   `json:"protocol"`
	Duration *uint64 `json:"duration_us"`
}
type FlowRecord struct {
	Counts   []uint64 `json:"counts"`
	Duration *uint64  `json:"duration_us"`
	Forward  *uint64  `json:"forward_payload"`
	Reverse  *uint64  `json:"reverse_payload"`
}
type Argus struct {
	Duration *uint64 `json:"duration_us"`
	Packets  uint64  `json:"total_packets"`
	Total    uint64  `json:"total_wire_bytes"`
	Source   *uint64 `json:"source_bytes"`
	Protocol *uint8  `json:"protocol"`
}

type Batch struct {
	WindowID string      `json:"window_id"`
	SourceIP string      `json:"source_ip"`
	Kind     string      `json:"kind"`
	Scope    Scope       `json:"scope"`
	Complete bool        `json:"complete"`
	Start    int64       `json:"start_ms,omitempty"`
	End      int64       `json:"end_ms"`
	HTTP     []HTTPEvent `json:"requests,omitempty"`
	Ports    []Port      `json:"ports,omitempty"`
	Flow     *FlowRecord `json:"flow,omitempty"`
	Argus    *Argus      `json:"argus,omitempty"`
	Agent    []float64   `json:"agent_features,omitempty"`
	Ratios   []float64   `json:"ratios,omitempty"`
}
type Result struct {
	Distance    *float64 `json:"human_distance_squared,omitempty"`
	Radius      *float64 `json:"human_radius_squared,omitempty"`
	Assessment  string   `json:"assessment,omitempty"`
	AI          *bool    `json:"ai_confirmed,omitempty"`
	Version     string   `json:"version"`
	Release     string   `json:"release"`
	Kind        string   `json:"kind"`
	Perspective string   `json:"perspective"`
	Score       *float64 `json:"score_uncalibrated,omitempty"`
	Threshold   *float64 `json:"threshold,omitempty"`
	Pending     bool     `json:"needs_confirmation,omitempty"`
	Matched     *bool    `json:"agent_evidence,omitempty"`
	Reason      string   `json:"unavailable,omitempty"`
}

func validScope(scope Scope) bool {
	for _, value := range []string{scope.Tenant, scope.Service, scope.Actor, scope.Origin} {
		if strings.TrimSpace(value) == "" || len(value) > 128 || strings.ContainsAny(value, "\x00\r\n") {
			return false
		}
	}
	return true
}

func (engine *Engine) Evaluate(batch Batch, verified bool, now time.Time, offline bool) Result {
	out := Result{Version: "v2", Release: "gen2-r3", Perspective: "server", Reason: "incomplete or untrusted observation"}
	if offline {
		out.Perspective = "offline"
	}
	if !verified || !batch.Complete || !validScope(batch.Scope) || batch.End <= 0 {
		return out
	}
	if !offline {
		age := now.Sub(time.UnixMilli(batch.End))
		if age < -5*time.Second || age > time.Minute {
			out.Reason = "stale observation"
			return out
		}
	}
	inputs := 0
	for _, present := range []bool{batch.HTTP != nil, batch.Ports != nil, batch.Flow != nil, batch.Argus != nil, batch.Ratios != nil, batch.Agent != nil} {
		if present {
			inputs++
		}
	}
	if inputs != 1 {
		return out
	}
	var score float64
	var ok bool
	out.Reason = "model or required fields unavailable"
	switch batch.Kind {
	case Agent:
		score, ok = engine.ScoreGen2(Agent, batch.Agent, offline)
		if ok {
			out.Release = engine.agent.Kind
			cut := engine.agent.Threshold
			if engine.agent.Schema >= 22 && (batch.Start <= 0 || batch.Start > batch.End || batch.End-batch.Start > 19*1800000) {
				out.Reason = "invalid agent interval"
				return out
			}
			out.Pending = score >= cut && score < engine.agent.ConfirmBelow
			match := score >= cut && !out.Pending
			out.Threshold = &cut
			out.Matched = &match
			if engine.agent.Schema == 23 {
				distance, radius := engine.agent.HumanDistance(batch.Agent), engine.agent.RadiusSquared
				out.Distance, out.Radius = &distance, &radius
				out.assess(match)
			}
		}
	case Browser:
		featureVector, valid := browser(batch.HTTP, batch.End)
		if valid {
			score, ok = engine.ScoreGen2(batch.Kind, featureVector[:], offline)
		}
	case PortSequence:
		if len(batch.Ports) < 20 || len(batch.Ports) > 128 {
			return out
		}
		var lastEnd int64
		seq := make([]PortObservation, len(batch.Ports))
		for index, port := range batch.Ports {
			if port.Duration == nil || port.Port == 0 || port.Millis <= 0 || port.Millis > batch.End || *port.Duration/1000 > uint64(batch.End-port.Millis) {
				return out
			}
			lastEnd = max(lastEnd, port.Millis+int64(*port.Duration/1000))
			seq[index] = PortObservation{Millis: port.Millis, DestinationPort: port.Port, Protocol: port.Protocol, DurationUS: *port.Duration}
		}
		if featureVector, valid := PortWindow(seq); valid && batch.End-lastEnd <= 1800000 {
			score, ok = engine.ScoreGen2(batch.Kind, featureVector[:], offline)
		}
	case Botnet:
		argus := batch.Argus
		if argus == nil || argus.Duration == nil || argus.Source == nil || argus.Protocol == nil {
			return out
		}
		if featureVector, valid := ArgusFeatures(*argus.Duration, argus.Packets, argus.Total, *argus.Source, *argus.Protocol); valid {
			score, ok = engine.ScoreGen2(batch.Kind, featureVector[:], offline)
		}
	case Flow:
		flow := batch.Flow
		if flow == nil || len(flow.Counts) != 8 || flow.Duration == nil || flow.Forward == nil || flow.Reverse == nil {
			return out
		}
		counts := [8]uint64(flow.Counts)
		if counts[2] > counts[0] || counts[3] > counts[1] || (*flow.Forward > 0 && counts[2] == 0) || (*flow.Reverse > 0 && counts[3] == 0) {
			return out
		}
		for _, count := range counts[4:] {
			if count > counts[0] && count-counts[0] > counts[1] {
				return out
			}
		}
		if featureVector, valid := FlowFeatures(counts, *flow.Duration, *flow.Forward, *flow.Reverse); valid {
			score, ok = engine.ScoreGen2(batch.Kind, featureVector[:], offline)
		}
	case Historical:
		score, ok = engine.ScoreGen2(batch.Kind, batch.Ratios, offline)
	default:
		return out
	}
	out.Kind = batch.Kind
	if engine != nil && engine.external == batch.Kind {
		out.Release = "external-" + batch.Kind
	}
	if ok {
		out.Score = &score
		out.Reason = ""
	}
	return out
}

func browser(rows []HTTPEvent, end int64) ([12]float64, bool) {
	var empty [12]float64
	if len(rows) < 20 || len(rows) > 128 || end-rows[len(rows)-1].Millis > 1800000 {
		return empty, false
	}
	events := make([]Request, len(rows))
	for index, event := range rows {
		if event.Millis > end || len(event.PathKey) != 32 {
			return empty, false
		}
		events[index] = Request{Millis: event.Millis, Method: event.Method}
		if _, err := hex.Decode(events[index].PathKey[:], []byte(event.PathKey)); err != nil {
			return empty, false
		}
	}
	return Window(events)
}

func (result *Result) assess(ai bool) {
	if result.Distance == nil {
		result.Matched = &ai
		return
	}
	human := *result.Distance <= *result.Radius
	result.AI = &ai
	match := ai && !human
	result.Matched = &match
	switch {
	case ai && human:
		result.Assessment = "conflict"
	case ai:
		result.Assessment = "ai_agent"
	case result.Pending:
		result.Assessment = "unknown"
	case human:
		result.Assessment = "human_like"
	default:
		result.Assessment = "unknown"
	}
}
