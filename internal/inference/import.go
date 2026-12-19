package inference

import (
	"bufio"
	"bytes"
	"fmt"
	"strings"
	"time"

	"en-horatius/internal/config"
	"en-horatius/internal/detect"
)

func ImportHTTPWindow(data []byte) (Features, error) {
	var empty Features
	policy := config.DefaultInferrence()
	policy.MaximumClients = 1
	policy.Probing.Mode = "observe"
	engine := New(policy)
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 4096), 64*1024)
	var first, last time.Time
	var address string
	count := 0
	for scanner.Scan() {
		count++
		observation, ok := detect.HTTP(scanner.Text())
		if !ok || observation.EventTime.IsZero() || observation.Status < 100 || observation.Status > 599 || !strings.HasPrefix(observation.Path, "/") || len(observation.Path) > 4096 || !observation.IP.IsGlobalUnicast() || count > maxSamples {
			return empty, fmt.Errorf("Invalid HTTP observation at line %d.", count)
		}
		if count == 1 {
			first, address = observation.EventTime, observation.IP.String()
		} else if observation.IP.String() != address || observation.EventTime.Before(last) || observation.EventTime.Sub(first) >= policy.Window {
			return empty, fmt.Errorf("Mixed addresses, unordered timestamps or excessive window at line %d.", count)
		}
		last = observation.EventTime
		engine.Observe(observation, last, false)
	}
	if err := scanner.Err(); err != nil {
		return empty, err
	}
	decisions := engine.Pending(last, 1)
	if count < 10 || len(decisions) != 1 || decisions[0].Features.Requests != count {
		return empty, fmt.Errorf("Use a complete window of 10 to 128 HTTP records.")
	}
	features := decisions[0].Features
	if _, err := vector(features); err != nil {
		return empty, err
	}
	return features, nil
}
