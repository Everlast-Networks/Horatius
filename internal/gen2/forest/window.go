package forest

import "crypto/rand"

type Request struct {
	Millis int64  `json:"millis"`
	Method string `json:"method"`
	Path   string `json:"escaped_path"`
}

func Window(requests []Request, end int64) []float64 {
	if len(requests) != width || end <= 0 {
		return nil
	}
	var key [32]byte
	rand.Read(key[:])
	var rows [width]sample
	for index, request := range requests {
		if request.Millis > end || request.Path == "" || request.Path[0] != '/' {
			return nil
		}
		requestSample, ok := summarise(Event{request.Millis, request.Method, request.Path}, key[:])
		if !ok {
			return nil
		}
		rows[index] = requestSample
	}
	if end-rows[width-1].ms > 1800000 {
		return nil
	}
	return features(rows[:])
}
