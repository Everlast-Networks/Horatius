package gen2

import "math"

type Request struct {
	Millis  int64
	Method  string
	PathKey [16]byte
}

func Window(events []Request) (featureVector [12]float64, ok bool) {
	if len(events) < 20 || len(events) > 128 {
		return featureVector, false
	}
	var logs [127]float64
	var seen [128][16]byte
	count := 0
	last := -1
	for index, request := range events {
		if request.Millis <= 0 || request.PathKey == [16]byte{} || len(request.Method) == 0 || len(request.Method) > 32 {
			return featureVector, false
		}
		for offset := 0; offset < len(request.Method); offset++ {
			if request.Method[offset] < 'A' || request.Method[offset] > 'Z' {
				return featureVector, false
			}
		}
		verb := 3
		switch request.Method {
		case "GET":
			verb = 0
		case "POST":
			verb = 1
		case "HEAD":
			verb = 2
		}
		featureVector[verb]++
		found := false
		for _, previousKey := range seen[:count] {
			if previousKey == request.PathKey {
				found = true
				break
			}
		}
		if !found {
			seen[count] = request.PathKey
			count++
		}
		if index > 0 {
			prev := events[index-1]
			gap := request.Millis - prev.Millis
			if gap < 0 || gap > 1800000 {
				return featureVector, false
			}
			if request.PathKey == prev.PathKey {
				featureVector[5]++
			}
			if verb != last {
				featureVector[6]++
			}
			if gap <= 100 {
				featureVector[7]++
			}
			if gap >= 2000 {
				featureVector[8]++
			}
			logs[index-1] = math.Log1p(float64(gap)) / 15
			featureVector[9] += logs[index-1]
		}
		last = verb
	}
	featureVector[4] = float64(count)
	for index := 0; index < 5; index++ {
		featureVector[index] /= float64(len(events))
	}
	for index := 5; index <= 9; index++ {
		featureVector[index] /= float64(len(events) - 1)
	}
	for _, logGap := range logs[:len(events)-1] {
		delta := logGap - featureVector[9]
		featureVector[10] += delta * delta
	}
	featureVector[10] = math.Sqrt(featureVector[10] / float64(len(events)-1))
	featureVector[11] = math.Log1p(float64(events[len(events)-1].Millis-events[0].Millis)) / 20
	return featureVector, true
}

func FlowFeatures(counts [8]uint64, durationUS, forwardBytes, reverseBytes uint64) (featureVector [11]float64, ok bool) {
	if counts[0] == 0 && counts[1] == 0 {
		return featureVector, false
	}
	for index, count := range counts {
		featureVector[index] = math.Log1p(float64(min(count, 65535))) / math.Log(65536)
	}
	for index, value := range [...]uint64{durationUS, forwardBytes, reverseBytes} {
		featureVector[8+index] = math.Log1p(float64(min(value, 1<<40-1))) / math.Log(1<<40)
	}
	return featureVector, true
}
