package gen2

import "math"

func ArgusFeatures(durationUS, packets, totalBytes, sourceBytes uint64, protocol uint8) (featureVector [7]float64, ok bool) {
	if packets == 0 || totalBytes == 0 || sourceBytes > totalBytes {
		return featureVector, false
	}
	featureVector[0] = math.Log1p(float64(min(durationUS, 1<<40-1))) / math.Log(1<<40)
	featureVector[1] = math.Log1p(float64(min(packets, 1<<32-1))) / math.Log(1<<32)
	featureVector[2] = math.Log1p(float64(min(totalBytes, 1<<40-1))) / math.Log(1<<40)
	featureVector[3] = float64(sourceBytes) / float64(totalBytes)
	switch protocol {
	case 6:
		featureVector[4] = 1
	case 17:
		featureVector[5] = 1
	default:
		featureVector[6] = 1
	}
	return featureVector, true
}

type PortObservation struct {
	Millis          int64
	DestinationPort uint16
	Protocol        uint8
	DurationUS      uint64
}

func PortWindow(events []PortObservation) (featureVector [8]float64, ok bool) {
	eventCount := len(events)
	if eventCount < 20 || eventCount > 128 {
		return featureVector, false
	}
	var ports [128]uint16
	unique := 0
	for index, portObservation := range events {
		if portObservation.Millis <= 0 || (portObservation.Protocol != 6 && portObservation.Protocol != 17) {
			return featureVector, false
		}
		known := false
		for _, port := range ports[:unique] {
			if port == portObservation.DestinationPort {
				known = true
				break
			}
		}
		if !known {
			ports[unique] = portObservation.DestinationPort
			unique++
		}
		if portObservation.Protocol == 6 {
			featureVector[2]++
		}
		if portObservation.DurationUS <= 100000 {
			featureVector[6]++
		}
		if index > 0 {
			prev := events[index-1]
			gap := portObservation.Millis - prev.Millis
			if gap < 0 || gap > 1800000 {
				return featureVector, false
			}
			if portObservation.DestinationPort == prev.DestinationPort {
				featureVector[1]++
			}
			if gap <= 100 {
				featureVector[3]++
			}
			if gap >= 2000 {
				featureVector[4]++
			}
			featureVector[5] += math.Log1p(float64(gap)) / 15
		}
	}
	featureVector[0] = float64(unique) / float64(eventCount)
	featureVector[2] /= float64(eventCount)
	featureVector[6] /= float64(eventCount)
	for _, index := range [...]int{1, 3, 4, 5} {
		featureVector[index] /= float64(eventCount - 1)
	}
	featureVector[7] = math.Log1p(float64(events[eventCount-1].Millis-events[0].Millis)) / 20
	return featureVector, true
}
