package forest

import "math"

func (model *Model) validHuman() bool {
	if model.Schema != 23 {
		return model.Kind != "horatius-agent-2.3"
	}
	if model.Kind != "horatius-agent-2.3" || model.Support <= 0 || len(model.Centres) != 48 || model.RadiusSquared <= 0 || model.RadiusSquared > float64(len(fields)) {
		return false
	}
	for _, centre := range model.Centres {
		if len(centre) != len(fields) {
			return false
		}
		for _, coordinate := range centre {
			if !(coordinate >= 0 && coordinate <= 1) {
				return false
			}
		}
	}
	return true
}

func (model *Model) HumanDistance(featureVector []float64) float64 {
	best := math.Inf(1)
	if len(featureVector) != len(fields) {
		return best
	}
	for _, centre := range model.Centres {
		sum := 0.0
		for index, coordinate := range centre {
			delta := featureVector[index] - coordinate
			sum += delta * delta
		}
		best = min(best, sum)
	}
	return math.Round(best*1e10) / 1e10
}
