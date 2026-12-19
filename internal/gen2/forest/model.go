package forest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"slices"
)

type node struct {
	F, L, R int
	V       float64
}
type Model struct {
	Centres       [][]float64 `json:",omitempty"`
	RadiusSquared float64     `json:",omitempty"`
	Support       float64     `json:",omitempty"`
	ConfirmBelow  float64     `json:",omitempty"`
	Schema        int
	Kind          string
	Fields        []string
	Width         int
	Trees         [][]node
	Threshold     float64
	Traces        []string
}

func Parse(raw []byte) (*Model, error) {
	bad := fmt.Errorf("invalid agent forest")
	if len(raw) > 10_000_000 {
		return nil, bad
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var model Model
	if decoder.Decode(&model) != nil || decoder.Decode(new(any)) != io.EOF ||
		!compatible.MatchString(model.Kind) || len(model.Traces) == 0 ||
		!exactKeys(raw, model.Schema, model.Support) || model.Support < 0 || model.Support > model.Threshold ||
		!model.validHuman() || !validPolicy(model.Schema, model.Threshold, model.ConfirmBelow) ||
		model.Width != width || !slices.Equal(model.Fields, fields) ||
		len(model.Trees) < 1 || len(model.Trees) > 256 || model.Threshold <= 0 || model.Threshold > 1.01 {
		return nil, bad
	}
	for _, nodes := range model.Trees {
		if len(nodes) == 0 || len(nodes) > 4095 {
			return nil, bad
		}
		seen := make([]bool, len(nodes))
		seen[0] = true
		for index, treeNode := range nodes {
			if !seen[index] {
				return nil, bad
			}
			if treeNode.F == -1 {
				if treeNode.V < 0 || treeNode.V > 1 || treeNode.L != -1 || treeNode.R != -1 {
					return nil, bad
				}
				continue
			}
			if treeNode.F < 0 || treeNode.F >= len(fields) || treeNode.L <= index || treeNode.R <= index || treeNode.L >= len(nodes) || treeNode.R >= len(nodes) || treeNode.L == treeNode.R || seen[treeNode.L] || seen[treeNode.R] || treeNode.V < 0 || treeNode.V > 1 {
				return nil, bad
			}
			seen[treeNode.L], seen[treeNode.R] = true, true
		}
	}
	return &model, nil
}

func (model *Model) Score(featureVector []float64) (float64, bool) {
	if model == nil || len(featureVector) != len(fields) {
		return 0, false
	}
	for _, value := range featureVector {
		if !(value >= 0 && value <= 1) {
			return 0, false
		}
	}
	if math.Abs(featureVector[0]+featureVector[1]+featureVector[2]+featureVector[3]-1) > 1e-8 || featureVector[4] < 0.05 {
		return 0, false
	}

	total := 0.
	for _, nodes := range model.Trees {
		offset := 0
		for nodes[offset].F >= 0 {
			treeNode := nodes[offset]
			offset = treeNode.R
			if float64(float32(featureVector[treeNode.F])) <= treeNode.V {
				offset = treeNode.L
			}
		}
		total += nodes[offset].V
	}
	return math.Round(total/float64(len(model.Trees))*1e10) / 1e10, true
}
