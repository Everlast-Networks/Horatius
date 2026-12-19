package gen2

import (
	"embed"
	"en-horatius/internal/gen2/forest"
	"encoding/hex"
	"io/fs"
	"sort"
)

//go:embed embedded/*.json
var embedded embed.FS

var pins = map[string]string{
	"argus-botnet-v2":        "a05918df7e9b34179ffdc0d29f68b9edfe2dadfb0641980269a5cdc3eab6d4c8",
	"argus-port-sequence-v2": "308452639abd4d22c3d031dcfb106ff3e403a353da4db67b87aab1859ffe7d1d",
	"browser-agent-v2":       "30cc9e871ee581b71bef3556bb9c05ca64ca1d2da44c2f085e80ea76f5b8e16c",
	"historical-robot-v2":    "11a42af307fa673a1d7e6d04304f69f7142ac5372821e8594a04105732ee6bad",
	"iot-scan-v2":            "8d3f800a70831bad73ecef5608946a6d67031bcb8294137e0018910a9bf0afdc",
}

type Engine struct {
	models   map[string]*Model
	agent    *forest.Model
	external string
}

func New() *Engine { return loadBundle(embedded) }

func loadBundle(source fs.FS) *Engine {
	engine := &Engine{models: make(map[string]*Model)}
	for kind, digest := range pins {
		raw, err := fs.ReadFile(source, "embedded/"+kind+".json")
		pin, parseErr := hex.DecodeString(digest)
		if err != nil || parseErr != nil || len(pin) != 32 {
			continue
		}
		model, err := Load(raw, [32]byte(pin))
		if err == nil && model.Kind() == kind {
			engine.models[kind] = model
		}
	}
	return engine
}

func (engine *Engine) Kinds() []string {
	names := []string{}
	for key := range engine.models {
		names = append(names, key)
	}
	if engine.agent != nil {
		names = append(names, engine.agent.Kind)
	}
	sort.Strings(names)
	return names
}

func (engine *Engine) ScoreGen2(kind string, features []float64, offline bool) (float64, bool) {
	if engine == nil || (!offline && (kind == Historical || kind == Flow)) {
		return 0, false
	}
	if kind == Agent {
		return engine.agent.Score(features)
	}
	return engine.models[kind].Score(kind, features)
}
