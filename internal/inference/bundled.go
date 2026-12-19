package inference

import (
	"embed"
	"errors"
	"fmt"
	"io/fs"
)

//go:embed models/horatius-ml-gen1.json
var releaseModels embed.FS

const BundledModelName = "horatius-ml-gen1"
const bundledPath = "models/horatius-ml-gen1.json"

func BundledAvailable() bool {
	_, err := releaseModels.ReadFile(bundledPath)
	return err == nil
}

func (engine *Engine) LoadBundled() (bool, error) {
	return engine.loadBundledFS(releaseModels)
}

func (engine *Engine) loadBundledFS(source fs.FS) (bool, error) {
	data, err := fs.ReadFile(source, bundledPath)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err = engine.loadCandidateData(data); err != nil {
		return false, err
	}
	if engine.automation == nil {
		engine.candidate = nil
		return false, fmt.Errorf("The bundled Gen1 model must use the academic automation format.")
	}
	return true, nil
}
