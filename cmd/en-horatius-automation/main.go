package main

import (
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"en-horatius/internal/inference"
	"encoding/json"
	"fmt"
	"io"
	"os"
)

func die(err error) { fmt.Fprintln(os.Stderr, err); os.Exit(1) }

func main() {
	if len(os.Args) != 2 {
		die(fmt.Errorf("Usage: en-horatius-automation simple_features.csv"))
	}
	file, err := os.Open(os.Args[1])
	if err != nil {
		die(err)
	}
	defer file.Close()
	st, err := file.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > 32<<20 {
		die(fmt.Errorf("Expected a regular CSV up to 32 MiB"))
	}
	data, err := io.ReadAll(io.LimitReader(file, (32<<20)+1))
	if err != nil || len(data) > 32<<20 {
		die(fmt.Errorf("Cannot read CSV"))
	}
	if fmt.Sprintf("%x", md5.Sum(data)) != "08c9b2efeddd5c15e1e4f66d127408f8" {
		die(fmt.Errorf("CSV checksum differs from reviewed Zenodo record 3477932"))
	}
	model, err := inference.FitAutomation(bytes.NewReader(data))
	if err != nil {
		die(err)
	}
	model.DatasetSHA256 = fmt.Sprintf("%x", sha256.Sum256(data))
	out := json.NewEncoder(os.Stdout)
	out.SetIndent("", "  ")
	if err = out.Encode(model); err != nil {
		die(err)
	}
}
