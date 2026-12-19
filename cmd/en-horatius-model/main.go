package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"en-horatius/internal/inference"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
)

func die(err error) { fmt.Fprintln(os.Stderr, err); os.Exit(1) }

func decode(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return fmt.Errorf("Unexpected trailing JSON.")
	}
	return nil
}

func main() {
	if len(os.Args) != 2 {
		die(fmt.Errorf("Usage: en-horatius-model LABELLED.jsonl (writes a candidate model and held-out confusion matrix to stdout)"))
	}
	file, err := os.Open(os.Args[1])
	if err != nil {
		die(err)
	}
	defer file.Close()
	st, err := file.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > 32*1024*1024 {
		die(fmt.Errorf("Use a regular training file of at most 32 MiB."))
	}
	hasher := sha256.New()
	scanner := bufio.NewScanner(io.TeeReader(io.LimitReader(file, 32*1024*1024+1), hasher))
	scanner.Buffer(make([]byte, 4096), 64*1024)
	var rows []inference.Labelled
	for scanner.Scan() {
		if len(rows) >= 20000 {
			die(fmt.Errorf("Too many training rows."))
		}
		var labelledRow inference.Labelled
		if err = decode(scanner.Bytes(), &labelledRow); err != nil {
			die(fmt.Errorf("Row %d: %w", len(rows)+1, err))
		}
		rows = append(rows, labelledRow)
	}
	if err = scanner.Err(); err != nil {
		die(err)
	}
	model, err := inference.Fit(rows)
	if err != nil {
		die(err)
	}
	model.DatasetSHA256 = hex.EncodeToString(hasher.Sum(nil))
	out := json.NewEncoder(os.Stdout)
	out.SetIndent("", "  ")
	if err = out.Encode(model); err != nil {
		die(err)
	}
}
