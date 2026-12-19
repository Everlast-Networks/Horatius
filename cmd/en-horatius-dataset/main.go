package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"en-horatius/internal/inference"
)

const source = "local-controlled-experiments"
const paper = "independent-observations"

type session struct {
	ID     string `json:"id"`
	Group  string `json:"group"`
	Split  string `json:"split"`
	Label  string `json:"label"`
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
}
type manifest struct {
	Schema     int       `json:"schema"`
	Source     string    `json:"source"`
	Paper      string    `json:"paper"`
	Revision   string    `json:"revision"`
	Permission string    `json:"permission_evidence"`
	Sessions   []session `json:"sessions"`
}

func readBounded(path string, max int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > max {
		return nil, fmt.Errorf("Expected a bounded regular input file.")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, max+1))
	if err == nil && int64(len(data)) > max {
		err = fmt.Errorf("Input exceeds size limit.")
	}
	return data, err
}

func validHex(encoded string, length int) bool { decoded, err := hex.DecodeString(encoded); return err == nil && len(decoded) == length }

func load(path string) ([]inference.Labelled, error) {
	data, err := readBounded(path, 8<<20)
	if err != nil {
		return nil, err
	}
	var sessionManifest manifest
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&sessionManifest); err != nil {
		return nil, err
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return nil, fmt.Errorf("Unexpected trailing manifest content.")
	}
	if sessionManifest.Schema != 1 || strings.TrimSpace(sessionManifest.Source) == "" || len(sessionManifest.Source) > 1024 || strings.TrimSpace(sessionManifest.Paper) == "" || len(sessionManifest.Paper) > 1024 || (!validHex(sessionManifest.Revision, 20) && !validHex(sessionManifest.Revision, 32)) || strings.TrimSpace(sessionManifest.Permission) == "" || strings.Contains(sessionManifest.Permission, "REPLACE_WITH") || len(sessionManifest.Permission) > 4096 || len(sessionManifest.Sessions) == 0 || len(sessionManifest.Sessions) > 20000 {
		return nil, fmt.Errorf("Provide a reviewed source revision, permission record and independently labelled sessions.")
	}
	root, err := filepath.Abs(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return nil, err
	}
	ids, digests, groups := map[string]bool{}, map[string]bool{}, map[string]string{}
	rows := make([]inference.Labelled, 0, len(sessionManifest.Sessions))
	for index, session := range sessionManifest.Sessions {
		if session.ID == "" || len(session.ID) > 128 || ids[session.ID] || session.Group == "" || len(session.Group) > 128 || (session.Split != "train" && session.Split != "test") || (session.Label != "human" && session.Label != "conventional_bot" && session.Label != "ai_agent") || !validHex(session.SHA256, 32) || !filepath.IsLocal(session.File) {
			return nil, fmt.Errorf("Invalid session record %d.", index+1)
		}
		if old, ok := groups[session.Group]; ok && old != session.Split {
			return nil, fmt.Errorf("An experiment group occurs in both splits.")
		}
		groups[session.Group] = session.Split
		ids[session.ID] = true
		sessionPath := filepath.Join(root, session.File)
		real, err := filepath.EvalSymlinks(sessionPath)
		if err != nil || real != sessionPath {
			return nil, fmt.Errorf("Invalid session path at record %d.", index+1)
		}
		contents, err := readBounded(sessionPath, 1<<20)
		if err != nil {
			return nil, fmt.Errorf("Cannot read session %d: %w", index+1, err)
		}
		sum := sha256.Sum256(contents)
		digest := hex.EncodeToString(sum[:])
		if !strings.EqualFold(digest, session.SHA256) || digests[digest] {
			return nil, fmt.Errorf("Session digest mismatch or duplicate at record %d.", index+1)
		}
		digests[digest] = true
		features, err := inference.ImportHTTPWindow(contents)
		if err != nil {
			return nil, fmt.Errorf("Session %d: %w", index+1, err)
		}
		rows = append(rows, inference.Labelled{Group: session.Group, Split: session.Split, Label: session.Label, Features: features})
	}
	return rows, nil
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "Usage: en-horatius-dataset MANIFEST.json")
		os.Exit(2)
	}
	rows, err := load(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	enc := json.NewEncoder(os.Stdout)
	for _, row := range rows {
		if err = enc.Encode(row); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	fmt.Fprintf(os.Stderr, "Prepared %d labelled observation windows. Labels and permissions require independent review.\n", len(rows))
}
