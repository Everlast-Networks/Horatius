package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestManifest(test *testing.T) {
	dir := test.TempDir()
	fixture := func(name string, pathPrefix string) session {
		var builder strings.Builder
		for index := 0; index < 10; index++ {
			fmt.Fprintf(&builder, "192.0.2.1 - - [01/Jan/2026:00:00:%02d +0000] \"GET /%s/%d HTTP/1.1\" 200 12 \"-\" \"TestBrowser/1.0\"\n", index, pathPrefix, index)
		}
		data := []byte(builder.String())
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			test.Fatal(err)
		}
		return session{ID: name, Group: name, Split: "train", Label: "human", File: name, SHA256: fmt.Sprintf("%x", sha256.Sum256(data))}
	}
	firstSession, secondSession := fixture("a.log", "a"), fixture("b.log", "b")
	base := manifest{Schema: 1, Source: source, Paper: paper, Revision: strings.Repeat("a", 40), Permission: "Synthetic test fixture only", Sessions: []session{firstSession, secondSession}}
	path := filepath.Join(dir, "manifest.json")
	run := func(sessionManifest manifest, want bool) {
		test.Helper()
		data, err := json.Marshal(sessionManifest)
		if err != nil {
			test.Fatal(err)
		}
		if err = os.WriteFile(path, data, 0600); err != nil {
			test.Fatal(err)
		}
		rows, err := load(path)
		if want {
			if err != nil || len(rows) != 2 {
				test.Fatalf("Expected two rows: %v", err)
			}
		} else if err == nil {
			test.Fatal("Invalid manifest accepted")
		}
	}
	run(base, true)
	for _, tc := range []string{"digest", "duplicate", "split", "escape", "permission", "unknown label", "duplicate ID"} {
		test.Run(tc, func(test *testing.T) {
			sessionManifest := base
			sessionManifest.Sessions = append([]session(nil), base.Sessions...)
			switch tc {
			case "digest":
				sessionManifest.Sessions[0].SHA256 = strings.Repeat("0", 64)
			case "duplicate":
				sessionManifest.Sessions[1].File = firstSession.File
				sessionManifest.Sessions[1].SHA256 = firstSession.SHA256
			case "split":
				sessionManifest.Sessions[1].Group = firstSession.Group
				sessionManifest.Sessions[1].Split = "test"
			case "escape":
				sessionManifest.Sessions[0].File = "../a.log"
			case "permission":
				sessionManifest.Permission = "REPLACE_WITH_PERMISSION"
			case "unknown label":
				sessionManifest.Sessions[0].Label = "unknown"
			case "duplicate ID":
				sessionManifest.Sessions[1].ID = firstSession.ID
			}
			run(sessionManifest, false)
		})
	}
}
