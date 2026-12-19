package store

import (
	"en-horatius/internal/config"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRotationAndReadOnly(test *testing.T) {
	cfg := config.Config{LogDir: test.TempDir(), Rotation: "manual", RetentionDays: 90, MaxMiB: 1}
	logger, err := OpenLogger(cfg)
	if err != nil {
		test.Fatal(err)
	}
	defer logger.Close()
	if err = logger.Write(Event{Engine: "IRE", Action: "detected", Message: "test"}); err != nil {
		test.Fatal(err)
	}
	if err = logger.Rotate(); err != nil {
		test.Fatal(err)
	}
	if err = logger.Write(Event{Engine: "AIE", Action: "updated", Message: "next"}); err != nil {
		test.Fatal(err)
	}
	entries, _ := os.ReadDir(filepath.Join(cfg.LogDir, "archive"))
	var archive string
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".db") {
			archive = filepath.Join(cfg.LogDir, "archive", entry.Name())
		}
	}
	if archive == "" {
		test.Fatal("archive absent")
	}
	if err = VerifyArchive(archive); err != nil {
		test.Fatal(err)
	}
	rows, err := ReadLogs(archive, 10)
	if err != nil || len(rows) != 1 || rows[0][5] != "test" {
		test.Fatalf("archive %v %v", rows, err)
	}
	rows, err = ReadLogs(filepath.Join(cfg.LogDir, "en-horatius-log.db"), 10)
	if err != nil || len(rows) != 1 || rows[0][5] != "next" {
		test.Fatalf("active %v %v", rows, err)
	}
}

func TestSizeRotation(test *testing.T) {
	cfg := config.Config{LogDir: test.TempDir(), Rotation: "size", RetentionDays: 90, MaxMiB: 1}
	logger, err := OpenLogger(cfg)
	if err != nil {
		test.Fatal(err)
	}
	defer logger.Close()
	if err = logger.Write(Event{Message: strings.Repeat("x", 1024*1024)}); err != nil {
		test.Fatal(err)
	}
	if err = logger.Write(Event{Message: "next"}); err != nil {
		test.Fatal(err)
	}
	es, err := os.ReadDir(filepath.Join(cfg.LogDir, "archive"))
	if err != nil || len(es) < 2 {
		test.Fatalf("rotation not performed: %v %v", es, err)
	}
}
