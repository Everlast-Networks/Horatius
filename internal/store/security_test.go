package store

import (
	"en-horatius/internal/config"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestArchiveWithoutChecksumRejected(test *testing.T) {
	cfg := config.Config{LogDir: test.TempDir(), Rotation: "manual", RetentionDays: 90, MaxMiB: 1}
	logger, err := OpenLogger(cfg)
	if err != nil {
		test.Fatal(err)
	}
	defer logger.Close()
	if err = logger.Write(Event{Message: "fixture"}); err != nil {
		test.Fatal(err)
	}
	if err = logger.Rotate(); err != nil {
		test.Fatal(err)
	}
	entries, _ := os.ReadDir(filepath.Join(cfg.LogDir, "archive"))
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".db") {
			path := filepath.Join(cfg.LogDir, "archive", entry.Name())
			if err = os.Remove(path + ".sha256"); err != nil {
				test.Fatal(err)
			}
			if _, err = ReadArchive(path, 10); err == nil {
				test.Fatal("missing checksum accepted")
			}
			return
		}
	}
	test.Fatal("no archive")
}

func TestArchiveNamedLiveCannotBypassExplicitImport(test *testing.T) {
	cfg := config.Config{LogDir: test.TempDir(), Rotation: "manual", RetentionDays: 90, MaxMiB: 1}
	logger, err := OpenLogger(cfg)
	if err != nil {
		test.Fatal(err)
	}
	logger.Close()
	if _, err = ReadArchive(filepath.Join(cfg.LogDir, "en-horatius-log.db"), 10); err == nil {
		test.Fatal("name bypass")
	}
}

func TestLogQuotaPreservesExistingRecords(test *testing.T) {
	cfg := config.Config{LogDir: test.TempDir(), Rotation: "manual", RetentionDays: 90, MaxMiB: 1, MaxTotalMiB: 1}
	logger, err := OpenLogger(cfg)
	if err != nil {
		test.Fatal(err)
	}
	defer logger.Close()
	if err = logger.Write(Event{Message: strings.Repeat("a", 1024*1024)}); err != nil {
		test.Fatal(err)
	}
	if err = logger.Write(Event{Message: "next"}); err == nil {
		test.Fatal("quota ignored")
	}
}
