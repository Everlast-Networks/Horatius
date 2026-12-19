package store

import (
	"crypto/rand"
	"crypto/sha256"
	"en-horatius/internal/config"
	"en-horatius/internal/sqlite"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const LogID = "1213354572"
const StateID = "1213354579"

type State struct{ DB *sqlite.DB }

func OpenState(dir string) (*State, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	database, err := sqlite.Open(filepath.Join(dir, "en-horatius.db"), false)
	if err != nil {
		return nil, err
	}
	for _, query := range []string{"PRAGMA journal_mode=WAL", "PRAGMA synchronous=FULL", "PRAGMA application_id=" + StateID, "CREATE TABLE IF NOT EXISTS feeds(id TEXT PRIMARY KEY, prefixes TEXT NOT NULL, fetched TEXT NOT NULL, etag TEXT NOT NULL, modified TEXT NOT NULL)", "CREATE TABLE IF NOT EXISTS feed_candidates(id TEXT PRIMARY KEY,prefixes TEXT NOT NULL,fetched TEXT NOT NULL)", "CREATE TABLE IF NOT EXISTS sail_validity(id TEXT NOT NULL,fetched TEXT NOT NULL,expires TEXT NOT NULL,PRIMARY KEY(id,fetched))", "CREATE TABLE IF NOT EXISTS bans(ip TEXT NOT NULL, scope TEXT NOT NULL, expiry TEXT NOT NULL, reason TEXT NOT NULL, PRIMARY KEY(ip,scope))", "CREATE TABLE IF NOT EXISTS status(key TEXT PRIMARY KEY,value TEXT NOT NULL)", "CREATE TABLE IF NOT EXISTS ai_evidence(ip TEXT NOT NULL,kind TEXT NOT NULL,scope TEXT NOT NULL,hour TEXT NOT NULL,observed TEXT NOT NULL,UNIQUE(ip,kind,hour))", "CREATE INDEX IF NOT EXISTS ai_evidence_time ON ai_evidence(observed)", "CREATE INDEX IF NOT EXISTS ai_evidence_ip_time ON ai_evidence(ip,observed)"} {
		if err = database.Exec(query); err != nil {
			database.Close()
			return nil, err
		}
	}
	stateDB := &State{database}
	if err = stateDB.InitialiseInferrence(); err != nil {
		database.Close()
		return nil, err
	}
	return stateDB, nil
}

func (stateDB *State) Status(key, value string) error {
	return stateDB.DB.Exec("INSERT INTO status VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", key, value)
}

type Event struct {
	Time                               time.Time
	Engine, Level, Action, IP, Message string
}
type Logger struct {
	mu           sync.Mutex
	db           *sqlite.DB
	cfg            config.Config
	period       string
	path         string
	nextRotation time.Time
}

func OpenLogger(cfg config.Config) (*Logger, error) {
	if err := os.MkdirAll(filepath.Join(cfg.LogDir, "archive"), 0700); err != nil {
		return nil, err
	}
	logger := &Logger{cfg: cfg, path: filepath.Join(cfg.LogDir, "en-horatius-log.db")}
	if err := logger.open(); err != nil {
		return nil, err
	}
	return logger, nil
}

func (logger *Logger) open() error {
	database, err := sqlite.Open(logger.path, false)
	if err != nil {
		return err
	}
	for _, query := range []string{"PRAGMA journal_mode=WAL", "PRAGMA synchronous=FULL", "PRAGMA application_id=" + LogID, "PRAGMA user_version=1", "CREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY, timestamp TEXT NOT NULL, engine TEXT, level TEXT, action TEXT, ip TEXT, message TEXT)", "CREATE INDEX IF NOT EXISTS events_timestamp ON events(timestamp)", "CREATE TABLE IF NOT EXISTS metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL)"} {
		if err = database.Exec(query); err != nil {
			database.Close()
			return err
		}
	}
	if err = database.Exec("INSERT OR IGNORE INTO metadata VALUES('period',?)", logger.bucket(time.Now())); err != nil {
		database.Close()
		return err
	}
	rows, err := database.Query("SELECT value FROM metadata WHERE key='period'")
	if err != nil || len(rows) != 1 {
		database.Close()
		return fmt.Errorf("missing log period")
	}
	logger.period = rows[0][0]
	logger.db = database
	return nil
}

func (logger *Logger) bucket(timestamp time.Time) string {
	timestamp = timestamp.UTC()
	switch strings.TrimPrefix(logger.cfg.Rotation, "combined-") {
	case "daily":
		return timestamp.Format("2006-01-02")
	case "weekly":
		year, week := timestamp.ISOWeek()
		return fmt.Sprintf("%d-W%02d", year, week)
	case "monthly":
		return timestamp.Format("2006-01")
	default:
		return "size"
	}
}

func (logger *Logger) size() int64 {
	var totalBytes int64
	for _, path := range []string{logger.path, logger.path + "-wal"} {
		if fileInfo, err := os.Stat(path); err == nil {
			totalBytes += fileInfo.Size()
		}
	}
	return totalBytes
}

func (logger *Logger) Write(event Event) error {
	logger.mu.Lock()
	defer logger.mu.Unlock()
	if logger.db == nil {
		return fmt.Errorf("log database unavailable")
	}
	if len(event.Message) > 2*1024*1024 {
		return fmt.Errorf("log event too large")
	}
	if err := logger.checkSpace(); err != nil {
		return err
	}
	if event.Time.IsZero() {
		event.Time = time.Now()
	}
	mode := logger.cfg.Rotation
	var rotationErr error
	if mode != "manual" && ((logger.bucket(time.Now()) != logger.period) || ((mode == "size" || strings.HasPrefix(mode, "combined-")) && logger.size() >= int64(logger.cfg.MaxMiB)*1024*1024)) {
		if time.Now().After(logger.nextRotation) {
			rotationErr = logger.rotate()
			if rotationErr != nil {
				logger.nextRotation = time.Now().Add(time.Minute)
			}
		}
		if logger.db == nil {
			return rotationErr
		}
	}
	var id [16]byte
	if _, randomErr := rand.Read(id[:]); randomErr != nil {
		return randomErr
	}
	if insertErr := logger.db.Exec("INSERT INTO events VALUES(?,?,?,?,?,?,?)", hex.EncodeToString(id[:]), event.Time.UTC().Format("2006-01-02T15:04:05.000000000Z"), event.Engine, event.Level, event.Action, event.IP, event.Message); insertErr != nil {
		return insertErr
	}
	return rotationErr
}

func (logger *Logger) Rotate() error { logger.mu.Lock(); defer logger.mu.Unlock(); return logger.rotate() }

func (logger *Logger) rotate() error {
	if logger.db == nil {
		return fmt.Errorf("log database unavailable")
	}
	checkpointRows, err := logger.db.Query("PRAGMA wal_checkpoint(TRUNCATE)")
	if err != nil || len(checkpointRows) != 1 || checkpointRows[0][0] != "0" {
		return fmt.Errorf("WAL checkpoint busy or failed: %v", err)
	}
	if checkRows, err := logger.db.Query("PRAGMA quick_check"); err != nil || len(checkRows) != 1 || checkRows[0][0] != "ok" {
		return fmt.Errorf("log integrity check failed: %v", err)
	}
	if modeRows, err := logger.db.Query("PRAGMA journal_mode=DELETE"); err != nil || len(modeRows) != 1 || modeRows[0][0] != "delete" {
		return fmt.Errorf("cannot close archive journal: %v", err)
	}
	if err = logger.db.Close(); err != nil {
		return err
	}
	logger.db = nil
	stamp := time.Now().UTC().Format("20060102T150405.000000000Z")
	dest := filepath.Join(logger.cfg.LogDir, "archive", "en-horatius-log-"+stamp+".db")
	if err = os.Rename(logger.path, dest); err != nil {
		_ = logger.open()
		return err
	}
	if err = logger.open(); err != nil {
		_ = os.Remove(logger.path)
		_ = os.Remove(logger.path + "-wal")
		_ = os.Remove(logger.path + "-shm")
		if renameErr := os.Rename(dest, logger.path); renameErr == nil {
			_ = logger.open()
		}
		return err
	}
	if err = os.Chmod(dest, 0400); err != nil {
		return err
	}
	if err = writeChecksum(dest); err != nil {
		return err
	}
	return logger.prune()
}

func checksum(path string) (string, error) {
	file, err := openRegular(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hasher := sha256.New()
	if _, err = io.Copy(hasher, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

func writeChecksum(path string) error {
	sum, err := checksum(path)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path+".sha256", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0400)
	if err != nil {
		return err
	}
	if _, err = file.WriteString(sum + "\n"); err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	return err
}

func VerifyArchive(path string) error {
	file, err := openRegular(path + ".sha256")
	if err != nil {
		return err
	}
	defer file.Close()
	expected, err := io.ReadAll(io.LimitReader(file, 66))
	if err != nil {
		return err
	}
	sum, err := checksum(path)
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(expected)) != sum {
		return fmt.Errorf("archive checksum mismatch")
	}
	return nil
}

func (logger *Logger) prune() error {
	dir := filepath.Join(logger.cfg.LogDir, "archive")
	es, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	cut := time.Now().AddDate(0, 0, -logger.cfg.RetentionDays)
	for _, entry := range es {
		if !entry.Type().IsRegular() || !strings.HasPrefix(entry.Name(), "en-horatius-log-") || !strings.HasSuffix(entry.Name(), ".db") {
			continue
		}
		fileInfo, err := entry.Info()
		if err != nil {
			return err
		}
		if !fileInfo.ModTime().Before(cut) {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		if _, err = os.Lstat(path + ".hold"); !os.IsNotExist(err) {
			continue
		}
		if err = VerifyArchive(path); err != nil {
			continue
		}
		if err = os.Remove(path); err != nil {
			return err
		}
		_ = os.Remove(path + ".sha256")
	}
	return nil
}

func (logger *Logger) RotateIfDue() error {
	logger.mu.Lock()
	defer logger.mu.Unlock()
	mode := logger.cfg.Rotation
	if mode != "manual" && (logger.bucket(time.Now()) != logger.period || ((mode == "size" || strings.HasPrefix(mode, "combined-")) && logger.size() >= int64(logger.cfg.MaxMiB)*1024*1024)) {
		if time.Now().Before(logger.nextRotation) {
			return nil
		}
		err := logger.rotate()
		if err != nil {
			logger.nextRotation = time.Now().Add(time.Minute)
		}
		return err
	}
	return nil
}

func (logger *Logger) Close() error {
	logger.mu.Lock()
	defer logger.mu.Unlock()
	if logger.db == nil {
		return nil
	}
	return logger.db.Close()
}

func ReadLogs(path string, limit int) ([][]string, error) {
	if filepath.Base(path) != "en-horatius-log.db" {
		return ReadArchive(path, limit)
	}
	file, err := openRegular(path)
	if err != nil {
		return nil, err
	}
	file.Close()
	return readLogDB(path, limit)
}

func ReadArchive(path string, limit int) ([][]string, error) {
	if limit < 1 || limit > 10000 {
		return nil, fmt.Errorf("invalid limit")
	}
	file, err := openRegular(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	st, err := file.Stat()
	if err != nil || st.Size() > 4*1024*1024*1024 {
		return nil, fmt.Errorf("archive too large or inaccessible")
	}
	side, err := openRegular(path + ".sha256")
	if err != nil {
		return nil, err
	}
	defer side.Close()
	want, err := io.ReadAll(io.LimitReader(side, 66))
	if err != nil {
		return nil, err
	}
	if len(strings.TrimSpace(string(want))) != 64 {
		return nil, fmt.Errorf("invalid archive checksum")
	}
	dir, err := os.MkdirTemp("", "horatius-archive-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	dst := filepath.Join(dir, "verified.db")
	copyFile, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	hasher := sha256.New()
	bytesCopied, err := io.Copy(io.MultiWriter(copyFile, hasher), io.LimitReader(file, st.Size()+1))
	closeErr := copyFile.Close()
	if err != nil {
		return nil, err
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if bytesCopied != st.Size() || hex.EncodeToString(hasher.Sum(nil)) != strings.TrimSpace(string(want)) {
		return nil, fmt.Errorf("archive checksum mismatch")
	}
	return readLogDB(dst, limit)
}

func readLogDB(path string, limit int) ([][]string, error) {
	if limit < 1 || limit > 10000 {
		return nil, fmt.Errorf("invalid limit")
	}
	database, err := sqlite.Open(path, true)
	if err != nil {
		return nil, err
	}
	defer database.Close()
	rows, err := database.Query("PRAGMA application_id")
	if err != nil || len(rows) != 1 || rows[0][0] != LogID {
		return nil, fmt.Errorf("not a Horatius log database")
	}
	rows, err = database.Query("PRAGMA user_version")
	if err != nil || len(rows) != 1 || rows[0][0] != "1" {
		return nil, fmt.Errorf("unsupported log schema")
	}
	return database.Query("SELECT timestamp,engine,level,action,ip,message FROM events ORDER BY timestamp DESC LIMIT ?", strconv.Itoa(limit))
}

func openRegular(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	st, err := file.Stat()
	if err != nil || !st.Mode().IsRegular() {
		file.Close()
		return nil, fmt.Errorf("not a regular file")
	}
	return file, nil
}

func (logger *Logger) checkSpace() error {
	var fs syscall.Statfs_t
	if err := syscall.Statfs(logger.cfg.LogDir, &fs); err != nil {
		return err
	}
	if uint64(fs.Bavail)*uint64(fs.Bsize) < 32*1024*1024 {
		return fmt.Errorf("log storage free-space floor reached")
	}
	limit := logger.cfg.MaxTotalMiB
	if limit == 0 {
		limit = 10240
	}
	total := logger.size()
	entries, err := os.ReadDir(filepath.Join(logger.cfg.LogDir, "archive"))
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Type().IsRegular() {
			fileInfo, err := entry.Info()
			if err != nil {
				return err
			}
			total += fileInfo.Size()
		}
	}
	if total >= int64(limit)*1024*1024 {
		return fmt.Errorf("The log storage quota was reached. Review retention settings.")
	}
	return nil
}
