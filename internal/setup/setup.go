package setup

import (
	"en-horatius/internal/config"
	"en-horatius/internal/sqlite"
	"en-horatius/internal/store"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

func InitLocal(dir string) (string, error) {
	if os.Geteuid() == 0 {
		return "", fmt.Errorf("local lab initialisation must run as an ordinary user")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	if err = os.Mkdir(abs, 0700); err != nil {
		return "", fmt.Errorf("create new lab directory: %w", err)
	}
	path := filepath.Join(abs, "en-horatius.conf")
	text := strings.Replace(config.Default, `profile = "default"`, `profile = "observe"`, 1)
	text = strings.Replace(text, `state_directory = "/var/lib/en-horatius"`, `state_directory = `+strconv.Quote(filepath.Join(abs, "state")), 1)
	text = strings.Replace(text, `log_directory = "/var/log/en-horatius"`, `log_directory = `+strconv.Quote(filepath.Join(abs, "logs")), 1)
	text = strings.Replace(text, `enabled = true`, `enabled = false`, 1)
	for _, kind := range []string{"http", "ssh", "network"} {
		logPath := filepath.Join(abs, kind+".log")
		if err = os.WriteFile(logPath, nil, 0600); err != nil {
			return path, err
		}
		text = strings.Replace(text, kind+`_log = ""`, kind+`_log = `+strconv.Quote(logPath), 1)
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return path, err
	}
	_, err = file.WriteString(text)
	closeErr := file.Close()
	if err != nil {
		return path, err
	}
	if closeErr != nil {
		return path, closeErr
	}
	cfg, err := config.Load(path)
	if err != nil {
		return path, err
	}
	return path, Init(cfg)
}

func checkExisting(path, id string) error {
	st, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("unsafe existing database: %s", path)
	}
	database, err := sqlite.Open(path, true)
	if err != nil {
		return err
	}
	defer database.Close()
	rows, err := database.Query("PRAGMA application_id")
	if err != nil {
		return err
	}
	if len(rows) != 1 || len(rows[0]) != 1 || rows[0][0] != id {
		return fmt.Errorf("unrecognised existing database: %s", path)
	}
	return nil
}

func Init(cfg config.Config) error {
	if os.Geteuid() == 0 {
		return fmt.Errorf("initialise as the database owner, not root")
	}
	for _, directory := range []string{cfg.StateDir, cfg.LogDir} {
		if err := os.MkdirAll(directory, 0700); err != nil {
			return err
		}
		st, err := os.Lstat(directory)
		if err != nil {
			return err
		}
		uid, ok := st.Sys().(*syscall.Stat_t)
		if !st.IsDir() || st.Mode().Perm()&0077 != 0 || !ok || uid.Uid != uint32(os.Geteuid()) {
			return fmt.Errorf("database directory must be private and owned by the current user: %s", directory)
		}
	}
	lock, err := os.OpenFile(filepath.Join(cfg.StateDir, "daemon.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	st, err := lock.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return fmt.Errorf("invalid daemon lock")
	}
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fmt.Errorf("stop daemon before initialising: %w", err)
	}
	if err = checkExisting(filepath.Join(cfg.StateDir, "en-horatius.db"), store.StateID); err != nil {
		return err
	}
	if err = checkExisting(filepath.Join(cfg.LogDir, "en-horatius-log.db"), store.LogID); err != nil {
		return err
	}
	stateDB, err := store.OpenState(cfg.StateDir)
	if err != nil {
		return err
	}
	defer stateDB.DB.Close()
	logger, err := store.OpenLogger(cfg)
	if err != nil {
		return err
	}
	defer logger.Close()
	for key, value := range map[string]string{"status": "Initialised. The daemon was not started.", "profile": cfg.Profile, "firewall": "not connected"} {
		if err = stateDB.DB.Exec("INSERT OR IGNORE INTO status VALUES(?,?)", key, value); err != nil {
			return err
		}
	}
	return nil
}
