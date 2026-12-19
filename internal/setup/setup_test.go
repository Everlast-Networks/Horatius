package setup

import (
	"en-horatius/internal/config"
	"en-horatius/internal/sqlite"
	"en-horatius/internal/store"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestLocalWorkspace(test *testing.T) {
	if os.Geteuid() == 0 {
		test.Skip("requires ordinary user; also covered by unprivileged integration smoke test")
	}
	dir := filepath.Join(test.TempDir(), "lab")
	configPath, err := InitLocal(dir)
	if err != nil {
		test.Fatal(err)
	}
	cfg, err := config.Load(configPath)
	if err != nil || cfg.Enforce || cfg.AIEnabled {
		test.Fatal(cfg, err)
	}
	if _, err = InitLocal(dir); err == nil {
		test.Fatal("existing workspace overwritten")
	}
	if err = Init(cfg); err != nil {
		test.Fatal(err)
	}
	for _, testCase := range []struct{ path, id string }{{filepath.Join(cfg.StateDir, "en-horatius.db"), store.StateID}, {filepath.Join(cfg.LogDir, "en-horatius-log.db"), store.LogID}} {
		st, err := os.Stat(testCase.path)
		if err != nil || st.Mode().Perm() != 0600 {
			test.Fatal(st, err)
		}
		if err = checkExisting(testCase.path, testCase.id); err != nil {
			test.Fatal(err)
		}
	}
	file, err := os.OpenFile(filepath.Join(cfg.StateDir, "daemon.lock"), os.O_RDWR, 0600)
	if err != nil {
		test.Fatal(err)
	}
	defer file.Close()
	if err = syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		test.Fatal(err)
	}
	if err = Init(cfg); err == nil {
		test.Fatal("initialisation ignored daemon lock")
	}
}

func TestRejectForeignDatabase(test *testing.T) {
	databasePath := filepath.Join(test.TempDir(), "foreign.db")
	database, err := sqlite.Open(databasePath, false)
	if err != nil {
		test.Fatal(err)
	}
	if err = database.Exec("CREATE TABLE foreign_data(x TEXT)"); err != nil {
		test.Fatal(err)
	}
	database.Close()
	if err = checkExisting(databasePath, store.StateID); err == nil {
		test.Fatal("foreign database accepted")
	}
}

func TestRejectRootInitialisation(test *testing.T) {
	if os.Geteuid() != 0 {
		test.Skip("root only")
	}
	path := filepath.Join(test.TempDir(), "missing")
	if _, err := InitLocal(path); err == nil {
		test.Fatal("root local initialisation allowed")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		test.Fatal("unexpected directory created", err)
	}
}
