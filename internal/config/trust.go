package config

import (
	"en-horatius/internal/sqlite"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"
)

func trustedPath(path string, file bool) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("invalid trust database path")
	}
	for directory := path; ; directory = filepath.Dir(directory) {
		fileInfo, err := os.Lstat(directory)
		if err != nil {
			return err
		}
		st, ok := fileInfo.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 || fileInfo.Mode().Perm()&0022 != 0 {
			return fmt.Errorf("Trust path must be owned by root and not writable by other users: %s", directory)
		}
		if directory == path && file {
			if !fileInfo.Mode().IsRegular() || fileInfo.Size() > 32*1024*1024 || fileInfo.Mode().Perm()&0007 != 0 {
				return fmt.Errorf("Unsafe trust database: %s", directory)
			}
		} else if !fileInfo.IsDir() {
			return fmt.Errorf("Unsafe trust directory: %s", directory)
		}
		if directory == "/" {
			break
		}
	}
	return nil
}

func ReadTrust(path string) (map[string][]netip.Prefix, error) {
	if err := trustedPath(path, true); err != nil {
		return nil, err
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if _, err := os.Lstat(path + suffix); !os.IsNotExist(err) {
			return nil, fmt.Errorf("Unexpected trust database sidecar")
		}
	}
	database, err := sqlite.Open(path, true)
	if err != nil {
		return nil, err
	}
	defer database.Close()
	id, err := database.Query("PRAGMA application_id")
	if err != nil || len(id) != 1 || id[0][0] != "1213354580" {
		return nil, fmt.Errorf("Trust database was not recognised.")
	}
	rows, err := database.Query("SELECT provider,prefix FROM approvals ORDER BY provider,prefix LIMIT 12001")
	if err != nil {
		return nil, err
	}
	if len(rows) > 12000 {
		return nil, fmt.Errorf("Too many trust entries")
	}
	out := map[string][]netip.Prefix{}
	for _, row := range rows {
		prefix, err := netip.ParsePrefix(row[1])
		if err != nil || !PublicFeedPrefix(prefix) || len(row[0]) == 0 || len(row[0]) > 128 {
			return nil, fmt.Errorf("Invalid trust record")
		}
		out[row[0]] = append(out[row[0]], prefix)
	}
	return out, nil
}

func WriteTrust(path string, approvals map[string][]netip.Prefix) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("Trust changes require administrator access")
	}
	if err := trustedPath(filepath.Dir(path), false); err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	file.Close()
	ok := false
	defer func() {
		if !ok {
			os.Remove(path)
		}
	}()
	database, err := sqlite.Open(path, false)
	if err != nil {
		return err
	}
	defer database.Close()
	if err = database.Exec("PRAGMA journal_mode=DELETE"); err != nil {
		return err
	}
	if err = database.Exec("PRAGMA application_id=1213354580"); err != nil {
		return err
	}
	if err = database.Exec("CREATE TABLE approvals(provider TEXT NOT NULL,prefix TEXT NOT NULL,PRIMARY KEY(provider,prefix)) WITHOUT ROWID"); err != nil {
		return err
	}
	if err = database.Exec("BEGIN IMMEDIATE"); err != nil {
		return err
	}
	count := 0
	for id, ps := range approvals {
		for _, prefix := range ps {
			count++
			if count > 12000 || !PublicFeedPrefix(prefix) || id == "" || len(id) > 128 {
				return fmt.Errorf("Invalid approval")
			}
			if err = database.Exec("INSERT OR IGNORE INTO approvals VALUES(?,?)", id, prefix.String()); err != nil {
				return err
			}
		}
	}
	if err = database.Exec("COMMIT"); err != nil {
		return err
	}
	if err = database.Close(); err != nil {
		return err
	}
	ok = true
	return nil
}
