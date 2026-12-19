package config

import (
	"fmt"
	"os"
	"path/filepath"
)

const SystemPath = "/etc/en-horatius/en-horatius.conf"

func AdminPath(explicit string) (string, error) {
	if explicit != "" {
		return filepath.Abs(explicit)
	}
	_, err := os.Lstat(SystemPath)
	if err == nil {
		return SystemPath, nil
	}
	if !os.IsNotExist(err) {
		return "", err
	}
	if os.Geteuid() != 0 {
		path, err := filepath.Abs("en-horatius.conf")
		if err != nil {
			return "", err
		}
		if _, err = os.Lstat(path); err == nil {
			return path, nil
		} else if !os.IsNotExist(err) {
			return "", err
		}
	}
	return SystemPath, nil
}

func LoadAdmin(path string) (Config, error) {
	cfg, err := Load(path)
	if err != nil {
		return cfg, fmt.Errorf("Configuration %s: %w. Supply -config PATH or initialise a local lab with en-horatiusctl init --local DIRECTORY.", path, err)
	}
	return cfg, nil
}
