package main

import (
	"en-horatius/internal/config"
	"en-horatius/internal/sqlite"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

func resumeProtection() error {
	cmd := exec.Command("/usr/local/libexec/en-horatius-admin/scripts/activate.sh", "--resume")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}

func adminMenu() error {
	cmd := exec.Command("/usr/sbin/runuser", "-u", "en-horatius", "--", "/usr/local/bin/en-horatius-tui", config.SystemPath, "--admin")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok && exitErr.ExitCode() == 21 {
			return resumeProtection()
		}
		return err
	}
	return nil
}

func appliedConfig(cfg config.Config) error {
	database, err := sqlite.Open(filepath.Join(cfg.StateDir, "en-horatius.db"), true)
	if err != nil {
		return err
	}
	defer database.Close()
	rows, err := database.Query("SELECT key,value FROM status WHERE key IN ('heartbeat','configuration_digest','status','runtime_mode')")
	if err != nil {
		return err
	}
	settings := map[string]string{}
	for _, row := range rows {
		settings[row[0]] = row[1]
	}
	timestamp, err := time.Parse(time.RFC3339, settings["heartbeat"])
	age := time.Since(timestamp)
	if err != nil || age < -5*time.Second || age > 90*time.Second || settings["status"] == "" || settings["status"] == "stopped" || settings["status"] == "starting" {
		return fmt.Errorf("No recent running service report. Check the service before comparing settings.")
	}
	if settings["configuration_digest"] == "" || settings["configuration_digest"] != cfg.Fingerprint() {
		return fmt.Errorf("The last reported configuration differs from the saved settings. Check the configuration and restart the intended service.")
	}
	if cfg.Enforce && settings["runtime_mode"] != "live" || !cfg.Enforce && settings["runtime_mode"] != "monitor" {
		return fmt.Errorf("The running service mode differs from the saved profile.")
	}
	fmt.Printf("The service reported the saved configuration and provider approvals. Mode %s. Heartbeat %s.\n", settings["runtime_mode"], settings["heartbeat"])
	return nil
}
