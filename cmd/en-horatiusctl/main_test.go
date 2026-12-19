package main

import (
	"errors"
	"os"
	"testing"
)

func TestAdminConfigPathIndependentCommands(test *testing.T) {
	for _, args := range [][]string{
		{"version"}, {"defaults"}, {"discover"}, {"management-normalise", "192.0.2.1"},
		{"config", "edit"}, {"setup"}, {"deactivate"}, {"uninstall"}, {"firewall-verify"}, {"firewall-contains", "192.0.2.1/32"},
		{"init", "--local", "/tmp/test-lab"}, {"emergency-remove", "--confirm"},
	} {
		test.Run(args[0], func(test *testing.T) {
			_, err := adminConfigPath("", args, func(string) (string, error) {
				test.Fatal("command attempted to resolve configuration")
				return "", os.ErrPermission
			})
			if err != nil {
				test.Fatal(err)
			}
		})
	}
}

func TestAdminConfigPathRequiredCommands(test *testing.T) {
	for _, args := range [][]string{nil, {"status"}, {"tui"}, {"doctor"}, {"init"}, {"config", "validate"}} {
		_, err := adminConfigPath("", args, func(string) (string, error) { return "", os.ErrPermission })
		if !errors.Is(err, os.ErrPermission) {
			test.Fatalf("%v: expected permission error, got %v", args, err)
		}
	}
	path, err := adminConfigPath("custom.conf", []string{"emergency-remove", "--confirm"}, func(filename string) (string, error) { return "/absolute/" + filename, nil })
	if err != nil || path != "/absolute/custom.conf" {
		test.Fatalf("explicit removal path: %q %v", path, err)
	}
}
