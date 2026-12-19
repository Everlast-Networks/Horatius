package main

import (
	"bufio"
	"en-horatius/internal/config"
	"strings"
	"testing"
)

func TestEditorValidatesSyntaxAndPreservesTrust(test *testing.T) {
	original := strings.Replace(config.Default, `trust_database = ""`, `trust_database = "/etc/en-horatius/en-horatius-trust.fixture.db"`, 1)
	cfg, err := config.Parse(bufio.NewScanner(strings.NewReader(original)))
	if err != nil {
		test.Fatal(err)
	}
	if err = validateEditedCopy(cfg, strings.Replace(original, `maximum_failures = 5`, `maximum_failures = 6`, 1)); err != nil {
		test.Fatal(err)
	}
	if err = validateEditedCopy(cfg, strings.Replace(original, `trust_database = "/etc/en-horatius/en-horatius-trust.fixture.db"`, `trust_database = ""`, 1)); err == nil {
		test.Fatal("trust change allowed")
	}
	if err = validateEditedCopy(cfg, original+"\nnot_a_setting = true\n"); err == nil {
		test.Fatal("invalid config allowed")
	}
}
