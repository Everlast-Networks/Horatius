package firewall

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEstablishedClientFlowsEvaluated(test *testing.T) {
	rules := Render(Policy{}, false, time.Now())
	if strings.Contains(rules, "ct state established,related return") || !strings.Contains(rules, "ct direction reply return") {
		test.Fatal("established or reply handling")
	}
}

func TestStructuredOwnershipAndExistingGuard(test *testing.T) {
	path := filepath.Join(test.TempDir(), "mock-nft")
	script := `#!/bin/sh
case "$*" in
'-j list tables') printf '%s' '{"nftables":[{"table":{"family":"inet","name":"en_horatius"}},{"table":{"family":"inet","name":"admin"}}]}' ;;
'-j list table inet en_horatius') printf '%s' '{"nftables":[{"table":{"family":"inet","name":"en_horatius"}},{"rule":{"comment":"Everlast Networks Horatius managed v1"}}]}' ;;
*) exit 1;;
esac
`
	if err := os.WriteFile(path, []byte(script), 0700); err != nil {
		test.Fatal(err)
	}
	backend := Backend{Path: path}
	if ok, err := backend.Owned(context.Background()); err == nil || ok {
		test.Fatal("rule marker mistaken for ownership")
	}
	if err := backend.CheckExisting(context.Background(), false); err == nil {
		test.Fatal("unreviewed existing policy accepted")
	}
	if err := backend.CheckExisting(context.Background(), true); err != nil {
		test.Fatal(err)
	}
}
