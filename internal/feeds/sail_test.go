package feeds

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"en-horatius/internal/store"
)

const sailHead = `schema = "draft-kelley-webbotauth-sail-00"
modified = 2026-01-01T00:00:00Z
expires_after = 3600
`
const sailFixture = sailHead + `
[[prefix_sets]]
name = "browser"
exclusive = true
ipv4_prefixes = ["8.8.8.3/24", # canonicalise
 "9.9.9.9",]
ipv6_prefixes = ["2607:6bc0::/48"]
[[services]]
name = "Claude-Agent"
prefix_sets = ["BROWSER"]
exhaustive = true
[[services]]
name = "Other"
ipv4_prefixes = ["8.8.8.128/25", "9.9.9.9"]
`

func TestSAILLongestPrefixAndExpiry(test *testing.T) {
	now := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	snap, err := parseSAIL([]byte(sailFixture), now)
	if err != nil {
		test.Fatal(err)
	}
	want := "2607:6bc0::/48,8.8.8.0/25,9.9.9.9/32"
	var got []string
	for _, prefix := range snap.prefixes {
		got = append(got, prefix.String())
	}
	if strings.Join(got, ",") != want || !snap.expires.Equal(now.Add(time.Hour)) {
		test.Fatal(got, snap.expires)
	}
}

func TestSAILRejectInvalidDocuments(test *testing.T) {
	now := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	for name, body := range map[string]string{
		"duplicate":         sailFixture + "\nname = \"Other2\"\n",
		"missing expiry":    strings.Replace(sailFixture, "expires_after = 3600", "", 1),
		"expired":           strings.Replace(sailFixture, "expires_after = 3600", "expires = 2026-01-02T00:00:00Z", 1),
		"future":            strings.Replace(sailFixture, "2026-01-01", "2027-01-01", 1),
		"dangling":          strings.Replace(sailFixture, `"BROWSER"`, `"missing"`, 1),
		"private":           strings.Replace(sailFixture, "8.8.8.3/24", "10.0.0.0/24", 1),
		"mapped":            strings.Replace(sailFixture, "2607:6bc0::/48", "::ffff:8.8.8.8", 1),
		"truncated":         sailFixture + "ipv6_prefixes = [",
		"duplicate service": sailFixture + "\n[[services]]\nname = \"claude-agent\"\n",
		"wrong schema":      strings.Replace(sailFixture, sailSchema, "future-schema", 1),
		"wrong service":     strings.Replace(sailFixture, "Claude-Agent", "Other-Agent", 1),
		"oversize":          strings.Repeat("#", sailMaxBytes+1),
	} {
		test.Run(name, func(test *testing.T) {
			if _, err := parseSAIL([]byte(body), now); err == nil {
				test.Fatal("invalid document accepted")
			}
		})
	}
}

func TestSAILEmptyService(test *testing.T) {
	snap, err := parseSAIL([]byte(sailHead+"\n[[services]]\nname = \"Claude-Agent\"\nexhaustive = true\n"), time.Now())
	if err != nil || len(snap.prefixes) != 0 {
		test.Fatal(snap, err)
	}
}

func TestSAILSyncApprovalCacheExpiry(test *testing.T) {
	stateDB, err := store.OpenState(test.TempDir())
	if err != nil {
		test.Fatal(err)
	}
	defer stateDB.DB.Close()
	var requests atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests.Add(1)
		if !strings.Contains(request.Header.Get("Accept"), "application/sail+toml") {
			test.Error("missing media type")
		}
		fmt.Fprint(writer, sailFixture)
	}))
	defer srv.Close()
	feed := Feed{ID: "anthropic.agent", URL: srv.URL, Format: sailFormat, Enforce: true}
	_, err = SyncApproved(context.Background(), srv.Client(), stateDB, feed, nil)
	var quarantine *Quarantine
	if !errors.As(err, &quarantine) {
		test.Fatal(err)
	}
	preview, err := ApprovalPreview(stateDB.DB, []string{feed.ID}, time.Now(), time.Hour)
	if err != nil || len(preview) != 3 {
		test.Fatal(preview, err)
	}
	approvals := map[string][]netip.Prefix{}
	for _, entry := range preview {
		_, prefixes, _ := strings.Cut(entry, "=")
		approvals[feed.ID] = append(approvals[feed.ID], netip.MustParsePrefix(prefixes))
	}
	msg, err := SyncApproved(context.Background(), srv.Client(), stateDB, feed, approvals)
	if err != nil || requests.Load() != 1 || !strings.Contains(msg, "Cached") {
		test.Fatal(msg, err, requests.Load())
	}
	out, err := ActiveApproved(stateDB, time.Hour, approvals)
	if err != nil || len(out) != 3 {
		test.Fatal(out, err)
	}
	if err = stateDB.DB.Exec("UPDATE sail_validity SET expires=?", time.Now().Add(-time.Second).UTC().Format(time.RFC3339Nano)); err != nil {
		test.Fatal(err)
	}
	out, err = ActiveApproved(stateDB, time.Hour, approvals)
	if err != nil || len(out) != 0 {
		test.Fatal(out, err)
	}
	if _, err = ApprovalPreview(stateDB.DB, []string{feed.ID}, time.Now(), time.Hour); err == nil {
		test.Fatal("expired snapshot approved")
	}
	if _, err = SyncApproved(context.Background(), srv.Client(), stateDB, feed, approvals); err != nil || requests.Load() != 2 {
		test.Fatal(err, requests.Load())
	}
}
