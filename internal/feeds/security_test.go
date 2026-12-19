package feeds

import (
	"context"
	"en-horatius/internal/store"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestIPv6CoverageRejected(test *testing.T) {
	if _, err := Parse([]byte(`{"prefixes":[{"ipv6Prefix":"2001:4860::/32"}]}`)); err == nil {
		test.Fatal("broad IPv6 accepted")
	}
	document := `{"prefixes":[`
	for index := 0; index < 5; index++ {
		if index > 0 {
			document += ","
		}
		document += fmt.Sprintf(`{"ipv6Prefix":"2001:%x00::/40"}`, index+1)
	}
	document += `]}`
	if _, err := Parse([]byte(document)); err == nil {
		test.Fatal("aggregate cap not applied")
	}
}

func TestUnrelatedProviderRangeQuarantined(test *testing.T) {
	stateDB, err := store.OpenState(test.TempDir())
	if err != nil {
		test.Fatal(err)
	}
	defer stateDB.DB.Close()
	body := `{"prefixes":[{"ipv4Prefix":"8.8.8.0/24"}]}`
	srv := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) { fmt.Fprint(writer, body) }))
	defer srv.Close()
	feed := Feed{ID: Registry[0].ID, URL: srv.URL, Enforce: true}
	approved := map[string][]netip.Prefix{feed.ID: {netip.MustParsePrefix("8.8.8.0/24")}}
	if _, err = SyncApproved(context.Background(), srv.Client(), stateDB, feed, approved); err != nil {
		test.Fatal(err)
	}
	body = `{"prefixes":[{"ipv4Prefix":"9.9.9.0/24"}]}`
	if _, err = SyncApproved(context.Background(), srv.Client(), stateDB, feed, approved); err == nil {
		test.Fatal("outside boundary accepted")
	}
	prefixes, err := ActiveApproved(stateDB, time.Hour, approved)
	if err != nil || len(prefixes) != 1 || prefixes[0].String() != "8.8.8.0/24" {
		test.Fatal(prefixes, err)
	}
	rows, err := stateDB.DB.Query("SELECT prefixes FROM feed_candidates WHERE id=?", feed.ID)
	if err != nil || len(rows) != 1 || rows[0][0] != "9.9.9.0/24" {
		test.Fatal(rows, err)
	}
	prefixes, err = ActiveApproved(stateDB, time.Hour, nil)
	if err != nil || len(prefixes) != 0 {
		test.Fatal("approval revocation failed", prefixes, err)
	}
}

func TestClaudeConnectorSyncRequiresApproval(test *testing.T) {
	stateDB, err := store.OpenState(test.TempDir())
	if err != nil {
		test.Fatal(err)
	}
	defer stateDB.DB.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) { fmt.Fprint(writer, claudeFixture) }))
	defer srv.Close()
	feed := Feed{ID: "anthropic.connectors", URL: srv.URL, Enforce: true, Format: "claude-outbound-md"}
	if _, err = SyncApproved(context.Background(), srv.Client(), stateDB, feed, nil); err == nil {
		test.Fatal("unapproved connector snapshot accepted")
	}
	approvals := map[string][]netip.Prefix{feed.ID: {netip.MustParsePrefix("160.79.104.0/21"), netip.MustParsePrefix("153.61.208.0/20")}}
	if _, err = SyncApproved(context.Background(), srv.Client(), stateDB, feed, approvals); err != nil {
		test.Fatal(err)
	}
	prefixes, err := ActiveApproved(stateDB, time.Hour, approvals)
	if err != nil || len(prefixes) != 2 {
		test.Fatal(prefixes, err)
	}
}
