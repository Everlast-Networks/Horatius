package feeds

import (
	"context"
	"en-horatius/internal/store"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestApprovalPreviewFreshSubset(test *testing.T) {
	stateDB, err := store.OpenState(test.TempDir())
	if err != nil {
		test.Fatal(err)
	}
	defer stateDB.DB.Close()
	now := time.Now().UTC()
	id := Registry[0].ID
	if err = stateDB.DB.Exec("INSERT INTO feed_candidates VALUES(?,?,?)", id, "8.8.8.0/24", now.Format(time.RFC3339Nano)); err != nil {
		test.Fatal(err)
	}
	approvals, err := ApprovalPreview(stateDB.DB, []string{id}, now, time.Hour)
	if err != nil || len(approvals) != 1 || approvals[0] != id+"=8.8.8.0/24" {
		test.Fatal(approvals, err)
	}
	for _, ids := range [][]string{nil, {"apple.bot"}, {"unknown"}} {
		if _, err = ApprovalPreview(stateDB.DB, ids, now, time.Hour); err == nil {
			test.Fatal("unexpected approval", ids)
		}
	}
	if _, err = ApprovalPreview(stateDB.DB, []string{id}, now.Add(2*time.Hour), time.Hour); err == nil {
		test.Fatal("stale approval")
	}
	if err = stateDB.DB.Exec("UPDATE feed_candidates SET prefixes=? WHERE id=?", "192.0.2.0/24", id); err != nil {
		test.Fatal(err)
	}
	if _, err = ApprovalPreview(stateDB.DB, []string{id}, now, time.Hour); err == nil {
		test.Fatal("reserved candidate approved")
	}
}

func TestQuarantineThenApprovedAndNoConditionalBypass(test *testing.T) {
	stateDB, err := store.OpenState(test.TempDir())
	if err != nil {
		test.Fatal(err)
	}
	defer stateDB.DB.Close()
	body := `{"prefixes":[{"ipv4Prefix":"8.8.8.0/24"}]}`
	srv := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("If-None-Match") != "" {
			test.Error("strict feed sent conditional request")
		}
		writer.Header().Set("ETag", "v1")
		fmt.Fprint(writer, body)
	}))
	defer srv.Close()
	feed := Feed{ID: Registry[0].ID, URL: srv.URL, Enforce: true}
	ctx := context.Background()
	var quarantine *Quarantine
	if _, err = SyncApproved(ctx, srv.Client(), stateDB, feed, nil); !errors.As(err, &quarantine) {
		test.Fatal("expected typed quarantine", err)
	}
	approvals := map[string][]netip.Prefix{feed.ID: {netip.MustParsePrefix("8.8.8.0/24")}}
	if _, err = SyncApproved(ctx, srv.Client(), stateDB, feed, approvals); err != nil {
		test.Fatal(err)
	}
	prefixes, err := ActiveApproved(stateDB, time.Hour, approvals)
	if err != nil || len(prefixes) != 1 {
		test.Fatal(prefixes, err)
	}
	if _, err = SyncApproved(ctx, srv.Client(), stateDB, feed, nil); !errors.As(err, &quarantine) {
		test.Fatal("approval revocation did not quarantine", err)
	}
	prefixes, err = ActiveApproved(stateDB, time.Hour, nil)
	if err != nil || len(prefixes) != 0 {
		test.Fatal(prefixes, err)
	}
}
