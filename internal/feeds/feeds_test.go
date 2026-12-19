package feeds

import (
	"context"
	"en-horatius/internal/store"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestParse(test *testing.T) {
	for _, tc := range []struct {
		body  string
		valid bool
	}{
		{`{"prefixes":[{"ipv4Prefix":"8.8.8.0/24"},{"ipv6Prefix":"2001:4860::/48"}]}`, true},
		{`{"prefixes":[{"ipv4Prefix":"0.0.0.0/0"}]}`, false},
		{`{"prefixes":[{"ipv4Prefix":"192.168.0.0/16"}]}`, false},
		{`{"prefixes":[{"ipv4Prefix":"8.8.8.3/24"}]}`, false},
		{`{"prefixes":[{"ipv6Prefix":"8.8.8.0/24"}]}`, false},
		{`{"prefixes":[]}`, false}, {`{"prefixes":[{"ipv4Prefix":"192.0.2.0/24"}]}`, false},
	} {
		_, err := Parse([]byte(tc.body))
		if (err == nil) != tc.valid {
			test.Fatalf("%s: %v", tc.body, err)
		}
	}
}

func TestSyncKeepsLastKnownGood(test *testing.T) {
	stateDB, err := store.OpenState(test.TempDir())
	if err != nil {
		test.Fatal(err)
	}
	defer stateDB.DB.Close()
	mode := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch mode {
		case 0:
			writer.Header().Set("ETag", `"v1"`)
			fmt.Fprint(writer, `{"prefixes":[{"ipv4Prefix":"8.8.8.0/24"}]}`)
		case 1:
			if request.Header.Get("If-None-Match") != `"v1"` {
				test.Error("conditional header absent")
			}
			writer.WriteHeader(304)
		case 2:
			fmt.Fprint(writer, `{"prefixes":[{"ipv4Prefix":"0.0.0.0/0"}]}`)
		case 3:
			fmt.Fprint(writer, `{"prefixes":[{"ipv4Prefix":"9.9.9.0/24"}]}`)
		}
	}))
	defer server.Close()
	feed := Feed{ID: Registry[0].ID, URL: server.URL, Enforce: true}
	for mode = 0; mode < 4; mode++ {
		_, err = Sync(context.Background(), server.Client(), stateDB, feed)
		if (err != nil) != (mode == 2) {
			test.Fatalf("mode %d: %v", mode, err)
		}
		prefixes, err := Active(stateDB, time.Hour)
		if err != nil || len(prefixes) != 1 {
			test.Fatalf("mode %d: %v %v", mode, prefixes, err)
		}
		want := "8.8.8.0/24"
		if mode == 3 {
			want = "9.9.9.0/24"
		}
		if prefixes[0].String() != want {
			test.Fatalf("mode %d got %v", mode, prefixes)
		}
	}
}
