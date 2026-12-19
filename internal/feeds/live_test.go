package feeds

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"en-horatius/internal/config"
	"en-horatius/internal/firewall"
	"en-horatius/internal/helper"
	"en-horatius/internal/store"
)

func TestPublishedFeeds(test *testing.T) {
	if os.Getenv("HORATIUS_CHECK_FEEDS") != "1" {
		test.Skip("explicit online test only")
	}
	results := make(chan []string, len(Registry))
	test.Run("documents", func(test *testing.T) {
		for _, feed := range Registry {
			if !feed.Enforce {
				continue
			}
			test.Run(feed.ID, func(test *testing.T) {
				test.Parallel()
				stateDB, err := store.OpenState(test.TempDir())
				if err != nil {
					test.Fatal(err)
				}
				defer stateDB.DB.Close()
				client := Client()
				if os.Getenv("HORATIUS_TEST_PROXY") == "1" {
					client.Transport.(*http.Transport).Proxy = http.ProxyFromEnvironment
				}
				if _, err := Sync(context.Background(), client, stateDB, feed); err != nil {
					test.Fatal(err)
				}
				preview, err := ApprovalPreview(stateDB.DB, []string{feed.ID}, time.Now(), 15*time.Minute)
				if err != nil {
					test.Fatal(err)
				}
				results <- preview
				test.Log(len(preview), "validated ranges")
			})
		}
	})
	if test.Failed() {
		return
	}
	close(results)
	var approved []string
	for entries := range results {
		approved = append(approved, entries...)
	}
	raw, err := json.Marshal(approved)
	if err != nil {
		test.Fatal(err)
	}
	cfg := strings.Replace(config.Default, `trust_database = ""`, "approved_ranges = "+string(raw), 1)
	parsedConfig, err := config.Parse(bufio.NewScanner(strings.NewReader(cfg)))
	if err != nil {
		test.Fatal(err)
	}
	var policy firewall.Policy
	for _, ranges := range parsedConfig.ApprovedAI {
		policy.AI = append(policy.AI, ranges...)
	}
	if _, err := helper.Validate(policy, parsedConfig, time.Now()); err != nil {
		test.Fatal(err)
	}
	test.Log(len(parsedConfig.ApprovedAI), "eligible feeds,", len(policy.AI), "prefix entries checked")
}
