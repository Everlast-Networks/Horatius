package feeds

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"en-horatius/internal/sqlite"
)

func ApprovalPreview(db *sqlite.DB, ids []string, now time.Time, age time.Duration) ([]string, error) {
	allowed := map[string]bool{}
	for _, feed := range Registry {
		if feed.Enforce {
			allowed[feed.ID] = true
		}
	}
	selected := map[string]bool{}
	for _, id := range ids {
		if !allowed[id] {
			return nil, fmt.Errorf("unknown or observation-only provider: %s", id)
		}
		selected[id] = true
	}
	if len(selected) == 0 {
		selected = allowed
	}
	type snapshot struct {
		prefixes string
		fetched  time.Time
	}
	snapshots := map[string]snapshot{}
	rows, err := db.Query("SELECT id,prefixes,fetched FROM feeds UNION ALL SELECT id,prefixes,fetched FROM feed_candidates")
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		if !selected[row[0]] {
			continue
		}
		timestamp, err := time.Parse(time.RFC3339Nano, row[2])
		maxAge := age
		if isSAIL(row[0]) && maxAge < sailRefresh {
			maxAge = sailRefresh
		}
		if err != nil || timestamp.After(now) || now.Sub(timestamp) > maxAge {
			continue
		}
		if isSAIL(row[0]) {
			valid, err := sailValid(db, row[0], row[2], now)
			if err != nil {
				return nil, err
			}
			if !valid {
				continue
			}
		}
		if old, ok := snapshots[row[0]]; !ok || timestamp.After(old.fetched) {
			snapshots[row[0]] = snapshot{row[1], timestamp}
		}
	}
	var out []string
	for id := range selected {
		snap, ok := snapshots[id]
		if !ok {
			return nil, fmt.Errorf("No fresh candidate or accepted feed for %s. Complete synchronisation or select a subset.", id)
		}
		if snap.prefixes == "" && isSAIL(id) {
			return nil, fmt.Errorf("%s currently publishes no eligible prefixes. Select a subset or retry when the publisher updates the list.", id)
		}
		var entries []map[string]string
		for _, text := range strings.Split(snap.prefixes, "\n") {
			prefix, err := netip.ParsePrefix(text)
			if err != nil {
				return nil, err
			}
			field := "ipv6Prefix"
			if prefix.Addr().Is4() {
				field = "ipv4Prefix"
			}
			entries = append(entries, map[string]string{field: text})
		}
		body, err := json.Marshal(map[string]any{"prefixes": entries})
		if err != nil {
			return nil, err
		}
		parsed, err := Parse(body)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", id, err)
		}
		for _, prefix := range parsed {
			out = append(out, id+"="+prefix.String())
		}
	}
	sort.Strings(out)
	if len(out) == 0 || len(out) > 12000 {
		return nil, fmt.Errorf("approval count outside bounds")
	}
	return out, nil
}
