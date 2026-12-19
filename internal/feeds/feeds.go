package feeds

import (
	"context"
	_ "embed"
	"en-horatius/internal/config"
	"en-horatius/internal/store"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"time"
)

type Quarantine struct {
	Reason string
	Cached bool
}

func (quarantine *Quarantine) Error() string { return quarantine.Reason }

type Feed struct {
	ID, URL string
	Enforce bool
	Format  string
}

//go:embed definitions/providers.json
var registryData []byte
var Registry = loadRegistry()

func loadRegistry() []Feed {
	var feeds []Feed
	if err := json.Unmarshal(registryData, &feeds); err != nil {
		panic(err)
	}
	return feeds
}

func Parse(data []byte) ([]netip.Prefix, error) {
	var document struct {
		Prefixes []struct {
			V4 string `json:"ipv4Prefix"`
			V6 string `json:"ipv6Prefix"`
		} `json:"prefixes"`
	}
	if err := json.Unmarshal(data, &document); err != nil {
		return nil, err
	}
	if len(document.Prefixes) == 0 || len(document.Prefixes) > 5000 {
		return nil, fmt.Errorf("empty or oversized prefix list")
	}
	seen := map[netip.Prefix]bool{}
	var count4, count6 uint64
	for _, network := range document.Prefixes {
		if (network.V4 == "") == (network.V6 == "") {
			return nil, fmt.Errorf("exactly one prefix field required")
		}
		addressText := network.V4
		if addressText == "" {
			addressText = network.V6
		}
		prefix, err := netip.ParsePrefix(addressText)
		if err != nil {
			return nil, err
		}
		address := prefix.Addr()
		if address.Is4() != (network.V4 != "") || !config.PublicFeedPrefix(prefix) {
			return nil, fmt.Errorf("unsafe prefix %s", prefix)
		}

		if !seen[prefix] && address.Is4() {
			count4 += uint64(1) << uint(32-prefix.Bits())
			if count4 > 1<<20 {
				return nil, fmt.Errorf("IPv4 coverage limit exceeded")
			}
		}
		if !seen[prefix] && address.Is6() {
			units := uint64(1)
			if prefix.Bits() < 48 {
				units <<= uint(48 - prefix.Bits())
			}
			count6 += units
			if count6 > 1024 {
				return nil, fmt.Errorf("IPv6 coverage limit exceeded")
			}
		}
		seen[prefix] = true
	}
	var out []netip.Prefix
	for prefix := range seen {
		out = append(out, prefix)
	}
	sort.Slice(out, func(index, offset int) bool { return out[index].String() < out[offset].String() })
	return out, nil
}

func Client() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return &http.Client{Transport: transport, Timeout: 30 * time.Second, CheckRedirect: func(request *http.Request, via []*http.Request) error {
		if len(via) > 3 || request.URL.Scheme != "https" || request.URL.Host != via[0].URL.Host {
			return fmt.Errorf("unexpected redirect")
		}
		return nil
	}}
}

func Sync(ctx context.Context, client *http.Client, stateDB *store.State, feed Feed) (string, error) {
	return sync(ctx, client, stateDB, feed, nil, false)
}

func SyncApproved(ctx context.Context, client *http.Client, stateDB *store.State, feed Feed, approvals map[string][]netip.Prefix) (string, error) {
	return sync(ctx, client, stateDB, feed, approvals, true)
}

func sync(ctx context.Context, client *http.Client, stateDB *store.State, feed Feed, approvals map[string][]netip.Prefix, strict bool) (string, error) {
	rows, feedErr := stateDB.DB.Query("SELECT prefixes,etag,modified FROM feeds WHERE id=?", feed.ID)
	if feedErr != nil {
		return "", feedErr
	}
	var prefixes []netip.Prefix
	var now, etag, modified string
	var cached bool
	if feed.Format == sailFormat {
		prefixes, now, cached, feedErr = cachedSAIL(stateDB.DB, feed.ID, time.Now().UTC())
		if feedErr != nil {
			return "", feedErr
		}
		if !cached {
			now = ""
		}
	}
	if now == "" {
		req, err := http.NewRequestWithContext(ctx, "GET", feed.URL, nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("User-Agent", "en-horatius/0.1.0-beta.1")
		if feed.Format == sailFormat {
			req.Header.Set("Accept", "application/sail+toml, application/toml, text/plain")
		}
		if len(rows) > 0 && !strict && feed.Format != sailFormat {
			req.Header.Set("If-None-Match", rows[0][1])
			req.Header.Set("If-Modified-Since", rows[0][2])
		}
		resp, err := client.Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		received := time.Now().UTC()
		now = received.Format(time.RFC3339Nano)
		if resp.StatusCode == 304 && len(rows) > 0 && !strict && feed.Format != sailFormat {
			return "not modified", stateDB.DB.Exec("UPDATE feeds SET fetched=? WHERE id=?", now, feed.ID)
		}
		if resp.StatusCode != 200 {
			return "", fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		limit := int64(2 * 1024 * 1024)
		if feed.Format == sailFormat {
			limit = sailMaxBytes
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		if err != nil {
			return "", err
		}
		if int64(len(body)) > limit {
			return "", fmt.Errorf("feed too large")
		}
		if feed.Format == sailFormat {
			snap, err := parseSAIL(body, received)
			if err != nil {
				return "", err
			}
			prefixes = snap.prefixes
			if feedErr = stateDB.DB.Exec("DELETE FROM sail_validity WHERE id=? AND NOT EXISTS (SELECT 1 FROM feeds WHERE feeds.id=sail_validity.id AND feeds.fetched=sail_validity.fetched) AND NOT EXISTS (SELECT 1 FROM feed_candidates WHERE feed_candidates.id=sail_validity.id AND feed_candidates.fetched=sail_validity.fetched)", feed.ID); feedErr != nil {
				return "", feedErr
			}
			if feedErr = stateDB.DB.Exec("INSERT INTO sail_validity(id,fetched,expires) VALUES(?,?,?)", feed.ID, now, snap.expires.Format(time.RFC3339Nano)); feedErr != nil {
				return "", feedErr
			}
		} else {
			prefixes, feedErr = parseFeed(feed, body)
			if feedErr != nil {
				return "", feedErr
			}
		}
		etag, modified = resp.Header.Get("ETag"), resp.Header.Get("Last-Modified")
	}
	var ss []string
	for _, prefix := range prefixes {
		ss = append(ss, prefix.String())
	}
	joined := strings.Join(ss, "\n")
	if strict && feed.Enforce {
		for _, prefix := range prefixes {
			if !config.Covers(approvals[feed.ID], prefix) {
				if feedErr = stateDB.DB.Exec("INSERT INTO feed_candidates VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET prefixes=excluded.prefixes,fetched=excluded.fetched", feed.ID, joined, now); feedErr != nil {
					return "", feedErr
				}
				return "", &Quarantine{Reason: "candidate quarantined: outside independently approved provider bounds", Cached: cached}
			}
		}
	}
	added, removed := len(ss), 0
	if len(rows) > 0 {
		old := map[string]bool{}
		for _, previousPrefix := range strings.Split(rows[0][0], "\n") {
			old[previousPrefix] = true
		}
		added = 0
		for _, currentPrefix := range ss {
			if !old[currentPrefix] {
				added++
			}
			delete(old, currentPrefix)
		}
		removed = len(old)
		exact := false
		if strict && feed.Enforce {
			candidates, err := stateDB.DB.Query("SELECT prefixes FROM feed_candidates WHERE id=?", feed.ID)
			if err != nil {
				return "", err
			}
			if len(candidates) == 1 && candidates[0][0] == joined {
				exact = true
				set := map[netip.Prefix]bool{}
				for _, firstPrefix := range approvals[feed.ID] {
					set[firstPrefix] = true
				}
				for _, firstPrefix := range prefixes {
					if !set[firstPrefix] {
						exact = false
						break
					}
				}
				if len(set) != len(prefixes) {
					exact = false
				}
			}
		}
		if !(feed.Format == sailFormat && len(prefixes) == 0) && !exact && (added > 16 && added*4 > len(strings.Split(rows[0][0], "\n")) || removed > 16 && removed*2 > len(strings.Split(rows[0][0], "\n"))) {
			if feedErr = stateDB.DB.Exec("INSERT INTO feed_candidates VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET prefixes=excluded.prefixes,fetched=excluded.fetched", feed.ID, joined, now); feedErr != nil {
				return "", feedErr
			}
			return "", &Quarantine{Reason: fmt.Sprintf("abnormal feed change quarantined: +%d -%d", added, removed), Cached: cached}
		}
	}
	feedErr = stateDB.DB.Exec("INSERT INTO feeds VALUES(?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET prefixes=excluded.prefixes,fetched=excluded.fetched,etag=excluded.etag,modified=excluded.modified", feed.ID, joined, now, etag, modified)
	if feedErr == nil {
		feedErr = stateDB.DB.Exec("DELETE FROM feed_candidates WHERE id=?", feed.ID)
	}
	if feedErr == nil && feed.Format == sailFormat {
		feedErr = stateDB.DB.Exec("DELETE FROM sail_validity WHERE id=? AND NOT EXISTS (SELECT 1 FROM feeds WHERE feeds.id=sail_validity.id AND feeds.fetched=sail_validity.fetched) AND NOT EXISTS (SELECT 1 FROM feed_candidates WHERE feed_candidates.id=sail_validity.id AND feed_candidates.fetched=sail_validity.fetched)", feed.ID)
	}
	source := ""
	if cached {
		source = "Cached SAIL receipt. "
	}
	return fmt.Sprintf("%s%d prefixes. %d added. %d removed.", source, len(ss), added, removed), feedErr
}

func Active(stateDB *store.State, age time.Duration) ([]netip.Prefix, error) {
	return active(stateDB, age, nil, false)
}

func ActiveApproved(stateDB *store.State, age time.Duration, approvals map[string][]netip.Prefix) ([]netip.Prefix, error) {
	return active(stateDB, age, approvals, true)
}

func active(stateDB *store.State, age time.Duration, approvals map[string][]netip.Prefix, strict bool) ([]netip.Prefix, error) {
	rows, err := stateDB.DB.Query("SELECT id,prefixes,fetched FROM feeds ORDER BY id")
	if err != nil {
		return nil, err
	}
	allowed := map[string]bool{}
	for _, feed := range Registry {
		allowed[feed.ID] = feed.Enforce
	}
	var out []netip.Prefix
	for _, row := range rows {
		if !allowed[row[0]] {
			continue
		}
		timestamp, err := time.Parse(time.RFC3339Nano, row[2])
		if err != nil || timestamp.After(time.Now().Add(time.Minute)) || time.Since(timestamp) > age {
			continue
		}
		if isSAIL(row[0]) {
			valid, err := sailValid(stateDB.DB, row[0], row[2], time.Now())
			if err != nil {
				return nil, err
			}
			if !valid || row[1] == "" {
				continue
			}
		}
		for _, network := range strings.Split(row[1], "\n") {
			prefix, err := netip.ParsePrefix(network)
			if err != nil {
				return nil, err
			}
			if !strict || config.Covers(approvals[row[0]], prefix) {
				out = append(out, prefix)
			}
		}
	}
	return out, nil
}
