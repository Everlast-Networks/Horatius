package detect

import (
	"crypto/sha256"
	"encoding/json"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type Metadata struct {
	Present, Accept, Encoding, Language, ClientHints, Site, Dest bool
	BrowserClaim, HeaderSparse, IdentityConflict, FetchConflict  bool
	Document, Asset, AssetByPath, HTTP2Protocol                  bool
	JA3, JA4, HTTP2, HeaderOrder                                 [32]byte
	BrowserSample, WebDriver, SoftwareRenderer, ViewportAnomaly  bool
}

type BrowserObservation struct {
	WebDriver *bool  `json:"webdriver"`
	Renderer  string `json:"renderer"`
	Width     int    `json:"width"`
	Height    int    `json:"height"`
	Mobile    *bool  `json:"mobile"`
	Touch     *bool  `json:"touch"`
}

type HTTPRecord struct {
	IP          string              `json:"ip"`
	Time        string              `json:"time"`
	Method      string              `json:"method"`
	Path        string              `json:"path"`
	Status      int                 `json:"status"`
	UserAgent   string              `json:"user_agent"`
	Referer     string              `json:"referer"`
	Accept      string              `json:"accept"`
	Encoding    string              `json:"accept_encoding"`
	Language    string              `json:"accept_language"`
	CHUA        string              `json:"sec_ch_ua"`
	Platform    string              `json:"sec_ch_ua_platform"`
	Mobile      string              `json:"sec_ch_ua_mobile"`
	FetchSite   string              `json:"sec_fetch_site"`
	FetchDest   string              `json:"sec_fetch_dest"`
	FetchMode   string              `json:"sec_fetch_mode"`
	FetchUser   string              `json:"sec_fetch_user"`
	ContentType string              `json:"content_type"`
	Protocol    string              `json:"protocol"`
	JA3         string              `json:"ja3"`
	JA4         string              `json:"ja4"`
	HTTP2       string              `json:"http2"`
	HeaderOrder []string            `json:"header_order"`
	Browser     *BrowserObservation `json:"browser,omitempty"`
}

var ja3RE = regexp.MustCompile(`^[a-fA-F0-9]{32}$`)
var ja4RE = regexp.MustCompile(`^[tqd][0-9a-z]{9}_[a-fA-F0-9]{12}_[a-fA-F0-9]{12}$`)
var h2RE = regexp.MustCompile(`^[0-9A-Za-z:;,|_-]{1,512}$`)
var headerNameRE = regexp.MustCompile(`^:?[a-zA-Z0-9!#$%&'*+.^_\x60|~-]{1,128}$`)

func present(text string) bool { return text != "" && text != "-" }

func digest(text string) [32]byte { return sha256.Sum256([]byte(text)) }

func (record HTTPRecord) Observation(research bool) (Observation, bool) {
	address, err := netip.ParseAddr(record.IP)
	if err != nil || address.Zone() != "" {
		return Observation{}, false
	}
	timestamp, err := time.Parse(time.RFC3339Nano, record.Time)
	if err != nil {
		timestamp, err = time.Parse("02/Jan/2006:15:04:05 -0700", record.Time)
	}
	if err != nil {
		sec, ms, ok := strings.Cut(record.Time, ".")
		seconds, err := strconv.ParseInt(sec, 10, 64)
		fraction, fractionErr := strconv.Atoi(ms)
		if !ok || err != nil || fractionErr != nil || len(ms) != 3 || fraction < 0 || fraction > 999 || seconds < 0 || seconds > 4102444800 {
			return Observation{}, false
		}
		timestamp = time.Unix(seconds, int64(fraction)*int64(time.Millisecond)).UTC()
	}
	if (!research || record.Status != 0) && (record.Status < 100 || record.Status > 599) {
		return Observation{}, false
	}
	if len(record.Path) > 4096 || !strings.HasPrefix(record.Path, "/") || strings.ContainsAny(record.Path, "\r\n\x00 ") || len(record.Method) > 16 || len(record.Method) == 0 {
		return Observation{}, false
	}
	for _, character := range record.Method {
		if character < 'A' || character > 'Z' {
			return Observation{}, false
		}
	}
	for _, field := range []string{record.UserAgent, record.Referer, record.Accept, record.Encoding, record.Language, record.CHUA, record.Platform, record.Mobile, record.FetchSite, record.FetchDest, record.FetchMode, record.FetchUser, record.ContentType, record.Protocol} {
		if len(field) > 4096 || strings.ContainsAny(field, "\r\n\x00") {
			return Observation{}, false
		}
	}
	requestPath, _, _ := strings.Cut(record.Path, "?")
	observation := Observation{IP: address.Unmap(), Scope: "http", Path: requestPath, Method: record.Method, Status: record.Status, EventTime: timestamp, CombinedFields: true, ReferrerPresent: present(record.Referer), AgentPresent: present(record.UserAgent), ExtraHeaders: true, CHHeadless: agentToken(strings.ToLower(record.CHUA), "headlesschrome"), LanguagePresent: present(record.Language)}
	observation.ClaimedProduct, observation.ClaimedAI = declaredAI(strings.ToLower(record.UserAgent))
	observation.AutomationDeclaration = declaredAutomation(strings.ToLower(record.UserAgent))
	observation.Headless = agentToken(strings.ToLower(record.UserAgent), "headlesschrome")
	if observation.AgentPresent {
		observation.AgentDigest = digest(record.UserAgent)
	}
	metadata := Metadata{Present: true, Accept: present(record.Accept), Encoding: present(record.Encoding), Language: present(record.Language), ClientHints: present(record.CHUA), Site: present(record.FetchSite), Dest: present(record.FetchDest)}
	ua := strings.ToLower(record.UserAgent)
	ch := strings.ToLower(record.CHUA)
	chromium := agentToken(ua, "chrome") || agentToken(ua, "chromium") || agentToken(ua, "edg") || observation.Headless
	firefox := agentToken(ua, "firefox")
	metadata.BrowserClaim = chromium || firefox || agentToken(ua, "safari")
	metadata.HeaderSparse = metadata.BrowserClaim && !metadata.Accept && !metadata.Encoding && !metadata.Site && !metadata.Dest
	metadata.IdentityConflict = (firefox && !chromium && (agentToken(ch, "chromium") || agentToken(ch, "headlesschrome") || strings.Contains(ch, "google chrome"))) || (chromium && agentToken(ch, "firefox"))
	platform := strings.ToLower(strings.Trim(record.Platform, `" `))
	if metadata.BrowserClaim && ((strings.Contains(ua, "windows nt") && (platform == "android" || platform == "macos")) || (strings.Contains(ua, "android") && (platform == "windows" || platform == "macos"))) {
		metadata.IdentityConflict = true
	}
	switch record.FetchMode {
	case "navigate", "cors", "no-cors", "same-origin", "websocket":
		observation.FetchMetadata = true
		observation.FetchConflict = record.FetchMode != "navigate" && record.FetchUser == "?1"
	}
	metadata.FetchConflict = observation.FetchConflict || (record.FetchMode == "navigate" && (record.FetchDest == "image" || record.FetchDest == "script" || record.FetchDest == "style" || record.FetchDest == "font"))
	observation.FetchConflict = metadata.FetchConflict
	if ja3RE.MatchString(record.JA3) {
		metadata.JA3 = digest(strings.ToLower(record.JA3))
	}
	if ja4RE.MatchString(record.JA4) {
		metadata.JA4 = digest(strings.ToLower(record.JA4))
	}
	metadata.HTTP2Protocol = record.Protocol == "HTTP/2.0" || record.Protocol == "HTTP/2"
	if metadata.HTTP2Protocol && h2RE.MatchString(record.HTTP2) && present(record.HTTP2) {
		metadata.HTTP2 = digest(record.HTTP2)
	}
	if len(record.HeaderOrder) > 0 && len(record.HeaderOrder) <= 128 {
		names := make([]string, 0, len(record.HeaderOrder))
		valid := true
		for _, header := range record.HeaderOrder {
			if !headerNameRE.MatchString(header) {
				valid = false
				break
			}
			names = append(names, strings.ToLower(header))
		}
		if valid {
			metadata.HeaderOrder = digest(strings.Join(names, "\n"))
		}
	}
	ct := strings.ToLower(strings.TrimSpace(strings.SplitN(record.ContentType, ";", 2)[0]))
	metadata.Document = ct == "text/html" || ct == "application/xhtml+xml"
	metadata.AssetByPath = assetPath(requestPath)
	metadata.Asset = metadata.AssetByPath || strings.HasPrefix(ct, "image/") || strings.HasPrefix(ct, "font/") || ct == "text/css" || strings.Contains(ct, "javascript")
	if ct == "" || ct == "-" {
		metadata.Document = record.FetchDest == "document"
	}
	if !research && (record.Status < 200 || record.Status >= 300) && record.Status != 304 {
		metadata.Document = false
		metadata.Asset = false
	}
	if browser := record.Browser; browser != nil {
		metadata.BrowserSample = browser.WebDriver != nil || browser.Renderer == "software" || browser.Renderer == "hardware" || (browser.Width > 0 && browser.Height > 0 && browser.Width <= 16384 && browser.Height <= 16384)
		metadata.WebDriver = browser.WebDriver != nil && *browser.WebDriver
		metadata.SoftwareRenderer = browser.Renderer == "software"
		metadata.ViewportAnomaly = browser.Mobile != nil && *browser.Mobile && browser.Touch != nil && !*browser.Touch && browser.Width >= 800 && browser.Width <= 16384 && browser.Height > 0 && browser.Height <= 16384
	}
	observation.Metadata = metadata
	return observation, true
}

func assetPath(path string) bool {
	path = strings.ToLower(path)
	for _, extension := range []string{".css", ".js", ".mjs", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".avif", ".woff", ".woff2", ".ttf", ".otf", ".mp4", ".webm", ".mp3", ".map"} {
		if strings.HasSuffix(path, extension) {
			return true
		}
	}
	return false
}

func extendedHTTP(line string, products []string) (Observation, bool) {
	if len(line) > 65536 {
		return Observation{}, false
	}
	var record HTTPRecord
	if json.Unmarshal([]byte(strings.TrimPrefix(line, "HORATIUS/3 ")), &record) != nil {
		return Observation{}, false
	}
	observation, ok := record.Observation(false)
	if ok && len(products) > 0 {
		observation.ClaimedProduct, observation.ClaimedAI = productInAgent(strings.ToLower(record.UserAgent), products)
	}
	return observation, ok
}
