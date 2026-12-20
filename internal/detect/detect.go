package detect

import (
	"crypto/sha256"
	_ "embed"
	"en-horatius/internal/config"
	"encoding/json"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
)

type Observation struct {
	Metadata                                  Metadata
	IP                                        netip.Addr
	Scope, Path                               string
	Method                                    string
	AgentDigest                               [32]byte
	ReferrerPresent                           bool
	FetchMetadata, FetchConflict              bool
	CombinedFields                            bool
	ClaimedProduct                            string
	AutomationDeclaration                     bool
	EventTime                                 time.Time
	AgentPresent, Headless                    bool
	ExtraHeaders, CHHeadless, LanguagePresent bool
	Status                                    int
	Port                                      int
	Protocol                                  string
	Failure, ClaimedAI                        bool
}
type Finding struct {
	ID, Scope, Classification string
	Duration                  time.Duration
}

var httpRE = regexp.MustCompile(`^(\S+) \S+ \S+ \[([^\]]+)\] "([A-Z]+) ([^ ]+) HTTP/[^" ]+" ([0-9]{3}) (?:\d+|-)`)
var combinedAgentRE = regexp.MustCompile(`^ "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)"(?: |$)`)

var inferenceHeadersRE = regexp.MustCompile(`^HORATIUS/1 "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)"$`)

var inferenceHeadersV2RE = regexp.MustCompile(`^HORATIUS/2 "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)"$`)
var sshRE = regexp.MustCompile(`(?:Failed (?:password|publickey) for .*? from )([0-9a-fA-F:.]+) port [0-9]+`)

func HTTP(line string) (Observation, bool) { return HTTPWithProducts(line, nil) }

func HTTPWithProducts(line string, products []string) (Observation, bool) {
	if strings.HasPrefix(line, "HORATIUS/3 ") {
		return extendedHTTP(line, products)
	}
	matches := httpRE.FindStringSubmatch(line)
	if len(matches) != 6 {
		return Observation{}, false
	}
	address, err := netip.ParseAddr(matches[1])
	if err != nil {
		return Observation{}, false
	}
	code, _ := strconv.Atoi(matches[5])
	path, _, _ := strings.Cut(matches[4], "?")
	claimed := false
	automationDeclaration := false
	product := ""
	headless := false
	agentPresent := false
	var agentDigest [32]byte
	referrerPresent, combinedFields := false, false
	extraHeaders, chHeadless, languagePresent := false, false, false
	fetchMetadata, fetchConflict := false, false
	eventTime, _ := time.Parse("02/Jan/2006:15:04:05 -0700", matches[2])
	fields := combinedAgentRE.FindStringSubmatch(line[len(matches[0]):])
	if len(fields) == 3 {
		combinedFields = true
		referrerPresent = fields[1] != "" && fields[1] != "-"
		ua := strings.ToLower(fields[2])
		agentPresent = ua != "" && ua != "-"
		if agentPresent {
			agentDigest = sha256.Sum256([]byte(fields[2]))
		}
		headless = agentToken(ua, "headlesschrome")
		suffix := line[len(matches[0])+len(fields[0]):]
		extra := inferenceHeadersRE.FindStringSubmatch(suffix)
		if v2 := inferenceHeadersV2RE.FindStringSubmatch(suffix); len(v2) == 5 {
			extra = v2[:3]
			switch v2[3] {
			case "navigate", "cors", "no-cors", "same-origin", "websocket":
				fetchMetadata = true
				fetchConflict = v2[3] != "navigate" && v2[4] == "?1"
			}
		}
		if len(extra) == 3 {
			extraHeaders = true
			brands := strings.ReplaceAll(strings.ToLower(extra[1]), `\x22`, ` `)
			chHeadless = agentToken(strings.ReplaceAll(brands, `\"`, ` `), "headlesschrome")
			languagePresent = extra[2] != "" && extra[2] != "-"
		}
		product, claimed = productInAgent(ua, products)
		automationDeclaration = declaredAutomation(ua)
	}
	return Observation{IP: address.Unmap(), Scope: "http", Path: path, Method: matches[3], AgentDigest: agentDigest, CombinedFields: combinedFields, ReferrerPresent: referrerPresent, FetchMetadata: fetchMetadata, FetchConflict: fetchConflict, Status: code, ClaimedAI: claimed, AutomationDeclaration: automationDeclaration, ClaimedProduct: product, EventTime: eventTime, AgentPresent: agentPresent, Headless: headless, ExtraHeaders: extraHeaders, CHHeadless: chHeadless, LanguagePresent: languagePresent}, true
}

func agentToken(ua, name string) bool {
	for _, token := range strings.FieldsFunc(ua, func(character rune) bool {
		return !(unicode.IsLetter(character) || unicode.IsDigit(character) || character == '-' || character == '_')
	}) {
		if token == name || (name == "mistralai-" && strings.HasPrefix(token, name) && len(token) > len(name)) {
			return true
		}
	}
	return false
}

func SSH(line string) (Observation, bool) {
	if !strings.Contains(line, "sshd[") && !strings.Contains(line, "sshd-session[") && !strings.Contains(line, "sshd-auth[") {
		return Observation{}, false
	}
	matches := sshRE.FindStringSubmatch(line)
	if len(matches) != 2 {
		return Observation{}, false
	}
	address, err := netip.ParseAddr(matches[1])
	if err != nil {
		return Observation{}, false
	}
	return Observation{IP: address.Unmap(), Scope: "ssh", Failure: true}, true
}

type ruleBucket struct {
	Start         time.Time
	Total, Errors int
	Paths         map[[32]byte]bool
	Emitted       bool
}
type bucket struct {
	Last  time.Time
	Rules map[string]*ruleBucket
}

//go:embed definitions/baseline.json
var baseline []byte

type Definition struct {
	ID            string `json:"id"`
	Window        int    `json:"window_seconds"`
	Minimum       int    `json:"minimum_requests"`
	Unique        int    `json:"minimum_unique_error_paths"`
	ErrorPercent  int    `json:"minimum_error_percent"`
	SuccessUnique int    `json:"minimum_unique_success_paths"`
	Ban           int    `json:"ban_seconds"`
}
type Definitions struct {
	Version string     `json:"version"`
	SSH     Definition `json:"ssh"`
	HTTP    Definition `json:"http"`
	Scrape  Definition `json:"scrape_candidate"`
	Access  Definition `json:"access_probe"`
}

func Builtin() Definitions {
	var definitions Definitions
	if err := json.Unmarshal(baseline, &definitions); err != nil {
		panic(err)
	}
	return definitions
}

type Engine struct {
	buckets   map[string]*bucket
	Saturated uint64
	nextSweep time.Time
	counts    map[string]int
	policy    config.Detection
}

func New() *Engine {
	detection := config.DefaultDetection()
	detection.SSH.Ban = 15 * time.Minute
	detection.Enumeration.Ban = 15 * time.Minute
	detection.Access.Ban = 0
	detection.Authentication.Enabled = false
	return NewConfigured(detection)
}

func NewConfigured(detection config.Detection) *Engine {
	return &Engine{buckets: map[string]*bucket{}, counts: map[string]int{}, policy: detection}
}

func (detector *Engine) Observe(observation Observation, now time.Time) (Finding, bool) {
	if !detector.policy.Enabled || !observation.IP.IsValid() || !observation.IP.IsGlobalUnicast() || (observation.Scope != "http" && observation.Scope != "ssh" && observation.Scope != "network") || (observation.Scope == "ssh" && !observation.Failure) {
		return Finding{}, false
	}
	if now.After(detector.nextSweep) {
		for key, activityBucket := range detector.buckets {
			if now.Sub(activityBucket.Last) >= 5*time.Minute && expired(activityBucket, now, detector.policy) {
				_, scope, _ := strings.Cut(key, "/")
				detector.counts[scope]--
				delete(detector.buckets, key)
			}
		}
		detector.nextSweep = now.Add(time.Second)
	}
	key := observation.IP.String() + "/" + observation.Scope
	clientBucket := detector.buckets[key]
	if clientBucket == nil {
		if detector.counts[observation.Scope] >= 5000 {
			detector.Saturated++
			return Finding{}, false
		}
		detector.counts[observation.Scope]++
		clientBucket = &bucket{Rules: map[string]*ruleBucket{}}
		detector.buckets[key] = clientBucket
	}
	clientBucket.Last = now
	type check struct {
		id, label string
		rule      config.Rule
		match     bool
		path      string
		observe   bool
	}
	var checks []check
	switch observation.Scope {
	case "ssh":
		checks = []check{{"HFR-SSH-000001", "authentication_abuse", detector.policy.SSH, true, "", false}}
	case "network":
		checks = []check{{"HFR-NET-000001", "suspected_port_reconnaissance", detector.policy.PortScan, true, observation.Protocol + ":" + strconv.Itoa(observation.Port), !detector.policy.BlockPorts}}
	case "http":
		checks = []check{
			{"HFR-HTTP-000001", "suspected_automated_enumeration", detector.policy.Enumeration, observation.Status == 404, observation.Path, false},
			{"HFR-HTTP-000003", "suspected_authentication_abuse", detector.policy.Authentication, observation.Status == 401, "", false},
			{"HFR-HTTP-000002", "suspected_access_probing", detector.policy.Access, observation.Status == 400 || observation.Status == 401 || observation.Status == 403 || observation.Status == 405, observation.Path, false},
			{"HFR-HTTP-000004", "suspected_sensitive_path_probing", detector.policy.Sensitive, SensitivePath(observation.Path), observation.Path, !detector.policy.BlockSensitive},
			{"HFR-SCRAPE-000001", "suspected_bulk_collection", detector.policy.Bulk, observation.Status >= 200 && observation.Status < 300, observation.Path, !detector.policy.BlockBulk},
		}
	}
	var found Finding
	hit := false
	for _, checkSpec := range checks {
		if !checkSpec.rule.Enabled {
			continue
		}
		ruleHistory := clientBucket.Rules[checkSpec.id]
		if ruleHistory == nil || now.Sub(ruleHistory.Start) >= checkSpec.rule.Window {
			ruleHistory = &ruleBucket{Start: now, Paths: map[[32]byte]bool{}}
			clientBucket.Rules[checkSpec.id] = ruleHistory
		}
		if ruleHistory.Emitted {
			continue
		}
		if ruleHistory.Total < 100000000 {
			ruleHistory.Total++
		}
		if checkSpec.match {
			if ruleHistory.Errors < 100000000 {
				ruleHistory.Errors++
			}
			if checkSpec.rule.Unique > 0 && len(ruleHistory.Paths) < checkSpec.rule.Unique {
				ruleHistory.Paths[sha256.Sum256([]byte(checkSpec.path))] = true
			}
		}
		count := ruleHistory.Errors
		// Keep the legacy observation threshold. Blocking requires that many successful responses.
		if checkSpec.id == "HFR-SCRAPE-000001" && !detector.policy.BlockBulk {
			count = ruleHistory.Total
		}
		if !hit && count >= checkSpec.rule.Count && len(ruleHistory.Paths) >= checkSpec.rule.Unique && int64(ruleHistory.Errors)*100 >= int64(checkSpec.rule.Percent)*int64(ruleHistory.Total) {
			ruleHistory.Emitted = true
			dur := checkSpec.rule.Ban
			if checkSpec.observe || detector.policy.Enforcement == "observe" {
				dur = 0
			}
			if (checkSpec.id == "HFR-HTTP-000002" || checkSpec.id == "HFR-HTTP-000004" || checkSpec.id == "HFR-SCRAPE-000001" || checkSpec.id == "HFR-NET-000001") && dur == 0 {
				checkSpec.label += "_observe"
			}
			found = Finding{checkSpec.id, observation.Scope, checkSpec.label, dur}
			hit = true
		}
	}
	return found, hit
}

func expired(activityBucket *bucket, now time.Time, detection config.Detection) bool {
	max := time.Duration(0)
	for _, rule := range []config.Rule{detection.SSH, detection.Enumeration, detection.Authentication, detection.Access, detection.PortScan, detection.Bulk, detection.Sensitive} {
		if rule.Window > max {
			max = rule.Window
		}
	}
	return now.Sub(activityBucket.Last) >= max
}

func Network(line string) (Observation, bool) {
	if !strings.Contains(line, "[UFW BLOCK]") && !strings.Contains(line, "[HORATIUS NET]") {
		return Observation{}, false
	}
	fields := map[string]string{}
	for _, field := range strings.Fields(line) {
		key, value, ok := strings.Cut(field, "=")
		if ok {
			fields[key] = value
		}
	}
	if _, ok := fields["OUT"]; !ok || fields["IN"] == "" || fields["OUT"] != "" {
		return Observation{}, false
	}
	protocol := fields["PROTO"]
	if protocol != "TCP" && protocol != "UDP" {
		return Observation{}, false
	}
	if protocol == "TCP" && !strings.Contains(" "+line+" ", " SYN ") {
		return Observation{}, false
	}
	address, err := netip.ParseAddr(fields["SRC"])
	port, portErr := strconv.Atoi(fields["DPT"])
	if err != nil || portErr != nil || port < 1 || port > 65535 || !address.IsGlobalUnicast() {
		return Observation{}, false
	}
	return Observation{IP: address.Unmap(), Scope: "network", Protocol: protocol, Port: port}, true
}

func SensitivePath(path string) bool {
	lowerPath := strings.ToLower(path)
	for _, suffix := range []string{"/.env", "/.git/config", "/wp-config.php", "/etc/passwd", "/id_rsa"} {
		if strings.HasSuffix(lowerPath, suffix) {
			return true
		}
	}
	return false
}

var knownProducts = []string{"gptbot", "chatgpt-user", "oai-searchbot", "claudebot", "claude-user", "claude-searchbot", "claude-agent", "google-agent", "google-notebooklm", "google-gemininotebook", "google-cloudvertexbot", "perplexitybot", "perplexity-user", "mistralai-", "duckassistbot", "amazonbot", "amzn-searchbot", "amzn-user", "meta-externalagent", "meta-externalfetcher", "claude-code", "codex-cli", "codex_cli_rs", "gemini-cli", "browser-use", "ai-agent"}

func matchProduct(token string, products []string) (string, bool) {
	for _, product := range knownProducts {
		if token == product || (product == "mistralai-" && strings.HasPrefix(token, product) && len(token) > len(product)) {
			return product, true
		}
	}
	for _, product := range products {
		if token == product {
			return product, true
		}
	}
	return "", false
}

func productInAgent(ua string, products []string) (string, bool) {
	for _, token := range strings.FieldsFunc(ua, func(character rune) bool {
		return !(unicode.IsLetter(character) || unicode.IsDigit(character) || character == '-' || character == '_')
	}) {
		if name, ok := matchProduct(token, products); ok {
			return name, true
		}
	}
	return "", false
}

func declaredAI(ua string) (string, bool) { return productInAgent(ua, nil) }
