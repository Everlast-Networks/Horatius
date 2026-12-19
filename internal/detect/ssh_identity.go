package detect

import (
	"encoding/json"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

type sshEvent struct {
	PID        string `json:"_PID"`
	UID        string `json:"_UID"`
	Executable string `json:"_EXE"`
	Unit       string `json:"_SYSTEMD_UNIT"`
	Stamp      string `json:"__REALTIME_TIMESTAMP"`
	Message    string `json:"MESSAGE"`
}

var sshPeer = regexp.MustCompile(`^Connection from ([0-9a-fA-F:.]+) port ([0-9]{1,5}) on ([0-9a-fA-F:.]+) port ([0-9]{1,5})(?: (?:rdomain "[^"]*"|on interface [a-zA-Z0-9._-]+))?$`)
var sshProduct = regexp.MustCompile(`^(?:debug1: )?(?:kex_exchange_identification: )?Remote protocol version 2\.0, remote software version ([a-zA-Z0-9_-]+?)(?:[_/][0-9][a-zA-Z0-9._-]*)?(?: [^\r\n]*)?$`)
var sshLocation = regexp.MustCompile(`^(?:[a-zA-Z0-9_]+: )?(?:[a-zA-Z0-9_-]+\.c:[a-zA-Z0-9_]+\(\):[0-9]+ \(pid=[0-9]+\): )`)

type sshPeerRecord struct {
	ip       netip.Addr
	observed time.Time
}
type SSHDeclarations struct {
	peers          map[string]sshPeerRecord
	ports          []uint16
	products       []string
	nextSweep      time.Time
	Pairs, Dropped uint64
}

func NewSSHDeclarations(ports []uint16, products []string) *SSHDeclarations {
	return &SSHDeclarations{ports: ports, products: products, peers: make(map[string]sshPeerRecord)}
}

func (declarations *SSHDeclarations) Observe(data []byte, now time.Time) (Observation, bool) {
	var journalEvent sshEvent
	if len(data) > 65536 || json.Unmarshal(data, &journalEvent) != nil || journalEvent.UID != "0" ||
		(journalEvent.Unit != "ssh.service" && journalEvent.Unit != "sshd.service") ||
		(journalEvent.Executable != "/usr/sbin/sshd" && journalEvent.Executable != "/usr/lib/openssh/sshd-session") || len(journalEvent.Message) > 1024 {
		return Observation{}, false
	}
	pid, err := strconv.ParseUint(journalEvent.PID, 10, 32)
	if err != nil || pid < 2 {
		return Observation{}, false
	}
	us, err := strconv.ParseInt(journalEvent.Stamp, 10, 64)
	if err != nil {
		return Observation{}, false
	}
	stamp := time.UnixMicro(us)
	if now.Sub(stamp) > 30*time.Second || stamp.After(now.Add(time.Second)) {
		return Observation{}, false
	}
	if !now.Before(declarations.nextSweep) {
		for key, peer := range declarations.peers {
			if now.Sub(peer.observed) > 30*time.Second {
				delete(declarations.peers, key)
			}
		}
		declarations.nextSweep = now.Add(time.Second)
	}
	key := journalEvent.Unit + "/" + journalEvent.Executable + "/" + journalEvent.PID
	msg := strings.TrimSpace(journalEvent.Message)
	if strings.Contains(msg, "(pid=") {
		msg = sshLocation.ReplaceAllString(msg, "")
	}
	if strings.HasPrefix(msg, "Connection from ") {
		delete(declarations.peers, key)
		matches := sshPeer.FindStringSubmatch(msg)
		if len(matches) == 0 {
			return Observation{}, false
		}
		ip, err := netip.ParseAddr(matches[1])
		if err != nil || !ip.IsGlobalUnicast() {
			return Observation{}, false
		}
		if _, err = netip.ParseAddr(matches[3]); err != nil {
			return Observation{}, false
		}
		src, err := strconv.ParseUint(matches[2], 10, 16)
		if err != nil || src == 0 {
			return Observation{}, false
		}
		dst, err := strconv.ParseUint(matches[4], 10, 16)
		if err != nil || !slices.Contains(declarations.ports, uint16(dst)) {
			return Observation{}, false
		}
		if len(declarations.peers) >= 4096 {
			declarations.Dropped++
			return Observation{}, false
		}
		declarations.peers[key] = sshPeerRecord{ip.Unmap(), stamp}
		return Observation{}, false
	}
	if !strings.Contains(msg, "Remote protocol version ") {
		return Observation{}, false
	}
	peer, ok := declarations.peers[key]
	delete(declarations.peers, key)
	if !ok || stamp.Before(peer.observed) || stamp.Sub(peer.observed) > 15*time.Second {
		return Observation{}, false
	}
	matches := sshProduct.FindStringSubmatch(msg)
	if len(matches) == 0 {
		return Observation{}, false
	}
	declarations.Pairs++
	token := strings.ToLower(matches[1])
	name, ok := matchProduct(token, declarations.products)
	if !ok {
		return Observation{}, false
	}
	return Observation{Scope: "ssh", IP: peer.ip, ClaimedAI: true, ClaimedProduct: name, EventTime: stamp}, true
}
