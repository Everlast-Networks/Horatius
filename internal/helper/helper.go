package helper

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"
	"time"

	"en-horatius/internal/blocklist"
	"en-horatius/internal/config"
	"en-horatius/internal/firewall"
)

const Socket = "/run/en-horatius-firewall.sock"
const MaxRequest = 2 * 1024 * 1024

type Request struct {
	Operation string
	Policy    firewall.Policy
}
type Response struct {
	Error  string
	Exists bool
	Digest [32]byte
}
type Client struct{ Socket string }

func (client Client) call(ctx context.Context, request Request) (Response, error) {
	var response Response
	path := client.Socket
	if path == "" {
		path = Socket
	}
	dialer := net.Dialer{Timeout: 3 * time.Second}
	conn, err := dialer.DialContext(ctx, "unix", path)
	if err != nil {
		return response, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(45 * time.Second))
	if err = json.NewEncoder(conn).Encode(request); err != nil {
		return response, err
	}
	if err = json.NewDecoder(io.LimitReader(conn, 65536)).Decode(&response); err != nil {
		return response, err
	}
	if response.Error != "" {
		return response, fmt.Errorf("firewall helper: %s", response.Error)
	}
	return response, nil
}

func (client Client) Owned(ctx context.Context) (bool, error) {
	response, err := client.call(ctx, Request{Operation: "owned"})
	return response.Exists, err
}

func (client Client) Digest(ctx context.Context) ([32]byte, error) {
	response, err := client.call(ctx, Request{Operation: "digest"})
	return response.Digest, err
}

func (client Client) Apply(ctx context.Context, policy firewall.Policy, enforce bool) error {
	op := "apply"
	if !enforce {
		op = "observe"
	}
	_, err := client.call(ctx, Request{Operation: op, Policy: policy})
	return err
}

func Validate(policy firewall.Policy, cfg config.Config, now time.Time) (firewall.Policy, error) {
	if !cfg.AIEnabled && len(policy.AI) > 0 {
		return firewall.Policy{}, fmt.Errorf("AI enforcement disabled by trusted configuration")
	}
	if len(policy.AI) > 12000 || len(policy.Bans) > 10000 {
		return firewall.Policy{}, fmt.Errorf("policy count limit")
	}
	var v4, v6 uint64
	var approved []netip.Prefix
	for _, ranges := range cfg.ApprovedAI {
		approved = append(approved, ranges...)
	}
	for _, prefix := range policy.AI {
		address := prefix.Addr()
		if !config.Covers(approved, prefix) {
			return firewall.Policy{}, fmt.Errorf("AI range outside approved bounds")
		}
		if !config.PublicFeedPrefix(prefix) {
			return firewall.Policy{}, fmt.Errorf("invalid AI range")
		}
		if address.Is4() {
			if prefix.Bits() < 16 {
				return firewall.Policy{}, fmt.Errorf("broad IPv4 range")
			}
			v4 += 1 << uint(32-prefix.Bits())
		} else {
			if prefix.Bits() < 40 {
				return firewall.Policy{}, fmt.Errorf("broad IPv6 range")
			}
			addressCount := uint64(1)
			if prefix.Bits() < 48 {
				addressCount <<= uint(48 - prefix.Bits())
			}
			v6 += addressCount
		}
	}
	if v4 > 1<<22 || v6 > 4096 {
		return firewall.Policy{}, fmt.Errorf("aggregate policy coverage exceeded")
	}
	for _, ban := range policy.Bans {
		if cfg.Detection.Enforcement == "observe" || (cfg.Detection.Enforcement != "" && !cfg.Detection.Enabled) || (ban.Scope == "http" && cfg.HTTPMode == "observe") {
			return firewall.Policy{}, fmt.Errorf("Temporary bans are disabled by configuration")
		}
		networkAllowed := ban.Scope == "network" && cfg.Enforce && cfg.Detection.Enabled && cfg.Detection.Enforcement == "automatic" && cfg.Detection.PortScan.Enabled && cfg.Detection.BlockPorts
		if !ban.IP.IsValid() || ban.IP.Is4In6() || !ban.IP.IsGlobalUnicast() || (ban.Scope != "ssh" && ban.Scope != "http" && !networkAllowed) || ban.Expiry.After(now.Add(7*24*time.Hour)) {
			return firewall.Policy{}, fmt.Errorf("invalid temporary ban")
		}
	}
	// Only the trusted configuration and compiled snapshot supply permanent additions.
	extended, err := blocklist.Prefixes(cfg.Extended)
	if err != nil {
		return firewall.Policy{}, err
	}
	policy.Extended = extended
	policy.Protected = cfg.Exceptions()
	policy.SSHPorts = cfg.SSHPorts
	policy.HTTPPorts = cfg.HTTPPorts
	policy.HTTPUDPPorts = cfg.HTTPUDPPorts
	policy.OutboundTCP, policy.OutboundUDP = cfg.OutboundPorts()
	policy.FeedUID = 0
	if slices.Contains(policy.OutboundTCP, uint16(443)) {
		account, err := user.Lookup("en-horatius")
		if err != nil {
			return firewall.Policy{}, fmt.Errorf("The feed service account is unavailable.")
		}
		uid, err := strconv.ParseUint(account.Uid, 10, 32)
		if err != nil || uid == 0 || uid == 65534 || uid == 4294967295 {
			return firewall.Policy{}, fmt.Errorf("Invalid feed service account.")
		}
		policy.FeedUID = uint32(uid)
	}
	return policy, nil
}

func PeerUID(connection *net.UnixConn) (uint32, error) {
	raw, err := connection.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *syscall.Ucred
	var inner error
	err = raw.Control(func(fd uintptr) {
		cred, inner = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	})
	if err != nil {
		return 0, err
	}
	if inner != nil {
		return 0, inner
	}
	return cred.Uid, nil
}

func Baseline(ctx context.Context, dir, path string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	dst := filepath.Join(dir, "baseline-nftables.txt")
	if st, err := os.Lstat(dst); err == nil {
		if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
			return fmt.Errorf("unsafe baseline")
		}
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	cmd := exec.CommandContext(ctx, path, "list", "ruleset")
	out, err := cmd.Output()
	if err != nil {
		return err
	}
	file, err := os.OpenFile(dst+".tmp", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer os.Remove(dst + ".tmp")
	if _, err = file.Write(out); err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(dst+".tmp", dst)
}
