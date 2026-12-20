package firewall

import (
	"context"
	"en-horatius/internal/blocklist"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestNativeCoexistence(test *testing.T) {
	if os.Getenv("HORATIUS_NATIVE_TEST") != "1" {
		test.Skip("requires isolated native nftables namespace")
	}
	ctx := context.Background()
	path, err := NativePath()
	if err != nil {
		test.Fatal(err)
	}
	backend := Backend{Path: path}
	out, err := backend.run(ctx, "", "list", "tables")
	if err != nil || strings.TrimSpace(string(out)) != "" {
		test.Fatalf("refusing nonempty namespace: %s %v", out, err)
	}
	fixture := `add table ip filter
add chain ip filter INPUT { type filter hook input priority 0; policy accept; }
add table ip6 filter
add chain ip6 filter INPUT { type filter hook input priority 0; policy accept; }
`
	if _, err = backend.run(ctx, fixture, "-f", "-"); err != nil {
		test.Fatal(err)
	}
	before4, err := backend.run(ctx, "", "-j", "list", "table", "ip", "filter")
	if err != nil {
		test.Fatal(err)
	}
	before6, err := backend.run(ctx, "", "-j", "list", "table", "ip6", "filter")
	if err != nil {
		test.Fatal(err)
	}
	policy := Policy{AI: []netip.Prefix{netip.MustParsePrefix("8.8.8.0/24"), netip.MustParsePrefix("2001:4860::/48")}, Protected: []netip.Prefix{netip.MustParsePrefix("8.8.8.8/32")}, Bans: []Ban{{netip.MustParseAddr("9.9.9.9"), "ssh", time.Now().Add(time.Minute)}}}
	if err = backend.Check(ctx, policy, false); err == nil {
		test.Fatal("existing policy guard bypassed")
	}
	if err = backend.Check(ctx, policy, true); err != nil {
		test.Fatal(err)
	}
	if ok, err := backend.Owned(ctx); err != nil || ok {
		test.Fatalf("preview modified firewall: %v %v", ok, err)
	}
	if err = backend.Apply(ctx, policy, true); err != nil {
		test.Fatal(err)
	}
	if _, err = backend.Digest(ctx); err != nil {
		test.Fatal(err)
	}
	if err = backend.VerifyCoverage(ctx, policy); err != nil {
		test.Fatal(err)
	}
	if err = backend.CheckMembership(ctx, []netip.Prefix{netip.MustParsePrefix("8.8.8.9/32"), netip.MustParsePrefix("2001:4860::1/128")}); err != nil {
		test.Fatal(err)
	}
	if err = backend.CheckMembership(ctx, []netip.Prefix{netip.MustParsePrefix("8.8.8.8/32")}); err == nil {
		test.Fatal("protected address reported as blocked")
	}
	if err = backend.CheckMembership(ctx, []netip.Prefix{netip.MustParsePrefix("1.1.1.1/32")}); err == nil {
		test.Fatal("absent address reported as blocked")
	}
	if err = backend.Apply(ctx, policy, true); err != nil {
		test.Fatal(err)
	}
	if err = backend.Apply(ctx, Policy{}, false); err != nil {
		test.Fatal(err)
	}
	if ok, err := backend.Owned(ctx); err != nil || ok {
		test.Fatalf("owned table remains: %v %v", ok, err)
	}
	after4, err := backend.run(ctx, "", "-j", "list", "table", "ip", "filter")
	if err != nil {
		test.Fatal(err)
	}
	after6, err := backend.run(ctx, "", "-j", "list", "table", "ip6", "filter")
	if err != nil {
		test.Fatal(err)
	}
	if string(before4) != string(after4) || string(before6) != string(after6) {
		test.Fatal("existing tables changed")
	}
}

func TestNativePacketVerdicts(test *testing.T) {
	if os.Getenv("HORATIUS_NATIVE_TEST") != "1" {
		test.Skip("requires isolated native nftables namespace")
	}
	ctx := context.Background()
	path, nativeErr := NativePath()
	if nativeErr != nil {
		test.Fatal(nativeErr)
	}
	backend := Backend{Path: path}
	out, nativeErr := backend.run(ctx, "", "list", "tables")
	if nativeErr != nil || strings.TrimSpace(string(out)) != "" {
		test.Fatalf("refusing nonempty namespace: %s %v", out, nativeErr)
	}
	for _, name := range []string{"ip", "ping", "nsenter", "unshare", "sleep"} {
		if _, err := exec.LookPath(name); err != nil {
			test.Fatal(err)
		}
	}
	child := exec.Command("unshare", "--net", "--", "sleep", "150")
	if nativeErr = child.Start(); nativeErr != nil {
		test.Fatal(nativeErr)
	}
	defer func() { _ = child.Process.Kill(); _ = child.Wait() }()
	pid := strconv.Itoa(child.Process.Pid)
	self, nativeErr := os.Readlink("/proc/self/ns/net")
	if nativeErr != nil {
		test.Fatal(nativeErr)
	}
	ready := false
	for index := 0; index < 100; index++ {
		ns, err := os.Readlink("/proc/" + pid + "/ns/net")
		if err == nil && ns != self {
			ready = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !ready {
		test.Fatal("peer network namespace not created")
	}
	run := func(args ...string) {
		test.Helper()
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		output, err := exec.CommandContext(ctx, args[0], args[1:]...).CombinedOutput()
		if err != nil {
			test.Fatalf("%v: %v %s", args, err, output)
		}
	}
	peer := func(args ...string) {
		test.Helper()
		run(append([]string{"nsenter", "-t", pid, "-n", "--"}, args...)...)
	}
	run("ip", "link", "add", "hv0", "type", "veth", "peer", "name", "hv1")
	run("ip", "link", "set", "hv1", "netns", pid)
	run("ip", "addr", "add", "198.51.100.1/24", "dev", "hv0")
	run("ip", "-6", "addr", "add", "2001:db8:1::1/64", "dev", "hv0", "nodad")
	run("ip", "link", "set", "hv0", "up")
	peer("ip", "link", "set", "hv1", "up")
	for _, address := range []string{"198.51.100.2/24", "198.51.100.3/24"} {
		peer("ip", "addr", "add", address, "dev", "hv1")
	}
	for _, address := range []string{"2001:db8:1::2/64", "2001:db8:1::3/64"} {
		peer("ip", "-6", "addr", "add", address, "dev", "hv1", "nodad")
	}
	ping := func(src, dst string, want bool) {
		test.Helper()
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		output, err := exec.CommandContext(ctx, "nsenter", "-t", pid, "-n", "--", "ping", "-n", "-c", "1", "-W", "1", "-I", src, dst).CombinedOutput()
		if (err == nil) != want {
			test.Fatalf("ping %s -> %s expected success=%v: %v %s", src, dst, want, err, output)
		}
	}
	for _, address := range []string{"198.51.100.2", "198.51.100.3"} {
		ping(address, "198.51.100.1", true)
	}
	for _, address := range []string{"2001:db8:1::2", "2001:db8:1::3"} {
		ping(address, "2001:db8:1::1", true)
	}
	if _, nativeErr = backend.run(ctx, "add table inet fixture\nadd chain inet fixture input { type filter hook input priority 0; policy accept; }\nadd rule inet fixture input counter accept\n", "-f", "-"); nativeErr != nil {
		test.Fatal(nativeErr)
	}
	policy := Policy{AI: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8:1::/64")}, Protected: []netip.Prefix{netip.MustParsePrefix("198.51.100.3/32"), netip.MustParsePrefix("2001:db8:1::3/128")}}
	if nativeErr = backend.Apply(ctx, policy, true); nativeErr != nil {
		test.Fatal(nativeErr)
	}
	ping("198.51.100.2", "198.51.100.1", false)
	ping("198.51.100.3", "198.51.100.1", true)
	ping("2001:db8:1::2", "2001:db8:1::1", false)
	ping("2001:db8:1::3", "2001:db8:1::1", true)
	if nativeErr = backend.Apply(ctx, Policy{}, false); nativeErr != nil {
		test.Fatal(nativeErr)
	}
	ping("198.51.100.2", "198.51.100.1", true)
	ping("2001:db8:1::2", "2001:db8:1::1", true)
	// Exercise a full snapshot with reserved test addresses on an isolated link.
	entries, err := blocklist.Prefixes(blocklist.Combined)
	if err != nil {
		test.Fatal(err)
	}
	local := Policy{Extended: append(entries, policy.AI...), Protected: policy.Protected}
	if err = backend.Apply(ctx, local, true); err != nil {
		test.Fatal(err)
	}
	ping("198.51.100.2", "198.51.100.1", false)
	ping("198.51.100.3", "198.51.100.1", true)
	ping("2001:db8:1::2", "2001:db8:1::1", false)
	ping("2001:db8:1::3", "2001:db8:1::1", true)
	if err = backend.Apply(ctx, Policy{}, false); err != nil {
		test.Fatal(err)
	}
	checkOutboundPackets(test, backend, pid, policy)
	run("ip", "addr", "add", "10.77.1.1/24", "dev", "hv0")
	peer("ip", "addr", "add", "10.77.1.2/24", "dev", "hv1")
	peer("ip", "addr", "add", "10.77.1.3/24", "dev", "hv1")
	listener, err := net.Listen("tcp4", "10.77.1.1:0")
	if err != nil {
		test.Fatal(err)
	}
	defer listener.Close()
	port := uint16(listener.Addr().(*net.TCPAddr).Port)
	connect := func(src string, want bool) {
		test.Helper()
		peer("ip", "route", "replace", "10.77.1.1/32", "dev", "hv1", "src", src)
		ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		_, err := exec.CommandContext(ctx, "nsenter", "-t", pid, "-n", "--", "timeout", "2", "bash", "-c", fmt.Sprintf("exec 3<>/dev/tcp/10.77.1.1/%d", port)).CombinedOutput()
		if (err == nil) != want {
			test.Fatalf("private source %s, expected connection=%v: %v", src, want, err)
		}
	}
	connect("10.77.1.2", true)
	connect("10.77.1.3", true)
	sshPolicy := Policy{Protected: []netip.Prefix{netip.MustParsePrefix("10.77.1.3/32")}, SSHPorts: []uint16{port}, Bans: []Ban{{netip.MustParseAddr("10.77.1.2"), "ssh", time.Now().Add(time.Minute)}, {netip.MustParseAddr("10.77.1.3"), "ssh", time.Now().Add(time.Minute)}}}
	if err = backend.Apply(ctx, sshPolicy, true); err != nil {
		test.Fatal(err)
	}
	connect("10.77.1.2", false)
	connect("10.77.1.3", true)
	web := Policy{HTTPPorts: []uint16{port}, Bans: []Ban{{netip.MustParseAddr("10.77.1.2"), "http", time.Now().Add(30 * time.Minute)}}}
	if err = backend.Apply(ctx, web, true); err != nil {
		test.Fatal(err)
	}
	connect("10.77.1.2", false)
	connect("10.77.1.3", true)
	if err = backend.Apply(ctx, Policy{}, false); err != nil {
		test.Fatal(err)
	}
	connect("10.77.1.2", true)

}
