package firewall

import (
	"bufio"
	"context"
	"en-horatius/internal/outbound"
	"errors"
	"net"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

const peerListeners = `
import selectors
import socket
import sys

loop = selectors.DefaultSelector()
for host in sys.argv[1:]:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    for kind, port in ((kind, port) for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM) for port in (80, 443, 8443, 9443)):
        s = socket.socket(family, kind)
        if family == socket.AF_INET6:
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        s.bind((host, port))
        if kind == socket.SOCK_STREAM:
            s.listen()
        loop.register(s, selectors.EVENT_READ)
print("ready", flush=True)
while True:
    for key, _ in loop.select():
        s = key.fileobj
        if s.type == socket.SOCK_STREAM:
            conn, _ = s.accept()
            conn.close()
        else:
            payload, addr = s.recvfrom(16)
            s.sendto(payload, addr)
`

func outboundProbe(test *testing.T, phase, host, network, port string, want bool) {
	test.Helper()
	const timeout = 2 * time.Second
	conn, err := net.DialTimeout(network, net.JoinHostPort(host, port), timeout)
	if err == nil {
		defer conn.Close()
		if network == "udp" {
			if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
				test.Fatal(err)
			}
			if _, err = conn.Write([]byte("x")); err == nil {
				var reply [2]byte
				var bytesRead int
				bytesRead, err = conn.Read(reply[:])
				if err == nil && (bytesRead != 1 || reply[0] != 'x') {
					test.Fatalf("%s: incorrect UDP echo from %s", phase, conn.RemoteAddr())
				}
			}
		}
	}
	var netErr net.Error
	isTimeout := errors.As(err, &netErr) && netErr.Timeout()
	if !want && (isTimeout || errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES)) {
		return
	}
	if !want || err != nil {
		test.Fatalf("%s: %s %s port %s expected delivery %v, got %v", phase, network, host, port, want, err)
	}
}

func checkOutboundPackets(test *testing.T, backend Backend, pid string, policy Policy) {
	test.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Second)
	defer cancel()
	providers := []string{"198.51.100.2", "2001:db8:1::2"}
	protected := []string{"198.51.100.3", "2001:db8:1::3"}
	hosts := append(append([]string{}, providers...), protected...)
	args := []string{"-t", pid, "-n", "--", "python3", "-I", "-c", peerListeners}
	proc := exec.CommandContext(ctx, "nsenter", append(args, hosts...)...)
	proc.Stderr = os.Stderr
	output, err := proc.StdoutPipe()
	if err != nil {
		test.Fatal(err)
	}
	if err = proc.Start(); err != nil {
		test.Fatal(err)
	}
	defer func() { _ = proc.Process.Kill(); _ = proc.Wait() }()
	if ready, err := bufio.NewReader(output).ReadString('\n'); err != nil || ready != "ready\n" {
		test.Fatalf("peer listeners failed to start: %q (%v)", ready, err)
	}
	check := func(phase string, peers []string, blocked map[string]bool) {
		test.Helper()
		for _, host := range peers {
			for _, network := range []string{"tcp", "udp"} {
				for _, port := range []string{"80", "443", "8443", "9443"} {
					outboundProbe(test, phase, host, network, port, !blocked[network+port])
				}
			}
		}
	}
	check("before restrictions", hosts, nil)
	for _, tc := range []struct {
		policy  string
		blocked map[string]bool
	}{
		{"https", map[string]bool{"tcp443": true, "udp443": true}},
		{"web", map[string]bool{"tcp80": true, "tcp443": true, "udp443": true}},
		{"custom", map[string]bool{"tcp8443": true, "udp9443": true}},
		{"off", nil},
	} {
		test.Log(outbound.Label(tc.policy))
		policy.OutboundTCP, policy.OutboundUDP = outbound.Ports(tc.policy, []uint16{8443}, []uint16{9443})
		policy.FeedUID = 65533
		if err = backend.Apply(ctx, policy, true); err != nil {
			test.Fatal(err)
		}
		check(tc.policy, providers, tc.blocked)
		check("trusted destinations", protected, nil)
		if !tc.blocked["tcp443"] {
			continue
		}
		for _, host := range providers {
			cmd := exec.CommandContext(ctx, "python3", "-I", "-c", `import os,socket,sys
os.setuid(65533)
socket.create_connection((sys.argv[1],443),timeout=2).close()`, host)
			if out, err := cmd.CombinedOutput(); err != nil {
				test.Fatalf("Feed exception failed %v %s", err, out)
			}
		}
	}
	if err = backend.Apply(ctx, policy, false); err != nil {
		test.Fatal(err)
	}
	check("after removal", hosts, nil)
}
