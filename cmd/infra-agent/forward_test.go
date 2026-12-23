package main

import (
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const routeHeader = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"

func routeRow(iface, destination, via, mask string) string {
	return iface + "\t" + destination + "\t" + via + "\t0001\t0\t0\t0\t" + mask + "\t0\t0\t0\n"
}

func TestGatewayFromRouteTable(t *testing.T) {
	others := routeHeader + routeRow("eth0", "00000000", "0100000A", "00000000") + routeRow("docker0", "000011AC", "00000000", "0000FFFF")
	for name, tc := range map[string]struct{ table, subnet, address string }{
		"found":      {others + routeRow(bridge, "000012AC", "00000000", "0000FFFF"), "172.18.0.0/16", "172.18.0.1"},
		"small":      {routeRow(bridge, "40C8A8C0", "00000000", "C0FFFFFF"), "192.168.200.64/26", "192.168.200.65"},
		"after via":  {routeRow(bridge, "000013AC", "010012AC", "0000FFFF") + routeRow(bridge, "000012AC", "00000000", "0000FFFF"), "172.18.0.0/16", "172.18.0.1"},
		"missing":    {others, "", ""},
		"empty":      {"", "", ""},
		"default":    {routeRow(bridge, "00000000", "00000000", "00000000"), "", ""},
		"host route": {routeRow(bridge, "010012AC", "00000000", "FFFFFFFF"), "", ""},
		"bad mask":   {routeRow(bridge, "000012AC", "00000000", "00FF00FF"), "", ""},
		"host bits":  {routeRow(bridge, "050012AC", "00000000", "0000FFFF"), "", ""},
		"not hex":    {routeRow(bridge, "zz0012AC", "00000000", "0000FFFF"), "", ""},
		"short":      {bridge + "\t000012AC\t00000000\n", "", ""},
		"other name": {routeRow(bridge+"2", "000012AC", "00000000", "0000FFFF"), "", ""},
	} {
		subnet, address, ok := gateway(strings.NewReader(tc.table))
		if ok != (tc.subnet != "") || ok && (subnet.String() != tc.subnet || address.String() != tc.address) {
			t.Errorf("%s: %v %v %t", name, subnet, address, ok)
		}
	}
}

func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	return port
}

// loopback pretends that the bridge is 127.0.0.0/8, whose first address is
// the only one every test machine has.
var loopback = routeHeader + routeRow(bridge, "0000007F", "00000000", "000000FF")

func startForwarder(t *testing.T, to string, change func(*forwarder)) (f *forwarder, address string) {
	t.Helper()
	f = &forwarder{routes: filepath.Join(t.TempDir(), "route"), port: freePort(t), to: to, check: 10 * time.Millisecond, idle: 5 * time.Second, limit: 4}
	if err := os.WriteFile(f.routes, []byte(loopback), 0600); err != nil {
		t.Fatal(err)
	}
	if change != nil {
		change(f)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); f.run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("forwarder did not stop with open connections")
		}
	})
	return f, net.JoinHostPort("127.0.0.1", f.port)
}

func dial(address string) net.Conn {
	c, err := net.DialTimeout("tcp4", address, time.Second)
	if err != nil {
		return nil
	}
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	return c
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatal(what)
}

// echo answers once the client has finished sending.
func echo(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); b, _ := io.ReadAll(c); _, _ = c.Write(b) }()
		}
	}()
	return l.Addr().String()
}

func TestForwarderCopiesAndFollowsTheBridge(t *testing.T) {
	f, address := startForwarder(t, echo(t), func(f *forwarder) { _ = os.Remove(f.routes) })
	if c := dial(address); c != nil {
		t.Fatal("listening without a bridge")
	}
	working := func() bool {
		c := dial(address)
		if c == nil {
			return false
		}
		defer c.Close()
		body := strings.Repeat("spans ", 20000)
		if _, err := io.WriteString(c, body); err != nil {
			return false
		}
		_ = c.(*net.TCPConn).CloseWrite()
		got, err := io.ReadAll(c)
		return err == nil && string(got) == body
	}
	closed := func() bool {
		c := dial(address)
		if c != nil {
			c.Close()
		}
		return c == nil
	}
	write := func(table string) {
		t.Helper()
		if err := os.WriteFile(f.routes+".new", []byte(table), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(f.routes+".new", f.routes); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		write(loopback)
		eventually(t, "never served a bridge that appeared later", working)
		// Docker stops: the listener and its open connections go with it.
		open := dial(address)
		if open == nil {
			t.Fatal("cannot connect")
		}
		write(routeHeader)
		eventually(t, "still listening without a bridge", closed)
		if _, err := open.Read(make([]byte, 1)); err == nil || os.IsTimeout(err) {
			t.Fatal("connection outlived the bridge")
		}
		open.Close()
		// A new subnet whose address is not local yet cannot be bound.
		write(routeRow(bridge, "007100CB", "00000000", "00FFFFFF"))
		time.Sleep(3 * f.check)
	}
}

func TestForwarderLimits(t *testing.T) {
	_, address := startForwarder(t, echo(t), func(f *forwarder) { f.limit, f.idle = 2, 300*time.Millisecond })
	eventually(t, "never listened", func() bool {
		c := dial(address)
		if c != nil {
			c.Close()
		}
		return c != nil
	})
	time.Sleep(50 * time.Millisecond) // the probe releases its slot
	start := time.Now()
	held := []net.Conn{dial(address), dial(address)}
	extra := dial(address)
	if held[0] == nil || held[1] == nil || extra == nil {
		t.Fatal("cannot connect")
	}
	if _, err := extra.Read(make([]byte, 1)); err == nil || time.Since(start) > 250*time.Millisecond {
		t.Fatalf("third connection was not refused at once: %v", err)
	}
	// Silent connections end by themselves and make room.
	for _, c := range held {
		if _, err := c.Read(make([]byte, 1)); err == nil || time.Since(start) < 250*time.Millisecond || time.Since(start) > 2*time.Second {
			t.Fatalf("idle connection ended after %s: %v", time.Since(start), err)
		}
	}
	eventually(t, "slots were not released", func() bool {
		c := dial(address)
		if c == nil {
			return false
		}
		defer c.Close()
		_, _ = io.WriteString(c, "x")
		_ = c.(*net.TCPConn).CloseWrite()
		b, _ := io.ReadAll(c)
		return string(b) == "x"
	})
}

func TestForwarderRefusesOtherNetworks(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	f := &forwarder{to: echo(t), idle: time.Second}
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.accept(t.Context(), l, netip.MustParsePrefix("172.18.0.0/16"), nil, nil)
	}()
	c := dial(l.Addr().String())
	if c == nil {
		t.Fatal("cannot connect")
	}
	defer c.Close()
	if n, err := c.Read(make([]byte, 1)); err == nil || os.IsTimeout(err) || n != 0 {
		t.Fatalf("accepted a sender outside the bridge: %v", err)
	}
	l.Close()
	<-done
}

// Only the fixed bridge, port and loopback receiver exist in production.
func TestInstalledForwarder(t *testing.T) {
	f := newForwarder()
	if f.routes != "/proc/net/route" || f.port != "4318" || f.to != "127.0.0.1:4318" || f.limit != 64 || f.idle != 30*time.Second || f.check != 10*time.Second {
		t.Fatalf("%+v", f)
	}
}
