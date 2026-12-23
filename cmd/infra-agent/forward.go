package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	bridge        = "docker_gwbridge"
	receiverPort  = "4318"
	maxForwarded  = 64 // connections at once; each application process keeps one or two open
	forwardIdle   = 30 * time.Second
	forwardBuffer = 8 << 10
	bridgeCheck   = 10 * time.Second
)

// forwarder lets containers on this node reach the loopback receiver. It
// listens only on the node's own address on Docker's gateway bridge, accepts
// only that bridge's subnet, and copies bytes without reading them. The
// bridge is optional: while it is missing, the forwarder waits.
type forwarder struct {
	routes string // /proc/net/route; net.Interfaces needs netlink, which the unit forbids
	port   string
	to     string
	check  time.Duration
	idle   time.Duration
	limit  int
}

func newForwarder() *forwarder {
	return &forwarder{routes: "/proc/net/route", port: receiverPort, to: net.JoinHostPort("127.0.0.1", receiverPort), check: bridgeCheck, idle: forwardIdle, limit: maxForwarded}
}

// gateway finds the bridge's subnet and the node's address in it. Docker
// gives the node the first address; binding fails if it is not local.
func gateway(table io.Reader) (netip.Prefix, netip.Addr, bool) {
	lines := bufio.NewScanner(io.LimitReader(table, 1<<20))
	for lines.Scan() {
		f := strings.Fields(lines.Text())
		if len(f) < 8 || f[0] != bridge || f[2] != "00000000" {
			continue
		}
		network, ok1 := kernelAddr(f[1])
		mask, ok2 := kernelAddr(f[7])
		if !ok1 || !ok2 {
			continue
		}
		m := mask.As4()
		ones, bits := net.IPv4Mask(m[0], m[1], m[2], m[3]).Size()
		subnet := netip.PrefixFrom(network, ones)
		if bits != 32 || ones < 8 || ones > 30 || subnet.Masked() != subnet {
			continue
		}
		return subnet, network.Next(), true
	}
	return netip.Prefix{}, netip.Addr{}, false
}

// kernelAddr reads an address the kernel printed as one native-endian number.
func kernelAddr(s string) (netip.Addr, bool) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 4 {
		return netip.Addr{}, false
	}
	var a [4]byte
	binary.NativeEndian.PutUint32(a[:], binary.BigEndian.Uint32(b))
	return netip.AddrFrom4(a), true
}

func (f *forwarder) gateway() (netip.Prefix, netip.Addr, bool) {
	table, err := os.Open(f.routes)
	if err != nil {
		return netip.Prefix{}, netip.Addr{}, false
	}
	defer table.Close()
	return gateway(table)
}

// run follows the bridge until ctx ends. It reports nothing and returns only
// after every connection is closed: a bridge can appear long after the agent
// starts, change its address, or never exist.
func (f *forwarder) run(ctx context.Context) {
	var wg sync.WaitGroup
	defer wg.Wait()
	slots := make(chan struct{}, f.limit)
	var current netip.Prefix
	stop := func() {}
	defer func() { stop() }()
	failed := make(chan net.Listener, 1)
	var active net.Listener
	tick := time.NewTicker(f.check)
	defer tick.Stop()
	for {
		subnet, address, ok := f.gateway()
		if active != nil && (!ok || subnet != current) {
			stop()
			active = nil
		}
		if active == nil && ok {
			listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp4", net.JoinHostPort(address.String(), f.port))
			if err == nil {
				bound, cancel := context.WithCancel(ctx)
				stop = func() { cancel(); _ = listener.Close() }
				active, current = listener, subnet
				wg.Go(func() {
					f.accept(bound, listener, subnet, slots, &wg)
					select {
					case failed <- listener:
					case <-bound.Done():
					}
				})
			}
		}
		select {
		case <-ctx.Done():
			return
		case l := <-failed:
			if l == active {
				stop()
				active = nil
			}
			// Do not spin on a listener that keeps failing.
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		case <-tick.C:
		}
	}
}

func (f *forwarder) accept(ctx context.Context, listener net.Listener, subnet netip.Prefix, slots chan struct{}, wg *sync.WaitGroup) {
	for {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		from, ok := c.RemoteAddr().(*net.TCPAddr)
		if !ok || !subnet.Contains(from.AddrPort().Addr().Unmap()) {
			_ = c.Close()
			continue
		}
		select {
		case slots <- struct{}{}:
		default:
			_ = c.Close() // the sender retries; waiting would only queue more
			continue
		}
		wg.Go(func() {
			defer func() { <-slots }()
			f.forward(ctx, c)
		})
	}
}

// forward copies both directions until either side fails, nothing moves for
// the idle time, or the bridge goes away.
func (f *forwarder) forward(ctx context.Context, client net.Conn) {
	defer client.Close()
	server, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp4", f.to)
	if err != nil {
		return
	}
	defer server.Close()
	defer context.AfterFunc(ctx, func() { _ = client.Close(); _ = server.Close() })()
	pump := func(to, from net.Conn) error {
		buf := make([]byte, forwardBuffer)
		for {
			// Progress in one direction keeps the other one open as well.
			deadline := time.Now().Add(f.idle)
			_ = client.SetDeadline(deadline)
			_ = server.SetDeadline(deadline)
			n, err := from.Read(buf)
			if n > 0 {
				if _, werr := to.Write(buf[:n]); werr != nil {
					return werr
				}
			}
			if err != nil {
				return err
			}
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		// A client may finish sending before it reads the response.
		if err := pump(server, client); errors.Is(err, io.EOF) {
			_ = server.(*net.TCPConn).CloseWrite()
		} else {
			_ = server.Close()
		}
	}()
	_ = pump(client, server)
	_ = client.Close()
	_ = server.Close()
	<-done
}
