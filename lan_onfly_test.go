package ygg

import (
	"context"
	"crypto/ed25519"
	"io"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ycfg "github.com/yggdrasil-network/yggdrasil-go/src/config"
	ycore "github.com/yggdrasil-network/yggdrasil-go/src/core"
	ymc "github.com/yggdrasil-network/yggdrasil-go/src/multicast"
)

// streamAcross keeps a TCP echo stream going from client to server while fn
// runs, and a while after, and checks every byte came back in order. It
// returns the longest wait for the echo.
func streamAcross(t *testing.T, server, client *Node, port int, fn func()) time.Duration {
	t.Helper()
	ln, err := server.ListenTCP(port)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
	}()
	c := dialRetry(t, client, server, port)
	defer c.Close()

	const chunk = 1024
	stop := make(chan struct{})
	var written int64
	var wmu sync.Mutex
	go func() {
		buf := make([]byte, chunk)
		for off := 0; ; off += chunk {
			select {
			case <-stop:
				return
			case <-time.After(10 * time.Millisecond):
			}
			for i := range buf {
				buf[i] = byte((off + i) % 251)
			}
			if _, err := c.Write(buf); err != nil {
				return
			}
			wmu.Lock()
			written += chunk
			wmu.Unlock()
		}
	}()

	var gap atomic.Int64 // nanoseconds
	readDone := make(chan error, 1)
	var read atomic.Int64
	go func() {
		buf := make([]byte, 64<<10)
		last := time.Now()
		for {
			_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
			k, err := c.Read(buf)
			off := int(read.Load())
			for i := 0; i < k; i++ {
				if buf[i] != byte((off+i)%251) {
					readDone <- io.ErrUnexpectedEOF
					return
				}
			}
			read.Add(int64(k))
			if k > 0 {
				if d := int64(time.Since(last)); d > gap.Load() {
					gap.Store(d)
				}
				last = time.Now()
			}
			if err != nil {
				readDone <- err
				return
			}
		}
	}()

	time.Sleep(time.Second) // a steady stream first
	fn()
	time.Sleep(2 * time.Second) // and after
	close(stop)
	time.Sleep(100 * time.Millisecond)
	wmu.Lock()
	want := written
	wmu.Unlock()
	if !waitFor(context.Background(), 20*time.Second, func() bool {
		select {
		case err := <-readDone:
			t.Fatalf("stream broke after %d of %d bytes: %v", read.Load(), want, err)
		default:
		}
		return read.Load() >= want
	}) {
		t.Fatalf("echo stalled: %d of %d bytes", read.Load(), want)
	}
	return time.Duration(gap.Load())
}

// lanNode starts a node with LAN discovery configured on the loopback
// interface, peered with server over TCP (if server is not nil) and with a
// netstack.
func lanNode(t *testing.T, lo string, server *Node) *Node {
	t.Helper()
	cfg := ycfg.GenerateConfig()
	cfg.MulticastInterfaces = []ycfg.MulticastInterfaceConfig{{Regex: "^" + lo + "$", Beacon: true, Listen: true}}
	core, err := startCore(cfg, quietLogger{})
	if err != nil {
		t.Fatalf("core: %v", err)
	}
	n := &Node{Core: core, Config: cfg}
	t.Cleanup(func() { _ = n.Close() })
	if server != nil {
		ln, err := server.core().Listen(mustURL(t, "tcp://127.0.0.1:0"), "")
		if err != nil {
			if isPermissionError(err) {
				t.Skipf("sandbox does not allow TCP listeners: %v", err)
			}
			t.Fatalf("listen: %v", err)
		}
		if err := core.AddPeer(mustURL(t, "tcp://"+ln.Addr().String()), ""); err != nil {
			t.Fatalf("add peer: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := n.WaitConnected(ctx, 20*time.Millisecond); err != nil {
			t.Fatalf("peering: %v", err)
		}
	}
	if _, err := n.StartNetstack(); err != nil {
		t.Fatalf("netstack: %v", err)
	}
	return n
}

// lanLinks returns the up LAN links of core, to key if key is not nil.
func lanLinks(core *ycore.Core, key ed25519.PublicKey) []ycore.PeerInfo {
	var out []ycore.PeerInfo
	for _, p := range core.GetPeers() {
		if isUp(p) && isLANPeer(p.URI) && (key == nil || p.Key.Equal(key)) {
			out = append(out, p)
		}
	}
	return out
}

// loCfg is a config with LAN discovery on the loopback interface only.
func loCfg(lo string) *ycfg.NodeConfig {
	cfg := ycfg.GenerateConfig()
	cfg.MulticastInterfaces = []ycfg.MulticastInterfaceConfig{{Regex: "^" + lo + "$", Beacon: true, Listen: true}}
	return cfg
}

// standardLAN starts the Yggdrasil multicast module, as a plain Yggdrasil
// node runs it, on core.
func standardLAN(t *testing.T, core *ycore.Core, lo, password string) {
	t.Helper()
	mc, err := ymc.New(core, quietLogger{}, ymc.MulticastInterface{
		Regex: regexp.MustCompile("^" + lo + "$"), Beacon: true, Listen: true, Password: password,
	})
	if err != nil {
		if isPermissionError(err) {
			t.Skipf("sandbox does not allow multicast: %v", err)
		}
		t.Fatalf("multicast module: %v", err)
	}
	t.Cleanup(func() { _ = mc.Stop() })
}

// linkedBothWays waits until a has an up LAN link to b that a dialed and one
// that b dialed.
func linkedBothWays(a *ycore.Core, b ed25519.PublicKey, d time.Duration) bool {
	return waitFor(context.Background(), d, func() bool {
		in, out := false, false
		for _, p := range lanLinks(a, b) {
			in = in || p.Inbound
			out = out || !p.Inbound
		}
		return in && out
	})
}

// Our discovery and the Yggdrasil multicast module of a plain node find
// each other and link both ways (each dials the other), with the same
// password; with another password, not at all.
func TestLANWithAPlainYggdrasilNode(t *testing.T) {
	if testing.Short() {
		t.Skip("starts real Yggdrasil cores")
	}
	lo := loopbackMulticast(t)
	ours, err := newProbeCore()
	if err != nil {
		t.Fatal(err)
	}
	defer ours.Stop()
	d, err := startLAN(ours, loCfg(lo), "pw", quietLogger{})
	if err != nil {
		if isPermissionError(err) {
			t.Skipf("sandbox does not allow multicast: %v", err)
		}
		t.Fatalf("startLAN: %v", err)
	}
	defer d.Stop()

	plain, err := newProbeCore()
	if err != nil {
		t.Fatal(err)
	}
	defer plain.Stop()
	standardLAN(t, plain, lo, "pw")
	if !linkedBothWays(ours, plain.PublicKey(), 20*time.Second) {
		t.Fatalf("no LAN links both ways with a plain node: %+v", ours.GetPeers())
	}
	for _, p := range lanLinks(ours, plain.PublicKey()) {
		t.Logf("our side: %s inbound=%t", p.URI, p.Inbound)
	}
	// The plain node sees them as LAN links too (link-local addresses).
	if l := lanLinks(plain, ours.PublicKey()); len(l) == 0 {
		t.Fatalf("the plain node has no LAN link to us: %+v", plain.GetPeers())
	}

	other, err := newProbeCore()
	if err != nil {
		t.Fatal(err)
	}
	defer other.Stop()
	standardLAN(t, other, lo, "other")
	if waitFor(context.Background(), 5*time.Second, func() bool { return len(lanLinks(ours, other.PublicKey())) > 0 }) {
		t.Fatal("peered with a node with another password")
	}

	// Stop closes every link, both ways, on both sides.
	d.Stop()
	if l := lanLinks(ours, nil); len(l) != 0 {
		// The core drops a link as soon as its socket closes.
		if !waitFor(context.Background(), 2*time.Second, func() bool { return len(lanLinks(ours, nil)) == 0 }) {
			t.Fatalf("LAN links after Stop: %+v", lanLinks(ours, nil))
		}
	}
	if !waitFor(context.Background(), 5*time.Second, func() bool { return len(lanLinks(plain, ours.PublicKey())) == 0 }) {
		t.Fatalf("the plain node keeps a link to us: %+v", lanLinks(plain, ours.PublicKey()))
	}
}

// TestSetLANOnTheFly: LAN discovery goes on and off on a running node; off
// closes every LAN link, the ones the neighbour dialed too, and the traffic
// to the rest of the network does not notice.
func TestSetLANOnTheFly(t *testing.T) {
	if testing.Short() {
		t.Skip("starts real Yggdrasil cores")
	}
	lo := loopbackMulticast(t)
	server := lanNode(t, lo, nil)
	n := lanNode(t, lo, server)
	nb, err := newProbeCore() // the neighbour: a plain Yggdrasil node
	if err != nil {
		t.Fatal(err)
	}
	defer nb.Stop()
	standardLAN(t, nb, lo, "pw")
	peered := func(d time.Duration) bool {
		return waitFor(context.Background(), d, func() bool {
			return len(lanLinks(n.core(), nb.PublicKey())) > 0
		})
	}

	if err := n.SetLAN(true, "pw"); err != nil {
		t.Fatalf("SetLAN on: %v", err)
	}
	if !linkedBothWays(n.core(), nb.PublicKey(), 20*time.Second) {
		t.Fatalf("no LAN links both ways with the neighbour: %+v", n.core().GetPeers())
	}

	core := n.core()
	gap := streamAcross(t, server, n, 7200, func() {
		if err := n.SetLAN(false, ""); err != nil {
			t.Fatalf("SetLAN off: %v", err)
		}
	})
	t.Logf("longest wait for the echo: %s", gap)
	if n.core() != core {
		t.Fatal("the core changed")
	}
	if !waitFor(context.Background(), 2*time.Second, func() bool { return len(lanLinks(n.core(), nil)) == 0 }) {
		t.Fatalf("LAN links after off: %+v", lanLinks(n.core(), nil))
	}
	if !waitFor(context.Background(), 5*time.Second, func() bool { return len(lanLinks(nb, n.core().PublicKey())) == 0 }) {
		t.Fatalf("the neighbour keeps its LAN link: %+v", lanLinks(nb, nil))
	}
	if peered(5 * time.Second) {
		t.Fatal("LAN link came back while LAN is off")
	}
	if err := n.SetLAN(false, ""); err != nil {
		t.Fatalf("SetLAN off again: %v", err)
	}

	// On again, then another password: no link with the neighbour.
	if err := n.SetLAN(true, "pw"); err != nil {
		t.Fatalf("SetLAN on again: %v", err)
	}
	if !peered(20 * time.Second) {
		t.Fatal("no LAN link after turning LAN on again")
	}
	if err := n.SetLAN(true, "other"); err != nil {
		t.Fatalf("SetLAN other password: %v", err)
	}
	if !waitFor(context.Background(), 2*time.Second, func() bool { return len(lanLinks(n.core(), nil)) == 0 }) {
		t.Fatal("LAN links with the old password survived")
	}
	if peered(5 * time.Second) {
		t.Fatal("peered with the neighbour under another password")
	}
	testTCPEcho(t, server, n)
}

func TestLANBeaconRoundTrip(t *testing.T) {
	key := ed25519.PublicKey(make([]byte, ed25519.PublicKeySize))
	key[0] = 7
	hash := lanHash("pw", key)
	k, port, h, ok := parseLANBeacon(lanBeacon(key, 4321, hash))
	if !ok || !k.Equal(key) || port != 4321 || string(h) != string(hash) {
		t.Fatalf("round trip: %v %v %d", ok, k, port)
	}
	if _, _, _, ok := parseLANBeacon([]byte{0, 1, 2}); ok {
		t.Fatal("short beacon accepted")
	}
	if string(lanHash("a", key)) == string(lanHash("b", key)) {
		t.Fatal("the password does not change the hash")
	}
}

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// The proxy connects only to neighbours heard lately: another program on
// this machine cannot use it to reach anything else.
func TestLANProxyRefusesUnheardTargets(t *testing.T) {
	lo := loopbackMulticast(t)
	core, err := newProbeCore()
	if err != nil {
		t.Fatal(err)
	}
	defer core.Stop()
	d, err := startLAN(core, loCfg(lo), "", quietLogger{})
	if err != nil {
		if isPermissionError(err) {
			t.Skipf("sandbox does not allow multicast: %v", err)
		}
		t.Fatalf("startLAN: %v", err)
	}
	defer d.Stop()
	ask := func(target string) byte {
		t.Helper()
		c, err := net.Dial("tcp", d.socks.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		host, port, _ := net.SplitHostPort(target)
		p, _ := strconv.Atoi(port)
		req := []byte{5, 1, 0, 5, 1, 0, 3, byte(len(host))}
		req = append(append(req, host...), byte(p>>8), byte(p))
		if _, err := c.Write(req); err != nil {
			t.Fatal(err)
		}
		reply := make([]byte, 2+10)
		if _, err := io.ReadFull(c, reply); err != nil {
			t.Fatalf("reply: %v", err)
		}
		return reply[3] // after the method choice {5, 0}: {5, code, ...}
	}
	if code := ask("127.0.0.1:22"); code != 2 {
		t.Fatalf("proxy to an unheard target: code %d, want 2 (not allowed)", code)
	}
	target := netip.MustParseAddrPort("[fe80::1%" + lo + "]:1")
	d.mu.Lock()
	d.targets[target] = time.Now().Add(-lanTargetFor) // heard, but long ago
	d.mu.Unlock()
	if code := ask(target.String()); code != 2 {
		t.Fatalf("proxy to a target heard long ago: code %d, want 2", code)
	}
}
