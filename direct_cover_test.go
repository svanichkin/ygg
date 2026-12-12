package ygg

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/yggdrasil-network/yggdrasil-go/src/address"
	ycfg "github.com/yggdrasil-network/yggdrasil-go/src/config"
	ycore "github.com/yggdrasil-network/yggdrasil-go/src/core"
)

// quicPair is a QUIC connection over loopback, both ends.
func quicPair(t *testing.T) (client, server *quic.Conn) {
	t.Helper()
	ln, err := quic.ListenAddr("127.0.0.1:0", directTLS(true), directQUICConfig())
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { ln.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, err = quic.DialAddr(ctx, ln.Addr().String(), directTLS(false), directQUICConfig())
	if err != nil {
		t.Fatal(err)
	}
	server, err = ln.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.CloseWithError(0, ""); server.CloseWithError(0, "") })
	return client, server
}

// A stream without the token, or whose listener is gone, is cancelled.
func TestJoinStreamErrors(t *testing.T) {
	client, server := quicPair(t)
	token := make([]byte, directTokenLen)
	gone, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := gone.Addr().String()
	gone.Close()
	for name, first := range map[string][]byte{"wrong token": make([]byte, directTokenLen), "dead listener": token} {
		if name == "wrong token" {
			first = []byte(strings.Repeat("x", directTokenLen))
		}
		cs, err := client.OpenStreamSync(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = cs.Write(first)
		ss, err := server.AcceptStream(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		joinStream(ss, token, dead)
		_ = cs.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := cs.Read(make([]byte, 1)); err == nil {
			t.Errorf("%s: stream still open", name)
		}
	}
}

func TestRelayStreamOnAClosedLink(t *testing.T) {
	client, _ := quicPair(t)
	_ = client.CloseWithError(0, "gone")
	a, b := net.Pipe()
	defer b.Close()
	relayStream(client, make([]byte, directTokenLen), a)
	if _, err := a.Write([]byte{1}); err == nil {
		t.Fatal("the core's connection left open")
	}
}

// addrConn reports a given remote address: serve checks the key against it.
type addrConn struct {
	net.Conn
	remote net.Addr
}

func (c addrConn) RemoteAddr() net.Addr { return c.remote }

// directResponder is a node with the direct service on, and an allowed peer
// key and address.
func directResponder(t *testing.T) (n *Node, s *directService, peerKey ed25519.PublicKey, peerIP net.IP) {
	t.Helper()
	cfg := ycfg.GenerateConfig()
	core, err := startCore(cfg, quietLogger{})
	if err != nil {
		t.Fatal(err)
	}
	n = &Node{Core: core, Config: cfg}
	t.Cleanup(func() { _ = n.Close() })
	n.SetDirect(true)
	peerKey, _, _ = ed25519.GenerateKey(rand.Reader)
	peerIP = net.IP(address.AddrForKey(peerKey)[:])
	t.Cleanup(n.AllowDirect(peerIP.String()))
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	s = &directService{node: n, ln: ln, conns: map[*quic.Conn]string{}}
	t.Cleanup(s.close)
	return n, s, peerKey, peerIP
}

// ask sends a hello line to s.serve as the node at peerIP and returns the
// reply (V 0 if there was none) and the connection, for the pings.
func ask(t *testing.T, s *directService, peerIP net.IP, hello string) (directHello, net.Conn) {
	t.Helper()
	a, b := tcpPair(t)
	go s.serve(addrConn{b, &net.TCPAddr{IP: peerIP, Port: 1}})
	_, _ = io.WriteString(a, hello+"\n")
	_ = a.SetReadDeadline(time.Now().Add(15 * time.Second))
	var reply directHello
	_ = readDirectHello(bufio.NewReader(a), &reply)
	return reply, a
}

func helloJSON(key ed25519.PublicKey, token string, cands ...string) string {
	q := make([]string, len(cands))
	for i, c := range cands {
		q[i] = `"` + c + `"`
	}
	return `{"v":2,"key":"` + hex.EncodeToString(key) + `","token":"` + token + `","cands":[` + strings.Join(q, ",") + `]}`
}

var goodToken = hex.EncodeToString(make([]byte, directTokenLen))

func TestServeRefusals(t *testing.T) {
	n, s, key, ip := directResponder(t)
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	for _, c := range []struct{ hello, want string }{
		{"not json", ""},
		{helloJSON(other, goodToken, "192.0.2.1:9"), "key does not match"},
		{helloJSON(key, "zz", "192.0.2.1:9"), "bad token"},
		{helloJSON(key, goodToken, "127.0.0.1:9"), "no candidates"},
	} {
		reply, _ := ask(t, s, ip, c.hello)
		if !strings.Contains(reply.Err, c.want) || (c.want == "") != (reply.V == 0) {
			t.Errorf("%q: reply %+v, want %q", c.hello, reply, c.want)
		}
	}
	good := helloJSON(key, goodToken, "192.0.2.1:9")

	// No local listener: the service is closed, the core is gone, or the
	// core cannot listen.
	old := listenLocal
	listenLocal = func(*ycore.Core, *url.URL) (*ycore.Listener, error) { return nil, errors.New("no listener") }
	if reply, _ := ask(t, s, ip, good); reply.Err != "unavailable" {
		t.Errorf("no listener: %+v", reply)
	}
	listenLocal = old
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	if reply, _ := ask(t, s, ip, good); reply.Err != "unavailable" {
		t.Errorf("closed service: %+v", reply)
	}
	s.mu.Lock()
	s.closed = false
	s.mu.Unlock()

	// A socket QUIC cannot use: closed.
	oldUDP := directListenUDP
	directListenUDP = func(n string, a *net.UDPAddr) (*net.UDPConn, error) {
		c, err := net.ListenUDP(n, a)
		if err == nil {
			c.Close()
		}
		return c, err
	}
	if reply, _ := ask(t, s, ip, good); reply.Err != "no listener" {
		t.Errorf("closed socket: %+v", reply)
	}

	// No UDP socket.
	directListenUDP = func(string, *net.UDPAddr) (*net.UDPConn, error) { return nil, errors.New("no socket") }
	if reply, _ := ask(t, s, ip, good); reply.Err != "no socket" {
		t.Errorf("no socket: %+v", reply)
	}
	directListenUDP = oldUDP

	s.mu.Lock() // a listener made earlier would be used without the core
	if s.yggLink != nil {
		s.yggLink.Cancel()
		s.yggLink = nil
	}
	s.mu.Unlock()
	_ = n.Close()
	if reply, _ := ask(t, s, ip, good); reply.Err != "unavailable" {
		t.Errorf("closed node: %+v", reply)
	}
}

// localCandidate skips the test if the machine has no address another
// machine could reach (the QUIC dials go to such addresses).
func localCandidate(t *testing.T) {
	t.Helper()
	if len(directCandidates(nil, localAddrs(), 1)) == 0 {
		t.Skip("no non-loopback address")
	}
}

// QUIC connections to the service: none comes; one comes after direct links
// were turned off; one is closed with the service.
func TestServeConnections(t *testing.T) {
	localCandidate(t)
	n, s, key, ip := directResponder(t)

	// Nobody dials: the service gives up after the punching.
	start := time.Now()
	reply, c := ask(t, s, ip, helloJSON(key, goodToken, "192.0.2.1:9"))
	if reply.Err != "" || len(reply.Cands) == 0 {
		t.Fatalf("reply %+v", reply)
	}
	c.Close()
	waitFor(context.Background(), directPunchFor+directLinkWait+5*time.Second, func() bool {
		return time.Since(start) > directPunchFor+directLinkWait
	})

	dial := func(cands []string) *quic.Conn {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, cand := range cands {
			if qc, err := quic.DialAddr(ctx, cand, directTLS(false), directQUICConfig()); err == nil {
				return qc
			}
		}
		t.Skip("no candidate of the service connects")
		return nil
	}

	// Direct links turned off between the request and the connection.
	reply, c = ask(t, s, ip, helloJSON(key, goodToken, "192.0.2.1:9"))
	defer c.Close()
	n.SetDirect(false)
	qc := dial(reply.Cands)
	select {
	case <-qc.Context().Done():
	case <-time.After(5 * time.Second):
		t.Error("connection kept with direct links off")
	}

	// Closing the service closes the connections it serves.
	n.SetDirect(true)
	reply, c2 := ask(t, s, ip, helloJSON(key, goodToken, "192.0.2.1:9"))
	defer c2.Close()
	qc = dial(reply.Cands)
	if !waitFor(context.Background(), 5*time.Second, func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return len(s.conns) > 0
	}) {
		t.Fatal("connection not served")
	}
	s.close()
	select {
	case <-qc.Context().Done():
	case <-time.After(5 * time.Second):
		t.Error("connection kept after the service closed")
	}
}

// fakeService replaces b's direct service with one that answers each
// request with reply (nil: closes at once).
func fakeService(t *testing.T, b *Node, reply func() *directHello) {
	t.Helper()
	b.direct.close()
	ln, err := b.ListenTCP(directPort)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				r := bufio.NewReader(c)
				var hello directHello
				if readDirectHello(r, &hello) != nil {
					return
				}
				h := reply()
				if h == nil {
					return
				}
				_ = writeDirectHello(c, *h)
				_, _ = io.Copy(c, r) // answers the pings
			}()
		}
	}()
}

func TestDirectOnceRefusals(t *testing.T) {
	if testing.Short() {
		t.Skip("starts three nodes")
	}
	a, b := directChain(t)
	bIP := b.Core.Address()
	bKey := hex.EncodeToString(b.Core.PublicKey())
	var next atomic.Pointer[directHello]
	fakeService(t, b, func() *directHello { return next.Load() })
	_ = dialRetry(t, a, b, directPort).Close()

	for _, c := range []struct {
		reply *directHello
		avoid map[netip.AddrPort]bool
		want  string
	}{
		{nil, nil, "direct service"},
		{&directHello{V: 2, Err: "busy"}, nil, "refused: busy"},
		{&directHello{V: 2, Key: hex.EncodeToString(a.Core.PublicKey()), Cands: []string{"192.0.2.1:9"}}, nil, "does not match"},
		{&directHello{V: 2, Key: bKey}, nil, "no candidates"},
		{&directHello{V: 2, Key: bKey, Cands: []string{"192.0.2.1:9"}}, map[netip.AddrPort]bool{netip.MustParseAddrPort("192.0.2.1:9"): true}, errDirectAllWorse.Error()},
		{&directHello{V: 2, Key: bKey, Cands: []string{"192.0.2.1:9"}}, nil, "no candidate reachable"},
	} {
		next.Store(c.reply)
		up, _, err := a.directOnce(context.Background(), bIP, c.avoid)
		if up || err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("reply %+v: %v, %v; want %q", c.reply, up, err, c.want)
		}
	}
}

func TestDirectOnceEarlyErrors(t *testing.T) {
	if testing.Short() {
		t.Skip("starts real Yggdrasil cores")
	}
	closed := &Node{}
	_ = closed.Close()
	if _, _, err := closed.directOnce(context.Background(), net.ParseIP("200::1"), nil); !errors.Is(err, net.ErrClosed) {
		t.Errorf("closed node: %v", err)
	}
	if closed.selfKey() != nil {
		t.Error("key of a closed node")
	}

	// Peers already: nothing to do.
	server, client := netstackPair(t)
	if _, _, err := client.directOnce(context.Background(), server.Core.Address(), nil); !errors.Is(err, errDirectNotNeeded) {
		t.Errorf("direct peer: %v", err)
	}

	// No UDP socket.
	old := directListenUDP
	directListenUDP = func(string, *net.UDPAddr) (*net.UDPConn, error) { return nil, errors.New("no socket") }
	_, _, err := client.directOnce(context.Background(), net.ParseIP("200::1"), nil)
	directListenUDP = old
	if err == nil {
		t.Error("no error without a socket")
	}

	// A cancelled attempt.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := client.directOnce(ctx, net.ParseIP("200::1"), nil); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}

	// No netstack: the service cannot be asked.
	cfg := ycfg.GenerateConfig()
	core, err := startCore(cfg, quietLogger{})
	if err != nil {
		t.Fatal(err)
	}
	bare := &Node{Core: core, Config: cfg}
	defer bare.Close()
	if _, _, err := bare.directOnce(context.Background(), net.ParseIP("200::1"), nil); !errors.Is(err, errDirectOff) {
		t.Errorf("no netstack: %v", err)
	}

	// The service's port is taken.
	if err := client.startDirectService(); err != nil {
		t.Fatal(err)
	}
	if err := client.startDirectService(); err == nil {
		t.Error("second direct service on one port")
	}
}

// directLink runs a.directOnce to b in the background until the test ends.
func directLink(t *testing.T, a, b *Node) (done <-chan error, cancel func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	ch := make(chan error, 1)
	go func() {
		_, _, err := a.directOnce(ctx, b.Core.Address(), nil)
		ch <- err
	}()
	t.Cleanup(cancel)
	return ch, cancel
}

func directUpTo(a, b *Node) bool {
	return waitFor(context.Background(), 20*time.Second, func() bool { return directUp(a, b.Core.Address()) })
}

// The link fails in several ways: no relay, no handshake inside, the
// responder closes it.
func TestDirectOnceLinkFailures(t *testing.T) {
	if testing.Short() {
		t.Skip("starts three nodes")
	}
	localCandidate(t)
	SetDirect(true)
	defer SetDirect(false)
	a, b := directChain(t)
	_ = dialRetry(t, a, b, directPort).Close()

	old := listenLoopback
	listenLoopback = func() (net.Listener, error) { return nil, errors.New("no relay") }
	_, _, err := a.directOnce(context.Background(), b.Core.Address(), nil)
	listenLoopback = old
	if err == nil || !strings.Contains(err.Error(), "no relay") {
		t.Errorf("no relay: %v", err)
	}

	// The responder closes the link once it is up.
	done, _ := directLink(t, a, b)
	if !directUpTo(a, b) {
		t.Fatal("no direct link")
	}
	b.direct.closeWith("")
	select {
	case err := <-done:
		if err == nil {
			t.Error("no error after the link closed")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("directOnce kept running after the link closed")
	}

	// The responder's local listener is gone: no handshake inside.
	if _, err := b.direct.localYggAddr(); err != nil {
		t.Fatal(err)
	}
	b.direct.mu.Lock()
	b.direct.yggLink.Cancel()
	b.direct.mu.Unlock()
	_, _, err = a.directOnce(context.Background(), b.Core.Address(), nil)
	if err == nil || !strings.Contains(err.Error(), "handshake") {
		t.Errorf("no handshake: %v", err)
	}
}

// The checks of a link: parked, kept parked, back, logged now and then; an
// older responder's link that is worse is closed.
func TestDirectOnceChecks(t *testing.T) {
	if testing.Short() {
		t.Skip("starts three nodes")
	}
	localCandidate(t)
	SetDirect(true)
	defer SetDirect(false)
	var judged, backs atomic.Int32
	judge, back := directJudge, directBack
	defer func() { directJudge, directBack = judge, back }()
	directJudge = func(*directHealth, quic.ConnectionStats, time.Duration) (bool, string) {
		return judged.Add(1) == 1, "the test"
	}
	directBack = func(*directSwitch, time.Time, time.Duration, time.Duration) bool {
		return backs.Add(1) > 2
	}
	a, b := directChain(t)
	_ = dialRetry(t, a, b, directPort).Close()
	done, cancel := directLink(t, a, b)
	if !waitFor(context.Background(), 20*time.Second, func() bool { return judged.Load() > 35 }) {
		t.Fatalf("checks: %d", judged.Load())
	}
	cancel()
	<-done
	if backs.Load() < 3 {
		t.Fatalf("back asked %d times", backs.Load())
	}

	// An older responder: no pings while parked, so the link is closed.
	judged.Store(0)
	old := directServeVersion
	directServeVersion = 1
	_, _, err := a.directOnce(context.Background(), b.Core.Address(), nil)
	directServeVersion = old
	if !errors.Is(err, errDirectDegraded) {
		t.Fatalf("older responder: %v", err)
	}
}

// keepDirect stops for good on final errors, leaves out candidates that were
// worse, tries again after a lost link and gives up after directAttempts
// failures.
func TestKeepDirect(t *testing.T) {
	old := directAttempt
	t.Cleanup(func() { directAttempt = old })
	run := func(results ...error) (calls int, avoided int) {
		var avoid map[netip.AddrPort]bool
		directAttempt = func(_ *Node, ctx context.Context, _ net.IP, av map[netip.AddrPort]bool) (bool, netip.AddrPort, error) {
			avoid = av
			if calls >= len(results) {
				return false, netip.AddrPort{}, errDirectRefused
			}
			err := results[calls]
			calls++
			if errors.Is(err, errUp) {
				return true, netip.AddrPort{}, err
			}
			return false, netip.MustParseAddrPort("192.0.2.1:9"), err
		}
		(&Node{}).keepDirect(context.Background(), net.ParseIP("200::1"))
		return calls, len(avoid)
	}
	if calls, _ := run(errDirectNotNeeded); calls != 1 {
		t.Errorf("final error: %d attempts", calls)
	}
	if calls, avoided := run(errDirectDegraded, errDirectDegraded, errDirectDegraded); calls != 3 || avoided != 1 {
		t.Errorf("worse links: %d attempts, %d avoided", calls, avoided)
	}
	other := errors.New("no route")
	if calls, _ := run(errUp, other, other, other); calls != 4 {
		t.Errorf("lost link, then failures: %d attempts", calls)
	}

	// Cancelled while waiting to try again.
	for _, err := range []error{other, errDirectDegraded} {
		ctx, cancel := context.WithCancel(context.Background())
		directAttempt = func(*Node, context.Context, net.IP, map[netip.AddrPort]bool) (bool, netip.AddrPort, error) {
			time.AfterFunc(20*time.Millisecond, cancel)
			return false, netip.AddrPort{}, err
		}
		start := time.Now()
		(&Node{}).keepDirect(ctx, net.ParseIP("200::1"))
		if time.Since(start) > 5*time.Second {
			t.Errorf("%v: kept waiting after cancel", err)
		}
	}
	// Cancelled during an attempt.
	ctx, cancel := context.WithCancel(context.Background())
	directAttempt = func(*Node, context.Context, net.IP, map[netip.AddrPort]bool) (bool, netip.AddrPort, error) {
		cancel()
		return false, netip.AddrPort{}, context.Canceled
	}
	(&Node{}).keepDirect(ctx, net.ParseIP("200::1"))
}

var errUp = errors.New("link lost")

func TestDirectSmallCases(t *testing.T) {
	cands := make([]string, directMaxCandidates+4)
	for i := range cands {
		cands[i] = netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)}), 9).String()
	}
	if got := parseCandidates(cands); len(got) != directMaxCandidates {
		t.Errorf("parseCandidates kept %d", len(got))
	}
	if ip := remoteIP(&net.UDPAddr{IP: net.ParseIP("200::1")}); !ip.Equal(net.ParseIP("200::1")) {
		t.Errorf("remoteIP of a UDP address: %v", ip)
	}
	old := interfaceAddrs
	interfaceAddrs = func() ([]net.Addr, error) { return nil, errors.New("no interfaces") }
	t.Cleanup(func() { interfaceAddrs = old })
	if localAddrs() != nil {
		t.Error("addresses without interfaces")
	}
}
