package ygg

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	ycfg "github.com/yggdrasil-network/yggdrasil-go/src/config"
	"gvisor.dev/gvisor/pkg/tcpip"
)

// The package-level direct functions work on the default node, if any.
func TestPackageDirectFunctions(t *testing.T) {
	stateMu.RLock()
	old := directEnabled
	stateMu.RUnlock()
	t.Cleanup(func() { stateMu.Lock(); directEnabled = old; stateMu.Unlock() })

	withDefaultNode(t, nil)
	AllowDirect("200::1")()
	StartDirect("200::1")()
	SetDirect(false)

	n := &Node{}
	withDefaultNode(t, n)
	AllowDirect("bad")()
	StartDirect("bad")()
	SetDirect(true)
	if !n.directOn() {
		t.Fatal("SetDirect did not reach the default node")
	}
}

func TestRoutesOfAClosedNode(t *testing.T) {
	n := &Node{}
	_ = n.Close()
	if n.refreshAllRoutes() != 0 || n.routedKeys() != nil {
		t.Fatal("routes of a closed node")
	}
	done := make(chan struct{})
	go func() { n.repairPaths(nil); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("repairPaths kept running without a core")
	}
}

func TestSTUNDiscoverServerList(t *testing.T) {
	addr, _ := fakeSTUN(t, 0)
	host, port, _ := net.SplitHostPort(addr)
	old := lookupIP
	t.Cleanup(func() { lookupIP = old })
	lookupIP = func(ctx context.Context, h string) ([]net.IPAddr, error) {
		if h == "fail" {
			return nil, errors.New("no such host")
		}
		// Two addresses of one family: one query.
		return []net.IPAddr{{IP: net.ParseIP(host)}, {IP: net.ParseIP("127.0.0.2")}}, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	got := stunDiscover(ctx, localUDP(t), []string{"no-port", "fail:1", "two:no-such-service", "two:" + port})
	if len(got) != 1 {
		t.Fatalf("stunDiscover = %v, want one address", got)
	}
}

// One server answers, the other never does: after the settle time the
// answers so far are returned.
func TestSTUNDiscoverSettles(t *testing.T) {
	addr, _ := fakeSTUN(t, 0)
	silent, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skip(err)
	}
	defer silent.Close()
	start := time.Now()
	got := stunDiscover(context.Background(), localUDP(t), []string{addr, silent.LocalAddr().String()})
	if len(got) != 1 || time.Since(start) > 5*time.Second {
		t.Fatalf("stunDiscover = %v after %s", got, time.Since(start))
	}
}

// A socket closed under it ends the discovery.
func TestSTUNDiscoverClosedSocket(t *testing.T) {
	silent, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skip(err)
	}
	defer silent.Close()
	conn := localUDP(t)
	time.AfterFunc(50*time.Millisecond, func() { conn.Close() })
	if got := stunDiscover(context.Background(), conn, []string{silent.LocalAddr().String()}); len(got) != 0 {
		t.Fatalf("stunDiscover = %v", got)
	}
}

func TestSaveJSONEmptyPath(t *testing.T) {
	if err := SaveJSON(" ", 1); err == nil {
		t.Fatal("empty path accepted")
	}
}

func TestListenTCPForeignAddress(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a real Yggdrasil core")
	}
	cfg := ycfg.GenerateConfig()
	core, err := startCore(cfg, quietLogger{})
	if err != nil {
		t.Fatal(err)
	}
	n := &Node{Core: core, Config: cfg}
	defer n.Close()
	ns, err := n.StartNetstack()
	if err != nil {
		t.Fatal(err)
	}
	st, nic, _, _ := ns.snapshot()
	foreign := tcpip.AddrFrom16(netip.MustParseAddr("fd00::1").As16())
	if _, err := listenTCP(st, tcpip.FullAddress{NIC: nic, Addr: foreign, Port: 1}); err == nil {
		t.Fatal("listened on an address the stack does not have")
	}
}

func TestDirectPingerAndPingErrors(t *testing.T) {
	// The other side sends a byte and goes away: the echo fails.
	a, b := net.Pipe()
	done := make(chan struct{})
	go func() { directPinger(a, bufio.NewReader(a)); close(done) }()
	_, _ = b.Write([]byte{1})
	b.Close()
	<-done

	// The other side goes away after the first ping: the wait is reported.
	a, b = net.Pipe()
	go func() {
		buf := make([]byte, 1)
		_, _ = b.Read(buf)
		b.Close()
	}()
	if got := directPing(a, bufio.NewReader(a)); got != directPingWait {
		t.Fatalf("directPing = %s", got)
	}
}

// A session that never received anything is repaired: a path is asked for
// and a byte sent.
func TestRepairPathsQuietSession(t *testing.T) {
	if testing.Short() {
		t.Skip("starts real Yggdrasil cores")
	}
	server, client := netstackPair(t)
	// The client takes UDP and never answers: the server's session to it
	// receives nothing.
	l, err := client.Net.ListenUDP(9100)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	pc, _, err := server.Net.DialUDP(client.Core.Address().String(), 9100, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	if !waitFor(context.Background(), 5*time.Second, func() bool {
		_, _ = pc.(net.Conn).Write([]byte{1})
		return len(server.Core.GetSessions()) > 0
	}) {
		t.Fatal("no session")
	}
	time.Sleep(repairNoRxAfter)
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() { server.repairPaths(stop); close(done) }()
	time.Sleep(repairEvery + 300*time.Millisecond)
	close(stop)
	<-done
	// A session whose node has no known path.
	repairStep(server.Core, nil, server.Core.GetSessions())
}
