package ygg

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	ycfg "github.com/yggdrasil-network/yggdrasil-go/src/config"
	ycore "github.com/yggdrasil-network/yggdrasil-go/src/core"
)

func testCore(t *testing.T) *ycore.Core {
	t.Helper()
	c, err := newProbeCore()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Stop)
	return c
}

// noSocketsCfg configures an interface for neither beacons nor listening:
// discovery opens no sockets.
func noSocketsCfg() *ycfg.NodeConfig {
	cfg := ycfg.GenerateConfig()
	cfg.MulticastInterfaces = []ycfg.MulticastInterfaceConfig{{Regex: ".*"}}
	return cfg
}

func TestSetLANErrors(t *testing.T) {
	stateMu.RLock()
	oldOn, oldPass, oldSet := lanEnabled, lanPassword, lanSet
	stateMu.RUnlock()
	t.Cleanup(func() {
		stateMu.Lock()
		lanEnabled, lanPassword, lanSet = oldOn, oldPass, oldSet
		stateMu.Unlock()
	})
	long := strings.Repeat("x", maxLANPassword+1)
	if err := SetLAN(true, long); err == nil {
		t.Error("package SetLAN: long password accepted")
	}
	withDefaultNode(t, &Node{}) // no core
	if err := SetLAN(false, ""); !errors.Is(err, net.ErrClosed) {
		t.Errorf("package SetLAN on a node without a core: %v", err)
	}

	core := testCore(t)
	cfg := ycfg.GenerateConfig()
	cfg.MulticastInterfaces = []ycfg.MulticastInterfaceConfig{{Regex: "(", Listen: true}}
	n := &Node{Core: core, Config: cfg}
	if err := n.SetLAN(true, long); err == nil {
		t.Error("long password accepted")
	}
	if err := n.SetLAN(true, ""); err == nil {
		t.Error("bad interface regex accepted")
	}

	// The node is closed while discovery starts.
	n = &Node{Core: core, Config: noSocketsCfg()}
	old := lanStart
	lanStart = func(c *ycore.Core, cfg *ycfg.NodeConfig, pw string, l ycore.Logger) (*lanDiscovery, error) {
		n.mu.Lock()
		n.closed = true
		n.mu.Unlock()
		return startLAN(c, cfg, pw, l)
	}
	t.Cleanup(func() { lanStart = old })
	if err := n.SetLAN(true, ""); !errors.Is(err, net.ErrClosed) {
		t.Errorf("SetLAN on a node closed meanwhile: %v", err)
	}
}

func TestStartLANErrors(t *testing.T) {
	core := testCore(t)
	cfg := ycfg.GenerateConfig()
	cfg.MulticastInterfaces = []ycfg.MulticastInterfaceConfig{{Regex: "[", Beacon: true}}
	if _, err := startLAN(core, cfg, "", quietLogger{}); err == nil {
		t.Error("bad regex accepted")
	}
	d, err := startLAN(core, noSocketsCfg(), "", quietLogger{})
	if err != nil || d.sock != nil {
		t.Fatalf("nothing to do: %v, socket %v", err, d.sock)
	}
	d.Stop()

	var unavailable *lanUnavailableError
	oldP, oldS := lanListenPacket, listenLoopback
	t.Cleanup(func() { lanListenPacket, listenLoopback = oldP, oldS })
	lanListenPacket = func(context.Context, string) (net.PacketConn, error) { return nil, errors.New("no UDP") }
	if _, err := startLAN(core, loCfg(".*"), "", quietLogger{}); !errors.As(err, &unavailable) {
		t.Errorf("no UDP socket: %v", err)
	}
	lanListenPacket = func(ctx context.Context, _ string) (net.PacketConn, error) {
		return net.ListenPacket("udp6", "[::1]:0")
	}
	listenLoopback = func() (net.Listener, error) { return nil, errors.New("no TCP") }
	if _, err := startLAN(core, loCfg(".*"), "", quietLogger{}); !errors.As(err, &unavailable) {
		t.Errorf("no SOCKS listener: %v", err)
	}
}

// After Stop, nothing new is tracked, called or listened for.
func TestLANDiscoveryStopped(t *testing.T) {
	core := testCore(t)
	d, err := startLAN(core, noSocketsCfg(), "", quietLogger{})
	if err != nil {
		t.Fatal(err)
	}
	d.Stop()
	a, b := net.Pipe()
	defer b.Close()
	if d.track(a) {
		t.Error("tracked after Stop")
	}
	d.call(netip.MustParseAddrPort("[fe80::1%lo0]:1"), core.PublicKey(), 0)
	if len(d.targets) != 0 {
		t.Error("called after Stop")
	}
	if _, err := d.dialCore(0); !errors.Is(err, net.ErrClosed) {
		t.Errorf("dialCore after Stop: %v", err)
	}
	d.join(a, 0) // closes a
	if _, err := a.Write([]byte{1}); err == nil {
		t.Error("join after Stop left the connection open")
	}
	d.updateInterfaces()
}

// A core listener that has gone away: the neighbour's connection is closed.
// A stopped core cannot start a listener or call anyone.
func TestLANJoinWithoutCore(t *testing.T) {
	core := testCore(t)
	d, err := startLAN(core, noSocketsCfg(), "", quietLogger{})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Stop()
	if _, err := d.coreListener(0); err != nil {
		t.Fatal(err)
	}
	d.coreLns[0].Cancel()
	time.Sleep(20 * time.Millisecond)
	a, b := net.Pipe()
	defer b.Close()
	d.join(a, 0)
	if _, err := a.Write([]byte{1}); err == nil {
		t.Error("connection left open")
	}

	// With a password; the core cannot listen.
	d.password = "pw"
	if _, err := d.coreListener(2); err != nil {
		t.Fatal(err)
	}
	old := listenLocal
	listenLocal = func(*ycore.Core, *url.URL) (*ycore.Listener, error) { return nil, errors.New("no listener") }
	t.Cleanup(func() { listenLocal = old })
	if _, err := d.coreListener(3); err == nil {
		t.Error("no error without a listener")
	}

	// The core refuses the call (a password too long for it).
	sl, _ := net.Listen("tcp", "127.0.0.1:0")
	defer sl.Close()
	d.socks = sl
	d.password = strings.Repeat("x", 65)
	d.call(netip.MustParseAddrPort("[fe80::1%lo0]:1"), core.PublicKey(), 0)
}

func TestUpdateInterfacesErrors(t *testing.T) {
	core := testCore(t)
	d, err := startLAN(core, noSocketsCfg(), "", quietLogger{})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Stop()
	d.ifcfgs[0].listen = true
	oldI, oldA := lanInterfaces, lanInterfaceAddrs
	t.Cleanup(func() { lanInterfaces, lanInterfaceAddrs = oldI, oldA })
	lanInterfaces = func() ([]net.Interface, error) { return nil, errors.New("too many open files") }
	d.updateInterfaces()
	lanInterfaces = func() ([]net.Interface, error) {
		return []net.Interface{{Name: "x0", Flags: net.FlagUp | net.FlagRunning | net.FlagMulticast}}, nil
	}
	lanInterfaceAddrs = func(*net.Interface) ([]net.Addr, error) { return nil, errors.New("gone") }
	d.updateInterfaces()
	if len(d.ifaces) != 0 {
		t.Fatalf("interfaces %v", d.ifaces)
	}
}

// loopbackLAN starts discovery on the loopback interface and waits until it
// runs there.
func loopbackLAN(t *testing.T, port uint16) (*lanDiscovery, string) {
	t.Helper()
	lo := loopbackMulticast(t)
	cfg := loCfg(lo)
	cfg.MulticastInterfaces[0].Port = port
	d, err := startLAN(testCore(t), cfg, "", quietLogger{})
	if err != nil {
		var unavailable *lanUnavailableError
		if errors.As(err, &unavailable) || isPermissionError(err) {
			t.Skip(err)
		}
		t.Fatal(err)
	}
	t.Cleanup(d.Stop)
	if !waitFor(context.Background(), 5*time.Second, func() bool {
		d.mu.Lock()
		defer d.mu.Unlock()
		return d.ifaces[lo] != nil && d.ifaces[lo].joined
	}) {
		t.Skip("discovery did not come up on the loopback interface")
	}
	return d, lo
}

// An interface whose address changed is dropped and started again; old
// targets are forgotten; a listener that cannot start is logged.
func TestUpdateInterfacesChanges(t *testing.T) {
	d, lo := loopbackLAN(t, 0)
	old := netip.MustParseAddrPort("[fe80::99]:1")
	d.mu.Lock()
	d.targets[old] = time.Now().Add(-2 * lanTargetFor)
	cur := d.ifaces[lo]
	addr := cur.addr
	cur.addr = netip.MustParseAddr("fe80::99").WithZone(lo)
	d.mu.Unlock()
	d.updateInterfaces()
	d.mu.Lock()
	_, kept := d.targets[old]
	again := d.ifaces[lo]
	d.mu.Unlock()
	if kept || again == nil || again.addr != addr {
		t.Fatalf("after the change: target kept %t, interface %+v", kept, again)
	}

	// Our beacon port taken: no listener.
	busy, err := net.Listen("tcp6", netip.AddrPortFrom(addr, 0).String())
	if err != nil {
		t.Skip(err)
	}
	defer busy.Close()
	port := uint16(busy.Addr().(*net.TCPAddr).Port)
	d2, _ := loopbackLAN(t, port)
	d2.mu.Lock()
	ln := d2.ifaces[lo].ln
	d2.mu.Unlock()
	if ln != nil {
		t.Fatal("listened on a port in use")
	}
}

// A beacon that cannot be sent is logged; what is not a beacon of ours on the
// group is ignored; a read error is waited out.
func TestLANBeaconPaths(t *testing.T) {
	d, lo := loopbackLAN(t, 0)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	d.mu.Lock()
	d.ifaces["no-such-if0"] = &lanIface{ln: ln}
	d.mu.Unlock()
	d.sendBeacons()
	d.mu.Lock()
	delete(d.ifaces, "no-such-if0")
	d.mu.Unlock()

	if _, _, _, ok := parseLANBeacon(lanBeacon(d.core.PublicKey(), 1, make([]byte, 64))[:50]); ok {
		t.Error("truncated beacon parsed")
	}

	// To another group, garbage, our own beacon, another node's with the
	// wrong password, and one with the right password, which is called.
	iface, _ := net.InterfaceByName(lo)
	another := &net.UDPAddr{IP: net.ParseIP("ff02::115"), Port: lanGroup.Port, Zone: lo}
	if err := d.sock.JoinGroup(iface, another); err == nil {
		if c, err := net.DialUDP("udp6", nil, another); err == nil {
			_, _ = c.Write([]byte("x"))
			c.Close()
		}
	}
	other := testCore(t).PublicKey()
	group := &net.UDPAddr{IP: lanGroup.IP, Port: lanGroup.Port, Zone: lo}
	if c, err := net.DialUDP("udp6", nil, group); err == nil {
		_, _ = c.Write([]byte("not a beacon"))
		_, _ = c.Write(lanBeacon(d.core.PublicKey(), 1, d.hash))
		_, _ = c.Write(lanBeacon(other, 1, lanHash("wrong", other)))
		_, _ = c.Write(lanBeacon(other, 1, lanHash("", other)))
		c.Close()
	}
	if !waitFor(context.Background(), 2*time.Second, func() bool {
		d.mu.Lock()
		defer d.mu.Unlock()
		return len(d.targets) > 0
	}) {
		t.Error("the node with our password was not called")
	}

	// The socket fails under the reader: it backs off until Stop.
	_ = d.sock.Close()
	time.Sleep(50 * time.Millisecond)
}

// tcpPair is a connected pair of loopback TCP connections.
func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer ln.Close()
	a, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	b, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close(); b.Close() })
	return a, b
}

func TestSOCKSRequestErrors(t *testing.T) {
	ok := []byte{5, 1, 0}
	conn := []byte{5, 1, 0}
	for name, in := range map[string][]byte{
		"bad greeting":   {4, 1},
		"no method":      {5, 1, 2},
		"bad request":    append(append([]byte{}, ok...), 5, 2, 0, 4),
		"short ipv6":     append(append(append([]byte{}, ok...), conn...), 4, 1, 2),
		"short name len": append(append(append([]byte{}, ok...), conn...), 3),
		"short name":     append(append(append([]byte{}, ok...), conn...), 3, 5, 'a'),
		"address type":   append(append(append([]byte{}, ok...), conn...), 1),
		"short port":     append(append(append([]byte{}, ok...), conn...), 3, 1, 'a', 0),
		"bad name":       append(append(append([]byte{}, ok...), conn...), 3, 1, 'a', 0, 1),
	} {
		a, b := tcpPair(t)
		_, _ = a.Write(in)
		a.(*net.TCPConn).CloseWrite()
		_ = b.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := socksRequest(b); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	// IPv6 target.
	a, b := tcpPair(t)
	req := append(append(append([]byte{}, ok...), conn...), 4)
	req = append(req, net.IPv6loopback...)
	_, _ = a.Write(append(req, 0, 80))
	if ap, err := socksRequest(b); err != nil || ap != netip.MustParseAddrPort("[::1]:80") {
		t.Errorf("IPv6 target: %v, %v", ap, err)
	}
	// The client goes away before the method is chosen.
	p, q := net.Pipe()
	go func() { _, _ = p.Write([]byte{5, 1, 0}); p.Close() }()
	if _, err := socksRequest(q); err == nil {
		t.Error("closed client: no error")
	}
}

// The proxy refuses when the neighbour does not answer, and gives up when the
// core went away.
func TestLANProxyErrors(t *testing.T) {
	core := testCore(t)
	d, err := startLAN(core, noSocketsCfg(), "", quietLogger{})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Stop()
	request := func(c net.Conn, target netip.AddrPort) {
		_, _ = c.Write([]byte{5, 1, 0})
		_, _ = io.ReadFull(c, make([]byte, 2))
		a16 := target.Addr().As16()
		_, _ = c.Write(append(append([]byte{5, 1, 0, 4}, a16[:]...), byte(target.Port()>>8), byte(target.Port())))
	}

	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := netip.MustParseAddrPort("[::ffff:" + closed.Addr().(*net.TCPAddr).IP.String() + "]:" + strconv.Itoa(closed.Addr().(*net.TCPAddr).Port))
	closed.Close()
	live, _ := net.Listen("tcp", "127.0.0.1:0")
	defer live.Close()
	alive := netip.MustParseAddrPort("[::ffff:127.0.0.1]:" + strconv.Itoa(live.Addr().(*net.TCPAddr).Port))
	d.mu.Lock()
	d.targets[dead] = time.Now()
	d.targets[alive] = time.Now()
	d.mu.Unlock()

	// Not a SOCKS request.
	g, h := tcpPair(t)
	_, _ = g.Write([]byte{4, 1})
	d.proxy(h)

	a, b := tcpPair(t)
	go request(a, dead)
	d.proxy(b)
	reply := make([]byte, 10)
	if _, err := io.ReadFull(a, reply); err != nil || reply[1] != 5 {
		t.Errorf("dead neighbour: reply %v, %v", reply, err)
	}

	// The core's side closes before the reply.
	p, q := net.Pipe()
	go func() { request(p, alive); p.Close() }()
	d.proxy(q)
}
