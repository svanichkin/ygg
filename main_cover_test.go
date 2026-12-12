package ygg

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	ycfg "github.com/yggdrasil-network/yggdrasil-go/src/config"
	ycore "github.com/yggdrasil-network/yggdrasil-go/src/core"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
)

func withExecutable(t *testing.T, path string, err error) {
	t.Helper()
	old := executable
	executable = func() (string, error) { return path, err }
	t.Cleanup(func() { executable = old })
}

func noConfigDir(t *testing.T) {
	t.Helper()
	t.Setenv("HOME", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("AppData", "")
}

func TestDefaultConfigPathCases(t *testing.T) {
	dir := t.TempDir()

	withExecutable(t, "", errors.New("no executable"))
	if got := defaultConfigPath(); got != "" {
		t.Errorf("without the program's path: %q", got)
	}
	if _, err := New(""); err == nil || !strings.Contains(err.Error(), "could not be resolved") {
		t.Errorf("New without a config path: %v", err)
	}

	// config.json next to the program wins.
	withExecutable(t, filepath.Join(dir, "prog"), nil)
	next := filepath.Join(dir, "config.json")
	if err := os.WriteFile(next, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := defaultConfigPath(); got != next {
		t.Errorf("next to the program: %q, want %q", got, next)
	}

	// Otherwise the user's configuration directory, named after the program.
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("AppData", filepath.Join(home, "AppData"))
	withExecutable(t, filepath.Join(dir, "sub", ".hidden"), nil)
	got := defaultConfigPath()
	if !strings.HasPrefix(got, home) || filepath.Base(filepath.Dir(got)) != "ygg" || filepath.Base(got) != "ygg.json" {
		t.Errorf("in the config directory: %q", got)
	}

	if runtime.GOOS != "windows" && runtime.GOOS != "plan9" {
		noConfigDir(t)
		if got := defaultConfigPath(); got != "" {
			t.Errorf("without a config directory: %q", got)
		}
	}
}

func writeCfg(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ygg.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestNewErrors(t *testing.T) {
	shortTimings(t)
	withSeams(t, nil, nil, nil)
	const ok = `{"peers":[],"dial_timeout_sec":3}`

	if _, err := New(writeCfg(t, "{")); err == nil {
		t.Error("bad JSON accepted")
	}
	if _, err := New(writeCfg(t, `{"seed":"!!"}`)); err == nil {
		t.Error("bad seed accepted")
	}
	p := writeCfg(t, ok)
	if err := os.Mkdir(p+".tmp", 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := New(p); err == nil || !strings.Contains(err.Error(), "write config") {
		t.Errorf("unwritable config: %v", err)
	}

	// The certificate of the core cannot be made (the config's one can).
	calls := 0
	oldCert := newCert
	newCert = func(k ed25519.PrivateKey) (*tls.Certificate, error) {
		if calls++; calls > 1 {
			return nil, errors.New("no cert")
		}
		return certFromPrivateKey(k)
	}
	_, err := New(writeCfg(t, ok))
	newCert = oldCert
	if err == nil || !strings.Contains(err.Error(), "no cert") {
		t.Errorf("core without a certificate: %v", err)
	}

	// LAN discovery unavailable, and no peer answers.
	oldLAN := lanStart
	lanStart = func(*ycore.Core, *ycfg.NodeConfig, string, ycore.Logger) (*lanDiscovery, error) {
		return nil, &lanUnavailableError{errors.New("no multicast")}
	}
	_, err = New(writeCfg(t, `{"peers":[],"dial_timeout_sec":3,"lan":true}`))
	lanStart = oldLAN
	if err == nil || !strings.Contains(err.Error(), "connect") {
		t.Errorf("no peers: %v", err)
	}

	// A LAN password too long for the beacon.
	long := strings.Repeat("x", maxLANPassword+1)
	if _, err := New(writeCfg(t, `{"peers":[],"dial_timeout_sec":3,"lan":true,"lan_password":"`+long+`"}`)); err == nil || !strings.Contains(err.Error(), "lan") {
		t.Errorf("long LAN password: %v", err)
	}
}

// New with a saved peer: connects, starts the netstack, the direct service,
// the peer manager and the connectivity monitor, and becomes the default.
func TestNewConnects(t *testing.T) {
	if testing.Short() {
		t.Skip("starts real Yggdrasil cores")
	}
	shortTimings(t)
	withSeams(t, nil, nil, nil)
	server, _ := netstackPair(t)
	ln, err := server.Core.Listen(&url.URL{Scheme: "tcp", Host: "127.0.0.1:0"}, "")
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan bool, 8)
	stateMu.Lock()
	oldHandler, oldDefault := connectivityHandler, defaultNode
	connectivityHandler = func(c bool) { got <- c }
	stateMu.Unlock()
	t.Cleanup(func() {
		stateMu.Lock()
		connectivityHandler, defaultNode = oldHandler, oldDefault
		stateMu.Unlock()
	})

	n, err := New(writeCfg(t, `{"peers":["tcp://`+ln.Addr().String()+`"],"dial_timeout_sec":3}`))
	if err != nil {
		t.Fatal(err)
	}
	if getDefaultNode() != n || n.netstack() == nil || n.direct == nil {
		t.Fatal("node not fully started")
	}
	if !wait(t, got) {
		t.Fatal("monitor: not connected")
	}
	_ = n.Close()
	if getDefaultNode() != nil {
		t.Fatal("closed node is still the default")
	}
	n.startPeerManager("", time.Time{}) // a closed node starts nothing
	if n.peerCancel != nil {
		t.Fatal("peer manager started on a closed node")
	}
}

// With LAN discovery on, New starts without internet peers.
func TestNewStartsWithLANOnly(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a real Yggdrasil core")
	}
	shortTimings(t)
	withSeams(t, nil, nil, nil)
	stateMu.Lock()
	oldDefault := defaultNode
	stateMu.Unlock()
	t.Cleanup(func() { stateMu.Lock(); defaultNode = oldDefault; stateMu.Unlock() })

	n, err := New(writeCfg(t, `{"peers":[],"dial_timeout_sec":3,"lan":true}`))
	if err != nil {
		var unavailable *lanUnavailableError
		if errors.As(err, &unavailable) || strings.Contains(err.Error(), "connect") {
			t.Skipf("no LAN discovery here: %v", err)
		}
		t.Fatal(err)
	}
	defer n.Close()
	if n.lan == nil {
		t.Fatal("LAN discovery off")
	}
}

func TestAppConfigEdgeCases(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadOrInitAppConfig(" "); err == nil {
		t.Error("empty path accepted")
	}
	for _, body := range []string{`[]`, `{"peers":5}`} {
		if _, err := LoadOrInitAppConfig(writeCfg(t, body)); err == nil {
			t.Errorf("%s accepted", body)
		}
	}
	// Missing fields get defaults, saved back.
	p := writeCfg(t, `{"extra":1}`)
	c, err := LoadOrInitAppConfig(p)
	if err != nil || c.Peers == nil || c.DialTimeoutSec != 3 {
		t.Fatalf("defaults: %+v, %v", c, err)
	}
	if b, _ := os.ReadFile(p); !strings.Contains(string(b), `"extra"`) || !strings.Contains(string(b), "dial_timeout_sec") {
		t.Errorf("saved back: %s", b)
	}
	p = writeCfg(t, `{}`)
	_ = os.Mkdir(p+".tmp", 0o755)
	if _, err := LoadOrInitAppConfig(p); err == nil {
		t.Error("defaults could not be saved, no error")
	}

	// A new config: its folder cannot be made, or it cannot be written.
	file := filepath.Join(dir, "file")
	_ = os.WriteFile(file, nil, 0o600)
	if _, err := LoadOrInitAppConfig(filepath.Join(file, "ygg.json")); err == nil {
		t.Error("config under a file accepted")
	}
	ro := filepath.Join(dir, "ro")
	_ = os.Mkdir(ro, 0o555)
	if _, err := LoadOrInitAppConfig(filepath.Join(ro, "sub", "ygg.json")); err == nil {
		t.Error("config in a read-only folder accepted")
	}
	p = filepath.Join(dir, "new.json")
	_ = os.Mkdir(p+".tmp", 0o755)
	if _, err := LoadOrInitAppConfig(p); err == nil {
		t.Error("unwritable new config accepted")
	}

	// Encoding: a nil peer list, LAN on, a time JSON cannot hold.
	b, err := (&AppConfig{LAN: true, LANPassword: "pw"}).MarshalJSON()
	if err != nil || !strings.Contains(string(b), `"peers":[]`) || !strings.Contains(string(b), `"lan":true`) {
		t.Errorf("encoding: %s, %v", b, err)
	}
	if _, err := (&AppConfig{PeersCheckedAt: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)}).MarshalJSON(); err == nil {
		t.Error("year 10000 encoded")
	}
}

func TestPrepareYggConfigCertError(t *testing.T) {
	old := newCert
	newCert = func(ed25519.PrivateKey) (*tls.Certificate, error) { return nil, errors.New("no cert") }
	t.Cleanup(func() { newCert = old })
	if _, err := PrepareYggConfig(&AppConfig{}); err == nil {
		t.Fatal("no error without a certificate")
	}
}

// The netstack checks its arguments and reports the stack's errors.
func TestNetstackErrors(t *testing.T) {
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
	var nilNS *Netstack
	if _, err := nilNS.ListenTCP(1); err == nil {
		t.Error("nil netstack listens")
	}
	if _, err := (&Netstack{}).ListenUDP(1); err == nil {
		t.Error("empty netstack listens")
	}
	if _, err := nilNS.DialTCP("200::1", 1, 0); err == nil {
		t.Error("nil netstack dials")
	}
	if _, _, err := nilNS.DialUDP("200::1", 1, 0); err == nil {
		t.Error("nil netstack dials UDP")
	}
	for _, port := range []int{0, 65536} {
		if _, err := ns.ListenTCP(port); err == nil {
			t.Errorf("ListenTCP(%d)", port)
		}
		if _, err := ns.ListenUDP(port); err == nil {
			t.Errorf("ListenUDP(%d)", port)
		}
		if _, err := ns.DialTCP("200::1", port, 0); err == nil {
			t.Errorf("DialTCP port %d", port)
		}
		if _, _, err := ns.DialUDP("200::1", port, 0); err == nil {
			t.Errorf("DialUDP port %d", port)
		}
	}
	for _, addr := range []string{"x", "1.2.3.4", "fd00::1", "[fd00::1]"} {
		if _, err := ns.DialTCP(addr, 1, time.Second); err == nil {
			t.Errorf("DialTCP(%q)", addr)
		}
		if _, _, err := ns.DialUDP(addr, 1, 0); err == nil {
			t.Errorf("DialUDP(%q)", addr)
		}
	}
	if ip, err := parseYggIP(" [200::1] "); err != nil || ip != tcpip.AddrFrom16([16]byte(netip.MustParseAddr("200::1").As16())) {
		t.Errorf("parseYggIP = %v, %v", ip, err)
	}

	// A port in use.
	l, err := ns.ListenTCP(7001)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if _, err := ns.ListenTCP(7001); err == nil {
		t.Error("TCP port listened on twice")
	}
	u, err := ns.ListenUDP(7001)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	if _, err := ns.ListenUDP(7001); err == nil {
		t.Error("UDP port bound twice")
	}

	// A packet to an address outside Yggdrasil is dropped by the core.
	st, nic, _, _ := ns.snapshot()
	pc, err := gonet.DialUDP(st, nil, &tcpip.FullAddress{NIC: nic, Addr: tcpip.AddrFrom16([16]byte(netip.MustParseAddr("fd00::1").As16())), Port: 9}, ipv6.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = pc.Write([]byte("x"))
	pc.Close()
	time.Sleep(50 * time.Millisecond)

	// Without the NIC, nothing can be bound.
	st.RemoveNIC(nic)
	if _, _, err := ns.DialUDP("200::1", 1, 0); err == nil {
		t.Error("DialUDP without a NIC")
	}
}

func TestWaitConnectedEdgeCases(t *testing.T) {
	if testing.Short() {
		t.Skip("starts real Yggdrasil cores")
	}
	_, client := netstackPair(t)
	if err := client.WaitConnected(context.Background(), 0); err != nil {
		t.Fatalf("connected node: %v", err)
	}

	cfg := ycfg.GenerateConfig()
	core, err := startCore(cfg, quietLogger{})
	if err != nil {
		t.Fatal(err)
	}
	n := &Node{Core: core, Config: cfg}
	done := make(chan error, 1)
	go func() { done <- n.WaitConnected(context.Background(), 10*time.Millisecond) }()
	time.Sleep(30 * time.Millisecond)
	_ = n.Close()
	select {
	case err := <-done:
		if !errors.Is(err, ErrNotConnected) {
			t.Fatalf("WaitConnected after Close = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("WaitConnected did not return after Close")
	}
}

// Back on the network, the monitor asks for fresh paths to known nodes.
func TestMonitorRefreshesRoutes(t *testing.T) {
	if testing.Short() {
		t.Skip("starts real Yggdrasil cores")
	}
	server, client := netstackPair(t)
	testTCPEcho(t, server, client) // a session and a path to the server
	if len(client.routedKeys()) == 0 {
		t.Fatal("no routes known")
	}
	got := make(chan bool, 8)
	stateMu.Lock()
	old := connectivityHandler
	connectivityHandler = func(c bool) { got <- c }
	stateMu.Unlock()
	t.Cleanup(func() { stateMu.Lock(); connectivityHandler = old; stateMu.Unlock() })
	if !client.startConnectivityMonitor(10 * time.Millisecond) {
		t.Fatal("monitor not started")
	}
	if !wait(t, got) {
		t.Fatal("not connected")
	}
	peer := client.Core.GetPeers()[0].URI
	pu, _ := url.Parse(peer)
	if err := client.Core.RemovePeer(pu, ""); err != nil {
		t.Fatal(err)
	}
	if wait(t, got) {
		t.Fatal("still connected without the peer")
	}
	if err := client.Core.AddPeer(pu, ""); err != nil {
		t.Fatal(err)
	}
	if !wait(t, got) {
		t.Fatal("not back on the network")
	}
}
