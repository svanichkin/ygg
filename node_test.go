package ygg

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/url"
	"strings"
	"testing"
	"time"

	ycfg "github.com/yggdrasil-network/yggdrasil-go/src/config"
)

// A key given as a 32-byte seed or a 64-byte key, in hex or base64, gives the
// same node key, and is kept as a base64url seed.
func TestPrepareYggConfigKeyFormats(t *testing.T) {
	seed := bytes.Repeat([]byte{7}, 32)
	full := ed25519.NewKeyFromSeed(seed)
	want := base64.RawURLEncoding.EncodeToString(seed)
	for name, s := range map[string]string{
		"hex seed":         hex.EncodeToString(seed),
		"base64url seed":   base64.RawURLEncoding.EncodeToString(seed),
		"base64 full key":  base64.RawStdEncoding.EncodeToString(full),
		"hex full key":     hex.EncodeToString(full),
		"spaces around it": "  " + want + "\n",
	} {
		app := &AppConfig{Seed: s}
		cfg, err := PrepareYggConfig(app)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !bytes.Equal(cfg.PrivateKey, full) {
			t.Errorf("%s: another key", name)
		}
		if app.Seed != want {
			t.Errorf("%s: seed kept as %q, want %q", name, app.Seed, want)
		}
		if cfg.Certificate == nil {
			t.Errorf("%s: no certificate", name)
		}
	}
}

func TestPrepareYggConfigBadKeys(t *testing.T) {
	for name, s := range map[string]string{
		"not an encoding": "%%%",
		"wrong length":    hex.EncodeToString(make([]byte, 16)),
	} {
		if _, err := PrepareYggConfig(&AppConfig{Seed: s}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Without a key a new one is made and kept.
func TestPrepareYggConfigNewKey(t *testing.T) {
	app := &AppConfig{}
	cfg, err := PrepareYggConfig(app)
	if err != nil {
		t.Fatal(err)
	}
	seed, err := base64.RawURLEncoding.DecodeString(app.Seed)
	if err != nil || len(seed) != 32 {
		t.Fatalf("seed %q: %v", app.Seed, err)
	}
	if !bytes.Equal(ed25519.NewKeyFromSeed(seed), cfg.PrivateKey) {
		t.Fatal("the kept seed is not the node's key")
	}
	again, err := PrepareYggConfig(&AppConfig{Seed: app.Seed})
	if err != nil || !bytes.Equal(again.PrivateKey, cfg.PrivateKey) {
		t.Fatalf("the kept seed gives another key: %v", err)
	}
}

func TestStartCoreOptions(t *testing.T) {
	if _, err := startCore(&ycfg.NodeConfig{PrivateKey: make([]byte, 10)}, quietLogger{}); err == nil {
		t.Fatal("a short key was accepted")
	}
	cfg := ycfg.GenerateConfig()
	pub := cfg.PrivateKey[32:]
	cfg.Listen = []string{" ", "tcp://127.0.0.1:0"}
	cfg.AllowedPublicKeys = []string{"", "zz", hex.EncodeToString(pub)}
	cfg.NodeInfo = map[string]any{"name": "test"}
	cfg.NodeInfoPrivacy = true
	core, err := startCore(cfg, quietLogger{})
	if err != nil {
		if isPermissionError(err) {
			t.Skipf("sandbox does not allow TCP listeners: %v", err)
		}
		t.Fatal(err)
	}
	defer core.Stop()
	if !bytes.Equal(core.PublicKey(), pub) {
		t.Fatal("the core has another key")
	}
}

func TestStartAndConnect(t *testing.T) {
	shortTimings(t)
	if _, err := StartAndConnect(ycfg.GenerateConfig(), nil, quietLogger{}); err == nil {
		t.Fatal("connected without peers")
	}
	if _, err := StartAndConnect(&ycfg.NodeConfig{}, nil, quietLogger{}); err == nil {
		t.Fatal("started without a key")
	}
	server, _ := netstackPair(t)
	ln, err := server.Core.Listen(&url.URL{Scheme: "tcp", Host: "127.0.0.1:0"}, "")
	if err != nil {
		t.Fatal(err)
	}
	n, err := StartAndConnect(ycfg.GenerateConfig(), []string{"tcp://" + ln.Addr().String()}, quietLogger{})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	if !n.Connected() {
		t.Fatal("not connected after StartAndConnect")
	}
}

// Every method of a nil, empty or closed node answers without a panic.
func TestNodeWithoutCore(t *testing.T) {
	var nilNode *Node
	closed := &Node{}
	_ = closed.Close()
	for name, n := range map[string]*Node{"nil": nilNode, "empty": {}, "closed": closed} {
		if n.Connected() {
			t.Errorf("%s: connected", name)
		}
		if err := n.WaitConnected(context.Background(), 0); !errors.Is(err, ErrNotConnected) {
			t.Errorf("%s: WaitConnected = %v", name, err)
		}
		if _, err := n.StartNetstack(); err == nil {
			t.Errorf("%s: netstack started", name)
		}
		if _, err := n.ListenTCP(1); err == nil {
			t.Errorf("%s: ListenTCP worked", name)
		}
		if _, err := n.DialTCP("200::1", 1); err == nil {
			t.Errorf("%s: DialTCP worked", name)
		}
		if n.startConnectivityMonitor(0) {
			t.Errorf("%s: monitor started", name)
		}
		n.stopConnectivityMonitor()
		if err := n.Close(); err != nil {
			t.Errorf("%s: Close = %v", name, err)
		}
	}
	var ns *Netstack
	if ns.AddrString() != "" || ns.Addr() != nil || ns.Close() != nil {
		t.Error("a nil netstack answers")
	}
}

func withDefaultNode(t *testing.T, n *Node) {
	t.Helper()
	old := getDefaultNode()
	setDefaultNode(n)
	t.Cleanup(func() { SetConnectivityHandler(nil); setDefaultNode(old) })
}

func TestPackageFunctionsWithoutDefaultNode(t *testing.T) {
	withDefaultNode(t, nil)
	if _, err := ListenTCP(1); err == nil {
		t.Error("ListenTCP worked")
	}
	if _, err := DialTCP("200::1", 1); err == nil {
		t.Error("DialTCP worked")
	}
	if _, err := ListenUDP(1); err == nil {
		t.Error("ListenUDP worked")
	}
	if _, err := DialUDP("200::1", 1); err == nil {
		t.Error("DialUDP worked")
	}
	if RefreshRoute("200::1") {
		t.Error("RefreshRoute found a path")
	}
	withDefaultNode(t, &Node{}) // no netstack
	if _, err := ListenUDP(1); err == nil {
		t.Error("ListenUDP worked without a netstack")
	}
	if _, err := DialUDP("200::1", 1); err == nil {
		t.Error("DialUDP worked without a netstack")
	}
}

// The package functions use the default node's netstack.
func TestPackageFunctionsUseDefaultNode(t *testing.T) {
	if testing.Short() {
		t.Skip("starts real Yggdrasil cores")
	}
	server, client := netstackPair(t)
	if got, want := server.Net.Addr(), server.Core.Address(); !got.Equal(want) {
		t.Fatalf("Addr = %v, want %v", got, want)
	}
	if got, want := server.Net.AddrString(), server.Core.Address().String(); got != want {
		t.Fatalf("AddrString = %q, want %q", got, want)
	}
	if again, err := server.StartNetstack(); err != nil || again != server.Net {
		t.Fatalf("a second StartNetstack: %v, same=%v", err, again == server.Net)
	}

	withDefaultNode(t, server)
	ln, err := ListenTCP(7020)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			_, _ = io.Copy(c, c)
			c.Close()
		}
	}()
	upc, err := ListenUDP(7021)
	if err != nil {
		t.Fatal(err)
	}
	defer upc.Close()
	go func() {
		buf := make([]byte, 64)
		if n, from, err := upc.ReadFrom(buf); err == nil {
			_, _ = upc.WriteTo(buf[:n], from)
		}
	}()

	withDefaultNode(t, client)
	addr := server.Core.Address().String()
	c, err := DialTCP(addr, 7020)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	echo(t, c, "tcp")

	if !RefreshRoute(addr) {
		t.Fatal("RefreshRoute: no path to a node just dialled")
	}

	pc, err := DialUDP(addr, 7021)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	echo(t, pc.(io.ReadWriter), "udp")
}

func echo(t *testing.T, rw io.ReadWriter, msg string) {
	t.Helper()
	if d, ok := rw.(interface{ SetDeadline(time.Time) error }); ok {
		_ = d.SetDeadline(time.Now().Add(10 * time.Second))
	}
	if _, err := io.WriteString(rw, msg); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(rw, buf); err != nil || string(buf) != msg {
		t.Fatalf("%s echo: %q, %v", msg, buf, err)
	}
}

// The monitor reports the state at once, then each change.
func TestConnectivityMonitor(t *testing.T) {
	if testing.Short() {
		t.Skip("starts real Yggdrasil cores")
	}
	server, client := netstackPair(t)
	got := make(chan bool, 8)
	withDefaultNode(t, client)
	SetConnectivityHandler(func(c bool) { got <- c })
	if c := wait(t, got); !c {
		t.Fatal("first report: not connected")
	}
	// Installed again: the running monitor reports the state once more.
	SetConnectivityHandler(func(c bool) { got <- c })
	if c := wait(t, got); !c {
		t.Fatal("second report: not connected")
	}
	SetConnectivityHandler(nil) // stops the monitor

	if !client.startConnectivityMonitor(20 * time.Millisecond) {
		t.Fatal("monitor not started")
	}
	if client.startConnectivityMonitor(20 * time.Millisecond) {
		t.Fatal("a second monitor started")
	}
	stateMu.Lock()
	connectivityHandler = func(c bool) { got <- c }
	stateMu.Unlock()
	_ = server.Close()
	deadline := time.After(15 * time.Second)
	for {
		select {
		case c := <-got:
			if !c {
				return
			}
		case <-deadline:
			t.Fatal("the monitor did not see the peer go")
		}
	}
}

func wait(t *testing.T, ch <-chan bool) bool {
	t.Helper()
	select {
	case c := <-ch:
		return c
	case <-time.After(10 * time.Second):
		t.Fatal("no connectivity report")
		return false
	}
}

func TestWaitConnectedTimesOut(t *testing.T) {
	core, err := startCore(ycfg.GenerateConfig(), quietLogger{})
	if err != nil {
		t.Fatal(err)
	}
	n := &Node{Core: core}
	defer n.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := n.WaitConnected(ctx, 10*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("WaitConnected without peers = %v", err)
	}
	if !strings.Contains(ErrNotConnected.Error(), "not connected") {
		t.Fatal(ErrNotConnected)
	}
}
