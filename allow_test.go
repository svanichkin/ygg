package ygg

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/address"
)

func TestAllowDirectHolds(t *testing.T) {
	n := &Node{}
	u1 := n.AllowDirect("200::1")
	u2 := n.AllowDirect("[200::1]")
	if !isAllowed("200::1") {
		t.Fatal("not allowed after AllowDirect")
	}
	u1()
	u1() // again: nothing
	if !isAllowed("200::1") {
		t.Fatal("one undo of two took it back")
	}
	u2()
	if isAllowed("200::1") {
		t.Fatal("still allowed after every undo")
	}
	n.AllowDirect("not an address")() // nothing, no panic
}

func TestStartDirectIsNoOpWhenNotAllowed(t *testing.T) {
	SetDirect(true)
	defer SetDirect(false)
	n := &Node{}
	n.StartDirect("200::2")()
	directRuns.Lock()
	runs := len(directRuns.by["200::2"])
	directRuns.Unlock()
	if runs != 0 {
		t.Fatalf("StartDirect to a node not allowed started %d runs", runs)
	}
}

// echoServer answers on b's port 9000 (a session first, as in a session: the
// route is known).
func echoServer(t *testing.T, b *Node) {
	t.Helper()
	ln, err := b.ListenTCP(9000)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()
}

func TestDirectRefusedWhenNotAllowed(t *testing.T) {
	if testing.Short() {
		t.Skip("starts three nodes")
	}
	SetDirect(true)
	defer SetDirect(false)
	a, b := directChainBare(t)
	echoServer(t, b)
	_ = dialRetry(t, a, b, 9000).Close()
	// a allows b, but b does not allow a: a's request is refused, for good.
	undo := a.AllowDirect(b.Core.Address().String())
	defer undo()
	up, _, err := a.directOnce(context.Background(), b.Core.Address(), nil)
	if up || !errors.Is(err, errDirectRefused) {
		t.Fatalf("directOnce = %v, %v; want errDirectRefused", up, err)
	}
	// b with direct links off refuses an allowed node too.
	undoB := b.AllowDirect(a.Core.Address().String())
	defer undoB()
	b.SetDirect(false)
	up, _, err = a.directOnce(context.Background(), b.Core.Address(), nil)
	if up || !errors.Is(err, errDirectRefused) {
		t.Fatalf("directOnce with b off = %v, %v; want errDirectRefused", up, err)
	}
}

// directUp reports whether a has a direct link up to b.
func directUp(a *Node, bIP net.IP) bool {
	for _, p := range a.Core.GetPeers() {
		if isUp(p) && isDirectLink(p.URI) && net.IP(address.AddrForKey(p.Key)[:]).Equal(bIP) {
			return true
		}
	}
	return false
}

func skipWithoutLocalAddress(t *testing.T) {
	t.Helper()
	for _, a := range localAddrs() {
		if !a.IsLoopback() && !a.IsLinkLocalUnicast() && !in0200(net.IP(a.AsSlice())) {
			return
		}
	}
	t.Skip("no non-loopback address to punch through")
}

// After AllowDirect on both sides the link comes up; when the responder
// takes its allowance back, the link closes.
func TestAllowDirectThenUndoClosesTheLink(t *testing.T) {
	if testing.Short() {
		t.Skip("starts three nodes")
	}
	skipWithoutLocalAddress(t)
	SetDirect(true)
	defer SetDirect(false)
	a, b := directChainBare(t)
	bIP := b.Core.Address()
	echoServer(t, b)
	_ = dialRetry(t, a, b, 9000).Close()
	undoA := a.AllowDirect(bIP.String())
	defer undoA()
	undoB := b.AllowDirect(a.Core.Address().String())
	stop := a.StartDirect(bIP.String())
	defer stop()
	if !waitFor(context.Background(), 20*time.Second, func() bool { return directUp(a, bIP) }) {
		t.Fatalf("no direct link: peers %+v", a.Core.GetPeers())
	}
	undoB() // the last allowance: b closes its side
	if !waitFor(context.Background(), 10*time.Second, func() bool { return !directUp(a, bIP) }) {
		t.Fatal("the direct link outlived the undo")
	}
}

// SetDirect(false) on a running node closes its direct links; SetDirect(true)
// lets StartDirect make one again.
func TestSetDirectOnTheFly(t *testing.T) {
	if testing.Short() {
		t.Skip("starts three nodes")
	}
	skipWithoutLocalAddress(t)
	SetDirect(true)
	defer SetDirect(false)
	a, b := directChain(t)
	bIP := b.Core.Address()
	echoServer(t, b)
	_ = dialRetry(t, a, b, 9000).Close()
	stop := a.StartDirect(bIP.String())
	defer stop()
	if !waitFor(context.Background(), 20*time.Second, func() bool { return directUp(a, bIP) }) {
		t.Fatalf("no direct link: peers %+v", a.Core.GetPeers())
	}

	a.SetDirect(false) // the initiator: its run ends, the link closes
	if !waitFor(context.Background(), 10*time.Second, func() bool { return !directUp(a, bIP) }) {
		t.Fatal("the direct link outlived SetDirect(false)")
	}
	runs := func() int {
		directRuns.Lock()
		defer directRuns.Unlock()
		return len(directRuns.by[bIP.String()])
	}
	// The run that was stopped ends after its link has closed.
	if !waitFor(context.Background(), 10*time.Second, func() bool { return runs() == 0 }) {
		t.Fatal("the stopped run did not end")
	}
	a.StartDirect(bIP.String())() // off: nothing
	if runs := runs(); runs != 0 {
		t.Fatalf("StartDirect with direct links off started %d runs", runs)
	}

	a.SetDirect(true)
	stop2 := a.StartDirect(bIP.String())
	defer stop2()
	if !waitFor(context.Background(), 20*time.Second, func() bool { return directUp(a, bIP) }) {
		t.Fatalf("no direct link after SetDirect(true): peers %+v", a.Core.GetPeers())
	}

	b.SetDirect(false) // the responder: its side closes
	if !waitFor(context.Background(), 10*time.Second, func() bool { return !directUp(a, bIP) }) {
		t.Fatal("the direct link outlived the responder's SetDirect(false)")
	}
}
