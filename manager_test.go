package ygg

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// managerTimings shortens the peer manager's clocks for a test.
func managerTimings(t *testing.T) {
	t.Helper()
	shortTimings(t)
	d := []*time.Duration{&pruneDelay, &failoverPoll, &failoverGrace, &failoverWait,
		&reselectInterval, &reselectMinGap, &healthInterval, &quietFor, &quietPoll}
	old := make([]time.Duration, len(d))
	for i, p := range d {
		old[i] = *p
	}
	pruneDelay, failoverPoll, failoverGrace, failoverWait = 0, 10*time.Millisecond, 20*time.Millisecond, 100*time.Millisecond
	reselectInterval, reselectMinGap, healthInterval = time.Hour, 0, 15*time.Millisecond
	quietFor, quietPoll = time.Hour, 5*time.Millisecond
	t.Cleanup(func() {
		for i, p := range d {
			*p = old[i]
		}
		lastTraffic.Store(0)
	})
	lastTraffic.Store(0)
}

// withSeams replaces the public list and the probe of a re-check.
func withSeams(t *testing.T, public []string, results map[string]time.Duration, err error) {
	t.Helper()
	oldFetch, oldProbe := fetchPublic, probe
	fetchPublic = func(time.Duration) []string { return public }
	probe = func(context.Context, []string) (map[string]time.Duration, error) { return results, err }
	t.Cleanup(func() { fetchPublic, probe = oldFetch, oldProbe })
}

// runManager runs managePeers for d and waits for it to return.
func runManager(t *testing.T, n *Node, core peerCore, cfg string, lastFull time.Time, d time.Duration, during func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		n.managePeers(ctx, core, cfg, lastFull)
		close(done)
	}()
	if during != nil {
		during()
	}
	time.Sleep(d)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("managePeers did not stop")
	}
}

// tempCfg is a config without peers (a new one would get the defaults).
func tempCfg(t *testing.T) string {
	p := filepath.Join(t.TempDir(), "ygg.json")
	if err := os.WriteFile(p, []byte(`{"peers":[],"dial_timeout_sec":3}`), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// badCfg is a config file that cannot be read back, so saving fails.
func badCfg(t *testing.T) string {
	p := tempCfg(t)
	if err := os.WriteFile(p, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// After start, links beyond the limit are dropped and the best are saved.
func TestManagerPrunesStartUpLinks(t *testing.T) {
	managerTimings(t)
	withMaxPeers(t, 1)
	core := newFakeCore(map[string]time.Duration{"tls://a:1": 10 * time.Millisecond, "tls://b:1": 30 * time.Millisecond})
	n := &Node{}
	addPeers(core, &n.peers, []string{"tls://a:1?key=x", "tls://b:1"})
	cfg := tempCfg(t)
	runManager(t, n, core, cfg, time.Now(), 80*time.Millisecond, nil)
	if got := core.configured(); !reflect.DeepEqual(got, []string{"tls://a:1"}) {
		t.Fatalf("peers %v, want a only", got)
	}
	saved, err := LoadOrInitAppConfig(cfg)
	if err != nil || !reflect.DeepEqual(saved.Peers, []string{"tls://a:1?key=x", "tls://b:1"}) {
		t.Fatalf("saved %v (%v), want selection then backups", saved.Peers, err)
	}
}

func TestManagerPruneErrors(t *testing.T) {
	managerTimings(t)
	withMaxPeers(t, 1)
	live := map[string]time.Duration{"tls://a:1": 10 * time.Millisecond, "tls://b:1": 30 * time.Millisecond}

	// The selection cannot be applied: nothing is removed.
	core := newFakeCore(live)
	n := &Node{}
	addPeers(core, &n.peers, []string{"tls://a:1", "tls://b:1"})
	core.addErr = func(string) error { return errors.New("refused") }
	runManager(t, n, core, tempCfg(t), time.Now(), 30*time.Millisecond, nil)
	if got := core.configured(); len(got) != 2 {
		t.Fatalf("peers %v, want both kept", got)
	}

	// The selection is applied but the config cannot be saved.
	core = newFakeCore(live)
	n = &Node{}
	addPeers(core, &n.peers, []string{"tls://a:1", "tls://b:1"})
	runManager(t, n, core, badCfg(t), time.Now(), 30*time.Millisecond, nil)
	if got := core.configured(); !reflect.DeepEqual(got, []string{"tls://a:1"}) {
		t.Fatalf("peers %v, want a only", got)
	}
}

// A cancelled context stops the manager in its first wait and while it waits
// for the node to go quiet.
func TestManagerStopsEarly(t *testing.T) {
	managerTimings(t)
	core := newFakeCore(nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	pruneDelay = time.Hour
	(&Node{}).managePeers(ctx, core, tempCfg(t), time.Now())
	pruneDelay = 0
	noteTraffic()
	(&Node{}).managePeers(ctx, core, tempCfg(t), time.Now())

	// runPeerManager does nothing without a core and stops with ctx.
	(&Node{}).runPeerManager(ctx, tempCfg(t), time.Now())
	pc, err := newProbeCore()
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Stop()
	(&Node{Core: pc}).runPeerManager(ctx, tempCfg(t), time.Now())
}

// An old check is redone at once; a failing one is retried; too few peers up
// lead to a check too.
func TestManagerReselects(t *testing.T) {
	managerTimings(t)
	withMaxPeers(t, 2)
	withSeams(t, []string{"tls://c:1", "tls://d:1"}, map[string]time.Duration{"tls://c:1": 5 * time.Millisecond, "tls://d:1": 7 * time.Millisecond}, nil)
	core := newFakeCore(map[string]time.Duration{"tls://a:1": 10 * time.Millisecond, "tls://c:1": 5 * time.Millisecond, "tls://d:1": 7 * time.Millisecond})
	n := &Node{}
	addPeers(core, &n.peers, []string{"tls://a:1"})
	cfg := tempCfg(t)
	runManager(t, n, core, cfg, time.Time{}, 100*time.Millisecond, nil)
	if got := core.configured(); !reflect.DeepEqual(got, []string{"tls://c:1", "tls://d:1"}) {
		t.Fatalf("peers %v, want c and d", got)
	}
	saved, _ := LoadOrInitAppConfig(cfg)
	if saved.PeersCheckedAt.IsZero() {
		t.Fatal("full check not recorded")
	}

	// A failing check (no candidates) is logged and tried again.
	withSeams(t, nil, nil, nil)
	reselectMinGap = time.Hour
	core = newFakeCore(map[string]time.Duration{"tls://a:1": 10 * time.Millisecond})
	addPeers(core, &n.peers, []string{"tls://a:1"})
	// One peer up of two wanted: weak health, then a check.
	runManager(t, n, core, tempCfg(t), time.Now(), 80*time.Millisecond, nil)
}

// While the node carries traffic, a due check waits.
func TestManagerPostponesWhileBusy(t *testing.T) {
	managerTimings(t)
	var called atomic.Int32
	oldFetch := fetchPublic
	fetchPublic = func(time.Duration) []string { called.Add(1); return nil }
	t.Cleanup(func() { fetchPublic = oldFetch })
	core := newFakeCore(map[string]time.Duration{"tls://a:1": 10 * time.Millisecond, "tls://b:1": 10 * time.Millisecond})
	n := &Node{}
	addPeers(core, &n.peers, []string{"tls://a:1", "tls://b:1"})
	runManager(t, n, core, tempCfg(t), time.Time{}, 80*time.Millisecond, func() {
		for called.Load() == 0 { // the loop runs: a failing check each round
			time.Sleep(time.Millisecond)
		}
		noteTraffic()
		time.Sleep(15 * time.Millisecond)
		called.Store(0)
	})
	if c := called.Load(); c > 0 {
		t.Fatalf("checked %d times while busy", c)
	}
}

// The manager waits for quiet before dropping start-up links, and stops
// there when cancelled.
func TestManagerWaitsForQuiet(t *testing.T) {
	managerTimings(t)
	noteTraffic()
	core := newFakeCore(nil)
	runManager(t, &Node{}, core, tempCfg(t), time.Now(), 30*time.Millisecond, nil)
}

// All remote peers lost: the manager switches to a backup; with no backup
// alive it schedules a full check.
func TestManagerFailsOver(t *testing.T) {
	managerTimings(t)
	withMaxPeers(t, 1)
	withSeams(t, nil, nil, nil)
	reselectMinGap = time.Hour
	core := newFakeCore(map[string]time.Duration{"tls://a:1": 10 * time.Millisecond, "tls://b:1": 30 * time.Millisecond})
	n := &Node{}
	addPeers(core, &n.peers, []string{"tls://a:1", "tls://b:1"})
	runManager(t, n, core, tempCfg(t), time.Now(), 150*time.Millisecond, func() {
		time.Sleep(40 * time.Millisecond) // pruned to a, b is a backup
		core.mu.Lock()
		delete(core.rtt, "tls://a:1")
		core.fail["tls://a:1"] = true
		core.mu.Unlock()
	})
	if got := core.configured(); !reflect.DeepEqual(got, []string{"tls://b:1"}) {
		t.Fatalf("peers %v, want the backup b", got)
	}

	// Nothing alive at all.
	core = newFakeCore(nil, "tls://a:1")
	addPeers(core, &n.peers, []string{"tls://a:1"})
	runManager(t, n, core, tempCfg(t), time.Now(), 80*time.Millisecond, nil)
}

func TestReselectErrors(t *testing.T) {
	shortTimings(t)
	withMaxPeers(t, 2)
	core := newFakeCore(map[string]time.Duration{"tls://c:1": 5 * time.Millisecond})
	n := &Node{}
	ctx := context.Background()

	if _, err := n.reselect(ctx, core, ""); err == nil {
		t.Error("no error for an empty config path")
	}
	withSeams(t, []string{"tls://c:1"}, nil, errors.New("probe failed"))
	if _, err := n.reselect(ctx, core, tempCfg(t)); err == nil || err.Error() != "probe failed" {
		t.Errorf("probe error: %v", err)
	}
	withSeams(t, []string{"tls://c:1"}, map[string]time.Duration{}, nil)
	if _, err := n.reselect(ctx, core, tempCfg(t)); err == nil || !strings.Contains(err.Error(), "handshake") {
		t.Errorf("nothing alive: %v", err)
	}
	withSeams(t, []string{"tls://c:1"}, map[string]time.Duration{"tls://c:1": 5 * time.Millisecond}, nil)
	core.addErr = func(string) error { return errors.New("refused") }
	if _, err := n.reselect(ctx, core, tempCfg(t)); err == nil {
		t.Error("no error when the selection cannot be applied")
	}
}

// A backup that comes up but cannot be applied is reported as a failure; a
// config that cannot be saved is not.
func TestFailoverErrors(t *testing.T) {
	shortTimings(t)
	withMaxPeers(t, 1)
	oldWait := failoverWait
	failoverWait = 200 * time.Millisecond
	t.Cleanup(func() { failoverWait = oldWait })

	core := newFakeCore(map[string]time.Duration{"tls://b:1": 10 * time.Millisecond})
	n := &Node{}
	added := 0
	core.addErr = func(string) error {
		if added++; added > 1 {
			return errors.New("refused")
		}
		return nil
	}
	if _, ok := n.failover(context.Background(), core, tempCfg(t), []string{"tls://b:1"}); ok {
		t.Error("failover succeeded although the selection was refused")
	}

	core = newFakeCore(map[string]time.Duration{"tls://b:1": 10 * time.Millisecond})
	if _, ok := n.failover(context.Background(), core, badCfg(t), []string{"tls://b:1"}); !ok {
		t.Error("failover failed because of the config")
	}
}

func TestPeerHelpersEdgeCases(t *testing.T) {
	var s peerSet
	if got := s.lookup("tls://x:1"); got != "tls://x:1" {
		t.Errorf("lookup of an unknown key = %q", got)
	}
	if got := linkKey("tls://[::1"); got != "tls://[::1" {
		t.Errorf("linkKey of a bad URI = %q", got)
	}
	if got := peerHost("unix:///tmp/s"); got != "unix:///tmp/s" {
		t.Errorf("peerHost without a host = %q", got)
	}
	if got := uniqPeers([]string{" ", "tls://a:1"}); !reflect.DeepEqual(got, []string{"tls://a:1"}) {
		t.Errorf("uniqPeers = %v", got)
	}
	core := newFakeCore(map[string]time.Duration{"tls://a:1": time.Millisecond})
	core.addErr = func(k string) error {
		if k == "tls://bad:1" {
			return errors.New("refused")
		}
		return nil
	}
	if got := addPeers(core, &s, []string{"tls://[::1", "tls://bad:1", "tls://a:1"}); !reflect.DeepEqual(got, []string{"tls://a:1"}) {
		t.Errorf("addPeers = %v", got)
	}
	if countUpRemote(core) != 1 || countOutbound(core) != 1 {
		t.Error("counts of a remote peer")
	}
	if !batchSettled(core, []string{"tls://not-added:1"}) {
		t.Error("a key the core does not report blocks the batch")
	}
	if err := applySelection(context.Background(), core, &s, []string{"tls://bad:1"}); err == nil {
		t.Error("applySelection without any peer added")
	}

	// Equal RTTs are ordered by URI; limits and hosts are respected.
	res := map[string]time.Duration{"tls://b:1": time.Millisecond, "tls://a:1": time.Millisecond, "tls://a:2": time.Millisecond}
	if got := rankAll(res, 1); !reflect.DeepEqual(got, []string{"tls://a:1"}) {
		t.Errorf("rankAll = %v", got)
	}
	if got := rankPeers(res, 0); !reflect.DeepEqual(got, []string{"tls://a:1", "tls://b:1"}) {
		t.Errorf("rankPeers = %v", got)
	}
}

func TestConnectFirstEdgeCases(t *testing.T) {
	shortTimings(t)
	// Cancelled between batches.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := connectFirst(ctx, newFakeCore(nil), &peerSet{}, []string{"tls://a:1", "tls://b:1", "tls://c:1"}); !errors.Is(err, context.Canceled) {
		t.Errorf("connectFirst = %v, want Canceled", err)
	}
	// A peer comes up only after every batch is configured.
	core := newFakeCore(map[string]time.Duration{})
	go func() {
		time.Sleep(250 * time.Millisecond)
		core.mu.Lock()
		core.rtt["tls://a:1"] = time.Millisecond
		core.mu.Unlock()
	}()
	if err := connectFirst(context.Background(), core, &peerSet{}, []string{"tls://a:1"}); err != nil {
		t.Errorf("connectFirst = %v", err)
	}
	// The public list does not answer either.
	err := connectStart(newFakeCore(nil), &peerSet{}, []string{"tls://a:1"}, func() []string { return []string{"tls://b:1"} })
	if err == nil || !strings.Contains(err.Error(), "public peers") {
		t.Errorf("connectStart = %v", err)
	}
}

func TestWaitQuietCancelled(t *testing.T) {
	managerTimings(t)
	noteTraffic()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := waitQuiet(ctx, "test"); err == nil {
		t.Fatal("waitQuiet ignored the cancelled context")
	}
}

func TestProbeCoreCertError(t *testing.T) {
	old := newCert
	newCert = func(ed25519.PrivateKey) (*tls.Certificate, error) { return nil, errors.New("no cert") }
	t.Cleanup(func() { newCert = old })
	if _, err := probePeers(context.Background(), nil); err == nil {
		t.Fatal("probePeers without a certificate")
	}
}

func TestFetchCandidates(t *testing.T) {
	old := publicPeersURL
	t.Cleanup(func() { publicPeersURL = old })
	publicPeersURL = servePeers(t, http.StatusOK, `{"x": {"tcp://a:1": {}}}`)
	if got := fetchCandidates(2 * time.Second); !reflect.DeepEqual(got, []string{"tcp://a:1"}) {
		t.Errorf("fetchCandidates = %v", got)
	}
	publicPeersURL = servePeers(t, http.StatusInternalServerError, `{}`)
	if got := fetchCandidates(2 * time.Second); got != nil {
		t.Errorf("fetchCandidates on error = %v", got)
	}
}
