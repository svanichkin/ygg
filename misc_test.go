package ygg

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"
)

func TestIsSupportedPeerScheme(t *testing.T) {
	for raw, want := range map[string]bool{
		"tcp://1.2.3.4:5":      true,
		"TLS://h:1":            true,
		"quic://h:1":           true,
		"wss://h/path":         true,
		"unix:///tmp/s":        true,
		"socks://p/h:1":        true,
		"sockstls://p/h:1":     true,
		"ws://h:1":             true,
		"http://h:1":           false,
		"h:1":                  false,
		"":                     false,
		"tcp://[bad":           false,
		"\x7f-not-a-url://h:1": false,
	} {
		if got := isSupportedPeerScheme(raw); got != want {
			t.Errorf("isSupportedPeerScheme(%q) = %v, want %v", raw, got, want)
		}
	}
}

func servePeers(t *testing.T, status int, body string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != "ygg" {
			t.Errorf("User-Agent = %q", r.Header.Get("User-Agent"))
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// Peers that are down, repeated, blank or of an unknown scheme are left out;
// blocks that are not peer lists are skipped.
func TestFetchPeersFromURL(t *testing.T) {
	url := servePeers(t, http.StatusOK, `{
		"meta": "not a peer list",
		"europe": {
			"tcp://a:1": {"up": true},
			"tls://b:2": {"up": false},
			"http://c:3": {},
			"  ": {}
		},
		"asia": {
			"tcp://a:1": {"up": true},
			" quic://d:4 ": {}
		}
	}`)
	got, err := fetchPeersFromURL(url, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	if want := []string{"quic://d:4", "tcp://a:1"}; !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestFetchPeersFromURLErrors(t *testing.T) {
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	for name, url := range map[string]string{
		"status":   servePeers(t, http.StatusInternalServerError, `{}`),
		"not json": servePeers(t, http.StatusOK, `<html>`),
		"no peers": servePeers(t, http.StatusOK, `{"x": {"http://a:1": {}}}`),
		"bad url":  "::",
		"refused":  closed.URL,
	} {
		if got, err := fetchPeersFromURL(url, 2*time.Second); err == nil {
			t.Errorf("%s: no error, peers %v", name, got)
		}
	}
	// No timeout: the request is not bounded, and still works.
	if _, err := fetchPeersFromURL(servePeers(t, http.StatusOK, `{"x": {"tcp://a:1": {}}}`), 0); err != nil {
		t.Fatalf("without a timeout: %v", err)
	}
}

func TestSleepContext(t *testing.T) {
	live := context.Background()
	done, cancel := context.WithCancel(live)
	cancel()
	if err := sleepContext(live, 0); err != nil {
		t.Fatalf("zero sleep: %v", err)
	}
	if err := sleepContext(done, 0); !errors.Is(err, context.Canceled) {
		t.Fatalf("zero sleep on a cancelled context: %v", err)
	}
	if err := sleepContext(done, time.Hour); !errors.Is(err, context.Canceled) {
		t.Fatalf("long sleep on a cancelled context: %v", err)
	}
	start := time.Now()
	if err := sleepContext(live, 20*time.Millisecond); err != nil || time.Since(start) < 20*time.Millisecond {
		t.Fatalf("short sleep: %v after %v", err, time.Since(start))
	}
}

func TestIn0200(t *testing.T) {
	for s, want := range map[string]bool{
		"200::1":      true,
		"300::1":      true,
		"21f:aa::1":   true,
		"3ff::1":      true,
		"400::1":      false,
		"100::1":      false,
		"fe80::1":     false,
		"192.168.0.1": false,
	} {
		if got := in0200(net.ParseIP(s)); got != want {
			t.Errorf("in0200(%s) = %v, want %v", s, got, want)
		}
	}
	if in0200(nil) {
		t.Error("in0200(nil) = true")
	}
}

type strAddr string

func (a strAddr) Network() string { return "x" }
func (a strAddr) String() string  { return string(a) }

func TestRemoteIP(t *testing.T) {
	ip := net.ParseIP("200::5")
	for name, tc := range map[string]struct {
		a    net.Addr
		want net.IP
	}{
		"tcp":       {&net.TCPAddr{IP: ip, Port: 1}, ip},
		"udp":       {&net.UDPAddr{IP: ip, Port: 1}, ip},
		"other v6":  {strAddr("[200::5]:80"), ip},
		"other v4":  {strAddr("10.0.0.1:80"), net.ParseIP("10.0.0.1")},
		"no port":   {strAddr("200::5"), nil},
		"not an ip": {strAddr("host:80"), nil},
	} {
		if got := remoteIP(tc.a); !got.Equal(tc.want) {
			t.Errorf("%s: remoteIP = %v, want %v", name, got, tc.want)
		}
	}
	if got := trimBrackets("["); got != "[" {
		t.Errorf("trimBrackets(\"[\") = %q", got)
	}
}

func TestLANUnavailableError(t *testing.T) {
	cause := errors.New("port taken")
	var err error = &lanUnavailableError{cause}
	if err.Error() != "port taken" || !errors.Is(err, cause) {
		t.Fatalf("lanUnavailableError: %q, Is=%v", err, errors.Is(err, cause))
	}
}

func TestHealthyPeers(t *testing.T) {
	for limit, want := range map[int]int{0: 2, 1: 1, 2: 2, 8: 2, -1: 2} {
		withMaxPeers(t, limit)
		if got := healthyPeers(); got != want {
			t.Errorf("healthyPeers() with max %d = %d, want %d", limit, got, want)
		}
	}
}

// The quiet logger drops everything but errors.
func TestQuietLogger(t *testing.T) {
	var out writeCounter
	captureLog(t, &out)
	var l quietLogger
	l.Printf("x")
	l.Println("x")
	l.Infof("x")
	l.Infoln("x")
	l.Warnf("x")
	l.Warnln("x")
	l.Debugf("x")
	l.Debugln("x")
	l.Traceln("x")
	if out != 0 {
		t.Fatalf("quiet levels wrote %d times", out)
	}
	l.Errorf("e %d", 1)
	l.Errorln("e")
	if out != 2 {
		t.Fatalf("errors wrote %d times, want 2", out)
	}
}

type writeCounter int

func captureLog(t *testing.T, w io.Writer) {
	old := log.Writer()
	log.SetOutput(w)
	t.Cleanup(func() { log.SetOutput(old) })
}

func (w *writeCounter) Write(p []byte) (int, error) { *w++; return len(p), nil }

func TestVerboseLogging(t *testing.T) {
	var out writeCounter
	captureLog(t, &out)
	t.Cleanup(func() { SetVerbose(false) })
	SetVerbose(false)
	logV("hidden")
	SetVerbose(true)
	logV("shown %d", 1)
	if out != 1 {
		t.Fatalf("logV wrote %d times, want 1", out)
	}
}

// Without a default node, installing a handler only records it.
func TestConnectivityHandlerWithoutNode(t *testing.T) {
	old := getDefaultNode()
	setDefaultNode(nil)
	t.Cleanup(func() { SetConnectivityHandler(nil); setDefaultNode(old) })

	notifyConnectivity(true) // no handler: nothing
	got := make(chan bool, 1)
	SetConnectivityHandler(func(c bool) { got <- c })
	if !hasConnectivityHandler() {
		t.Fatal("handler not installed")
	}
	notifyConnectivity(false)
	if c := <-got; c {
		t.Fatal("handler got true, want false")
	}
	SetConnectivityHandler(nil)
	if hasConnectivityHandler() {
		t.Fatal("handler still installed")
	}
}
