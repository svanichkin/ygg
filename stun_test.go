package ygg

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

// stunResponse builds a Binding success response to req carrying addr in a
// XOR-MAPPED-ADDRESS (xor) or a MAPPED-ADDRESS attribute.
func stunResponse(req []byte, addr netip.AddrPort, xor bool) []byte {
	ip := addr.Addr().Unmap()
	fam, raw := byte(1), ip.AsSlice()
	if ip.Is6() {
		fam = 2
	}
	v := make([]byte, 4+len(raw))
	v[1] = fam
	port := addr.Port()
	typ := uint16(stunMappedAddr)
	if xor {
		typ = stunXorMappedAddr
		port ^= uint16(stunMagic >> 16)
		for i := range raw {
			raw[i] ^= req[4+i] // magic cookie, then transaction ID
		}
	}
	binary.BigEndian.PutUint16(v[2:], port)
	copy(v[4:], raw)
	resp := make([]byte, stunHeaderLen, stunHeaderLen+4+len(v))
	binary.BigEndian.PutUint16(resp, stunBindingSuccess)
	copy(resp[4:20], req[4:20])
	resp = binary.BigEndian.AppendUint16(resp, typ)
	resp = binary.BigEndian.AppendUint16(resp, uint16(len(v)))
	resp = append(resp, v...)
	binary.BigEndian.PutUint16(resp[2:], uint16(len(resp)-stunHeaderLen))
	return resp
}

// fakeSTUN answers Binding requests on localhost with the address they came
// from, skipping the first skip requests. It returns its host:port and how
// many requests it got.
func fakeSTUN(t *testing.T, skip int32) (string, *atomic.Int32) {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		if isPermissionError(err) {
			t.Skipf("sandbox does not allow UDP sockets: %v", err)
		}
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	var got atomic.Int32
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			if got.Add(1) <= skip || n < stunHeaderLen {
				continue
			}
			_, _ = pc.WriteToUDPAddrPort(stunResponse(buf[:n], from, true), from)
		}
	}()
	return pc.LocalAddr().String(), &got
}

func localUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		if isPermissionError(err) {
			t.Skipf("sandbox does not allow UDP sockets: %v", err)
		}
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// Every server sees the socket at the same address: it is reported once.
func TestSTUNDiscoverAnswers(t *testing.T) {
	s1, _ := fakeSTUN(t, 0)
	s2, _ := fakeSTUN(t, 0)
	conn := localUDP(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got := stunDiscover(ctx, conn, []string{s1, s2})
	want := conn.LocalAddr().(*net.UDPAddr).AddrPort()
	if len(got) != 1 || got[0] != want {
		t.Fatalf("stunDiscover = %v, want [%v]", got, want)
	}
}

// A lost request is sent again.
func TestSTUNDiscoverResends(t *testing.T) {
	s, got := fakeSTUN(t, 1)
	conn := localUDP(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if found := stunDiscover(ctx, conn, []string{s}); len(found) != 1 {
		t.Fatalf("stunDiscover = %v after a lost request", found)
	}
	if got.Load() < 2 {
		t.Fatalf("server got %d requests, want a resend", got.Load())
	}
}

// With no answer, discovery ends with the context.
func TestSTUNDiscoverSilentServer(t *testing.T) {
	s, _ := fakeSTUN(t, 1<<30)
	conn := localUDP(t)
	ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancel()
	start := time.Now()
	if found := stunDiscover(ctx, conn, []string{s}); found != nil {
		t.Fatalf("stunDiscover = %v from a silent server", found)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("stunDiscover took %v past its context", d)
	}
}

func TestSTUNDiscoverNoServers(t *testing.T) {
	conn := localUDP(t)
	if found := stunDiscover(context.Background(), conn, []string{"no port"}); found != nil {
		t.Fatalf("stunDiscover = %v without a usable server", found)
	}
	if found := stunDiscover(context.Background(), conn, nil); found != nil {
		t.Fatalf("stunDiscover = %v without servers", found)
	}
}

func TestSTUNMappedAddress(t *testing.T) {
	for _, s := range []string{"203.0.113.7:40001", "[2001:db8::7]:5000"} {
		want := netip.MustParseAddrPort(s)
		for _, xor := range []bool{false, true} {
			req, txid := stunRequest()
			got, err := parseSTUNResponse(stunResponse(req, want, xor), txid)
			if err != nil || got != want {
				t.Fatalf("%s xor=%v: got %v, %v", s, xor, got, err)
			}
		}
	}
}

func TestSTUNRejectsBadResponses(t *testing.T) {
	req, txid := stunRequest()
	good := stunResponse(req, netip.MustParseAddrPort("203.0.113.7:1"), true)

	wrongType := append([]byte(nil), good...)
	binary.BigEndian.PutUint16(wrongType, stunBindingRequest)
	longLen := append([]byte(nil), good...)
	binary.BigEndian.PutUint16(longLen[2:], 200)
	noAttrs := append([]byte(nil), good[:stunHeaderLen]...)
	binary.BigEndian.PutUint16(noAttrs[2:], 0)
	cutAttr := append([]byte(nil), good...)
	binary.BigEndian.PutUint16(cutAttr[stunHeaderLen+2:], 40) // longer than the message

	for name, p := range map[string][]byte{
		"short": good[:10], "type": wrongType, "length": longLen,
		"no attributes": noAttrs, "cut attribute": cutAttr,
	} {
		if ap, err := parseSTUNResponse(p, txid); err == nil {
			t.Errorf("%s: accepted, %v", name, ap)
		}
	}
}

func TestSTUNAddrRejectsBadValues(t *testing.T) {
	for name, v := range map[string][]byte{
		"short":     {0, 1, 0},
		"family":    {0, 3, 0, 1, 1, 2, 3, 4},
		"cut IPv4":  {0, 1, 0, 1, 1, 2},
		"cut IPv6":  {0, 2, 0, 1, 1, 2, 3, 4, 5, 6, 7, 8},
		"no IPv4ip": {0, 1, 0, 1},
	} {
		if ap, ok := stunAddr(v, false, nil); ok {
			t.Errorf("%s: accepted, %v", name, ap)
		}
	}
}
