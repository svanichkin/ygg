package ygg

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/wlynxg/anet"
	ycfg "github.com/yggdrasil-network/yggdrasil-go/src/config"
	ycore "github.com/yggdrasil-network/yggdrasil-go/src/core"
	"golang.org/x/crypto/blake2b"
	"golang.org/x/net/ipv6"
)

// LAN discovery.
//
// Nodes in one local network (one Wi-Fi or Ethernet segment) find each other
// by link-local IPv6 multicast beacons and peer directly, without the
// internet. The beacons and the way the nodes link are those of the
// Yggdrasil multicast module, so this node peers with any Yggdrasil node in
// the network, but the sockets are the node's own and not the core's:
//
//   - It listens on each interface's link-local address and joins every
//     connection that comes in to a TLS listener of the core on localhost.
//   - It dials a node it hears a beacon from through a SOCKS5 proxy of its
//     own on localhost (sockstls: the core's TLS runs through it).
//
// So turning discovery off (Node.SetLAN) closes every LAN link at once, the
// ones the neighbour dialed too: the core cannot close those (it closes only
// the links it dialed, and the multicast module leaves its listeners open),
// and the core and its place in the network stay as they are.
//
// With a password only nodes with the same password peer with each other;
// without it the node peers with any Yggdrasil node in the network. The
// password protects only these local links; it does not hide the node from
// the rest of the Yggdrasil network.

// maxLANPassword is the longest link password the core accepts (blake2b key).
const maxLANPassword = 64

// The multicast group and port of Yggdrasil beacons.
var lanGroup = &net.UDPAddr{IP: net.ParseIP("ff02::114"), Port: 9001}

const (
	lanMaxInterval = 15 * time.Second // beacons slow down to one per this
	lanDialWait    = 10 * time.Second
	// lanTargetFor is how long the proxy dials a neighbour after its last
	// beacon: a few of its slowest beacons.
	lanTargetFor = 4 * lanMaxInterval
)

var (
	lanEnabled  bool
	lanPassword string
	lanSet      bool
)

// SetLAN turns peer discovery in the local network on or off and sets its
// password (empty: peer with any Yggdrasil node in the network). It overrides
// the "lan" and "lan_password" config fields (nothing is saved to the
// config) for nodes started by New after the call, and applies to the
// running default node at once (Node.SetLAN).
func SetLAN(enabled bool, password string) error {
	if len(password) > maxLANPassword {
		return fmt.Errorf("lan password is %d bytes, at most %d allowed", len(password), maxLANPassword)
	}
	stateMu.Lock()
	lanEnabled = enabled
	lanPassword = password
	lanSet = true
	stateMu.Unlock()
	if node := getDefaultNode(); node != nil {
		return node.SetLAN(enabled, password)
	}
	return nil
}

// SetLAN turns LAN discovery on this running node on or off, or changes its
// password. Off (or another password) closes every LAN link at once. Nothing
// is saved to the config.
func (n *Node) SetLAN(enabled bool, password string) error {
	if len(password) > maxLANPassword {
		return fmt.Errorf("lan password is %d bytes, at most %d allowed", len(password), maxLANPassword)
	}
	n.lanMu.Lock()
	defer n.lanMu.Unlock()
	n.mu.RLock()
	closed, core, old, current := n.closed, n.Core, n.lan, n.lanPass
	n.mu.RUnlock()
	if closed || core == nil {
		return net.ErrClosed
	}
	if (old == nil && !enabled) || (old != nil && enabled && password == current) {
		return nil
	}
	if old != nil {
		n.mu.Lock()
		if n.lan == old {
			n.lan = nil
		}
		n.mu.Unlock()
		old.Stop()
		logV("lan: discovery off")
	}
	if !enabled {
		return nil
	}
	d, err := lanStart(core, n.Config, password, quietLogger{})
	if err != nil {
		return err
	}
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		d.Stop()
		return net.ErrClosed
	}
	n.lan = d
	n.lanPass = password
	n.mu.Unlock()
	logV("lan: discovery on (password set: %t)", password != "")
	return nil
}

// lanSettings returns the LAN settings: from SetLAN if it was called,
// otherwise from the config.
func lanSettings(ac *AppConfig) (bool, string) {
	stateMu.RLock()
	defer stateMu.RUnlock()
	if lanSet {
		return lanEnabled, lanPassword
	}
	return ac.LAN, ac.LANPassword
}

// lanIfConfig is one entry of cfg.MulticastInterfaces, compiled.
type lanIfConfig struct {
	re       *regexp.Regexp
	beacon   bool
	listen   bool
	port     uint16
	priority uint8
}

// lanIface is an interface discovery runs on.
type lanIface struct {
	cfg      lanIfConfig
	addr     netip.Addr   // its link-local address, with the zone
	ln       net.Listener // ours, on addr: the neighbours dial it
	joined   bool         // the beacons' group is joined on it
	next     time.Time    // the next beacon
	interval time.Duration
}

// lanDiscovery is LAN discovery on one core (see above).
type lanDiscovery struct {
	core     *ycore.Core
	ifcfgs   []lanIfConfig
	password string
	hash     []byte // of our key with the password: the beacons carry it
	sock     *ipv6.PacketConn
	socks    net.Listener // the SOCKS5 proxy the core dials neighbours through
	ctx      context.Context
	cancel   context.CancelFunc

	mu      sync.Mutex
	ifaces  map[string]*lanIface         // by interface name
	coreLns map[uint8]*ycore.Listener    // the core's local listeners, by priority
	conns   map[net.Conn]struct{}        // every socket that carries a LAN link
	targets map[netip.AddrPort]time.Time // neighbours heard lately, when: the proxy dials only these
	stopped bool
}

// lanURIs are the URIs (as PeerInfo shows them) of the core's links that come
// in through discovery's listeners; the links it dials show the proxy's
// address (lanProxies). isLANPeer knows them by these.
var (
	lanURIs    sync.Map // URI → struct{}
	lanProxies sync.Map // host:port of a discovery's SOCKS5 proxy → struct{}
)

// lanUnavailableError: discovery could not open its socket, typically
// because another program on this machine holds the port (Plan 9 cannot
// share it). The node works without LAN discovery; a configuration error,
// by contrast, is returned as is.
type lanUnavailableError struct{ err error }

func (e *lanUnavailableError) Error() string { return e.err.Error() }
func (e *lanUnavailableError) Unwrap() error { return e.err }

// isLANPeer reports whether the link with this URI (as PeerInfo shows it) is
// a LAN link: made by discovery, or configured with a link-local address.
// Such links are not managed by the peer manager: they are never ranked,
// saved or removed.
func isLANPeer(uri string) bool {
	if _, ok := lanURIs.Load(uri); ok {
		return true
	}
	u, err := url.Parse(uri)
	if err != nil {
		return false
	}
	if u.Scheme == "sockstls" {
		_, ok := lanProxies.Load(u.Host)
		return ok
	}
	a, err := netip.ParseAddr(u.Hostname())
	return err == nil && a.IsLinkLocalUnicast()
}

// startLAN starts discovery on the interfaces listed in
// cfg.MulticastInterfaces (platform defaults from ycfg.GenerateConfig), all
// with the given password.
func startLAN(core *ycore.Core, cfg *ycfg.NodeConfig, password string, logger ycore.Logger) (*lanDiscovery, error) {
	if len(password) > maxLANPassword {
		return nil, fmt.Errorf("lan password is %d bytes, at most %d allowed", len(password), maxLANPassword)
	}
	d := &lanDiscovery{
		core:     core,
		password: password,
		ifaces:   map[string]*lanIface{},
		coreLns:  map[uint8]*ycore.Listener{},
		conns:    map[net.Conn]struct{}{},
		targets:  map[netip.AddrPort]time.Time{},
	}
	any := false
	for _, mi := range cfg.MulticastInterfaces {
		re, err := regexp.Compile(mi.Regex)
		if err != nil {
			return nil, fmt.Errorf("multicast interface regex %q: %w", mi.Regex, err)
		}
		d.ifcfgs = append(d.ifcfgs, lanIfConfig{re: re, beacon: mi.Beacon, listen: mi.Listen, port: mi.Port, priority: uint8(mi.Priority)})
		any = any || mi.Beacon || mi.Listen
	}
	d.hash = lanHash(password, core.PublicKey())
	d.ctx, d.cancel = context.WithCancel(context.Background())
	if !any {
		return d, nil // nothing to do: as the multicast module
	}

	pc, err := lanListenPacket(d.ctx, fmt.Sprintf("[::]:%d", lanGroup.Port))
	if err != nil {
		d.cancel()
		return nil, &lanUnavailableError{err}
	}
	d.sock = ipv6.NewPacketConn(pc)
	_ = d.sock.SetControlMessage(ipv6.FlagDst, true) // not on Windows: checked below if given
	socks, err := listenLoopback()
	if err != nil {
		_ = pc.Close()
		d.cancel()
		return nil, &lanUnavailableError{err}
	}
	d.socks = socks
	lanProxies.Store(socks.Addr().String(), struct{}{})

	go d.serveSOCKS()
	go d.readBeacons()
	go d.announce()
	return d, nil
}

// Seams for tests: the sockets of startLAN and the interface list.
var (
	lanListenPacket = func(ctx context.Context, addr string) (net.PacketConn, error) {
		lc := net.ListenConfig{Control: lanReuse}
		return lc.ListenPacket(ctx, "udp6", addr)
	}
	lanInterfaces     = anet.Interfaces
	lanInterfaceAddrs = anet.InterfaceAddrsByInterface
)

// lanHash is what a beacon carries to show the password: the key hashed
// with it (blake2b-512, the password as the hash key).
func lanHash(password string, key ed25519.PublicKey) []byte {
	// Fails only for a password over 64 bytes, refused earlier
	// (maxLANPassword).
	h, _ := blake2b.New512([]byte(password))
	h.Write(key)
	return h.Sum(nil)
}

// Stop ends discovery and closes every LAN link it made.
func (d *lanDiscovery) Stop() {
	d.mu.Lock()
	if d.stopped {
		d.mu.Unlock()
		return
	}
	d.stopped = true
	conns := d.conns
	d.conns = map[net.Conn]struct{}{}
	ifaces := d.ifaces
	d.ifaces = map[string]*lanIface{}
	coreLns := d.coreLns
	d.coreLns = map[uint8]*ycore.Listener{}
	d.mu.Unlock()

	d.cancel()
	if d.sock != nil {
		_ = d.sock.Close()
	}
	if d.socks != nil {
		_ = d.socks.Close()
		lanProxies.Delete(d.socks.Addr().String())
	}
	for _, i := range ifaces {
		if i.ln != nil {
			_ = i.ln.Close()
		}
	}
	for c := range conns {
		_ = c.Close()
	}
	for _, l := range coreLns {
		l.Cancel()
	}
}

// track remembers a socket of a LAN link, to close it on Stop; false if
// discovery has stopped (the caller closes it).
func (d *lanDiscovery) track(c net.Conn) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stopped {
		return false
	}
	d.conns[c] = struct{}{}
	return true
}

func (d *lanDiscovery) untrack(c net.Conn) {
	d.mu.Lock()
	delete(d.conns, c)
	d.mu.Unlock()
}

// lanPipe copies both ways between a and b until either ends, then closes
// both.
func lanPipe(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(a, b); done <- struct{}{} }()
	go func() { _, _ = io.Copy(b, a); done <- struct{}{} }()
	<-done
	_ = a.Close()
	_ = b.Close()
	<-done
}

// announce keeps the interfaces up to date and sends the beacons, about once
// a second (as the multicast module: each interface's beacons slow down to
// one per lanMaxInterval).
func (d *lanDiscovery) announce() {
	for {
		d.updateInterfaces()
		d.sendBeacons()
		wait := time.Second + time.Duration(rand.Int64N(int64(time.Second)))
		select {
		case <-d.ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// updateInterfaces finds the interfaces to run on, with their link-local
// addresses, starts what each needs and stops what is gone.
func (d *lanDiscovery) updateInterfaces() {
	found := map[string]*lanIface{}
	ifaces := map[string]net.Interface{}
	// anet: net.Interfaces fails on newer Android.
	all, err := lanInterfaces()
	if err != nil {
		return // e.g. too many open files: try again next time
	}
	for _, iface := range all {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagRunning == 0 ||
			iface.Flags&net.FlagMulticast == 0 || iface.Flags&net.FlagPointToPoint != 0 {
			continue
		}
		var cfg *lanIfConfig
		for i := range d.ifcfgs {
			c := &d.ifcfgs[i]
			if (c.beacon || c.listen) && c.re.MatchString(iface.Name) {
				cfg = c
				break
			}
		}
		if cfg == nil {
			continue
		}
		addrs, err := lanInterfaceAddrs(&iface)
		if err != nil {
			continue
		}
		for _, a := range addrs {
			p, err := netip.ParsePrefix(a.String())
			if err != nil || !p.Addr().Is6() || !p.Addr().IsLinkLocalUnicast() {
				continue
			}
			found[iface.Name] = &lanIface{cfg: *cfg, addr: p.Addr().WithZone(iface.Name)}
			ifaces[iface.Name] = iface
			break
		}
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stopped {
		return
	}
	for t, last := range d.targets {
		if time.Since(last) >= lanTargetFor {
			delete(d.targets, t) // anyone may send beacons: the map stays small
		}
	}
	for name, cur := range d.ifaces {
		if f, ok := found[name]; !ok || f.addr != cur.addr || f.cfg != cur.cfg {
			if cur.ln != nil {
				_ = cur.ln.Close() // the links it took stay until they end
			}
			if cur.joined {
				if iface, err := net.InterfaceByName(name); err == nil {
					_ = d.sock.LeaveGroup(iface, lanGroup)
				}
			}
			delete(d.ifaces, name)
		}
	}
	for name, f := range found {
		if cur, ok := d.ifaces[name]; ok {
			f = cur
		} else {
			d.ifaces[name] = f
		}
		// What failed (an address not ready yet, say) is tried again on the
		// next round.
		iface := ifaces[name]
		if f.cfg.listen && !f.joined {
			// Beacons come in on the group joined on this interface.
			f.joined = d.sock.JoinGroup(&iface, lanGroup) == nil
		}
		if f.cfg.beacon && f.ln == nil {
			ln, err := net.Listen("tcp6", netip.AddrPortFrom(f.addr, f.cfg.port).String())
			if err != nil {
				logV("lan: no listener on %s: %v", name, err)
			} else {
				f.ln = ln
				go d.accept(ln, f.cfg.priority)
			}
		}
	}
}

// sendBeacons sends a beacon on each interface whose time has come.
func (d *lanDiscovery) sendBeacons() {
	type beacon struct {
		zone string
		msg  []byte
	}
	var out []beacon
	now := time.Now()
	d.mu.Lock()
	for name, i := range d.ifaces {
		if i.ln == nil || now.Before(i.next) {
			continue
		}
		port := i.ln.Addr().(*net.TCPAddr).Port
		out = append(out, beacon{name, lanBeacon(d.core.PublicKey(), uint16(port), d.hash)})
		if i.interval < lanMaxInterval {
			i.interval += time.Second
		}
		i.next = now.Add(i.interval)
	}
	d.mu.Unlock()
	for _, b := range out {
		dst := *lanGroup
		dst.Zone = b.zone
		if _, err := d.sock.WriteTo(b.msg, nil, &dst); err != nil {
			logV("lan: beacon on %s: %v", b.zone, err)
		}
	}
}

// lanBeacon is a beacon as the Yggdrasil multicast module sends it: protocol
// version, key, the port it listens on, and the hash showing the password.
func lanBeacon(key ed25519.PublicKey, port uint16, hash []byte) []byte {
	b := make([]byte, 0, 4+len(key)+4+len(hash))
	b = binary.BigEndian.AppendUint16(b, ycore.ProtocolVersionMajor)
	b = binary.BigEndian.AppendUint16(b, ycore.ProtocolVersionMinor)
	b = append(b, key...)
	b = binary.BigEndian.AppendUint16(b, port)
	b = binary.BigEndian.AppendUint16(b, uint16(len(hash)))
	return append(b, hash...)
}

// parseLANBeacon reads a beacon; ok is false if it is not one of this
// protocol version.
func parseLANBeacon(b []byte) (key ed25519.PublicKey, port uint16, hash []byte, ok bool) {
	const head = 4 + ed25519.PublicKeySize + 4
	if len(b) < head ||
		binary.BigEndian.Uint16(b[0:2]) != ycore.ProtocolVersionMajor ||
		binary.BigEndian.Uint16(b[2:4]) != ycore.ProtocolVersionMinor {
		return nil, 0, nil, false
	}
	key = ed25519.PublicKey(b[4 : 4+ed25519.PublicKeySize])
	port = binary.BigEndian.Uint16(b[4+ed25519.PublicKeySize:])
	n := int(binary.BigEndian.Uint16(b[6+ed25519.PublicKeySize:]))
	if len(b) < head+n {
		return nil, 0, nil, false
	}
	return key, port, b[head : head+n], true
}

// readBeacons reads the beacons and dials the nodes with our password.
func (d *lanDiscovery) readBeacons() {
	buf := make([]byte, 2048)
	backoff := time.Duration(0)
	for {
		n, cm, from, err := d.sock.ReadFrom(buf)
		if err != nil {
			if d.ctx.Err() != nil {
				return
			}
			// As the multicast module: back off rather than spin.
			backoff = min(max(backoff*2, 10*time.Millisecond), time.Second)
			time.Sleep(backoff)
			continue
		}
		backoff = 0
		if cm != nil && (!cm.Dst.IsLinkLocalMulticast() || !cm.Dst.Equal(lanGroup.IP)) {
			continue
		}
		key, port, hash, ok := parseLANBeacon(buf[:n])
		if !ok || key.Equal(d.core.PublicKey()) {
			continue
		}
		src := from.(*net.UDPAddr) // a UDP socket
		d.mu.Lock()
		i := d.ifaces[src.Zone]
		d.mu.Unlock()
		ip, _ := netip.AddrFromSlice(src.IP) // 16 bytes
		if i == nil || !i.cfg.listen || !ip.IsLinkLocalUnicast() || !bytes.Equal(hash, lanHash(d.password, key)) {
			continue
		}
		d.call(netip.AddrPortFrom(ip.WithZone(src.Zone), port), key, i.cfg.priority)
	}
}

// call has the core dial the neighbour at target through the proxy. The
// core skips a link it already has (the URI is the same each time).
func (d *lanDiscovery) call(target netip.AddrPort, key ed25519.PublicKey, priority uint8) {
	d.mu.Lock()
	if d.stopped {
		d.mu.Unlock()
		return
	}
	d.targets[target] = time.Now()
	d.mu.Unlock()
	q := url.Values{}
	q.Set("key", hex.EncodeToString(key))
	q.Set("priority", strconv.Itoa(int(priority)))
	if d.password != "" {
		q.Set("password", d.password)
	}
	u := &url.URL{
		Scheme:   "sockstls",
		Host:     d.socks.Addr().String(),
		Path:     "/" + target.String(),
		RawQuery: q.Encode(),
	}
	if err := d.core.CallPeer(u, ""); err != nil && !errors.Is(err, ycore.ErrLinkAlreadyConfigured) {
		logV("lan: call %s: %v", target, err)
	}
}

// accept takes the neighbours' connections on one of our listeners and
// joins each to the core's local listener.
func (d *lanDiscovery) accept(ln net.Listener, priority uint8) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go d.join(c, priority)
	}
}

func (d *lanDiscovery) join(c net.Conn, priority uint8) {
	if !d.track(c) {
		_ = c.Close()
		return
	}
	defer d.untrack(c)
	lc, err := d.dialCore(priority)
	if err != nil {
		_ = c.Close()
		return
	}
	// The core names the link after its remote end: this socket.
	uri := "tls://" + lc.LocalAddr().String()
	lanURIs.Store(uri, struct{}{})
	defer lanURIs.Delete(uri)
	lanPipe(c, lc)
}

// dialCore connects to the core's local listener for this priority.
func (d *lanDiscovery) dialCore(priority uint8) (net.Conn, error) {
	addr, err := d.coreListener(priority)
	if err != nil {
		return nil, err
	}
	return net.DialTimeout("tcp", addr, lanDialWait)
}

// coreListener returns the address of the core's local TLS listener for
// LAN links with this priority, starting it the first time. ListenLocal:
// AllowedPublicKeys does not apply, as with the multicast module.
func (d *lanDiscovery) coreListener(priority uint8) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stopped {
		return "", net.ErrClosed
	}
	if l := d.coreLns[priority]; l != nil {
		return l.Addr().String(), nil
	}
	q := url.Values{}
	q.Set("priority", strconv.Itoa(int(priority)))
	if d.password != "" {
		q.Set("password", d.password)
	}
	l, err := listenLocal(d.core, &url.URL{Scheme: "tls", Host: "127.0.0.1:0", RawQuery: q.Encode()})
	if err != nil {
		return "", err
	}
	d.coreLns[priority] = l
	return l.Addr().String(), nil
}

// serveSOCKS is the SOCKS5 proxy the core dials neighbours through. It
// connects only to neighbours heard lately (no other program on this
// machine can use it to reach anything else).
func (d *lanDiscovery) serveSOCKS() {
	for {
		c, err := d.socks.Accept()
		if err != nil {
			return
		}
		go d.proxy(c)
	}
}

func (d *lanDiscovery) proxy(c net.Conn) {
	_ = c.SetDeadline(time.Now().Add(lanDialWait))
	target, err := socksRequest(c)
	if err != nil {
		_ = c.Close()
		return
	}
	d.mu.Lock()
	last, heard := d.targets[target]
	d.mu.Unlock()
	heard = heard && time.Since(last) < lanTargetFor
	if !heard {
		_, _ = c.Write(socksReply(2)) // not allowed by ruleset
		_ = c.Close()
		return
	}
	var dialer net.Dialer
	ctx, cancel := context.WithTimeout(d.ctx, lanDialWait)
	nc, err := dialer.DialContext(ctx, "tcp", target.String())
	cancel()
	if err != nil {
		_, _ = c.Write(socksReply(5)) // connection refused
		_ = c.Close()
		return
	}
	if _, err := c.Write(socksReply(0)); err != nil || !d.track(nc) {
		_ = c.Close()
		_ = nc.Close()
		return
	}
	defer d.untrack(nc)
	_ = c.SetDeadline(time.Time{})
	lanPipe(c, nc)
}

// socksRequest reads a SOCKS5 greeting and CONNECT request (no
// authentication) and returns the target. The core's SOCKS client sends a
// link-local address as a domain name, its zone being no part of an IP.
func socksRequest(c net.Conn) (netip.AddrPort, error) {
	var zero netip.AddrPort
	head := make([]byte, 2)
	if _, err := io.ReadFull(c, head); err != nil || head[0] != 5 {
		return zero, errors.New("socks: bad greeting")
	}
	methods := make([]byte, head[1])
	if _, err := io.ReadFull(c, methods); err != nil || bytes.IndexByte(methods, 0) < 0 {
		_, _ = c.Write([]byte{5, 0xff})
		return zero, errors.New("socks: no acceptable method")
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return zero, err
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil || req[0] != 5 || req[1] != 1 {
		_, _ = c.Write(socksReply(7)) // command not supported
		return zero, errors.New("socks: bad request")
	}
	var host string
	switch req[3] {
	case 4: // IPv6
		b := make([]byte, 16)
		if _, err := io.ReadFull(c, b); err != nil {
			return zero, err
		}
		host = netip.AddrFrom16([16]byte(b)).String()
	case 3: // domain name
		l := make([]byte, 1)
		if _, err := io.ReadFull(c, l); err != nil {
			return zero, err
		}
		b := make([]byte, l[0])
		if _, err := io.ReadFull(c, b); err != nil {
			return zero, err
		}
		host = string(b)
	default:
		_, _ = c.Write(socksReply(8)) // address type not supported
		return zero, errors.New("socks: address type")
	}
	p := make([]byte, 2)
	if _, err := io.ReadFull(c, p); err != nil {
		return zero, err
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		_, _ = c.Write(socksReply(4)) // host unreachable
		return zero, err
	}
	return netip.AddrPortFrom(addr, binary.BigEndian.Uint16(p)), nil
}

// socksReply is a SOCKS5 reply with the given code and a zero address.
func socksReply(code byte) []byte {
	return []byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0}
}
