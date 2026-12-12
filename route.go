package ygg

import (
	"crypto/ed25519"
	"net"
	"time"

	iwt "github.com/Arceliar/ironwood/types"
	"github.com/yggdrasil-network/yggdrasil-go/src/address"
	ycore "github.com/yggdrasil-network/yggdrasil-go/src/core"
)

// Fresh routes.
//
// A node keeps the path it found to another node for up to a minute while
// packets go along it (ironwood's pathTimeout). When the other node moves in
// the tree (its links dropped and came back, through other peers or another
// network), the old path can lead nowhere without anyone telling the
// sender: packets are lost until the minute is up. Connections went unanswered
// for 45 s after the far end's network came back. So a node asks for a fresh
// path (a lookup; at most one a second per destination) when a dial to a
// node goes unanswered, and to every node it has a path to when its own
// links come back.

// RefreshRoute asks the network for a fresh path to the node at peerIPv6
// (the default node). It reports whether a path to it was known.
func RefreshRoute(peerIPv6 string) bool {
	return getDefaultNode().RefreshRoute(peerIPv6)
}

// RefreshRoute asks the network for a fresh path to the node at peerIPv6.
func (n *Node) RefreshRoute(peerIPv6 string) bool {
	ip := net.ParseIP(trimBrackets(peerIPv6))
	core := n.core()
	if ip == nil || core == nil {
		return false
	}
	for _, key := range n.routedKeys() {
		if net.IP(address.AddrForKey(key)[:]).Equal(ip) {
			core.PacketConn.PacketConn.SendLookup(key)
			return true
		}
	}
	return false
}

// refreshAllRoutes asks for fresh paths to every node a path is known to.
func (n *Node) refreshAllRoutes() int {
	core := n.core()
	if core == nil {
		return 0
	}
	keys := n.routedKeys()
	for _, key := range keys {
		core.PacketConn.PacketConn.SendLookup(key)
	}
	return len(keys)
}

// routedKeys are the keys of the nodes this node has paths or sessions to.
func (n *Node) routedKeys() []ed25519.PublicKey {
	core := n.core()
	if core == nil {
		return nil
	}
	seen := map[string]bool{}
	var keys []ed25519.PublicKey
	add := func(k ed25519.PublicKey) {
		if len(k) == ed25519.PublicKeySize && !seen[string(k)] {
			seen[string(k)] = true
			keys = append(keys, k)
		}
	}
	for _, p := range core.GetPaths() {
		add(p.Key)
	}
	for _, s := range core.GetSessions() {
		add(s.Key)
	}
	return keys
}

// Repairs for sessions and paths.
//
// Two ways a session with a node that just started can stall, both fixed
// here once a second.
//
// A session we have with a node, but no path to it: the node that opened the
// session answers with an ack and, to send it, looks up a path to us. If
// that lookup is lost (the tree still forming after a start, a busy machine),
// it tries again only when it has something new to send, and it has not. So
// repairPaths asks for a path to every node a session is up with and no path
// is known to (ironwood throttles lookups to one a second per node too);
// there are hardly ever any.
//
// A session with a path but nothing received on it: our ack was lost, so the
// far side never got its session up. It keeps repeating the same init, and
// we drop that as a duplicate (its timestamp is not newer than the one we
// have), and the far side's buffer lives a minute, so neither side gets on
// until it expires. repairPaths asks for a fresh path and sends one byte
// (dropped by the IPv6 filter on the other end). The far side has no session,
// so it answers the byte with a new init, newer by timestamp, which we accept
// and ack. The window ends at 30 s: a session that only ever sends is kept
// alive by our own sends (ironwood resets its timer on each), so without the
// bound it would never expire.
const (
	repairEvery     = time.Second
	repairNoRxFor   = 30 * time.Second
	repairNoRxAfter = time.Second
)

func (n *Node) repairPaths(stop <-chan struct{}) {
	t := time.NewTicker(repairEvery)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		core := n.core()
		if core == nil {
			return
		}
		repairStep(core, core.GetPaths(), core.GetSessions())
	}
}

// repairStep asks for a path to each session's node with none known, and
// repairs the sessions that never received anything (see above).
func repairStep(core *ycore.Core, paths []ycore.PathEntryInfo, sessions []ycore.SessionInfo) {
	known := map[string]bool{}
	for _, p := range paths {
		known[string(p.Key)] = true
	}
	for _, s := range sessions {
		if !known[string(s.Key)] {
			core.PacketConn.PacketConn.SendLookup(s.Key)
		}
		if s.RXBytes == 0 && s.Uptime >= repairNoRxAfter && s.Uptime < repairNoRxFor {
			core.PacketConn.PacketConn.SendLookup(s.Key)
			_, _ = core.WriteTo([]byte{0}, iwt.Addr(s.Key))
		}
	}
}
