package ygg

import (
	"context"
	"net"
	"sync"
)

// Allowing a direct link.
//
// A direct link (direct.go) shows each side the other's public IP address;
// over the Yggdrasil route the peer sees only our Yggdrasil address. So a
// node makes direct links only with the nodes it allows (AllowDirect), for as
// long as it means to talk with them. Any other node's request is refused,
// StartDirect to it does
// nothing, and when the last allowance of a node is undone, the links with
// it are closed. Direct links must be on as well (SetDirect).
//
// A link in the local network (lan.go) shows the local address, and LAN
// discovery peers with every node in the network: to keep it from all of
// them, LAN discovery is turned off (SetLAN(false) closes every LAN link).

var allowed struct {
	sync.Mutex
	peers map[string]int // Yggdrasil address → how many AllowDirect hold it
}

// isAllowed reports whether peer (an Yggdrasil address as net.IP.String
// writes it) may have a direct link with us.
func isAllowed(peer string) bool {
	allowed.Lock()
	defer allowed.Unlock()
	return allowed.peers[peer] > 0
}

// AllowDirect lets the node at peerIPv6 have a direct link with us until
// undo; any other node's request is refused, and StartDirect to it does
// nothing. Several may hold the same node; the last undo closes the direct
// links with it. undo may be called again.
func AllowDirect(peerIPv6 string) (undo func()) {
	node := getDefaultNode()
	if node == nil {
		return func() {}
	}
	return node.AllowDirect(peerIPv6)
}

// AllowDirect is the package-level AllowDirect for this node.
func (n *Node) AllowDirect(peerIPv6 string) (undo func()) {
	ip := net.ParseIP(trimBrackets(peerIPv6))
	if ip == nil || !in0200(ip) {
		return func() {}
	}
	peer := ip.String()
	allowed.Lock()
	if allowed.peers == nil {
		allowed.peers = map[string]int{}
	}
	allowed.peers[peer]++
	allowed.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			allowed.Lock()
			last := false
			if allowed.peers[peer]--; allowed.peers[peer] <= 0 {
				delete(allowed.peers, peer)
				last = true
			}
			allowed.Unlock()
			if last {
				n.stopDirectWith(peer)
			}
		})
	}
}

// directRuns are the StartDirect running, by peer, to stop when the peer is
// no longer allowed or direct links are turned off.
var directRuns struct {
	sync.Mutex
	by map[string]map[*context.CancelFunc]struct{}
}

func addDirectRun(peer string, cancel *context.CancelFunc) {
	directRuns.Lock()
	defer directRuns.Unlock()
	if directRuns.by == nil {
		directRuns.by = map[string]map[*context.CancelFunc]struct{}{}
	}
	if directRuns.by[peer] == nil {
		directRuns.by[peer] = map[*context.CancelFunc]struct{}{}
	}
	directRuns.by[peer][cancel] = struct{}{}
}

func removeDirectRun(peer string, cancel *context.CancelFunc) {
	directRuns.Lock()
	defer directRuns.Unlock()
	delete(directRuns.by[peer], cancel)
	if len(directRuns.by[peer]) == 0 {
		delete(directRuns.by, peer)
	}
}

// stopDirectWith ends the direct links with peer ("" for every peer), ours
// (StartDirect) and theirs (the service's connections).
func (n *Node) stopDirectWith(peer string) {
	directRuns.Lock()
	var cancels []context.CancelFunc
	for p, runs := range directRuns.by {
		if peer != "" && p != peer {
			continue
		}
		for c := range runs {
			cancels = append(cancels, *c)
		}
	}
	directRuns.Unlock()
	for _, c := range cancels {
		c()
	}
	n.mu.RLock()
	s := n.direct
	n.mu.RUnlock()
	if s != nil {
		s.closeWith(peer)
	}
}
