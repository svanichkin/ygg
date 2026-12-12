# Ygg

Ygg is a lightweight Go library that embeds a self-contained Yggdrasil node — allowing your Go application to automatically connect to the Yggdrasil network without running an external daemon.

## Features

- 🧩 **Embedded Yggdrasil core** — starts and manages an in-process Yggdrasil node.
- ⚙️ **Automatic configuration** — generates or loads `config.json` automatically.
- 🌐 **Peer selection** — keeps only the fastest peers that complete a real Yggdrasil handshake (see below).
- 📡 **Graceful shutdown** — stop the node cleanly with `node.Close()`.
- 🪶 **Library-friendly API** — import and start with a single call.
- 🔔 **Connectivity events** — receive callbacks when the node connects or disconnects.
- 🏠 **LAN discovery** — nodes in one local network find each other and peer directly, optionally only with a shared password.
- 🕳️ **Direct links** — two nodes in a session connect straight through their NATs (UDP hole punching) instead of through public peers.

## Installation

```bash
go get github.com/svanichkin/ygg
```

## Usage

```go
package main

import (
    "log"
    ygg "github.com/svanichkin/ygg"
)

func main() {
    ygg.SetVerbose(true)

    ygg.SetConnectivityHandler(func(connected bool) {
        if connected {
            log.Println("[ygg] Connected to the network")
        } else {
            log.Println("[ygg] Disconnected from the network")
        }
    })

    // Pass a custom path or leave empty to auto-locate config.json
    node, err := ygg.New("")
    if err != nil {
        log.Fatal(err)
    }
    defer node.Close()

    log.Println("Connected to Yggdrasil!", node.Core.Address())
}
```

## Configuration

`New(path)` keeps the node's configuration (its key, and so its address, and
its peers) in the file at `path`. An application normally passes its own; the
file may hold the application's settings too, the library keeps fields it
does not know. With `New("")`:

1. `config.json` next to the binary, if there is one;
2. otherwise `ygg.json` in the program's folder of the user's configuration
   directory (Linux: `~/.config/<program>/ygg.json`, macOS:
   `~/Library/Application Support/<program>/ygg.json`).

If the file does not exist, a new configuration (a new key) is generated.

| Field | Meaning |
|-------|---------|
| `seed` | Private key seed: base64url or hex, 32 bytes (or a full 64-byte key). Generated on first run. |
| `peers` | Peer list. A new config starts with a built-in list; after the first check it holds the best verified peers, ordered by RTT: the selected ones first, then backups (at most 16 in all). |
| `peers_checked_at` | When all candidates were last re-checked. |
| `lan` | `true` turns on peer discovery in the local network (off by default). |
| `lan_password` | Only nodes with the same password peer in the local network. Empty: any Yggdrasil node. At most 64 bytes. |

## Peer Selection

A peer counts as alive only when the Yggdrasil handshake with it has completed
and the router has measured its RTT. A plain TCP connect is not used: DPI boxes
can answer with a forged SYN-ACK, so dead ports look open — and, since the
forged answer comes from nearby, such fake peers would look the fastest.

1. **Start.** Saved peers are added to the core; `New()` returns as soon as one
   completes the handshake (typically ~2 RTT, under 0.2 s). If none does within
   5 s, the public list (`publicpeers.neilalexander.dev`) is tried in batches
   of 60, with its own 60 s budget; the saved peers keep trying meanwhile.
2. **Prune.** After a cold start, 20 s later the node keeps the best of the
   peers it has measured and drops the rest.
3. **Re-check.** In the background, all candidates (saved + public list) are
   checked in batches on a separate short-lived core, so the live node is not
   disturbed. The best ones are applied to the node and saved to the config:
   - sorted by measured RTT, at most `SetMaxPeers` (default 8);
   - one link per host (tcp/tls/quic of one machine count as one);
   - peers slower than 4× the best (but not below 100 ms) are dropped,
     while at least 3 peers are kept.

   Old peers are removed only after a selected one is up. The re-check runs
   every 6 hours, and earlier if fewer than 2 peers stay up.
4. **Failover.** Every peer measured at start or in a re-check is ranked by RTT
   and kept as a backup (and saved, so the next start has them too). When no
   remote peer has been up for 3 s, the next backups are added 4 at a time;
   the fastest that completes the handshake within 5 s is kept and the rest
   removed. Only if no backup answers is a full re-check started. With
   `SetMaxPeers(1)` the node has a single link, so it is a leaf of the network
   (no one's traffic is routed through it), and losing that link costs seconds.
5. **Quiet first.** Changing the peers moves the node in the tree, and the
   routes of the node's own traffic break for a second or two. So the prune
   and the re-check wait until the node has carried none of its own traffic
   (through its netstack) for 15 s: a connection going on is not cut by them. A failover is
   not held back: with no peer up there is no route anyway.

## LAN Discovery

Nodes in one local network (one Wi-Fi or Ethernet segment) can find each other
by link-local IPv6 multicast beacons and peer directly — no internet and no
public peers needed. The beacons and links are those of the standard
Yggdrasil multicast discovery, so the node peers with plain Yggdrasil nodes
too.

```go
ygg.SetLAN(true, "my-secret") // before New(); overrides lan / lan_password in config.json
node, err := ygg.New("")

// Later, while the node runs:
err = ygg.SetLAN(false, "") // off: every LAN link closes at once
```

- **Password.** With a password, only nodes with the same password peer with
  each other; without one, the node peers with any Yggdrasil node in the
  network. The password protects only these local links: the node is still
  part of the whole Yggdrasil network through its internet peers.
- **Offline start.** With LAN discovery on, `New()` returns even when no
  internet peer comes up (offline: after ~5–10 s of trying), so nodes in a
  network without internet still find each other.
- **On the fly.** `SetLAN` (or `(*Node).SetLAN`) also applies to the running
  node; nothing is saved to the config. Off, or another password, closes
  every LAN link at once, the ones the neighbours dialed too: the sockets of
  LAN links are the library's own (a listener on each interface's link-local
  address joined to the core, and a local SOCKS5 proxy the core dials
  neighbours through), not the core's, which could not close the links
  neighbours made. Nothing else changes: the same core, the other links and
  the traffic over them go on.
- **Peer selection** does not touch LAN links: they are never ranked, saved to
  the config or removed, and do not count towards the health of the internet
  connection. `Connected()` does count them.
- **Interfaces** are the Yggdrasil platform defaults (macOS: `en*`, `bridge*`;
  Linux: all).
- **Mobile.** iOS needs the `com.apple.developer.networking.multicast`
  entitlement; Android needs a `WifiManager.MulticastLock` held while the node
  runs.

## Direct Links

Two nodes usually reach each other through public peers, often far away and
loaded: hundreds of milliseconds of latency, at worst seconds. A direct link
connects them as Yggdrasil peers straight over the internet, through their
NATs; routing then prefers it by itself, since the destination is one hop
away.

```go
node, err := ygg.New("")
// ... a session with the peer: both sides turn direct links on and allow
// each other before the initiator starts.
ygg.SetDirect(true)
undo := ygg.AllowDirect(peerIPv6)
stop := ygg.StartDirect(peerIPv6) // returns at once, works in the background
// ... the session ends:
stop()
undo()               // the last allowance closes the links with the peer
ygg.SetDirect(false) // closes every direct link
```

- **Allowed nodes only.** A node makes direct links only with the nodes it
  allows (`AllowDirect`, until its `undo`; several may hold the same node).
  Any other node's request is refused, and `StartDirect` to it does nothing.
  When the last allowance of a node is undone, the links with it close.
- **On the fly.** `SetDirect` (or `(*Node).SetDirect`) applies to the running
  node: off closes every direct link at once, ours and those other nodes
  made; on lets them be made again (it starts nothing by itself). The
  service answering other nodes runs always and refuses while off.

- **How.** Each side opens a UDP socket and learns its public address from
  STUN servers. The two exchange their candidates (public and local addresses
  of the socket), keys and a token over Yggdrasil (TCP, port 7701). The
  responder sends packets to the initiator's candidates, which opens its NAT;
  the initiator dials QUIC to all of the responder's candidates and, of those
  that connect within 300 ms of the first, keeps the one with the shortest
  round trip (a VPN tunnel's address connects too, but through the VPN, the
  long way round). Yggdrasil links then run over QUIC streams: the
  initiator peers with a local relay pinned to the peer's key, the responder
  joins streams that carry the token to a local Yggdrasil listener.
- **Quality.** Routing prefers a direct link whatever its quality, so the
  initiator measures the Yggdrasil route's RTT before the link comes up and
  then watches the link's QUIC statistics. A link worse than the route for 5 s
  in a row (over 5% loss, or a longer round trip) is closed: traffic goes back
  to the Yggdrasil route at once, and 10 s later the other candidates are
  tried, that one left out. After three such links, or once every candidate
  was found worse, the session stays on its Yggdrasil route.
- **Privacy.** Off by default: a direct link shows each side the other's
  public IP address, which Yggdrasil otherwise hides, and asks public STUN
  servers for one's own.
- **When it fails.** If both NATs map every destination to a different port,
  or a firewall blocks UDP, no candidate connects and the session stays on its
  Yggdrasil route. A failed attempt is repeated twice, 30 s apart; a peer that
  has direct links off, refuses us or is already a peer is not asked again. A link that
  breaks is set up again.
- **Peer selection** does not touch direct links, as with LAN links.
- **Logs.** Progress is logged with the `[ygg/direct]` prefix.

## Netstack

Traffic to other Yggdrasil nodes goes through an in-process gVisor TCP/IP
stack (`ListenTCP`, `DialTCP`, `ListenUDP`, `DialUDP`), no OS TUN device.

- **MTU** is the largest the core supports (65535, like the Yggdrasil TUN
  default), and TCP uses CUBIC. Bulk TCP between two nodes on localhost:
  ~25 MB/s with the old 1280 MTU, 200+ MB/s now; a small request/response
  round trip: ~0.15 ms. Nodes before v0.5.6 used MTU 1280 and are not
  compatible for UDP datagrams over ~1230 bytes.
- **Loss recovery** is the classic SACK recovery (RFC 6675), not gVisor's
  default RACK: after an outage of a few seconds (a path change, a phone
  switching networks) a stream catches up within about a second instead of
  tens of seconds.
- **TCP keepalive** is on for dialed and accepted connections: an idle
  connection to a node that vanished (no FIN/RST, e.g. a phone that lost the
  network) is closed after ~60 s (30 s idle + 3 probes 10 s apart) instead of
  hanging forever.

Benchmarks: `go test -run x -bench Netstack`.

## Environment and Dependencies

- **Language:** Go 1.27.4+
- **Dependencies:**
  - `github.com/yggdrasil-network/yggdrasil-go` v0.5.15
  - `gvisor.dev/gvisor` (in-process TCP/IP netstack, `go` branch)

> **Note on gVisor:** always update it with `go get gvisor.dev/gvisor@go`.
> A plain `go get -u ./...` pulls the `master` branch, which does not build
> with the Go toolchain (it requires Bazel-generated files).

> **Note on forks:** go.mod replaces `github.com/Arceliar/ironwood` with
> `github.com/svanichkin/ironwood` (fixes data races in the debug calls) and
> `golang.org/x/crypto` with `github.com/svanichkin/crypto` (Salsa20 and
> Poly1305 in assembly for arm64, armv7 and riscv64: packet encryption about
> twice as fast on arm64). `replace` applies only when this module is built
> itself: an app that imports ygg gets the upstream versions unless its own
> go.mod has the same two lines.

## API Overview

| Function | Description |
|-----------|-------------|
| `New(cfgPath string)` | Initializes and starts a Yggdrasil node, returning `*Node`. |
| `(*Node).Close()` | Gracefully stops the running node. |
| `SetVerbose(v bool)` | Enables verbose logging. |
| `SetLAN(enabled bool, password string) error` | Turns LAN discovery on/off and sets its password (overrides the config), for new nodes and the running default node. |
| `(*Node).SetLAN(enabled bool, password string) error` | The same for one running node; off closes every LAN link. |
| `SetDirect(enabled bool)` | Turns direct links on/off (default off), for new nodes and the running default node. |
| `(*Node).SetDirect(enabled bool)` | The same for one running node; off closes every direct link. |
| `AllowDirect(peerIPv6 string) (undo func())` | Lets that node have a direct link with us until `undo` (also `(*Node).AllowDirect`); others are refused. |
| `StartDirect(peerIPv6 string) (stop func())` | Sets up a direct link to the peer and keeps it until `stop`. |
| `SetMaxPeers(n int)` | How many best peers to keep (default 8, `n <= 0` keeps every reachable one). |
| `StartAndConnect(cfg, peers, logger)` | Low-level: starts a core and returns once the first peer is up (no background selection). |
| `(*Node).Connected()` | Reports whether at least one peer has completed the handshake. |
| `SetConnectivityHandler(func(connected bool))` | Registers a callback for connection state changes. |

## Connectivity Events

The library can notify your application whenever the embedded node changes its connection status.

```go
ygg.SetConnectivityHandler(func(connected bool) {
    if connected {
        log.Println("Yggdrasil network is up")
    } else {
        log.Println("Yggdrasil network is down")
    }
})
```

The callback runs in a background goroutine. The first notification reflects the current state at startup, and further calls are made only when the state changes.
