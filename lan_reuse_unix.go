//go:build linux || netbsd || freebsd || openbsd || dragonfly

package ygg

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// lanReuse lets other Yggdrasil nodes on this machine (other programs, other
// users) take the beacons' port too. SO_REUSEADDR, as the multicast module:
// SO_REUSEPORT fails across users.
func lanReuse(network, address string, c syscall.RawConn) error {
	var err error
	if cerr := c.Control(func(fd uintptr) {
		err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
	}); cerr != nil {
		return cerr
	}
	return err
}
