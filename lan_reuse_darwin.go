//go:build darwin || ios

package ygg

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// soRecvAnyIf is SO_RECV_ANYIF (sys/socket.h): receive on any interface.
const soRecvAnyIf = 0x1104

// lanReuse lets other Yggdrasil nodes on this machine take the beacons' port
// too, as the multicast module does.
func lanReuse(network, address string, c syscall.RawConn) error {
	var err error
	if cerr := c.Control(func(fd uintptr) {
		if err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1); err == nil {
			err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, soRecvAnyIf, 1)
		}
	}); cerr != nil {
		return cerr
	}
	return err
}
