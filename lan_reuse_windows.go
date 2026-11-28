//go:build windows

package ygg

import (
	"syscall"

	"golang.org/x/sys/windows"
)

// lanReuse lets other Yggdrasil nodes on this machine take the beacons' port
// too, as the multicast module does.
func lanReuse(network, address string, c syscall.RawConn) error {
	var err error
	if cerr := c.Control(func(fd uintptr) {
		err = windows.SetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_REUSEADDR, 1)
	}); cerr != nil {
		return cerr
	}
	return err
}
