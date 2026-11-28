//go:build !linux && !darwin && !ios && !netbsd && !freebsd && !openbsd && !dragonfly && !windows

package ygg

import "syscall"

// lanReuse: nothing to set on this platform (Plan 9 cannot share the port:
// another node there makes discovery unavailable, see lanUnavailableError).
func lanReuse(network, address string, c syscall.RawConn) error { return nil }
