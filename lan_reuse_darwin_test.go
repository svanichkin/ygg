//go:build darwin || ios

package ygg

import (
	"net"
	"testing"
)

// The options cannot be set on a closed socket.
func TestLANReuseClosedSocket(t *testing.T) {
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skip(err)
	}
	rc, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if err := lanReuse("udp", "", rc); err == nil {
		t.Fatal("no error on a closed socket")
	}
}
