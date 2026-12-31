//go:build darwin || freebsd || (linux && !(amd64 || arm64 || riscv64 || ppc64le || s390x || loong64))

package quic

import (
	"net"
	"syscall"
)

func detectIPv6Sock(syscall.RawConn) bool { return false }

func (c *oobConn) writeBatchSegments(b []byte, addr *net.UDPAddr, oob []byte, segSize uint16) (int, error) {
	return c.writeBatchLoop(b, addr, oob, segSize)
}
