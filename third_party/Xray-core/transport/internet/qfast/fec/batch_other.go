//go:build !(linux && (amd64 || arm64 || riscv64 || ppc64le || s390x || loong64))

package fec

import (
	"net"
	"time"
)

type txPacketIov struct {
	hdr     [HeaderSize]byte
	payload []byte
}

type platformBatchIO struct{}

func newPlatformBatchIO(net.PacketConn) *platformBatchIO { return nil }
func (*platformBatchIO) supportsBatchWrite() bool        { return false }
func (*platformBatchIO) readNext() ([]byte, net.Addr, time.Time, error) {
	return nil, nil, time.Time{}, nil
}
func (*platformBatchIO) writeSingleOrDup([HeaderSize]byte, []byte, net.Addr, bool) (bool, error) {
	return false, nil
}
func (*platformBatchIO) writeIovBatch([]txPacketIov, net.Addr) error             { return nil }
func (*platformBatchIO) writeIovBatchCount([]txPacketIov, net.Addr) (int, error) { return 0, nil }
func (*platformBatchIO) writeSegmented([]byte, int, net.Addr, bool) error        { return nil }
