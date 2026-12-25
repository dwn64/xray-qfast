package qfast

import (
	"bytes"
	"sync/atomic"
	"testing"

	"github.com/xtls/xray-core/common/net"
)

type captureWriter struct {
	pkts [][]byte
}

func (c *captureWriter) Write(p []byte) (int, error) {
	c.pkts = append(c.pkts, append([]byte(nil), p...))
	return len(p), nil
}

func TestUDPBalancedFragmentationAvoidsSmallTail(t *testing.T) {
	var cw captureWriter
	var nextID atomic.Uint32
	dest := net.UDPDestination(net.IPAddress([]byte{1, 1, 1, 1}), 53)
	w := &udpWriter{
		writer:          &cw,
		dest:            dest,
		nextPktID:       &nextID,
		maxDatagramSize: 1150,
	}

	// 1400B payload with maxDatagramSize=1150 (hdr=15B, maxPay=1135B) needs 2 fragments.
	// Greedy split would produce 1135B + 265B; balanced split produces 700B + 700B.
	payload := bytes.Repeat([]byte("Q"), 1400)
	if err := w.writeOne(dest, payload); err != nil {
		t.Fatalf("writeOne failed: %v", err)
	}
	if len(cw.pkts) != 2 {
		t.Fatalf("expected 2 fragments, got %d", len(cw.pkts))
	}

	var df Defragger
	var assembled *UDPMessage
	for i, raw := range cw.pkts {
		m, err := ParseUDPMessage(raw)
		if err != nil {
			t.Fatalf("ParseUDPMessage[%d]: %v", i, err)
		}
		if len(m.Data) != 700 {
			t.Fatalf("fragment[%d] len=%d, want balanced 700", i, len(m.Data))
		}
		assembled = df.Feed(m)
	}
	if assembled == nil || !bytes.Equal(assembled.Data, payload) {
		t.Fatalf("reassembled payload mismatch: got %v", assembled)
	}
}
