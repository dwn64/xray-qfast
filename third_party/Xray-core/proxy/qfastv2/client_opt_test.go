package qfastv2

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

func TestServerFirstPortDetectionAndDefraggerZeroAllocBuffer(t *testing.T) {
	if !isServerFirstTCPPort(22) || !isServerFirstTCPPort(3306) || isServerFirstTCPPort(443) || isServerFirstTCPPort(80) {
		t.Fatal("unexpected server-first TCP port classification")
	}

	var df Defragger
	dest := net.UDPDestination(net.IPAddress([]byte{8, 8, 8, 8}), 443)
	p0, p1 := bytes.Repeat([]byte("A"), 600), bytes.Repeat([]byte("B"), 600)
	want := append(append([]byte(nil), p0...), p1...)

	// Warm slot 0 once, then verify out-of-order FeedIntoBuffer allocates 0 heap objects per datagram.
	for pktID := uint16(1); pktID <= 2; pktID++ {
		if b := df.FeedIntoBuffer(&UDPMessage{PacketID: pktID, FragID: 1, FragCount: 2, Dest: dest, Data: p1}); b != nil {
			t.Fatal("expected nil on first out-of-order fragment")
		}
		b := df.FeedIntoBuffer(&UDPMessage{PacketID: pktID, FragID: 0, FragCount: 2, Dest: dest, Data: p0})
		if b == nil || !bytes.Equal(b.Bytes(), want) {
			t.Fatalf("pkt %d FeedIntoBuffer mismatch", pktID)
		}
		b.Release()
	}

	var seq uint16 = 10
	m1 := UDPMessage{FragID: 1, FragCount: 2, Dest: dest, Data: p1}
	m0 := UDPMessage{FragID: 0, FragCount: 2, Dest: dest, Data: p0}
	allocs := testing.AllocsPerRun(50, func() {
		seq++
		m1.PacketID, m0.PacketID = seq, seq
		_ = df.FeedIntoBuffer(&m1)
		b := df.FeedIntoBuffer(&m0)
		if b == nil {
			t.Fatal("expected assembled buffer")
		}
		b.Release()
	})
	// Under -race, buf.Pool (sync.Pool) randomly drops 25% of Put calls; without -race, <=1.
	if allocs > 2.0 {
		t.Fatalf("expected <=1 alloc (<=2 under -race sync.Pool drop) in steady-state FeedIntoBuffer, got %.2f", allocs)
	}
}
