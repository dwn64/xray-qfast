package ackhandler

import (
	"testing"
	"time"

	"github.com/xtls/xray-core/internal/quicpsk/internal/monotime"
	"github.com/xtls/xray-core/internal/quicpsk/internal/protocol"
	"github.com/xtls/xray-core/internal/quicpsk/internal/utils"
	"github.com/xtls/xray-core/internal/quicpsk/internal/wire"
)

func TestSpuriousLossAdaptsBothPacketAndTimeReorderAtZeroParity(t *testing.T) {
	rttStats := utils.NewRTTStats()
	rttStats.UpdateRTT(30*time.Millisecond, 0)
	h := NewSentPacketHandler(
		0, 1200, rttStats, &utils.ConnectionStats{}, true, false,
		func(protocol.PacketNumber) {}, protocol.PerspectiveClient, false, nil, utils.DefaultLogger,
	).(*sentPacketHandler)

	// qfast enables reorder adaptation even when P == 0 (SetReorderThreshold(3, 0)).
	h.SetReorderThreshold(3, 0)

	t0 := monotime.Time(time.Second)
	for pn := protocol.PacketNumber(0); pn < 30; pn++ {
		h.SentPacket(t0.Add(time.Duration(pn)*time.Millisecond), pn, protocol.InvalidPacketNumber,
			nil, []Frame{{Frame: &wire.PingFrame{}}}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)
	}

	// Ack packets 10..29 at t0+35ms -> packets 0..9 declared lost by pktThreshold=3!
	if _, err := h.ReceivedAck(&wire.AckFrame{
		AckRanges: []wire.AckRange{{Smallest: 10, Largest: 29}},
	}, protocol.Encryption1RTT, t0.Add(35*time.Millisecond)); err != nil {
		t.Fatalf("ReceivedAck 1: %v", err)
	}
	lostCnt := 0
	for range h.lostPackets.All() {
		lostCnt++
	}
	if lostCnt == 0 {
		t.Fatal("expected packets 0..9 to be declared lost initially")
	}

	// Packet 0 arrives late at t0+90ms (5G HARQ 60ms time reordering, 29-pkt reordering).
	// Spurious loss detection must widen BOTH adaptiveReorderPkt AND adaptiveReorderTime!
	if _, err := h.ReceivedAck(&wire.AckFrame{
		AckRanges: []wire.AckRange{
			{Smallest: 10, Largest: 29},
			{Smallest: 0, Largest: 0},
		},
	}, protocol.Encryption1RTT, t0.Add(90*time.Millisecond)); err != nil {
		t.Fatalf("ReceivedAck 2: %v", err)
	}
	if h.adaptiveReorderPkt < 30 {
		t.Fatalf("expected adaptiveReorderPkt widened >= 30 at P==0, got %d", h.adaptiveReorderPkt)
	}
	if h.adaptiveReorderTime < 50*time.Millisecond {
		t.Fatalf("expected adaptiveReorderTime widened >= 50ms from 90ms spurious arrival, got %v", h.adaptiveReorderTime)
	}
}
