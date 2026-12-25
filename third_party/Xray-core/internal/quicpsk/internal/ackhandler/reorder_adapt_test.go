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

func TestPSKSequentialPNAndAdaptiveAckFrequency(t *testing.T) {
	// 1. DisablePacketNumberSkipping produces strictly contiguous 1-RTT packet numbers.
	rttStats := utils.NewRTTStats()
	h := NewSentPacketHandler(
		0, 1200, rttStats, &utils.ConnectionStats{}, true, false,
		func(protocol.PacketNumber) {}, protocol.PerspectiveClient, false, nil, utils.DefaultLogger,
	).(*sentPacketHandler)
	h.DisablePacketNumberSkipping()
	for want := protocol.PacketNumber(0); want < 2000; want++ {
		if got := h.PopPacketNumber(protocol.Encryption1RTT); got != want {
			t.Fatalf("expected contiguous PN %d in PSK mode, got %d", want, got)
		}
	}

	// 2. EnableAdaptiveAck keeps 2-pkt ACKs during bootstrap (<=64) and scales up to 16 under high density,
	//    while SetReorderThreshold suppresses false immediate ACKs on in-group FEC gaps.
	rph := NewReceivedPacketHandler(utils.DefaultLogger)
	rph.EnableAdaptiveAck()
	rph.SetReorderThreshold(24) // ackReorder = 12

	t0 := monotime.Time(time.Second)
	bootAcks := 0
	for pn := protocol.PacketNumber(0); pn < 64; pn++ {
		now := t0.Add(time.Duration(pn) * 100 * time.Microsecond)
		if err := rph.ReceivedPacket(pn, protocol.ECNNon, protocol.Encryption1RTT, now, true); err != nil {
			t.Fatal(err)
		}
		if rph.GetAckFrame(protocol.Encryption1RTT, now, true) != nil {
			bootAcks++
		}
	}
	if bootAcks != 32 {
		t.Fatalf("expected 32 ACKs over 64 bootstrap packets (1 per 2), got %d", bootAcks)
	}

	// High-rate bulk burst: 160 packets within 16ms -> threshold scales up so ACK count << 80!
	bulkAcks := 0
	for pn := protocol.PacketNumber(64); pn < 224; pn++ {
		// Drop PN=100 (in-group gap < ackReorder=12) to verify no 1:1 immediate ACK storm.
		if pn == 100 {
			continue
		}
		now := t0.Add(time.Duration(pn) * 100 * time.Microsecond)
		if err := rph.ReceivedPacket(pn, protocol.ECNNon, protocol.Encryption1RTT, now, true); err != nil {
			t.Fatal(err)
		}
		if rph.GetAckFrame(protocol.Encryption1RTT, now, true) != nil {
			bulkAcks++
		}
	}
	if bulkAcks > 24 {
		t.Fatalf("expected adaptive ACK decimation to coalesce 160 high-rate packets into <=24 ACKs, got %d", bulkAcks)
	}
}
