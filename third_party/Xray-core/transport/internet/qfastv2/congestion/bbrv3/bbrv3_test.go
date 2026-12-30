package bbrv3

import (
	"testing"
	"time"

	"github.com/xtls/xray-core/internal/quicpsk/congestion"
	"github.com/xtls/xray-core/internal/quicpsk/monotime"
)

type fakeRTT struct {
	minRTT, latest, srtt time.Duration
}

func (r *fakeRTT) MinRTT() time.Duration        { return r.minRTT }
func (r *fakeRTT) LatestRTT() time.Duration     { return r.latest }
func (r *fakeRTT) SmoothedRTT() time.Duration   { return r.srtt }
func (r *fakeRTT) MeanDeviation() time.Duration { return 2 * time.Millisecond }
func (r *fakeRTT) MaxAckDelay() time.Duration   { return 25 * time.Millisecond }
func (r *fakeRTT) PTO(bool) time.Duration       { return r.srtt + 25*time.Millisecond }
func (r *fakeRTT) UpdateRTT(time.Duration, time.Duration) {
}
func (r *fakeRTT) SetMaxAckDelay(time.Duration) {}
func (r *fakeRTT) SetInitialRTT(time.Duration)  {}
func (r *fakeRTT) HasMeasurement() bool         { return r.srtt > 0 }

func TestFastStartupIgnoresNonCongestivePhysicalLoss(t *testing.T) {
	s := NewSender(Config{IsServer: true, Priority: PriorityZeroRetx})
	rtt := &fakeRTT{minRTT: 120 * time.Millisecond, latest: 122 * time.Millisecond, srtt: 121 * time.Millisecond}
	s.SetRTTStatsProvider(rtt)
	s.OnOWDFeedback(2) // 2ms queue -> clearly non-congestive

	now := monotime.Now()
	var pn congestion.PacketNumber
	// Simulate 3 rounds of growing delivery rate (5 MB/s -> 15 MB/s -> 40 MB/s) WITH 5% physical loss!
	for _, tc := range []struct {
		rate uint64
		pkts int
	}{
		{5_000_000, 60},
		{15_000_000, 160},
		{40_000_000, 400},
	} {
		sentStart := now
		var acked []congestion.AckedPacketInfo
		var lost []congestion.LostPacketInfo
		for i := range tc.pkts {
			pn++
			s.OnPacketSent(sentStart, congestion.ByteCount(tc.pkts)*1200, pn, 1200, true)
			if i%20 == 0 { // 5% physical loss
				lost = append(lost, congestion.LostPacketInfo{PacketNumber: pn, BytesLost: 1200})
			} else {
				acked = append(acked, congestion.AckedPacketInfo{PacketNumber: pn, BytesAcked: 1200})
			}
		}
		bytesAcked := uint64(len(acked) * 1200)
		dt := time.Duration(float64(bytesAcked) / float64(tc.rate) * float64(time.Second))
		now = now.Add(dt)
		s.OnCongestionEventEx(congestion.ByteCount(tc.pkts)*1200, now, acked, lost)
	}

	snap := s.Snapshot()
	if snap.State != "startup" {
		t.Fatalf("expected Startup to stay active under 5%% non-congestive physical loss, got state=%s", snap.State)
	}
	if snap.InCongDrop {
		t.Fatal("5%% physical loss at 2ms queue must NOT be classified as congestive tail drop")
	}
	if snap.MaxBWBps < 20_000_000 {
		t.Fatalf("expected maxBW to ramp cleanly despite 5%% physical loss, got %d B/s", snap.MaxBWBps)
	}
}

func TestCarefulResumeFastStartAndSafeRetreat(t *testing.T) {
	// 1. Healthy warm resume starts fast at 0.5x remembered safe bandwidth.
	s := NewSender(Config{
		IsServer:    true,
		Priority:    PriorityZeroRetx,
		SeedSafeBps: 20_000_000, // 160 Mbps remembered
		SeedMinRTT:  100 * time.Millisecond,
	})
	rtt := &fakeRTT{minRTT: 100 * time.Millisecond, latest: 102 * time.Millisecond, srtt: 101 * time.Millisecond}
	s.SetRTTStatsProvider(rtt)
	if snap := s.Snapshot(); snap.State != "careful_resume" || snap.PacingBps < 9_500_000 {
		t.Fatalf("expected careful_resume at ~10MB/s, got %+v", snap)
	}

	// 2. If bottleneck shrank dramatically (RTT spikes > 2x), Careful Resume safely retreats to Drain!
	rtt.latest = 260 * time.Millisecond
	s.OnOWDFeedback(160)
	now := monotime.Now()
	s.OnPacketSent(now, 10*1200, 1, 1200, true)
	now = now.Add(100 * time.Millisecond)
	s.OnCongestionEventEx(10*1200, now,
		[]congestion.AckedPacketInfo{{PacketNumber: 1, BytesAcked: 1200}},
		[]congestion.LostPacketInfo{{PacketNumber: 2, BytesLost: 1200}},
	)
	if snap := s.Snapshot(); snap.State != "drain" {
		t.Fatalf("expected Safe Retreat to drain on blown RTT/queue, got %+v", snap)
	}
}

func TestPolicerLocksRateInsteadOfOverdriving(t *testing.T) {
	s := NewSender(Config{IsServer: true, Priority: PriorityZeroRetx})
	rtt := &fakeRTT{minRTT: 80 * time.Millisecond, latest: 82 * time.Millisecond, srtt: 81 * time.Millisecond}
	s.SetRTTStatsProvider(rtt)
	s.OnOWDFeedback(2) // shallow policer -> low queue!

	now := monotime.Now()
	var pn congestion.PacketNumber
	// Deliver flat 1 MB/s while pacing is > 2.5 MB/s with 25% loss across 4 rounds -> Policer detected!
	for range 4 {
		sentAt := now
		cwnd := s.GetCongestionWindow()
		var acked []congestion.AckedPacketInfo
		var lost []congestion.LostPacketInfo
		for i := range 64 {
			pn++
			s.OnPacketSent(sentAt, cwnd, pn, 1200, true)
			if i%4 == 0 {
				lost = append(lost, congestion.LostPacketInfo{PacketNumber: pn, BytesLost: 1200})
			} else {
				acked = append(acked, congestion.AckedPacketInfo{PacketNumber: pn, BytesAcked: 1200})
			}
		}
		now = now.Add(58 * time.Millisecond) // 48*1200B / 58ms ~= 1 MB/s
		s.OnCongestionEventEx(cwnd, now, acked, lost)
	}
	snap := s.Snapshot()
	if !snap.InPolicer {
		t.Fatalf("expected Policer detection, got %+v", snap)
	}
	if snap.State != "probe_bw" {
		t.Fatalf("expected Policer exit to probe_bw, got %s", snap.State)
	}
}
