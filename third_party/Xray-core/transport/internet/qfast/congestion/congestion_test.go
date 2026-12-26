package congestion

import (
	"testing"
	"time"

	qcc "github.com/xtls/xray-core/internal/quicpsk/congestion"
	"github.com/xtls/xray-core/internal/quicpsk/monotime"
	"github.com/xtls/xray-core/transport/internet/qfast/congestion/bbr"
	"github.com/xtls/xray-core/transport/internet/qfast/congestion/brutal"
)

type stubRTTStats struct {
	hasMeas bool
	minRTT  time.Duration
	latest  time.Duration
	srtt    time.Duration
	meanDev time.Duration
	maxAck  time.Duration
}

func newStubRTTStats() *stubRTTStats {
	// Mirrors quicpsk internal/utils.NewRTTStats(): initializes to DefaultInitialRTT (100ms)
	// with HasMeasurement() == false.
	const initRTT = 100 * time.Millisecond
	return &stubRTTStats{minRTT: initRTT, latest: initRTT, srtt: initRTT}
}

func (r *stubRTTStats) MinRTT() time.Duration          { return r.minRTT }
func (r *stubRTTStats) LatestRTT() time.Duration       { return r.latest }
func (r *stubRTTStats) SmoothedRTT() time.Duration     { return r.srtt }
func (r *stubRTTStats) MeanDeviation() time.Duration   { return r.meanDev }
func (r *stubRTTStats) MaxAckDelay() time.Duration     { return r.maxAck }
func (r *stubRTTStats) PTO(bool) time.Duration         { return 2 * r.srtt }
func (r *stubRTTStats) HasMeasurement() bool           { return r.hasMeas }
func (r *stubRTTStats) SetMaxAckDelay(d time.Duration) { r.maxAck = d }
func (r *stubRTTStats) SetInitialRTT(d time.Duration) {
	if !r.hasMeas {
		r.srtt = d
		r.latest = d
	}
}
func (r *stubRTTStats) UpdateRTT(d, _ time.Duration) {
	if !r.hasMeas || d < r.minRTT {
		r.minRTT = d
	}
	r.latest = d
	r.srtt = d
	r.hasMeas = true
}

type fakeClock struct {
	now monotime.Time
}

func (f *fakeClock) Now() monotime.Time { return f.now }

func TestIssue13And14_CarefulResumePacingCapAndLossOnlyRetreat(t *testing.T) {
	clk := &fakeClock{now: monotime.Now()}
	rtt := newStubRTTStats()
	sender := bbr.NewBbrSender(clk, 1200, bbr.ProfileAggressive)
	sender.SetRTTStatsProvider(rtt)

	const histBytesPerSec uint64 = 10_000_000 // 10 MB/s (80 Mbps)
	sender.SeedBDP(histBytesPerSec, 50*time.Millisecond)

	// Issue #15 / decay guard: seeded estimate must NOT be exported as a fresh measurement.
	if got := sender.ConsumeFreshBandwidthBps(); got != 0 {
		t.Fatalf("expected 0 fresh BW right after SeedBDP, got %d", got)
	}

	// Send and ACK packet 1 with RTT=50ms (below seed BW): pacing MUST stay <= 0.85 * hist (not 3.0 * 0.80 = 2.4x!).
	t0 := clk.now
	sender.OnPacketSent(t0, 0, 1, 1200, true)
	sender.OnPacketSent(t0, 1200, 2, 1200, true)
	clk.now = t0.Add(50 * time.Millisecond)
	rtt.UpdateRTT(50*time.Millisecond, 0)
	sender.OnCongestionEventEx(2400, clk.now,
		[]qcc.AckedPacketInfo{{PacketNumber: 1, BytesAcked: 1200, ReceivedTime: clk.now}},
		nil,
	)
	maxAllowedPacing := bbr.Bandwidth(float64(histBytesPerSec*8) * 0.86)
	if pr := sender.PacingRate(); pr > maxAllowedPacing {
		t.Fatalf("Careful Resume exploded pacing under STARTUP gain (Issue #13): got %d bps > %d bps", pr, maxAllowedPacing)
	}

	// Issue #14: separate events — first high-RTT ACK (100ms > 1.5*50ms, no loss),
	// followed by a loss-only timer timeout event (no ACKs -> sampleRtt == infRTT).
	clk.now = t0.Add(100 * time.Millisecond)
	rtt.UpdateRTT(100*time.Millisecond, 0)
	sender.OnPacketSent(clk.now, 1200, 3, 1200, true)
	sender.OnCongestionEventEx(2400, clk.now,
		[]qcc.AckedPacketInfo{{PacketNumber: 2, BytesAcked: 1200, ReceivedTime: clk.now}},
		nil,
	)
	cwndBeforeLoss := sender.GetCongestionWindow()
	clk.now = clk.now.Add(20 * time.Millisecond)
	sender.OnCongestionEventEx(1200, clk.now,
		nil,
		[]qcc.LostPacketInfo{{PacketNumber: 3, BytesLost: 1200}},
	)
	cwndAfterLoss := sender.GetCongestionWindow()
	wantInit := qcc.ByteCount(128 * 1200)
	if cwndAfterLoss >= cwndBeforeLoss || cwndAfterLoss > wantInit {
		t.Fatalf("Careful Resume failed to retreat on split RTT+loss-only event (Issue #14): before=%d after=%d init=%d",
			cwndBeforeLoss, cwndAfterLoss, wantInit)
	}
}

func TestIssue16AndLossComp_BrutalColdStartReachableWithRealRTTStats(t *testing.T) {
	rtt := newStubRTTStats() // mirrors NewRTTStats(): SmoothedRTT=100ms, HasMeasurement()==false
	// 300 Mbps wire = 37.5 MB/s; before first real ACK, cold-start uses 1x 100ms BDP (3.75 MB),
	// distinct from warm 2 * 37.5M * 0.1s = 7.5 MB!
	bs := brutal.NewBrutalSenderWithFEC(37_500_000, true, nil)
	bs.SetRTTStatsProvider(rtt)
	cwndCold := bs.GetCongestionWindow()
	if cwndCold != 3_750_000 {
		t.Fatalf("expected reachable cold-start cwnd 3,750,000 before first ACK (Issue #16), got %d", cwndCold)
	}
	// After real RTT measurement of 100ms, transitions cleanly to warm 2*bps*rtt formula.
	rtt.UpdateRTT(100*time.Millisecond, 0)
	cwndWarm := bs.GetCongestionWindow()
	if cwndWarm != 7_500_000 {
		t.Fatalf("expected warm cwnd 7,500,000 after first real ACK, got %d", cwndWarm)
	}
	// High-speed 10 Gbps Brutal must NOT be capped to legacy 6 MiB before first ACK (capped at safe 64 MiB).
	bs10G := brutal.NewBrutalSenderWithFEC(1_250_000_000, true, nil)
	bs10G.SetRTTStatsProvider(newStubRTTStats())
	if cwnd10G := bs10G.GetCongestionWindow(); cwnd10G != 64*1024*1024 {
		t.Fatalf("expected 10 Gbps Brutal cold-start cwnd == 64 MiB (no 6 MiB cap), got %d", cwnd10G)
	}
}
