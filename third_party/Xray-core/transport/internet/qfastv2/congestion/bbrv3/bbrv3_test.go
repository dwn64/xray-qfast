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

func TestSub5msRTTLowLatencyBandwidthSampling(t *testing.T) {
	s := NewSender(Config{IsServer: true, Priority: PriorityZeroRetx})
	rtt := &fakeRTT{minRTT: 2 * time.Millisecond, latest: 2 * time.Millisecond, srtt: 2 * time.Millisecond}
	s.SetRTTStatsProvider(rtt)
	s.OnOWDFeedback(0)

	now := monotime.Now()
	var pn congestion.PacketNumber
	// Simulate 4 rounds of 2ms RTT at ~200 MB/s (1.6 Gbps): dt=2ms (< 5ms old floor!) MUST be sampled!
	for range 4 {
		sentAt := now
		cwnd := s.GetCongestionWindow()
		var acked []congestion.AckedPacketInfo
		for range 300 {
			pn++
			s.OnPacketSent(sentAt, cwnd, pn, 1400, true)
			acked = append(acked, congestion.AckedPacketInfo{PacketNumber: pn, BytesAcked: 1400})
		}
		now = now.Add(2 * time.Millisecond)
		s.OnCongestionEventEx(cwnd, now, acked, nil)
	}
	snap := s.Snapshot()
	if snap.MaxBWBps < 150_000_000 {
		t.Fatalf("sub-5ms RTT delivery sampling collapsed: got MaxBWBps=%d B/s (want >= 150 MB/s)", snap.MaxBWBps)
	}
}

func TestDynamicSentRingHighBDPNoWrap(t *testing.T) {
	s := NewSender(Config{IsServer: true, Priority: PriorityBandwidth})
	rtt := &fakeRTT{minRTT: 120 * time.Millisecond, latest: 120 * time.Millisecond, srtt: 120 * time.Millisecond}
	s.SetRTTStatsProvider(rtt)

	now := monotime.Now()
	const flight = 3500 // exceeds old fixed 2048-slot ring!
	var acked []congestion.AckedPacketInfo
	for i := range flight {
		pn := congestion.PacketNumber(i + 1)
		s.OnPacketSent(now, congestion.ByteCount(i)*1400, pn, 1400, true)
		acked = append(acked, congestion.AckedPacketInfo{PacketNumber: pn, BytesAcked: 1400})
	}
	if len(s.sentRing) < 4096 {
		t.Fatalf("expected sentRing to grow dynamically to >=4096 for 3500 in-flight pkts, got %d", len(s.sentRing))
	}
	now = now.Add(120 * time.Millisecond)
	s.OnCongestionEventEx(congestion.ByteCount(flight)*1400, now, acked, nil)
	snap := s.Snapshot()
	// 3500 * 1400B / 0.120s ~= 40.8 MB/s (326 Mbps)
	if snap.MaxBWBps < 35_000_000 {
		t.Fatalf("expected high-BDP delivery sample >= 35 MB/s without ring wrap, got %d B/s", snap.MaxBWBps)
	}
}

func TestProbeRTTReanchorsMinRTTOnRouteShift(t *testing.T) {
	s := NewSender(Config{IsServer: true, Priority: PriorityZeroRetx})
	rtt := &fakeRTT{minRTT: 30 * time.Millisecond, latest: 30 * time.Millisecond, srtt: 30 * time.Millisecond}
	s.SetRTTStatsProvider(rtt)

	now := monotime.Now()
	// Establish initial 30ms minRTT and enter ProbeBW.
	s.mu.Lock()
	s.minRTT = 30 * time.Millisecond
	s.minRTTStamp = now
	s.maxBWBps = 10_000_000
	s.enterProbeBWLocked(now)
	s.mu.Unlock()

	// Route shifts permanently to 80ms (rttStats.MinRTT() stays 30ms all-time min, latestRTT is 80ms).
	rtt.latest = 80 * time.Millisecond
	rtt.srtt = 80 * time.Millisecond
	now = now.Add(probeRTTInterval + time.Second)

	// Send/ACK a round to trigger ProbeRTT entry.
	s.OnPacketSent(now, 100*1400, 10, 1400, true)
	now = now.Add(80 * time.Millisecond)
	s.OnCongestionEventEx(100*1400, now, []congestion.AckedPacketInfo{{PacketNumber: 10, BytesAcked: 1400}}, nil)
	if snap := s.Snapshot(); snap.State != "probe_rtt" {
		t.Fatalf("expected ProbeRTT entry after probeRTTInterval, got %+v", snap)
	}

	// Pre-drain ACK with high queued RTT (180ms) while inFlight is still high MUST NOT
	// exit ProbeRTT early or poison probeRTTMin!
	rtt.latest = 180 * time.Millisecond
	now = now.Add(probeRTTMinDur + 10*time.Millisecond)
	s.OnCongestionEventEx(60*1400, now, []congestion.AckedPacketInfo{{PacketNumber: 10, BytesAcked: 1400}}, nil)
	if snap := s.Snapshot(); snap.State != "probe_rtt" {
		t.Fatalf("ProbeRTT must wait for inFlight <= 4*MDS drain before exiting, got %+v", snap)
	}

	// Drain inFlight to <= 4*MDS with clean post-shift 80ms RTT: arms dwell timer.
	rtt.latest = 80 * time.Millisecond
	s.OnPacketSent(now, 4*1400, 11, 1400, true)
	now = now.Add(80 * time.Millisecond)
	s.OnCongestionEventEx(4*1400, now, []congestion.AckedPacketInfo{{PacketNumber: 11, BytesAcked: 1400}}, nil)
	if snap := s.Snapshot(); snap.State != "probe_rtt" {
		t.Fatalf("expected ProbeRTT to dwell after draining, got %+v", snap)
	}

	// Complete dwell duration at <= 4*MDS and exit cleanly with re-anchored 80ms minRTT.
	s.OnPacketSent(now, 3*1400, 12, 1400, true)
	now = now.Add(probeRTTMaxDur + 10*time.Millisecond)
	s.OnCongestionEventEx(3*1400, now, []congestion.AckedPacketInfo{{PacketNumber: 12, BytesAcked: 1400}}, nil)

	snap := s.Snapshot()
	if snap.State != "probe_bw" {
		t.Fatalf("expected exit back to probe_bw, got %+v", snap)
	}
	if snap.MinRTT != 80*time.Millisecond {
		t.Fatalf("expected ProbeRTT to re-anchor minRTT to 80ms (not pre-drain 180ms), got %v", snap.MinRTT)
	}
}

func TestLostPacketsDoNotBloatSentRing(t *testing.T) {
	s := NewSender(Config{IsServer: true, Priority: PriorityZeroRetx})
	rtt := &fakeRTT{minRTT: 20 * time.Millisecond, latest: 20 * time.Millisecond, srtt: 20 * time.Millisecond}
	s.SetRTTStatsProvider(rtt)

	now := monotime.Now()
	// Send 1500 packets with 2% loss on a low-BDP (10-pkt in-flight) link: lost entries
	// must be cleared from sentRing so sentRing stays at initial 256 slots.
	for i := range 1500 {
		pn := congestion.PacketNumber(i + 1)
		s.OnPacketSent(now, 10*1400, pn, 1400, true)
		now = now.Add(200 * time.Microsecond)
		if i%50 == 0 {
			s.OnCongestionEventEx(10*1400, now, nil, []congestion.LostPacketInfo{{PacketNumber: pn, BytesLost: 1400}})
		} else {
			s.OnCongestionEventEx(10*1400, now, []congestion.AckedPacketInfo{{PacketNumber: pn, BytesAcked: 1400}}, nil)
		}
	}
	s.mu.Lock()
	ringLen := len(s.sentRing)
	s.mu.Unlock()
	if ringLen != initPktRingSize {
		t.Fatalf("lost packets bloated sentRing to %d (expected %d)", ringLen, initPktRingSize)
	}
}

func TestSubCruiseBloatTrimDoesNotSelfRatchetOverDriving(t *testing.T) {
	s := NewSender(Config{IsServer: true, Priority: PriorityZeroRetx})
	rtt := &fakeRTT{minRTT: 100 * time.Millisecond, latest: 150 * time.Millisecond, srtt: 150 * time.Millisecond}
	s.SetRTTStatsProvider(rtt)
	// Standing high queue (50ms >= highQ=35ms, e.g., competing CUBIC flow).
	s.OnOWDFeedback(50)

	now := monotime.Now()
	s.mu.Lock()
	s.minRTT = 100 * time.Millisecond
	s.minRTTStamp = now
	s.resetBWToLocked(15_000_000) // 120 Mbps
	s.enterProbeBWLocked(now)
	s.probeAt = now.Add(10 * time.Second)
	// Previous round applied bloatTrimGain (0.85x = 12.75 MB/s).
	s.pacingGain = bloatTrimGain
	s.pacingBps.Store(uint64(float64(s.maxBWBps) * bloatTrimGain))
	s.lastRoundDeliv = uint64(float64(s.maxBWBps) * bloatTrimGain) // delivered 100% of paced 0.85x rate!
	bdp := congestion.ByteCount(float64(s.maxBWBps) * s.minRTT.Seconds())
	s.stepRoundLocked(now, 100, bdp, s.minRTT, rtt.srtt, rtt.latest, 50, 15, 35, 0, true)
	gotBW := s.maxBWBps
	gotSub := s.subState
	s.mu.Unlock()

	if gotSub == subDown || gotBW < 15_000_000 {
		t.Fatalf("self-imposed bloatTrimGain falsely triggered overDriving ratchet: sub=%v maxBW=%d", gotSub, gotBW)
	}
}

func TestFullDuplexReverseAckDelayPreservesPipeRTT(t *testing.T) {
	s := NewSender(Config{IsServer: true, Priority: PriorityZeroRetx})
	// Base RTT=60ms, reverse UL adds 60ms queue -> srtt=120ms, while fresh DL OWD=1ms (< targetQ=9ms).
	rtt := &fakeRTT{minRTT: 60 * time.Millisecond, latest: 120 * time.Millisecond, srtt: 120 * time.Millisecond}
	s.SetRTTStatsProvider(rtt)
	s.OnOWDFeedback(1)

	now := monotime.Now()
	s.mu.Lock()
	s.minRTT = 60 * time.Millisecond
	s.minRTTStamp = now
	s.resetBWToLocked(25_000_000) // 200 Mbps
	s.enterProbeBWLocked(now)
	pipeRTT := s.pipeRTTLocked(s.minRTT, rtt.srtt)
	cwndDuplex := s.getCwndLocked()
	s.mu.Unlock()

	if pipeRTT < 110*time.Millisecond {
		t.Fatalf("expected full-duplex pipeRTT to include ~59ms reverse ACK delay, got %v", pipeRTT)
	}
	if cwndDuplex < 5_000_000 {
		t.Fatalf("expected full-duplex CWND >= 5MB (2x 200M*119ms), got %d", cwndDuplex)
	}

	// During StateStartup, pipeRTTLocked must stay at minRTT even when owd==0 and srtt>minRTT
	// (prevents misclassifying early uncalibrated forward Startup queue as reverse ACK delay).
	s.OnOWDFeedback(0)
	s.mu.Lock()
	s.state = StateStartup
	pipeStartup := s.pipeRTTLocked(s.minRTT, rtt.srtt)
	s.mu.Unlock()
	if pipeStartup != 60*time.Millisecond {
		t.Fatalf("StateStartup must NOT inflate pipeRTT above minRTT (60ms), got %v", pipeStartup)
	}

	// Now simulate forward bufferbloat (DL OWD=60ms >= targetQ): pipeRTT MUST stay at minRTT=60ms!
	s.OnOWDFeedback(60)
	s.mu.Lock()
	s.enterProbeBWLocked(now)
	pipeBloat := s.pipeRTTLocked(s.minRTT, rtt.srtt)
	s.mu.Unlock()
	if pipeBloat != 60*time.Millisecond {
		t.Fatalf("forward bufferbloat must NOT inflate pipeRTT beyond minRTT (60ms), got %v", pipeBloat)
	}
}

func TestDrainExitsUnderHighJitterWithoutInfiniteSpiral(t *testing.T) {
	s := NewSender(Config{IsServer: true, Priority: PriorityBandwidth})
	// Jittered link: minRTT=70ms, avg srtt=120ms (> 70ms / 0.65 = 107.7ms!), so even at
	// drainGain=0.65 inFlight stays above 1.0*minRTT*BW (~1.11*BDP).
	rtt := &fakeRTT{minRTT: 70 * time.Millisecond, latest: 120 * time.Millisecond, srtt: 120 * time.Millisecond}
	s.SetRTTStatsProvider(rtt)

	now := monotime.Now()
	s.mu.Lock()
	s.minRTT = 70 * time.Millisecond
	s.minRTTStamp = now
	s.resetBWToLocked(25_000_000) // 200 Mbps -> BDP(70ms) = 1.75 MB
	s.enterDrainLocked()
	// Simulate 3 Drain rounds where inFlight = 1.15*BDP > BDP due to high jitter (avgRTT/minRTT=1.71).
	inFlight := congestion.ByteCount(2_050_000)
	for r := range 3 {
		now = now.Add(120 * time.Millisecond)
		s.stepRoundLocked(now, congestion.PacketNumber(100+r), inFlight, s.minRTT, rtt.srtt, rtt.latest, 0, 15, 35, 0, true)
	}
	st := s.state
	s.mu.Unlock()
	if st != StateProbeBW {
		t.Fatalf("StateDrain must exit to StateProbeBW within 3 rounds under high jitter, stuck in %s", st)
	}
}

func TestPriorityBandwidthCruiseNotAppLimited(t *testing.T) {
	s := NewSender(Config{IsServer: true, Priority: PriorityBandwidth})
	rtt := &fakeRTT{minRTT: 100 * time.Millisecond, latest: 100 * time.Millisecond, srtt: 100 * time.Millisecond}
	s.SetRTTStatsProvider(rtt)

	now := monotime.Now()
	s.mu.Lock()
	s.minRTT = 100 * time.Millisecond
	s.minRTTStamp = now
	s.maxBWBps = 10_000_000 // 10 MB/s -> BDP = 1 MB, cwnd = 2.25 MB, cwnd/2 = 1.125 MB
	s.enterProbeBWLocked(now)
	s.mu.Unlock()

	// Steady-state Cruise sends at 1.0 * BDP (1 MB < cwnd/2 = 1.125 MB): MUST NOT be marked appLimited!
	bdp := congestion.ByteCount(1_000_000)
	s.OnPacketSent(now, bdp, 50, 1400, true)
	s.mu.Lock()
	meta := s.sentRing[50&s.sentRingMask]
	s.mu.Unlock()
	if meta.appLimited {
		t.Fatal("PriorityBandwidth ProbeBW Cruise at 1.0*BDP must NOT be misclassified as appLimited")
	}
}

func TestSentRingShrinksAfterHighBDPSpike(t *testing.T) {
	s := NewSender(Config{IsServer: true, Priority: PriorityBandwidth})
	rtt := &fakeRTT{minRTT: 100 * time.Millisecond, latest: 100 * time.Millisecond, srtt: 100 * time.Millisecond}
	s.SetRTTStatsProvider(rtt)

	now := monotime.Now()
	const spike = 3500
	acked := make([]congestion.AckedPacketInfo, 0, spike)
	for i := range spike {
		pn := congestion.PacketNumber(i + 1)
		s.OnPacketSent(now, congestion.ByteCount(i)*1400, pn, 1400, true)
		acked = append(acked, congestion.AckedPacketInfo{PacketNumber: pn, BytesAcked: 1400})
	}
	s.mu.Lock()
	grown := len(s.sentRing)
	s.mu.Unlock()
	if grown < 4096 {
		t.Fatalf("expected sentRing to grow >=4096 on spike, got %d", grown)
	}
	// ACK the entire spike so live entries drop to 0, then advance past ringShrinkInterval.
	now = now.Add(100 * time.Millisecond)
	s.OnCongestionEventEx(congestion.ByteCount(spike)*1400, now, acked, nil)

	// Send 5 fresh packets after ringShrinkInterval and verify ring shrinks while preserving them.
	now = now.Add(ringShrinkInterval + time.Second)
	for i := range 5 {
		pn := congestion.PacketNumber(10000 + i)
		s.OnPacketSent(now, congestion.ByteCount(i+1)*1400, pn, 1400, true)
	}
	s.mu.Lock()
	shrunk := len(s.sentRing)
	preserved := 0
	for i := range 5 {
		pn := congestion.PacketNumber(10000 + i)
		m := s.sentRing[uint64(pn)&s.sentRingMask]
		if m.valid && m.pn == pn {
			preserved++
		}
	}
	s.mu.Unlock()
	if shrunk != initPktRingSize {
		t.Fatalf("expected sentRing to shrink back to %d after quiet interval, got %d", initPktRingSize, shrunk)
	}
	if preserved != 5 {
		t.Fatalf("shrink lost active sentRing entries: preserved %d/5", preserved)
	}
}

func TestCompeteStandingCubicQueueDoesNotSelfStarve(t *testing.T) {
	s := NewSender(Config{IsServer: true, Priority: PriorityZeroRetx})
	// 2 CUBIC flows hold standing 100ms queue (minRTT=100ms, srtt=200ms, owd=100ms), 0% loss.
	rtt := &fakeRTT{minRTT: 100 * time.Millisecond, latest: 200 * time.Millisecond, srtt: 200 * time.Millisecond}
	s.SetRTTStatsProvider(rtt)
	s.OnOWDFeedback(100)

	now := monotime.Now()
	s.mu.Lock()
	s.minRTT = 100 * time.Millisecond
	s.minRTTStamp = now
	s.resetBWToLocked(12_500_000) // 100 Mbps fair share
	s.enterProbeBWLocked(now)
	s.probeAt = now.Add(30 * time.Second)

	// At 1.0x pacing with 2x RTT standing queue, inFlight == 2.0 * BDP (> 1.25 * BDP!).
	bdp := congestion.ByteCount(float64(s.maxBWBps) * s.minRTT.Seconds())
	inFlight := bdp * 2
	for r := range 12 {
		now = now.Add(200 * time.Millisecond)
		pace := uint64(float64(s.maxBWBps) * s.pacingGain)
		s.pacingBps.Store(pace)
		s.lastRoundDeliv = pace // bottleneck delivers our full paced share
		s.stepRoundLocked(now, congestion.PacketNumber(100+r), inFlight, s.minRTT, rtt.srtt, rtt.latest, 100, 15, 35, 0, true)
	}
	gotBW := s.maxBWBps
	gotGain := s.pacingGain
	gotSub := s.subState
	s.mu.Unlock()

	if gotBW < 12_500_000 {
		t.Fatalf("standing CUBIC queue self-starved maxBWBps: got %d want >= 12500000", gotBW)
	}
	if gotSub == subDown {
		t.Fatalf("standing CUBIC queue with full delivery falsely entered subDown")
	}
	if gotGain < 1.0 {
		t.Fatalf("bloatTrimGain did not stop after 2 rounds under permanent CUBIC queue: gain=%.2f", gotGain)
	}
}

func TestStepDownConvergesSwiftlyAndStaleOWDDoesNotInflateCWND(t *testing.T) {
	s := NewSender(Config{IsServer: true, Priority: PriorityZeroRetx})
	// Steady 300M link at 80ms RTT before step-down.
	rtt := &fakeRTT{minRTT: 80 * time.Millisecond, latest: 81 * time.Millisecond, srtt: 81 * time.Millisecond}
	s.SetRTTStatsProvider(rtt)
	s.OnOWDFeedback(1)

	now := monotime.Now()
	s.mu.Lock()
	s.minRTT = 80 * time.Millisecond
	s.minRTTStamp = now
	s.resetBWToLocked(37_500_000) // 300 Mbps
	s.enterProbeBWLocked(now)

	// Bottleneck suddenly drops 300M -> 80M: srtt & latestRTT jump to 350ms BEFORE next OWD arrives!
	rtt.latest = 350 * time.Millisecond
	rtt.srtt = 350 * time.Millisecond
	pipeRTT := s.pipeRTTLocked(s.minRTT, rtt.srtt)
	qMs := s.currentQueueMsLocked(rtt.latest, s.minRTT)
	if pipeRTT != 80*time.Millisecond {
		s.mu.Unlock()
		t.Fatalf("stale low OWD must NOT inflate pipeRTT on forward RTT jump: got %v want 80ms", pipeRTT)
	}
	if qMs < 250 {
		s.mu.Unlock()
		t.Fatalf("currentQueueMsLocked failed to surface post-OWD RTT jump: got %dms want >=250ms", qMs)
	}

	// One round ends with deliv = 80 Mbps (10 MB/s) while maxBW = 300 Mbps: must snap swiftly!
	s.pacingBps.Store(s.maxBWBps)
	s.lastRoundDeliv = 10_000_000 // 80 Mbps
	s.stepRoundLocked(now.Add(200*time.Millisecond), 500, 4_000_000, s.minRTT, rtt.srtt, rtt.latest, qMs, 12, 30, 0, true)
	gotBW := s.maxBWBps
	gotSub := s.subState
	s.mu.Unlock()

	if gotSub != subDown {
		t.Fatalf("expected immediate transition to subDown on 300M->80M step, got %v", gotSub)
	}
	if gotBW > 12_000_000 {
		t.Fatalf("expected swift convergence toward 80M (10 MB/s) in 1 round, still at %d B/s", gotBW)
	}
}

func TestRound0StartupDoesNotMultiplySyntheticInitBps(t *testing.T) {
	s := NewSender(Config{IsServer: true, Priority: PriorityZeroRetx})
	rtt := &fakeRTT{minRTT: 100 * time.Millisecond, latest: 100 * time.Millisecond, srtt: 100 * time.Millisecond}
	s.SetRTTStatsProvider(rtt)
	s.OnOWDFeedback(0)

	now := monotime.Now()
	// First ACK arrives with dt < minDt (measuredBWBps == 0): must NOT jump pacing to 2.77*initBps
	// or blow CWND up to 2.0 * initBps * 100ms!
	s.OnPacketSent(now, 64*1200, 1, 1200, true)
	s.OnPacketSent(now, 64*1200, 64, 1200, true)
	s.OnCongestionEventEx(64*1200, now.Add(time.Millisecond), []congestion.AckedPacketInfo{{PacketNumber: 1, BytesAcked: 1200}}, nil)

	snap := s.Snapshot()
	if snap.PacingBps > s.initBps {
		t.Fatalf("Round-0 unmeasured ACK multiplied synthetic initBps: pacing=%d > initBps=%d", snap.PacingBps, s.initBps)
	}
	if cwnd := s.GetCongestionWindow(); cwnd > 64*congestion.InitialPacketSize {
		t.Fatalf("Round-0 unmeasured ACK blew up CWND: got %d > %d", cwnd, 64*congestion.InitialPacketSize)
	}

	// Next ACK measures real 5 Mbps (625 KB/s) delivery in Round 0: pacing must scale from 5M, not 20.5M!
	s.OnPacketSent(now.Add(2*time.Millisecond), 64*1200, 2, 1200, true)
	s.OnCongestionEventEx(64*1200, now.Add(12*time.Millisecond),
		[]congestion.AckedPacketInfo{{PacketNumber: 2, BytesAcked: 6250}}, nil)
	snap2 := s.Snapshot()
	if snap2.PacingBps >= s.initBps {
		t.Fatalf("Round-0 5M measurement should pace from measured delivery (< initBps %d), got %d", s.initBps, snap2.PacingBps)
	}
}

func TestPolicerActivatesSubMillisecondPacerProvider(t *testing.T) {
	s := NewSender(Config{IsServer: true, Priority: PriorityZeroRetx})
	s.SetMaxDatagramSize(1436)
	rtt := &fakeRTT{minRTT: 20 * time.Millisecond, latest: 20 * time.Millisecond, srtt: 20 * time.Millisecond}
	s.SetRTTStatsProvider(rtt)
	s.OnOWDFeedback(0)

	now := monotime.Now()
	// Normal buffered link: policer micro-pacing provider must be inactive (0).
	s.OnPacketSent(now, 100*1436, 1, 1436, true)
	s.OnCongestionEventEx(100*1436, now.Add(20*time.Millisecond),
		[]congestion.AckedPacketInfo{{PacketNumber: 1, BytesAcked: 1436}}, nil)
	if rate := s.PolicerPacingRate(); rate != 0 {
		t.Fatalf("expected PolicerPacingRate=0 on normal link, got %d", rate)
	}

	// Confirmed shallow policer: PolicerPacingRate must expose active pacing rate for sendQueue smoothing.
	s.mu.Lock()
	s.minRTT = 20 * time.Millisecond
	s.inPolicer = true
	s.resetBWToLocked(125_000_000) // 1000 Mbps
	s.enterProbeBWLocked(now)
	s.mu.Unlock()

	s.OnPacketSent(now.Add(21*time.Millisecond), 100*1436, 2, 1436, true)
	s.OnCongestionEventEx(100*1436, now.Add(40*time.Millisecond),
		[]congestion.AckedPacketInfo{{PacketNumber: 2, BytesAcked: 1436}}, nil)

	rate := s.PolicerPacingRate()
	if rate < 100_000_000 || rate > 160_000_000 {
		t.Fatalf("expected active PolicerPacingRate near 125MB/s, got %d", rate)
	}

	// Clearing inPolicer restores PolicerPacingRate to 0.
	s.mu.Lock()
	s.inPolicer = false
	s.policerStrikes = 0
	s.mu.Unlock()
	s.OnPacketSent(now.Add(41*time.Millisecond), 100*1436, 3, 1436, true)
	s.OnCongestionEventEx(100*1436, now.Add(60*time.Millisecond),
		[]congestion.AckedPacketInfo{{PacketNumber: 3, BytesAcked: 1436}}, nil)
	if rate := s.PolicerPacingRate(); rate != 0 {
		t.Fatalf("expected PolicerPacingRate=0 after leaving policer mode, got %d", rate)
	}
}

func TestJitteryPhysicalLossDoesNotCollapseStartupOrProbeBW(t *testing.T) {
	s := NewSender(Config{IsServer: true, Priority: PriorityZeroRetx})
	// Simulate ±50ms jitter link: initial handshake RTT=150ms, then a lucky low-jitter ACK
	// drops minRTT to 85ms while active srtt stays ~160ms with 5% physical loss.
	rtt := &fakeRTT{minRTT: 150 * time.Millisecond, latest: 150 * time.Millisecond, srtt: 150 * time.Millisecond}
	s.SetRTTStatsProvider(rtt)
	s.OnOWDFeedback(50) // symmetric jitter inflates median OWD to ~50ms even at zero queue

	now := monotime.Now()
	s.OnPacketSent(now, 64*1200, 1, 1200, true)
	s.OnCongestionEventEx(64*1200, now.Add(150*time.Millisecond),
		[]congestion.AckedPacketInfo{{PacketNumber: 1, BytesAcked: 1200}}, nil)

	// Downward minRTT shift (150ms -> 85ms) during Startup must fold into startupBaseQ so
	// Startup CWND gets bounded headroom past 2.0*85ms=170ms instead of starving at 5 Mbps!
	rtt.minRTT = 85 * time.Millisecond
	rtt.latest = 85 * time.Millisecond
	rtt.srtt = 160 * time.Millisecond
	s.OnPacketSent(now.Add(151*time.Millisecond), 64*1200, 2, 1200, true)
	s.OnCongestionEventEx(64*1200, now.Add(300*time.Millisecond),
		[]congestion.AckedPacketInfo{{PacketNumber: 2, BytesAcked: 1200}}, nil)

	s.mu.Lock()
	// currentQueueMsLocked must cap symmetric 50ms OWD jitter by round-min RTT queue (5ms)!
	qMin := s.currentQueueMsLocked(90*time.Millisecond, 85*time.Millisecond)
	baseQ := s.startupBaseQ
	s.resetBWToLocked(10_000_000) // 80 Mbps
	cwnd := s.getCwndLocked()
	s.mu.Unlock()

	if qMin > 10 {
		t.Fatalf("currentQueueMsLocked failed to strip symmetric OWD jitter using roundMinRTT: got %dms", qMin)
	}
	if baseQ < 50 {
		t.Fatalf("downward minRTT shift in Startup did not update startupBaseQ: got %dms want >= 50ms", baseQ)
	}
	// With srtt=160ms, CWND must exceed 1.25 * 160ms * 10MB/s = 2.0 MB so Startup can grow >1.25x.
	if cwnd < 2_000_000 {
		t.Fatalf("Startup CWND starved on ±50ms jitter (minRTT=85ms, srtt=160ms): got %d want >= 2000000", cwnd)
	}

	// In ProbeBW with confirmed 5% physical loss (learned during Drain/Startup) and 50ms HOL jitter,
	// 5% wire loss must NOT trigger a false congTailDrop collapse.
	s.mu.Lock()
	s.minRTT = 85 * time.Millisecond
	s.minRTTStamp = now.Add(400 * time.Millisecond)
	s.physLossEst = 0.05
	s.resetBWToLocked(24_000_000) // 192 Mbps
	s.enterProbeBWLocked(now.Add(400 * time.Millisecond))
	s.probeAt = now.Add(30 * time.Second)
	for r := range 6 {
		s.roundAcked = 95
		s.roundLost = 5
		pace := uint64(float64(s.maxBWBps) * s.pacingGain)
		s.pacingBps.Store(pace)
		s.lastRoundDeliv = (pace * 95) / 100
		s.stepRoundLocked(now.Add(time.Duration(500+r*160)*time.Millisecond), congestion.PacketNumber(100+r),
			2_500_000, s.minRTT, rtt.srtt, 160*time.Millisecond, 50, 14, 32, 0.05, true)
	}
	gotBW := s.maxBWBps
	congDrop := s.congDropAtm.Load()
	s.mu.Unlock()

	if gotBW < 22_000_000 {
		t.Fatalf("5%% physical loss + 50ms jitter falsely collapsed ProbeBW rate to %d B/s", gotBW)
	}
	if congDrop {
		t.Fatal("5%% physical loss matching baseline physLossEst falsely set InCongestionTailDrop")
	}
}

func TestPolicerCruiseExposesPersistentPhysicalLossWhileSuppressingCleanJitter(t *testing.T) {
	s := NewSender(Config{IsServer: true, Priority: PriorityZeroRetx})
	rtt := &fakeRTT{minRTT: 20 * time.Millisecond, latest: 20 * time.Millisecond, srtt: 20 * time.Millisecond}
	s.SetRTTStatsProvider(rtt)
	s.OnOWDFeedback(0)

	now := monotime.Now()
	s.mu.Lock()
	s.minRTT = 20 * time.Millisecond
	s.minRTTStamp = now
	s.inPolicer = true
	s.policerLockBW = 60_000_000 // 480 Mbps
	s.resetBWToLocked(60_000_000)
	s.enterProbeBWLocked(now)
	s.probeAt = now.Add(30 * time.Second)

	// 1. Clean Cruise with a single sporadic 1-pkt jitter drop (0.2%) keeps congDropAtm=true (no FEC wake-up).
	s.roundAcked, s.roundLost = 499, 1
	s.pacingBps.Store(60_000_000)
	s.lastRoundDeliv = 59_800_000
	s.stepRoundLocked(now.Add(20*time.Millisecond), 100, 1_200_000, s.minRTT, rtt.srtt, rtt.latest, 0, 8, 26, 0.002, true)
	cleanSuppress := s.congDropAtm.Load()

	// 2. Two consecutive Cruise rounds with persistent 2% physical loss expose loss to FEC (congDropAtm=false).
	for r := range 2 {
		s.roundAcked, s.roundLost = 98, 2
		s.lastRoundDeliv = 58_800_000
		s.stepRoundLocked(now.Add(time.Duration(40+r*20)*time.Millisecond), congestion.PacketNumber(200+r),
			1_200_000, s.minRTT, rtt.srtt, rtt.latest, 0, 8, 26, 0.02, true)
	}
	physExposed := !s.congDropAtm.Load()

	// 3. Three consecutive 0%-loss Cruise rounds restore clean policer suppression (congDropAtm=true).
	for r := range 3 {
		s.roundAcked, s.roundLost = 100, 0
		s.lastRoundDeliv = 60_000_000
		s.stepRoundLocked(now.Add(time.Duration(80+r*20)*time.Millisecond), congestion.PacketNumber(300+r),
			1_200_000, s.minRTT, rtt.srtt, rtt.latest, 0, 8, 26, 0.0, true)
	}
	restoredSuppress := s.congDropAtm.Load()
	s.mu.Unlock()

	if !cleanSuppress {
		t.Fatal("clean policer Cruise sporadic 0.2% drop should keep FEC suppressed")
	}
	if !physExposed {
		t.Fatal("persistent 2% physical loss during locked policer Cruise must expose loss to FEC (congDropAtm=false)")
	}
	if !restoredSuppress {
		t.Fatal("3 clean 0%-loss policer Cruise rounds should re-suppress sporadic policer edge jitter")
	}
}

func TestRound0ACKTrainPreventsHighRTTStartupCollapse(t *testing.T) {
	// 1. Fast 500 Mbps link with 220ms RTT: 64-pkt Round-0 flight paced over 20ms must
	// measure ~30 Mbps via ACK-train dispersion rather than collapsing to 76KB/220ms = 2.8 Mbps!
	sFast := NewSender(Config{IsServer: true, Priority: PriorityZeroRetx})
	rttFast := &fakeRTT{minRTT: 220 * time.Millisecond, latest: 220 * time.Millisecond, srtt: 220 * time.Millisecond}
	sFast.SetRTTStatsProvider(rttFast)
	sFast.OnOWDFeedback(0)

	t0 := monotime.Now()
	const pkts = 64
	for i := range pkts {
		sentAt := t0.Add(time.Duration(i) * 312 * time.Microsecond) // ~20ms total send span
		sFast.OnPacketSent(sentAt, congestion.ByteCount(i+1)*1200, congestion.PacketNumber(i+1), 1200, true)
	}
	// ACKs arrive in pairs spaced at the same 312us/pkt cadence starting at t0 + 220ms.
	for i := 0; i < pkts; i += 2 {
		ackAt := t0.Add(220*time.Millisecond + time.Duration(i+1)*312*time.Microsecond)
		sFast.OnCongestionEventEx(congestion.ByteCount(pkts-i)*1200, ackAt, []congestion.AckedPacketInfo{
			{PacketNumber: congestion.PacketNumber(i + 1), BytesAcked: 1200},
			{PacketNumber: congestion.PacketNumber(i + 2), BytesAcked: 1200},
		}, nil)
	}
	snapFast := sFast.Snapshot()
	if snapFast.MaxBWBps < 3_000_000 { // >= 24 Mbps (vs old collapsed 2.8 Mbps!)
		t.Fatalf("Round-0 ACK-train failed to prevent 220ms RTT Startup collapse: got MaxBWBps=%d B/s", snapFast.MaxBWBps)
	}

	// 2. Slow 5 Mbps (625 KB/s) bottleneck with 220ms RTT: ACKs stretch to ~123ms span so
	// ACK-train must measure ~5 Mbps with ZERO overshoot!
	sSlow := NewSender(Config{IsServer: true, Priority: PriorityZeroRetx})
	sSlow.SetRTTStatsProvider(rttFast)
	sSlow.OnOWDFeedback(0)
	for i := range pkts {
		sentAt := t0.Add(time.Duration(i) * 312 * time.Microsecond)
		sSlow.OnPacketSent(sentAt, congestion.ByteCount(i+1)*1200, congestion.PacketNumber(i+1), 1200, true)
	}
	for i := 0; i < pkts; i += 2 {
		// 1200B / 625KB/s = 1.92ms per packet exit spacing from 5 Mbps bottleneck.
		ackAt := t0.Add(220*time.Millisecond + time.Duration(i+1)*1920*time.Microsecond)
		sSlow.OnCongestionEventEx(congestion.ByteCount(pkts-i)*1200, ackAt, []congestion.AckedPacketInfo{
			{PacketNumber: congestion.PacketNumber(i + 1), BytesAcked: 1200},
			{PacketNumber: congestion.PacketNumber(i + 2), BytesAcked: 1200},
		}, nil)
	}
	snapSlow := sSlow.Snapshot()
	if snapSlow.MaxBWBps < 450_000 || snapSlow.MaxBWBps > 750_000 {
		t.Fatalf("slow 5 Mbps bottleneck ACK-train misestimated rate: got %d B/s (want ~625000)", snapSlow.MaxBWBps)
	}

	// 3. Compressed reverse ACKs (ackSpan < sendSpan/2) must NOT inflate bandwidth!
	sComp := NewSender(Config{IsServer: true, Priority: PriorityZeroRetx})
	sComp.SetRTTStatsProvider(rttFast)
	sComp.OnOWDFeedback(0)
	for i := range pkts {
		sentAt := t0.Add(time.Duration(i) * 312 * time.Microsecond)
		sComp.OnPacketSent(sentAt, congestion.ByteCount(i+1)*1200, congestion.PacketNumber(i+1), 1200, true)
	}
	sComp.OnCongestionEventEx(pkts*1200, t0.Add(220*time.Millisecond),
		[]congestion.AckedPacketInfo{{PacketNumber: 1, BytesAcked: 1200}}, nil)
	rest := make([]congestion.AckedPacketInfo, 0, pkts-1)
	for i := 1; i < pkts; i++ {
		rest = append(rest, congestion.AckedPacketInfo{PacketNumber: congestion.PacketNumber(i + 1), BytesAcked: 1200})
	}
	// All remaining 63 packets compressed into 2ms (< sendSpan/2 = 10ms) -> rejected!
	sComp.OnCongestionEventEx((pkts-1)*1200, t0.Add(222*time.Millisecond), rest, nil)
	if snapComp := sComp.Snapshot(); snapComp.MaxBWBps > 1_000_000 {
		t.Fatalf("compressed ACKs inflated Round-0 MaxBWBps to %d B/s", snapComp.MaxBWBps)
	}
}

func TestHighPhysicalLoss15PctDoesNotTriggerPolicerCollapse(t *testing.T) {
	s := NewSender(Config{IsServer: true, Priority: PriorityZeroRetx})
	rtt := &fakeRTT{minRTT: 120 * time.Millisecond, latest: 121 * time.Millisecond, srtt: 121 * time.Millisecond}
	s.SetRTTStatsProvider(rtt)
	s.OnOWDFeedback(0)

	now := monotime.Now()
	s.mu.Lock()
	s.minRTT = 120 * time.Millisecond
	s.minRTTStamp = now
	s.state = StateStartup
	// Simulate 4 Startup rounds growing cleanly at 15% persistent physical loss (3M -> 7M -> 16M -> 24M),
	// followed by 4 steady ProbeBW Cruise rounds at 24 MB/s with 15% physical loss.
	rates := []uint64{3_000_000, 7_000_000, 16_000_000, 24_000_000}
	for r, deliv := range rates {
		pace := uint64(float64(deliv) / 0.85)
		s.pacingBps.Store(pace)
		s.resetBWToLocked(deliv)
		s.lastRoundDeliv = deliv
		s.roundAcked, s.roundLost = 85, 15
		s.stepRoundLocked(now.Add(time.Duration(r+1)*120*time.Millisecond), congestion.PacketNumber(100+r*100),
			congestion.ByteCount(float64(deliv)*0.12), s.minRTT, rtt.srtt, rtt.latest, 0, 18, 36, 0.15, true)
	}
	s.enterProbeBWLocked(now.Add(600 * time.Millisecond))
	s.probeAt = now.Add(30 * time.Second)
	for r := range 4 {
		s.pacingBps.Store(24_000_000)
		s.lastRoundDeliv = 20_400_000 // 85% of 24 MB/s
		s.roundAcked, s.roundLost = 85, 15
		s.stepRoundLocked(now.Add(time.Duration(720+r*120)*time.Millisecond), congestion.PacketNumber(600+r*100),
			congestion.ByteCount(24_000_000*0.12), s.minRTT, rtt.srtt, rtt.latest, 0, 18, 36, 0.15, true)
	}
	inPol := s.inPolicer
	bw := s.maxBWBps
	phys := s.physLossEst
	s.mu.Unlock()

	if inPol {
		t.Fatalf("15%% pure physical loss falsely triggered inPolicer (bw=%d phys=%.3f)", bw, phys)
	}
	if bw < 20_000_000 || phys < 0.10 {
		t.Fatalf("15%% pure physical loss collapsed bw=%d or failed to learn phys=%.3f", bw, phys)
	}
}

func TestProbeBWSubUpEscalatesToStartupAndIdleResumeAndSmartProbeRTT(t *testing.T) {
	s := NewSender(Config{IsServer: true, Priority: PriorityZeroRetx})
	rtt := &fakeRTT{minRTT: 80 * time.Millisecond, latest: 81 * time.Millisecond, srtt: 81 * time.Millisecond}
	s.SetRTTStatsProvider(rtt)
	s.OnOWDFeedback(1)

	now := monotime.Now()
	s.mu.Lock()
	s.minRTT = 80 * time.Millisecond
	s.minRTTStamp = now
	s.resetBWToLocked(10_000_000) // 80 Mbps
	s.enterProbeBWLocked(now)
	// 1. Clean ProbeBW subUp absorbing +25% with zero loss & low queue must escalate to StateStartup!
	s.subState = subUp
	s.upRounds = 1
	s.fullBW = 10_000_000
	s.pacingGain = probeUpGain
	s.pacingBps.Store(12_500_000)
	s.resetBWToLocked(12_500_000)
	s.lastRoundDeliv = 12_500_000
	s.roundAcked, s.roundLost = 100, 0
	s.stepRoundLocked(now.Add(80*time.Millisecond), 200, 1_000_000, s.minRTT, rtt.srtt, rtt.latest, 1, 12, 30, 0, true)
	escalated := s.state == StateStartup
	s.mu.Unlock()
	if !escalated {
		t.Fatalf("expected clean +25%% ProbeBW subUp to escalate to StateStartup, got %s", s.Snapshot().State)
	}

	// 2. Idle resume >= 1.5s in ProbeBW must pull probeAt forward to <= 300ms.
	s.mu.Lock()
	s.enterProbeBWLocked(now)
	s.probeAt = now.Add(5 * time.Second)
	s.lastSendActiveAt = now
	s.mu.Unlock()
	resumeAt := now.Add(2 * time.Second)
	s.OnPacketSent(resumeAt, 1400, 500, 1400, true)
	s.mu.Lock()
	wait := s.probeAt.Sub(resumeAt)
	s.mu.Unlock()
	if wait > 300*time.Millisecond {
		t.Fatalf("idle resume did not pull probeAt forward: wait=%v (want <= 300ms)", wait)
	}

	// 3. ProbeRTT skips at most 1 consecutive blackout when queue<=2ms and latestRTT~=minRTT,
	// then MUST enter StateProbeRTT on the next 10s expiry so minRTT / OWD baselines cannot freeze.
	s.mu.Lock()
	s.enterProbeBWLocked(resumeAt)
	s.minRTTStamp = resumeAt
	s.probeRTTSkips = 0
	s.probeAt = resumeAt.Add(30 * time.Second)
	later := resumeAt.Add(probeRTTInterval + time.Second)
	s.roundAcked, s.roundLost = 100, 0
	s.lastRoundDeliv = s.maxBWBps
	s.stepRoundLocked(later, 600, 1_000_000, s.minRTT, rtt.srtt, rtt.latest, 1, 12, 30, 0, true)
	skippedOnce := s.state == StateProbeBW && s.minRTTStamp == later && s.probeRTTSkips == 1
	later2 := later.Add(probeRTTInterval + time.Second)
	s.stepRoundLocked(later2, 700, 1_000_000, s.minRTT, rtt.srtt, rtt.latest, 1, 12, 30, 0, true)
	enteredSecond := s.state == StateProbeRTT
	s.mu.Unlock()
	if !skippedOnce {
		t.Fatalf("ProbeRTT should skip 1 blackout when queue<=2ms and latestRTT~=minRTT, got state=%s", s.Snapshot().State)
	}
	if !enteredSecond {
		t.Fatalf("ProbeRTT must NOT skip more than 1 consecutive cycle (risk of freezing minRTT/OWD), got state=%s", s.Snapshot().State)
	}

	// 4. StateDrain must exit immediately per-ACK once postInFlight <= BDP (without waiting a full RTT).
	s.mu.Lock()
	s.enterDrainLocked()
	s.roundEndPN = 9999 // round NOT ending on this ACK
	s.mu.Unlock()
	s.OnPacketSent(later2, 1400, 700, 1400, true)
	s.OnCongestionEventEx(2800, later2.Add(10*time.Millisecond),
		[]congestion.AckedPacketInfo{{PacketNumber: 700, BytesAcked: 1400}}, nil)
	if st := s.Snapshot().State; st != "probe_bw" {
		t.Fatalf("StateDrain failed to exit immediately per-ACK when postInFlight <= BDP, got %s", st)
	}
}

func TestColdWakeupCompressedRound0HoldsRound1InitPaceAnd20PctLossSurvives(t *testing.T) {
	// 1. Cold ARP / RRC wakeup: Round 0 sends 48 pkts over 24ms, ACKs return compressed in 1ms
	// with zero loss & zero queue -> MaxBWBps stays honest, but Round-1 pacing holds initBps
	// instead of collapsing to 1-2 Mbps!
	s := NewSender(Config{IsServer: false, Priority: PriorityZeroRetx})
	rtt := &fakeRTT{minRTT: 220 * time.Millisecond, latest: 220 * time.Millisecond, srtt: 220 * time.Millisecond}
	s.SetRTTStatsProvider(rtt)
	s.OnOWDFeedback(0)

	t0 := monotime.Now()
	const pkts = 48
	for i := range pkts {
		s.OnPacketSent(t0.Add(time.Duration(i)*500*time.Microsecond), congestion.ByteCount(i+1)*1200, congestion.PacketNumber(i+1), 1200, true)
	}
	s.OnCongestionEventEx(pkts*1200, t0.Add(440*time.Millisecond),
		[]congestion.AckedPacketInfo{{PacketNumber: 1, BytesAcked: 1200}}, nil)
	rest := make([]congestion.AckedPacketInfo, 0, pkts-1)
	for i := 1; i < pkts; i++ {
		rest = append(rest, congestion.AckedPacketInfo{PacketNumber: congestion.PacketNumber(i + 1), BytesAcked: 1200})
	}
	s.OnCongestionEventEx((pkts-1)*1200, t0.Add(441*time.Millisecond), rest, nil)
	snap := s.Snapshot()
	if snap.MaxBWBps > 1_000_000 {
		t.Fatalf("compressed Round-0 should not inflate MaxBWBps, got %d", snap.MaxBWBps)
	}
	if snap.PacingBps < s.initBps {
		t.Fatalf("lossless zero-queue wakeup Round-0 collapsed Round-1 PacingBps=%d below initBps=%d", snap.PacingBps, s.initBps)
	}

	// 2. 20% physical loss with a binomial 26% spike during ProbeBW subUp must NOT lock inPolicer!
	s2 := NewSender(Config{IsServer: true, Priority: PriorityZeroRetx})
	rtt2 := &fakeRTT{minRTT: 120 * time.Millisecond, latest: 120 * time.Millisecond, srtt: 120 * time.Millisecond}
	s2.SetRTTStatsProvider(rtt2)
	s2.OnOWDFeedback(0)
	now := monotime.Now()
	s2.mu.Lock()
	s2.minRTT = 120 * time.Millisecond
	s2.minRTTStamp = now
	s2.state = StateStartup
	// Round 0 at 20% physical loss must NOT trigger policerBurstDrop or blind FEC.
	s2.roundCount = 1
	s2.pacingBps.Store(4_000_000)
	s2.lastRoundDeliv = 3_200_000
	s2.roundAcked, s2.roundLost = 80, 20
	s2.stepRoundLocked(now.Add(120*time.Millisecond), 100, 400_000, s2.minRTT, rtt2.srtt, rtt2.latest, 0, 18, 36, 0.20, true)
	r0Cong := s2.congDropAtm.Load()
	r0Phys := s2.physLossEst
	// Cruise + ProbeUp with 26% binomial spike while delivery still scales above fullBW*1.08.
	s2.enterProbeBWLocked(now.Add(240 * time.Millisecond))
	s2.resetBWToLocked(20_000_000)
	s2.subState = subUp
	s2.upRounds = 1
	s2.fullBW = 18_000_000
	s2.pacingBps.Store(25_000_000)
	s2.lastRoundDeliv = 19_600_000 // > 18M * 1.08 = 19.44M
	s2.roundAcked, s2.roundLost = 74, 26
	s2.stepRoundLocked(now.Add(360*time.Millisecond), 300, 2_400_000, s2.minRTT, rtt2.srtt, rtt2.latest, 0, 18, 36, 0.26, true)
	inPol := s2.inPolicer
	s2.mu.Unlock()
	if r0Cong || r0Phys < 0.12 {
		t.Fatalf("Round-0 20%% physical loss falsely triggered policerBurstDrop/congDrop=%v or missed phys=%.3f", r0Cong, r0Phys)
	}
	if inPol {
		t.Fatal("20% physical loss with 26% ProbeUp binomial spike falsely locked inPolicer")
	}

	// 3. Mid-round Startup queue growth must ease pacing & exit to Drain even while roundMinRTT == minRTT.
	s3 := NewSender(Config{IsServer: true, Priority: PriorityZeroRetx})
	rtt3 := &fakeRTT{minRTT: 100 * time.Millisecond, latest: 100 * time.Millisecond, srtt: 100 * time.Millisecond}
	s3.SetRTTStatsProvider(rtt3)
	s3.OnOWDFeedback(0)
	t3 := monotime.Now()
	s3.mu.Lock()
	s3.minRTT = 100 * time.Millisecond
	s3.minRTTStamp = t3
	s3.roundCount = 2
	s3.roundEndPN = 9999
	s3.roundMinRTT = 100 * time.Millisecond // packet #1 of round saw empty queue!
	s3.startupBaseQ = 0
	s3.resetBWToLocked(10_000_000)
	s3.mu.Unlock()
	// Now mid-round queue grows to 45ms (> highQ=33ms): pacing must ease to ~1.15x.
	rtt3.latest = 145 * time.Millisecond
	rtt3.srtt = 145 * time.Millisecond
	s3.OnOWDFeedback(45)
	s3.OnPacketSent(t3, 1400, 10, 1400, true)
	s3.OnCongestionEventEx(200_000, t3.Add(145*time.Millisecond),
		[]congestion.AckedPacketInfo{{PacketNumber: 10, BytesAcked: 1400}}, nil)
	if pace := s3.Snapshot().PacingBps; pace > 13_000_000 {
		t.Fatalf("mid-round Startup queue > highQ failed to ease pacing while roundMinRTT==minRTT: pace=%d", pace)
	}
	// Now mid-round queue jumps to 80ms (> 2*highQ=66ms): must immediately enter Drain!
	rtt3.latest = 180 * time.Millisecond
	rtt3.srtt = 180 * time.Millisecond
	s3.OnOWDFeedback(80)
	s3.OnPacketSent(t3.Add(5*time.Millisecond), 1400, 11, 1400, true)
	s3.OnCongestionEventEx(200_000, t3.Add(185*time.Millisecond),
		[]congestion.AckedPacketInfo{{PacketNumber: 11, BytesAcked: 1400}}, nil)
	if st := s3.Snapshot().State; st != "drain" {
		t.Fatalf("mid-round Startup queue > 2*highQ failed to enter drain while roundMinRTT==minRTT: state=%s", st)
	}

	// 4. Inside inPolicer Cruise, if a rate cut reduces delivery proportionally without reducing
	// loss rate, CC must recognize physical loss and restore policerLockBW instead of ratcheting x0.85 -> 0.
	s4 := NewSender(Config{IsServer: true, Priority: PriorityZeroRetx})
	rtt4 := &fakeRTT{minRTT: 60 * time.Millisecond, latest: 60 * time.Millisecond, srtt: 60 * time.Millisecond}
	s4.SetRTTStatsProvider(rtt4)
	s4.OnOWDFeedback(0)
	t4 := monotime.Now()
	s4.mu.Lock()
	s4.minRTT = 60 * time.Millisecond
	s4.minRTTStamp = t4
	s4.inPolicer = true
	s4.policerLockBW = 20_000_000
	s4.resetBWToLocked(20_000_000)
	s4.enterProbeBWLocked(t4)
	s4.probeAt = t4.Add(30 * time.Second)
	// Trigger Cruise cut from 20MB/s -> 17MB/s while physLossEst is stale at 0 and real physical loss is 20%.
	s4.policerStrikes = 1
	s4.pacingBps.Store(20_000_000)
	s4.prevRoundDeliv = 16_000_000
	s4.lastRoundDeliv = 16_000_000
	s4.roundAcked, s4.roundLost = 80, 20
	s4.stepRoundLocked(t4.Add(60*time.Millisecond), 100, 1_200_000, s4.minRTT, rtt4.srtt, rtt4.latest, 0, 9, 27, 0.20, true)
	// Next round at lowered 17MB/s: delivery drops proportionally to 13.6MB/s while loss stays 20%!
	s4.pacingBps.Store(s4.policerLockBW)
	s4.lastRoundDeliv = uint64(float64(s4.policerLockBW) * 0.80)
	s4.roundAcked, s4.roundLost = 80, 20
	s4.stepRoundLocked(t4.Add(120*time.Millisecond), 200, 1_000_000, s4.minRTT, rtt4.srtt, rtt4.latest, 0, 9, 27, 0.20, true)
	restoredBW := s4.policerLockBW
	learnedPhys := s4.physLossEst
	exposedPhys := s4.policerPhysLoss
	s4.mu.Unlock()
	if restoredBW < 19_000_000 || !exposedPhys || learnedPhys < 0.15 {
		t.Fatalf("inPolicer Cruise failed physical-loss invariance restore: bw=%d phys=%v est=%.2f", restoredBW, exposedPhys, learnedPhys)
	}
}

func TestLoss20PctFECHoldStartupAndLongCruiseNoDecay(t *testing.T) {
	// 1. Simulate Round-1 FEC-held low loss (1.8%) followed by Round-2 21.6% loss jump while
	// delivery scales up, then CWND-limited Round-3 -> growing Round-4: must NOT lock inPolicer!
	s := NewSender(Config{IsServer: true, Priority: PriorityZeroRetx})
	rtt := &fakeRTT{minRTT: 120 * time.Millisecond, latest: 121 * time.Millisecond, srtt: 121 * time.Millisecond}
	s.SetRTTStatsProvider(rtt)
	s.OnOWDFeedback(0)
	now := monotime.Now()
	s.mu.Lock()
	s.minRTT = 120 * time.Millisecond
	s.minRTTStamp = now
	s.state = StateStartup

	// R1: 1/56 lost (FEC held others), ACK-train saw 4.1 MB/s (32.8 Mbps), deliv=1.46 MB/s.
	s.roundCount = 1
	s.resetBWToLocked(4_100_000)
	s.pacingBps.Store(11_350_000)
	s.roundStartPacing = 11_350_000
	s.lastRoundDeliv = 1_460_000
	s.roundAcked, s.roundLost = 55, 1
	s.stepRoundLocked(now.Add(120*time.Millisecond), 100, 467_000, s.minRTT, rtt.srtt, rtt.latest, 0, 18, 36, 1.0/56.0, true)

	// R2: held losses surface -> 21.6% loss, deliv grows +69% (1.46 -> 2.48 MB/s).
	s.roundCount = 2
	s.lastRoundDeliv = 2_480_000
	s.roundAcked, s.roundLost = 305, 84
	s.stepRoundLocked(now.Add(240*time.Millisecond), 500, 665_000, s.minRTT, rtt.srtt, rtt.latest, 0, 18, 36, 84.0/389.0, true)

	// R3: deliv grows +73% (2.48 -> 4.28 MB/s) while CWND caps send rate well below 2.77x pacing.
	s.roundCount = 3
	s.lastRoundDeliv = 4_280_000
	s.roundAcked, s.roundLost = 430, 123
	s.stepRoundLocked(now.Add(360*time.Millisecond), 1050, 711_000, s.minRTT, rtt.srtt, rtt.latest, 0, 18, 36, 123.0/553.0, true)

	if s.inPolicer {
		s.mu.Unlock()
		t.Fatalf("20%% physical loss with R1 FEC hold falsely locked inPolicer (phys=%.3f)", s.physLossEst)
	}
	if s.physLossEst < 0.14 {
		s.mu.Unlock()
		t.Fatalf("expected physLossEst >= 0.14 by R3, got %.3f", s.physLossEst)
	}

	// 2. Long uncongested ProbeBW Cruise (25 rounds > 2*bwWindowRounds) at 20% physical loss
	// without probing must NOT decay maxBWBps geometrically via (1-p)^k.
	s.resetBWToLocked(24_000_000) // 192 Mbps
	s.enterProbeBWLocked(now.Add(500 * time.Millisecond))
	s.probeAt = now.Add(60 * time.Second)
	for r := range 25 {
		s.roundCount++
		pace := s.clampRate(uint64(float64(s.maxBWBps) * s.pacingGain))
		s.pacingBps.Store(pace)
		deliv := uint64(float64(pace) * 0.80)
		s.recordBWSampleLocked(deliv)
		s.lastRoundDeliv = deliv
		s.roundAcked, s.roundLost = 800, 200
		s.stepRoundLocked(now.Add(time.Duration(620+r*120)*time.Millisecond), congestion.PacketNumber(2000+r*1000),
			congestion.ByteCount(float64(pace)*0.12), s.minRTT, rtt.srtt, rtt.latest, 0, 18, 36, 0.20, true)
	}
	cruiseBW := s.maxBWBps
	s.mu.Unlock()
	if cruiseBW < 22_500_000 {
		t.Fatalf("25 rounds of 20%% physical-loss Cruise decayed maxBWBps to %d B/s (want >= 22.5 MB/s)", cruiseBW)
	}

	// 3. Even if inPolicer locked with confirmed physical loss, subUp must be able to climb
	// instead of being mathematically trapped by 1.12 * (1 - 0.20) < 1.05.
	s2 := NewSender(Config{IsServer: true, Priority: PriorityZeroRetx})
	s2.SetRTTStatsProvider(rtt)
	s2.OnOWDFeedback(0)
	s2.mu.Lock()
	s2.minRTT = 120 * time.Millisecond
	s2.minRTTStamp = now
	s2.inPolicer = true
	s2.policerPhysLoss = true
	s2.physLossEst = 0.20
	s2.policerLockBW = 10_000_000
	s2.policerPeakBW = 10_000_000
	s2.resetBWToLocked(10_000_000)
	s2.enterProbeBWLocked(now)
	s2.subState = subRefill
	s2.roundAcked, s2.roundLost = 80, 20
	s2.lastRoundDeliv = 8_000_000
	s2.stepRoundLocked(now.Add(120*time.Millisecond), 100, 1_200_000, s2.minRTT, rtt.srtt, rtt.latest, 0, 18, 36, 0.20, true)
	if s2.pacingGain < 1.18 {
		s2.mu.Unlock()
		t.Fatalf("inPolicer+policerPhysLoss subUp pacingGain=%.2f too low to climb under 20%% loss", s2.pacingGain)
	}
	s2.upRounds = 1
	probePace := uint64(float64(s2.policerLockBW) * s2.pacingGain) // 12 MB/s
	s2.pacingBps.Store(probePace)
	s2.lastRoundDeliv = uint64(float64(probePace) * 0.80) // 9.6 MB/s (> 10M * 0.80 * 1.05 = 8.4M)
	s2.roundAcked, s2.roundLost = 80, 20
	s2.stepRoundLocked(now.Add(240*time.Millisecond), 200, 1_400_000, s2.minRTT, rtt.srtt, rtt.latest, 0, 18, 36, 0.20, true)
	climbedBW := s2.policerLockBW
	s2.mu.Unlock()
	if climbedBW <= 10_500_000 {
		t.Fatalf("inPolicer+policerPhysLoss failed to climb on clean 20%%-loss probe: lockBW=%d", climbedBW)
	}
}

func TestHighBDPZeroLossMidRoundStartupExitPreservesBW(t *testing.T) {
	s := NewSender(Config{IsServer: true, Priority: PriorityZeroRetx})
	rtt := &fakeRTT{minRTT: 160 * time.Millisecond, latest: 160 * time.Millisecond, srtt: 160 * time.Millisecond}
	s.SetRTTStatsProvider(rtt)
	s.OnOWDFeedback(0)

	t0 := monotime.Now()
	s.mu.Lock()
	s.minRTT = 160 * time.Millisecond
	s.minRTTStamp = t0
	s.roundCount = 8
	s.roundEndPN = 99999
	s.startupBaseQ = 0
	s.resetBWToLocked(117_000_000) // 936 Mbps
	s.lastRoundDeliv = 73_500_000  // single stretched mid-round ACK (588 Mbps)
	s.mu.Unlock()

	// At 160ms RTT, queue > 2*highQ with ZERO drops must enter Drain BEFORE overflowing a
	// 1-BDP FIFO, WITHOUT slashing maxBWBps (936 Mbps) toward a single stretched 588 Mbps ACK sample.
	s.mu.Lock()
	_, highQ := s.queueThresholdsLocked(s.minRTT)
	s.mu.Unlock()
	triggerQ := highQ*2 + 5
	rtt.latest = s.minRTT + time.Duration(triggerQ)*time.Millisecond
	rtt.srtt = rtt.latest
	s.OnOWDFeedback(triggerQ)
	s.OnPacketSent(t0, 1400, 10, 1400, true)
	s.OnCongestionEventEx(20_000_000, t0.Add(rtt.latest),
		[]congestion.AckedPacketInfo{{PacketNumber: 10, BytesAcked: 1400}}, nil)
	snap := s.Snapshot()
	if snap.State != "drain" {
		t.Fatalf("expected Drain at %dms queue (> 2*highQ=%dms), got state=%s", triggerQ, highQ*2, snap.State)
	}
	if snap.MaxBWBps < 115_000_000 {
		t.Fatalf("zero-loss mid-round Startup exit slashed MaxBWBps from 117MB/s to %d B/s", snap.MaxBWBps)
	}
}

func TestFullDuplexRevQDrainPreventsBWOverestimateAndPreservesCWND(t *testing.T) {
	s := NewSender(Config{IsServer: true, Priority: PriorityZeroRetx})
	// Base RTT=60ms; reverse upload holds 71ms queue while forward has 11ms queue (srtt=142ms).
	rtt := &fakeRTT{minRTT: 60 * time.Millisecond, latest: 142 * time.Millisecond, srtt: 142 * time.Millisecond}
	s.SetRTTStatsProvider(rtt)
	s.OnOWDFeedback(11)

	t0 := monotime.Now()
	s.mu.Lock()
	s.minRTT = 60 * time.Millisecond
	s.minRTTStamp = t0
	s.resetBWToLocked(60_000_000) // 480 Mbps
	s.enterProbeBWLocked(t0)
	s.subState = subUp
	s.pacingGain = probeUpGain
	s.pacingBps.Store(75_000_000) // 600 Mbps probe on a 500 Mbps link
	s.mu.Unlock()

	// Seed deliveredAt/deliveredRevQ at t0 with revQ = 142 - 60 - 11 = 71ms.
	s.OnPacketSent(t0, 1400, 1, 1400, true)
	s.OnCongestionEventEx(1400, t0.Add(142*time.Millisecond),
		[]congestion.AckedPacketInfo{{PacketNumber: 1, BytesAcked: 1400}}, nil)

	// Send 10.3 MB over 137ms (600 Mbps pacing), arriving at receiver over 165ms (500 Mbps link).
	// Meanwhile reverse queue drains from 71ms -> 24ms (-47ms), compressing ackDt to 118ms!
	tSendStart := t0.Add(143 * time.Millisecond)
	s.OnPacketSent(tSendStart, 8_000_000, 2, 1400, true)
	s.OnPacketSent(tSendStart.Add(137*time.Millisecond), 8_000_000, 3, 10_300_000, true)

	rtt.latest = 118 * time.Millisecond
	rtt.srtt = 118 * time.Millisecond
	s.OnOWDFeedback(34) // 118 - 60 - 34 = 24ms revQ (dropped 47ms from 71ms!)
	s.OnCongestionEventEx(10_300_000, t0.Add(142*time.Millisecond+118*time.Millisecond),
		[]congestion.AckedPacketInfo{{PacketNumber: 3, BytesAcked: 10_300_000}}, nil)

	snap := s.Snapshot()
	// True link is 500 Mbps (62.5 MB/s); without revQ compensation, compressed ackDt=118ms
	// and sendDt=137ms would inflate MaxBWBps to 75 MB/s (600 Mbps).
	if snap.MaxBWBps > 66_000_000 {
		t.Fatalf("reverse-queue drain ACK compression inflated MaxBWBps to %d B/s (want <= 66 MB/s)", snap.MaxBWBps)
	}

	// Verify pipeRTTLocked still preserves reverse ACK delay when forward OWD >= highQ (27ms):
	// minRTT=60ms, fwdQ=40ms (>=27ms), revQ=100ms -> srtt=200ms -> pipeRTT must be ~160ms!
	rtt.latest = 200 * time.Millisecond
	rtt.srtt = 200 * time.Millisecond
	s.OnOWDFeedback(40)
	s.mu.Lock()
	s.enterProbeBWLocked(t0.Add(500 * time.Millisecond))
	pipeRTT := s.pipeRTTLocked(s.minRTT, rtt.srtt)
	// Verify rising forward OWD during Startup does NOT hallucinate upward revQ from median lag.
	s.lastOWDMs = 7
	s.lastRevQ = 0
	rtt.latest = 228 * time.Millisecond
	rtt.srtt = 228 * time.Millisecond
	s.owdMsAtom.Store(37)
	s.owdAtNs.Store(time.Now().UnixNano())
	s.owdAtRTTNs.Store(int64(228 * time.Millisecond))
	risingRevQ := s.currentRevQLocked(160*time.Millisecond, 228*time.Millisecond, 228*time.Millisecond)
	s.mu.Unlock()
	if pipeRTT < 150*time.Millisecond {
		t.Fatalf("pipeRTTLocked dropped reverse-path ACK delay when fwdQ>=highQ: got %v want ~160ms", pipeRTT)
	}
	if risingRevQ != 0 {
		t.Fatalf("rising forward OWD hallucinated revQ=%v on unidirectional path (want 0)", risingRevQ)
	}

	// Verify unidirectional lagging OWD (RTT rising 200ms -> 220ms while OWD catches up 0ms -> 60ms)
	// does NOT trigger revDrop ackDt inflation or deflate MaxBWBps.
	s2 := NewSender(Config{IsServer: true, Priority: PriorityZeroRetx})
	rtt2 := &fakeRTT{minRTT: 160 * time.Millisecond, latest: 200 * time.Millisecond, srtt: 200 * time.Millisecond}
	s2.SetRTTStatsProvider(rtt2)
	s2.OnOWDFeedback(0) // stale 0ms OWD while latestRTT is already 200ms
	s2.mu.Lock()
	s2.minRTT = 160 * time.Millisecond
	s2.minRTTStamp = t0
	s2.roundCount = 2
	s2.resetBWToLocked(100_000_000)
	s2.mu.Unlock()
	s2.OnPacketSent(t0, 1400, 1, 1400, true)
	s2.OnCongestionEventEx(1400, t0.Add(200*time.Millisecond),
		[]congestion.AckedPacketInfo{{PacketNumber: 1, BytesAcked: 1400}}, nil)
	s2.OnPacketSent(t0.Add(201*time.Millisecond), 16_000_000, 2, 1400, true)
	s2.OnPacketSent(t0.Add(201*time.Millisecond+100*time.Millisecond), 16_000_000, 3, 20_000_000, true)
	// Now OWD catches up to 60ms while latestRTT rises to 220ms (unidirectional forward queue growth).
	rtt2.latest = 220 * time.Millisecond
	rtt2.srtt = 220 * time.Millisecond
	s2.OnOWDFeedback(60)
	s2.OnCongestionEventEx(20_000_000, t0.Add(200*time.Millisecond+160*time.Millisecond),
		[]congestion.AckedPacketInfo{{PacketNumber: 3, BytesAcked: 20_000_000}}, nil)
	// 20 MB over 160ms = 125 MB/s; if stale 40ms revQ had inflated ackDt to 200ms, it would drop to 100 MB/s.
	if got := s2.Snapshot().MaxBWBps; got < 120_000_000 {
		t.Fatalf("unidirectional lagging OWD falsely inflated ackDt and deflated MaxBWBps to %d B/s (want ~125 MB/s)", got)
	}
}

func TestHighRateZeroLossPolicerBurstToCeilingJumpDoesNotPoisonPhysLoss(t *testing.T) {
	s := NewSender(Config{IsServer: true, Priority: PriorityZeroRetx})
	rtt := &fakeRTT{minRTT: 20 * time.Millisecond, latest: 21 * time.Millisecond, srtt: 21 * time.Millisecond}
	s.SetRTTStatsProvider(rtt)
	s.OnOWDFeedback(0)

	t0 := monotime.Now()
	s.mu.Lock()
	s.minRTT = 20 * time.Millisecond
	s.minRTTStamp = t0
	s.roundCount = 2
	s.prevRoundLoss = 0
	s.prevRoundDeliv = 15_000_000 // 120 Mbps clean Round 2
	s.resetBWToLocked(15_000_000)
	s.pacingBps.Store(40_000_000)
	s.roundStartPacing = 40_000_000

	// Round 3: 0% -> 10% burst clip at 450 Mbps (delivery grew > 1.25x, zero queue).
	// Must engage policerSmoothRounds, mute FEC (InCongDrop=true), and NOT poison physLossEst.
	s.roundCount = 3
	s.roundAcked = 90
	s.roundLost = 10
	s.lastRoundDeliv = 56_000_000
	s.stepRoundLocked(t0.Add(20*time.Millisecond), 100, 1_500_000,
		20*time.Millisecond, 21*time.Millisecond, 21*time.Millisecond, 1, 8, 26, 0.10, true)
	r3Smooth := s.policerSmoothRounds
	r3Phys := s.physLossEst
	r3Cong := s.congDropAtm.Load()

	// Round 4: micro-paced jump from 450 Mbps -> 900 Mbps hits 1000 Mbps policer ceiling (18% loss).
	// Single growing high-loss round after suddenStartupPolicerClip must NOT clear policerSmoothRounds
	// or poison physLossEst.
	s.roundCount = 4
	s.roundAcked = 82
	s.roundLost = 18
	s.roundStartPacing = 150_000_000
	s.pacingBps.Store(150_000_000)
	s.lastRoundDeliv = 112_000_000
	s.stepRoundLocked(t0.Add(40*time.Millisecond), 200, 2_500_000,
		20*time.Millisecond, 21*time.Millisecond, 21*time.Millisecond, 1, 8, 26, 0.18, true)
	r4Smooth := s.policerSmoothRounds
	r4Phys := s.physLossEst
	s.mu.Unlock()

	if r3Smooth == 0 || !r3Cong || r3Phys > 0.005 {
		t.Fatalf("Round 3 0%%->10%% policer burst clip failed to engage smooth/mute FEC: smooth=%d cong=%v phys=%.3f", r3Smooth, r3Cong, r3Phys)
	}
	if r4Smooth == 0 || r4Phys > 0.005 {
		t.Fatalf("Round 4 single burst->ceiling policer jump falsely cleared smooth or poisoned physLossEst: smooth=%d phys=%.3f", r4Smooth, r4Phys)
	}
}

func TestPolicerMidRoundMuteAndProbeBWSawtoothBurstConfirmation(t *testing.T) {
	// 1. Mid-round sudden 0% -> >=2% zero-queue policer burst clip must engage micro-pacing
	// and mute FEC IMMEDIATELY before the round ends (preventing baselinePhysLoss poisoning).
	s := NewSender(Config{IsServer: true, Priority: PriorityZeroRetx})
	rtt := &fakeRTT{minRTT: 20 * time.Millisecond, latest: 21 * time.Millisecond, srtt: 21 * time.Millisecond}
	s.SetRTTStatsProvider(rtt)
	s.OnOWDFeedback(0)

	t0 := monotime.Now()
	s.mu.Lock()
	s.minRTT = 20 * time.Millisecond
	s.minRTTStamp = t0
	s.roundCount = 3
	s.roundEndPN = 99999 // mid-round
	s.prevRoundLoss = 0
	s.resetBWToLocked(50_000_000)
	s.mu.Unlock()

	for i := 1; i <= 50; i++ {
		s.OnPacketSent(t0.Add(time.Duration(i)*100*time.Microsecond), 1_500_000, congestion.PacketNumber(i), 1400, true)
	}
	acked := make([]congestion.AckedPacketInfo, 0, 45)
	lost := make([]congestion.LostPacketInfo, 0, 5)
	for i := 1; i <= 50; i++ {
		if i%10 == 0 {
			lost = append(lost, congestion.LostPacketInfo{PacketNumber: congestion.PacketNumber(i), BytesLost: 1400})
		} else {
			acked = append(acked, congestion.AckedPacketInfo{PacketNumber: congestion.PacketNumber(i), BytesAcked: 1400})
		}
	}
	s.OnCongestionEventEx(1_500_000, t0.Add(21*time.Millisecond), acked, lost)
	if !s.InCongestionTailDrop() || s.PolicerPacingRate() == 0 {
		t.Fatalf("mid-round 0%%->10%% policer clip failed to mute FEC / engage micro-pacing: cong=%v pace=%d",
			s.InCongestionTailDrop(), s.PolicerPacingRate())
	}

	// 1b. Low-rate / app-limited 4 Mbps flow (e.g. Gate 1 UDP) experiencing a sudden 0% -> 6%
	// physical burst loss must NEVER trigger mid-round policer muting or blind FEC!
	sLow := NewSender(Config{IsServer: true, Priority: PriorityZeroRetx})
	rttLow := &fakeRTT{minRTT: 120 * time.Millisecond, latest: 121 * time.Millisecond, srtt: 121 * time.Millisecond}
	sLow.SetRTTStatsProvider(rttLow)
	sLow.OnOWDFeedback(0)
	sLow.mu.Lock()
	sLow.minRTT = 120 * time.Millisecond
	sLow.minRTTStamp = t0
	sLow.roundCount = 2
	sLow.roundEndPN = 99999
	sLow.prevRoundLoss = 0
	sLow.resetBWToLocked(500_000) // 4 Mbps
	sLow.pacingBps.Store(1_400_000)
	sLow.mu.Unlock()
	for i := 1; i <= 50; i++ {
		sLow.OnPacketSent(t0.Add(time.Duration(i)*2*time.Millisecond), 20*1200, congestion.PacketNumber(i), 1200, true)
	}
	lowAcked := make([]congestion.AckedPacketInfo, 0, 47)
	lowLost := make([]congestion.LostPacketInfo, 0, 3)
	for i := 1; i <= 50; i++ {
		if i <= 3 {
			lowLost = append(lowLost, congestion.LostPacketInfo{PacketNumber: congestion.PacketNumber(i), BytesLost: 1200})
		} else {
			lowAcked = append(lowAcked, congestion.AckedPacketInfo{PacketNumber: congestion.PacketNumber(i), BytesAcked: 1200})
		}
	}
	sLow.OnCongestionEventEx(20*1200, t0.Add(121*time.Millisecond), lowAcked, lowLost)
	if sLow.InCongestionTailDrop() || sLow.PolicerPacingRate() != 0 {
		t.Fatalf("low-rate 4 Mbps physical loss falsely triggered policer FEC mute: cong=%v pace=%d",
			sLow.InCongestionTailDrop(), sLow.PolicerPacingRate())
	}

	// 2. In ProbeBW, if turning micro-pacing off reproduces a zero-queue burst clip
	// (burstPolicerHits >= 2), CC must lock inPolicer permanently and keep FEC muted instead
	// of oscillating 2ms bursts <-> 4 smooth rounds.
	s2 := NewSender(Config{IsServer: true, Priority: PriorityZeroRetx})
	s2.SetRTTStatsProvider(rtt)
	s2.OnOWDFeedback(0)
	s2.mu.Lock()
	s2.minRTT = 20 * time.Millisecond
	s2.minRTTStamp = t0
	s2.roundCount = 5
	s2.prevRoundLoss = 0
	s2.resetBWToLocked(120_000_000) // 960 Mbps
	s2.enterProbeBWLocked(t0)
	s2.probeAt = t0.Add(30 * time.Second)
	s2.burstPolicerHits = 1 // Startup already observed 1 burst clip earlier
	s2.pacingBps.Store(120_000_000)
	s2.lastRoundDeliv = 108_000_000 // 10% unsmoothed burst drop
	s2.roundAcked, s2.roundLost = 90, 10
	s2.stepRoundLocked(t0.Add(40*time.Millisecond), 500, 2_400_000,
		20*time.Millisecond, 21*time.Millisecond, 21*time.Millisecond, 0, 8, 26, 0.10, true)
	locked := s2.inPolicer
	cong := s2.congDropAtm.Load()
	lockBW := s2.policerLockBW
	s2.mu.Unlock()
	if !locked || !cong || lockBW < 110_000_000 {
		t.Fatalf("repeated ProbeBW burst clip failed to confirm inPolicer cleanly: locked=%v cong=%v lockBW=%d", locked, cong, lockBW)
	}
}

func TestRound0BurstLossACKTrainPreventsLowRatePolicerCollapse(t *testing.T) {
	// 500 Mbps / 120ms RTT link experiencing a 22% Round-0 burst loss (e.g. GE burst=6):
	// Round-0 ACK-train dispersion must remain active (<=32% loss) so measured BW stays
	// ~28-30 Mbps instead of collapsing to CWND-diluted IW/120ms (~4 Mbps) and locking inPolicer.
	s := NewSender(Config{IsServer: true, Priority: PriorityZeroRetx})
	rtt := &fakeRTT{minRTT: 120 * time.Millisecond, latest: 121 * time.Millisecond, srtt: 121 * time.Millisecond}
	s.SetRTTStatsProvider(rtt)
	s.OnOWDFeedback(0)

	t0 := monotime.Now()
	const pkts = 64
	for i := range pkts {
		sentAt := t0.Add(time.Duration(i) * 312 * time.Microsecond)
		s.OnPacketSent(sentAt, congestion.ByteCount(i+1)*1200, congestion.PacketNumber(i+1), 1200, true)
	}
	// Drop a 14-packet burst (21.9% loss) in the middle; surviving 50 packets arrive over 20ms.
	for i := 0; i < pkts; i += 2 {
		ackAt := t0.Add(120*time.Millisecond + time.Duration(i+1)*312*time.Microsecond)
		var acked []congestion.AckedPacketInfo
		var lost []congestion.LostPacketInfo
		for j := i; j < i+2; j++ {
			pn := congestion.PacketNumber(j + 1)
			if j >= 20 && j < 34 {
				lost = append(lost, congestion.LostPacketInfo{PacketNumber: pn, BytesLost: 1200})
			} else {
				acked = append(acked, congestion.AckedPacketInfo{PacketNumber: pn, BytesAcked: 1200})
			}
		}
		s.OnCongestionEventEx(congestion.ByteCount(pkts-i)*1200, ackAt, acked, lost)
	}
	snap := s.Snapshot()
	if snap.InPolicer {
		t.Fatalf("Round-0 22%% burst loss falsely locked inPolicer: %+v", snap)
	}
	if snap.MaxBWBps < 2_500_000 { // >= 20 Mbps (vs collapsed 4 Mbps)
		t.Fatalf("Round-0 22%% burst loss collapsed MaxBWBps to %d B/s (want >= 2.5 MB/s)", snap.MaxBWBps)
	}
}

func TestInPolicerPhysLossClimbsUnderBinomialVariance(t *testing.T) {
	// On a 20 Mbps / 120ms / 20% physical-loss link (~135 pkts/round, sigma=3.4%),
	// a +1.2-sigma probe round (24% loss) must STILL climb policerLockBW instead of
	// being rejected by excessLoss < 2% or slashed by probeUpPolicer.
	s := NewSender(Config{IsServer: true, Priority: PriorityZeroRetx})
	rtt := &fakeRTT{minRTT: 120 * time.Millisecond, latest: 122 * time.Millisecond, srtt: 122 * time.Millisecond}
	s.SetRTTStatsProvider(rtt)
	s.OnOWDFeedback(0)

	now := monotime.Now()
	s.mu.Lock()
	s.minRTT = 120 * time.Millisecond
	s.minRTTStamp = now
	s.inPolicer = true
	s.policerPhysLoss = true
	s.physLossEst = 0.20
	s.policerLockBW = 1_600_000 // ~12.8 Mbps
	s.policerPeakBW = 1_600_000
	s.resetBWToLocked(1_600_000)
	s.enterProbeBWLocked(now)
	s.subState = subUp
	s.upRounds = 1
	s.pacingGain = 1.20
	probePace := uint64(float64(s.policerLockBW) * 1.20) // 1.92 MB/s
	s.pacingBps.Store(probePace)
	// 24% random loss (+4% binomial fluctuation above 20% mean): delivers 76% of 1.92 MB/s = 1.459 MB/s
	// (> 1.6 MB/s * 0.80 * 1.05 = 1.344 MB/s).
	s.lastRoundDeliv = uint64(float64(probePace) * 0.76)
	s.roundAcked, s.roundLost = 103, 32
	s.stepRoundLocked(now.Add(120*time.Millisecond), 200, 240_000, s.minRTT, rtt.srtt, rtt.latest, 0, 18, 36, 32.0/135.0, true)
	climbedBW := s.policerLockBW
	s.mu.Unlock()

	if climbedBW <= 1_650_000 {
		t.Fatalf("inPolicer+policerPhysLoss failed to climb under +4%% binomial variance: lockBW=%d", climbedBW)
	}
}

func TestStartupConfirmedRevQPreventsAsymmetricDuplexStarvation(t *testing.T) {
	// 1. Asymmetric full-duplex (500M DL + 100M UL, minRTT=60ms): UL saturates reverse path
	// to 120ms revQ (srtt=180ms) while DL forward OWD stays 1ms (< targetQ=9ms) across >=2
	// fresh OWD feedbacks. Startup CWND must expand to cover min(gain,1.45)*(minRTT+revQ)
	// while pipeRTTLocked remains pinned to minRTT.
	s := NewSender(Config{IsServer: true, Priority: PriorityZeroRetx})
	rtt := &fakeRTT{minRTT: 60 * time.Millisecond, latest: 180 * time.Millisecond, srtt: 180 * time.Millisecond}
	s.SetRTTStatsProvider(rtt)
	t0 := monotime.Now()
	s.mu.Lock()
	s.minRTT = 60 * time.Millisecond
	s.minRTTStamp = t0
	s.roundCount = 2
	s.resetBWToLocked(20_000_000) // 160 Mbps mid-Startup
	s.mu.Unlock()

	for i := range 2 {
		s.OnOWDFeedback(1)
		pn := congestion.PacketNumber(i + 1)
		s.OnPacketSent(t0.Add(time.Duration(i*30)*time.Millisecond), 2_000_000, pn, 1400, true)
		s.OnCongestionEventEx(2_000_000, t0.Add(time.Duration(180+i*30)*time.Millisecond),
			[]congestion.AckedPacketInfo{{PacketNumber: pn, BytesAcked: 1400}}, nil)
	}
	s.mu.Lock()
	pipeStartup := s.pipeRTTLocked(s.minRTT, rtt.srtt)
	cwndStartup := s.getCwndLocked()
	s.mu.Unlock()
	if pipeStartup != 60*time.Millisecond {
		t.Fatalf("pipeRTTLocked must remain at minRTT (60ms) in Startup, got %v", pipeStartup)
	}
	// Without revQ expansion, CWND would be 20MB/s * 0.06s * 2.0 = 2.4 MB (< 1.0x over 180ms = 3.6 MB!).
	// With confirmed revQ=119ms, CWND must be >= 20MB/s * 0.179s * 1.45 ~= 5.19 MB!
	if cwndStartup < 4_800_000 {
		t.Fatalf("confirmed asymmetric duplex revQ failed to prevent Startup CWND starvation: cwnd=%d", cwndStartup)
	}

	// 2. Symmetric jitter (minRTT=100ms, srtt=120ms, owd=20ms, latestRTT spikes to 140ms)
	// in bandwidth priority (targetQ=35ms) must NOT trigger startupRevQ expansion.
	sj := NewSender(Config{IsServer: true, Priority: PriorityBandwidth})
	rttJ := &fakeRTT{minRTT: 100 * time.Millisecond, latest: 140 * time.Millisecond, srtt: 120 * time.Millisecond}
	sj.SetRTTStatsProvider(rttJ)
	sj.mu.Lock()
	sj.minRTT = 100 * time.Millisecond
	sj.minRTTStamp = t0
	sj.roundCount = 2
	sj.resetBWToLocked(20_000_000)
	sj.mu.Unlock()
	for i := range 3 {
		sj.OnOWDFeedback(20)
		pn := congestion.PacketNumber(i + 1)
		sj.OnPacketSent(t0.Add(time.Duration(i*30)*time.Millisecond), 2_000_000, pn, 1400, true)
		sj.OnCongestionEventEx(2_000_000, t0.Add(time.Duration(140+i*30)*time.Millisecond),
			[]congestion.AckedPacketInfo{{PacketNumber: pn, BytesAcked: 1400}}, nil)
	}
	sj.mu.Lock()
	jitStreak := sj.startupRevQStreak
	sj.mu.Unlock()
	if jitStreak != 0 {
		t.Fatalf("symmetric jitter falsely triggered startupRevQStreak=%d (want 0)", jitStreak)
	}
}

func TestRound0MissedACKTrainDoesNotDeadlockAt135xCWND(t *testing.T) {
	// Real 200ms RTT high-speed link where Round 0 has compressed ACKs (ACK-train rejected):
	// Previously: maxBWBps collapsed to IW/220ms (~350 KB/s), Round 1 clamped gain=1.35 (~94KB),
	// growing <1.25x -> fullBWRounds=1 -> plateauCap=1.35 deadlocked Rounds 2-3 -> exited Startup
	// at <500 KB/s! Must now hold 2x IW CWND on Round 1, stay in Startup, and ramp cleanly >1 MB/s.
	s := NewSender(Config{IsServer: true, Priority: PriorityZeroRetx})
	rtt := &fakeRTT{minRTT: 200 * time.Millisecond, latest: 200 * time.Millisecond, srtt: 200 * time.Millisecond}
	s.SetRTTStatsProvider(rtt)
	s.OnOWDFeedback(0)

	t0 := monotime.Now()
	const r0Pkts = 64
	var pn congestion.PacketNumber
	for i := range r0Pkts {
		pn++
		s.OnPacketSent(t0.Add(time.Duration(i)*312*time.Microsecond), congestion.ByteCount(i+1)*1200, pn, 1200, true)
	}
	// Compressed Round-0 ACKs arrive in 2ms (< sendSpan/2) -> ACK-train skipped.
	s.OnCongestionEventEx(r0Pkts*1200, t0.Add(200*time.Millisecond),
		[]congestion.AckedPacketInfo{{PacketNumber: 1, BytesAcked: 1200}}, nil)
	rest := make([]congestion.AckedPacketInfo, 0, r0Pkts-1)
	for i := 2; i <= r0Pkts; i++ {
		rest = append(rest, congestion.AckedPacketInfo{PacketNumber: congestion.PacketNumber(i), BytesAcked: 1200})
	}
	s.OnCongestionEventEx((r0Pkts-1)*1200, t0.Add(202*time.Millisecond), rest, nil)

	r1Cwnd := s.GetCongestionWindow()
	if r1Cwnd < 128*congestion.InitialPacketSize {
		t.Fatalf("Round 1 CWND after compressed Round 0 too small: got %d want >= %d (2x IW)", r1Cwnd, 128*congestion.InitialPacketSize)
	}

	// Simulate Rounds 1, 2, 3 still receiving compressed ACKs (worst case: no ACK-train at all!).
	// Even without ACK-train, CWND must double each RTT (never locked at 1.35x plateauCap!) and stay in Startup.
	curTime := t0.Add(202 * time.Millisecond)
	for r := 1; r <= 3; r++ {
		cwnd := s.GetCongestionWindow()
		nPkts := max(int(cwnd/1200), 1)
		var acked []congestion.AckedPacketInfo
		for i := range nPkts {
			pn++
			s.OnPacketSent(curTime.Add(time.Duration(i)*100*time.Microsecond), congestion.ByteCount(i+1)*1200, pn, 1200, true)
			acked = append(acked, congestion.AckedPacketInfo{PacketNumber: pn, BytesAcked: 1200})
		}
		curTime = curTime.Add(200 * time.Millisecond)
		s.OnCongestionEventEx(cwnd, curTime, acked, nil)
	}
	snap := s.Snapshot()
	if snap.State != "startup" {
		t.Fatalf("compressed-ACK high-RTT cold start exited Startup prematurely at %d B/s (state=%s)", snap.MaxBWBps, snap.State)
	}
	if snap.MaxBWBps < 2_000_000 {
		t.Fatalf("compressed-ACK high-RTT cold start trapped below 2 MB/s after 3 RTTs: MaxBWBps=%d B/s", snap.MaxBWBps)
	}
}

func TestRound0ModerateJitterStillSamplesACKTrain(t *testing.T) {
	// 120ms RTT with 18ms normal jitter (targetQ=18ms, highQ=36ms): Round-0 ACK-train
	// must NOT be disabled by 18ms forward jitter and collapse to IW/RTT (~600 KB/s).
	s := NewSender(Config{IsServer: true, Priority: PriorityZeroRetx})
	rtt := &fakeRTT{minRTT: 120 * time.Millisecond, latest: 138 * time.Millisecond, srtt: 138 * time.Millisecond}
	s.SetRTTStatsProvider(rtt)
	s.OnOWDFeedback(18)

	t0 := monotime.Now()
	const pkts = 64
	for i := range pkts {
		s.OnPacketSent(t0.Add(time.Duration(i)*312*time.Microsecond), congestion.ByteCount(i+1)*1200, congestion.PacketNumber(i+1), 1200, true)
	}
	for i := 0; i < pkts; i += 2 {
		ackAt := t0.Add(138*time.Millisecond + time.Duration(i+1)*312*time.Microsecond)
		s.OnCongestionEventEx(congestion.ByteCount(pkts-i)*1200, ackAt, []congestion.AckedPacketInfo{
			{PacketNumber: congestion.PacketNumber(i + 1), BytesAcked: 1200},
			{PacketNumber: congestion.PacketNumber(i + 2), BytesAcked: 1200},
		}, nil)
	}
	if snap := s.Snapshot(); snap.MaxBWBps < 3_000_000 {
		t.Fatalf("18ms jitter disabled Round-0 ACK-train and collapsed MaxBWBps to %d B/s (want >= 3 MB/s)", snap.MaxBWBps)
	}
}

func TestLowRateProbeBWImmediatelyReentersStartupOnBulkDemand(t *testing.T) {
	// Reused connection stuck in low-rate ProbeBW Cruise (300 KB/s) after 1s of light pings
	// (sendGap=200ms < 1.5s, fullGap=1s >= 800ms): the instant bulk speedtest demand saturates
	// flight, must immediately jump to StateStartup with >= initBps/2 pacing (no ~1s <1M stall!).
	s := NewSender(Config{IsServer: true, Priority: PriorityZeroRetx})
	rtt := &fakeRTT{minRTT: 150 * time.Millisecond, latest: 152 * time.Millisecond, srtt: 151 * time.Millisecond}
	s.SetRTTStatsProvider(rtt)
	s.OnOWDFeedback(1)

	now := monotime.Now()
	s.mu.Lock()
	s.minRTT = 150 * time.Millisecond
	s.minRTTStamp = now
	s.resetBWToLocked(300_000) // 300 KB/s stale ProbeBW rate (< 1 MB/s)
	s.enterProbeBWLocked(now)
	s.probeAt = now.Add(1400 * time.Millisecond)
	s.lastFullFlightAt = now
	s.lastSendActiveAt = now
	s.mu.Unlock()

	// Send light 1-packet pings every 200ms for 1s (so sendGap stays 200ms < 1.5s!).
	for i := 1; i <= 5; i++ {
		s.OnPacketSent(now.Add(time.Duration(i*200)*time.Millisecond), 1200, congestion.PacketNumber(i), 1200, true)
	}
	// Now speedtest starts at t = +1050ms and fills flight past appLimitThreshold!
	s.OnPacketSent(now.Add(1050*time.Millisecond), 45_000, 10, 1200, true)

	snap := s.Snapshot()
	if snap.State != "startup" {
		t.Fatalf("low-rate ProbeBW Cruise failed to immediately re-enter Startup on bulk demand: state=%s pacing=%d", snap.State, snap.PacingBps)
	}
	if snap.PacingBps < s.initBps/2 {
		t.Fatalf("re-entered Startup pacing still too low: got %d want >= %d", snap.PacingBps, s.initBps/2)
	}
}

func TestProbeBWSubUpEscalatesUnderBaselinePhysicalLoss(t *testing.T) {
	// 2% random physical loss WAN link cleanly absorbing +25% ProbeBW_UP (zero excess loss,
	// low queue) must STILL escalate to StateStartup instead of requiring s.roundLost == 0.
	s := NewSender(Config{IsServer: true, Priority: PriorityZeroRetx})
	rtt := &fakeRTT{minRTT: 100 * time.Millisecond, latest: 102 * time.Millisecond, srtt: 101 * time.Millisecond}
	s.SetRTTStatsProvider(rtt)
	s.OnOWDFeedback(1)

	now := monotime.Now()
	s.mu.Lock()
	s.minRTT = 100 * time.Millisecond
	s.minRTTStamp = now
	s.physLossEst = 0.02
	s.resetBWToLocked(5_000_000)
	s.enterProbeBWLocked(now)
	s.subState = subUp
	s.upRounds = 1
	s.fullBW = 5_000_000
	s.pacingGain = probeUpGain
	s.pacingBps.Store(6_250_000)
	s.resetBWToLocked(6_125_000)
	s.lastRoundDeliv = 6_125_000
	s.roundAcked, s.roundLost = 98, 2 // 2% physical loss matching baseline (0% excess)
	s.stepRoundLocked(now.Add(100*time.Millisecond), 200, 625_000, s.minRTT, rtt.srtt, rtt.latest, 1, 15, 33, 0.02, true)
	escalated := s.state == StateStartup
	s.mu.Unlock()
	if !escalated {
		t.Fatalf("ProbeBW subUp failed to escalate under 2%% baseline physical loss: state=%s", s.Snapshot().State)
	}
}

func TestCarefulResumeSurvivesSmallPacketsAndSafeRetreatFloor(t *testing.T) {
	// 1. 15 small app-limited RTTs (TLS ServerHello + latency pings > bwWindowRounds=10)
	// must NOT burn Careful Resume or let bwRing[0] expire before the speedtest download starts!
	s := NewSender(Config{
		IsServer:    true,
		Priority:    PriorityZeroRetx,
		SeedSafeBps: 40_000_000, // 320 Mbps remembered
		SeedMinRTT:  120 * time.Millisecond,
	})
	rtt := &fakeRTT{minRTT: 120 * time.Millisecond, latest: 122 * time.Millisecond, srtt: 121 * time.Millisecond}
	s.SetRTTStatsProvider(rtt)
	s.OnOWDFeedback(1)

	now := monotime.Now()
	var pn congestion.PacketNumber
	for range 15 {
		pn++
		s.OnPacketSent(now, 1200, pn, 1200, true)
		now = now.Add(120 * time.Millisecond)
		s.OnCongestionEventEx(1200, now, []congestion.AckedPacketInfo{{PacketNumber: pn, BytesAcked: 1200}}, nil)
	}
	snap := s.Snapshot()
	if snap.State != "careful_resume" {
		t.Fatalf("15 small app-limited RTTs burned Careful Resume early: got state=%s", snap.State)
	}
	if snap.PacingBps < 25_000_000 { // 0.65 * 40 MB/s = 26 MB/s
		t.Fatalf("remembered bandwidth expired across 15 small RTTs: pacing=%d", snap.PacingBps)
	}

	// 2. First real bulk round validates Careful Resume and transitions seamlessly into Startup!
	var bulkAcked []congestion.AckedPacketInfo
	for i := range 40 {
		pn++
		s.OnPacketSent(now.Add(time.Duration(i)*100*time.Microsecond), congestion.ByteCount(i+1)*1400, pn, 1400, true)
		bulkAcked = append(bulkAcked, congestion.AckedPacketInfo{PacketNumber: pn, BytesAcked: 1400})
	}
	now = now.Add(120 * time.Millisecond)
	s.OnCongestionEventEx(40*1400, now, bulkAcked, nil)
	if st := s.Snapshot().State; st != "startup" {
		t.Fatalf("validated bulk round in Careful Resume should transition to startup, got %s", st)
	}

	// 3. Safe Retreat on rttBlown during a tiny app-limited packet must enter Drain WITHOUT
	// crushing MaxBWBps down to 25 KB/s (tiny 1-packet deliv).
	s2 := NewSender(Config{
		IsServer:    true,
		Priority:    PriorityZeroRetx,
		SeedSafeBps: 40_000_000,
		SeedMinRTT:  100 * time.Millisecond,
	})
	rtt2 := &fakeRTT{minRTT: 100 * time.Millisecond, latest: 280 * time.Millisecond, srtt: 280 * time.Millisecond}
	s2.SetRTTStatsProvider(rtt2)
	s2.OnOWDFeedback(180)
	t2 := monotime.Now()
	s2.OnPacketSent(t2, 1200, 1, 1200, true)
	s2.OnCongestionEventEx(1200, t2.Add(280*time.Millisecond),
		[]congestion.AckedPacketInfo{{PacketNumber: 1, BytesAcked: 1200}}, nil)
	snap2 := s2.Snapshot()
	if snap2.State != "drain" {
		t.Fatalf("expected Safe Retreat to drain on blown RTT, got %+v", snap2)
	}
	if snap2.MaxBWBps < s2.initBps/2 {
		t.Fatalf("Safe Retreat on tiny 1-pkt app-limited flight crushed MaxBWBps to %d (want >= %d)", snap2.MaxBWBps, s2.initBps/2)
	}
}
