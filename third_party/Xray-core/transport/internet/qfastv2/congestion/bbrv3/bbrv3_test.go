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
