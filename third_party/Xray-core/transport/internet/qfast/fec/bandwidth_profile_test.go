package fec

import (
	"net"
	"testing"
	"time"
)

func TestBandwidthFECProfileCleanZeroAndLeanCap(t *testing.T) {
	cfg := Config{Mode: ModeAuto, Profile: ProfileBandwidth}.normalized()
	ac := newAdaptiveController(cfg)
	d, p, ratio, _ := ac.current()
	if p != 0 || ratio != 1000 || d < 4 {
		t.Fatalf("expected clean cold start (P=0, ratio=1000), got %d:%d ratio=%d", d, p, ratio)
	}

	now := time.Now()
	ac.txBytesSinceIdle.Store(16 * 1024 * 1024)
	ac.ewmaPPS = 9000

	// Clean & mild micro-loss on bulk naturally yields P=0 (GSO) via marginal utility.
	for i := 0; i < 4; i++ {
		now = now.Add(150 * time.Millisecond)
		ac.recordTx(1350, 1350*1400)
		d, p, ratio, _ = ac.onFeedback(feedbackMsg{
			rawLossBps: 50, // 0.50%
			rxTotal:    1990,
			lostTotal:  10,
		}, now)
	}
	if p != 0 || ratio != 1000 || d < 28 {
		t.Fatalf("expected D>=28 P=0 at 0.5%% bulk loss in bandwidth tendency, got %d:%d ratio=%d", d, p, ratio)
	}

	// Verify zero-retx tendency chooses strictly higher parity than bandwidth under 5% loss,
	// and Gilbert-Elliott burstiness (meanBurst=3.0) increases parity continuously without lookup tables.
	dBW, pBW, _ := solveDynamicDP(dynamicFECInput{bias: TendencyBiasBandwidth, ewmaPPS: 9000, txBytesSinceIdle: 16 << 20, srtt: 160 * time.Millisecond, ewmaPhysLoss: 0.05, meanBurst: 1.0})
	dZR, pZR, _ := solveDynamicDP(dynamicFECInput{bias: TendencyBiasZeroRetx, ewmaPPS: 9000, txBytesSinceIdle: 16 << 20, srtt: 160 * time.Millisecond, ewmaPhysLoss: 0.05, meanBurst: 1.0})
	_, pZRBurst, _ := solveDynamicDP(dynamicFECInput{bias: TendencyBiasZeroRetx, ewmaPPS: 9000, txBytesSinceIdle: 16 << 20, srtt: 160 * time.Millisecond, ewmaPhysLoss: 0.05, meanBurst: 3.0})
	if dBW < 28 || dZR < 28 || pZR <= pBW || pZRBurst <= pZR {
		t.Fatalf("continuous utility monotonicity failed: bw=%d:%d zr=%d:%d zrBurst=%d", dBW, pBW, dZR, pZR, pZRBurst)
	}

	// Congestion loss separation: tail-drop loss during severe OWD bloat must NOT poison ewmaPhysLoss!
	acZR := newAdaptiveController(Config{Mode: ModeAuto, Profile: ProfileZeroRetx}.normalized())
	acZR.setQueueExcessFn(func() float64 { return 0.90 })
	acZR.txBytesSinceIdle.Store(8 << 20)
	acZR.ewmaPPS = 8000
	for i := 0; i < 6; i++ {
		now = now.Add(150 * time.Millisecond)
		acZR.recordTx(1200, 1200*1400)
		acZR.onFeedback(feedbackMsg{rawLossBps: 1500, rxTotal: 850, lostTotal: 150, owdDeltaMs: 260}, now)
	}
	snap := acZR.snapshotState()
	if snap.PhysLossBps > 50 {
		t.Fatalf("congestion tail-drop poisoned physLossBps: got %d want <=50", snap.PhysLossBps)
	}

	// Warm-seeding AdaptiveSnapshot (physLoss + burstLen) works immediately on packet 0.
	acWarm := newAdaptiveController(Config{Mode: ModeAuto, Profile: ProfileZeroRetx}.normalized())
	_, pWarm, _, _ := acWarm.seedAdaptiveState(AdaptiveSnapshot{PhysLossBps: 500, BurstLenX100: 280}, now)
	if pWarm < 2 {
		t.Fatalf("expected seeded bursty 5%% zero-retx controller to start with parity >=2, got %d", pWarm)
	}

	// High-BDP correlated burst loss (500M @ 120ms, meanBurst=3.0, 5.7% loss): bandwidth
	// tendency must enable burst-absorbing parity to prevent QUIC stream HOL-blocking collapse,
	// while still emitting strictly less parity than zero-retx.
	_, pBWBurst, _ := solveDynamicDP(dynamicFECInput{
		bias: TendencyBiasBandwidth, ewmaPPS: 44000, txBytesSinceIdle: 32 << 20,
		srtt: 120 * time.Millisecond, ewmaPhysLoss: 0.057, meanBurst: 3.0,
	})
	_, pZRBurst500, _ := solveDynamicDP(dynamicFECInput{
		bias: TendencyBiasZeroRetx, ewmaPPS: 44000, txBytesSinceIdle: 32 << 20,
		srtt: 120 * time.Millisecond, ewmaPhysLoss: 0.057, meanBurst: 3.0,
	})
	if pBWBurst < 5 || pBWBurst >= pZRBurst500 {
		t.Fatalf("expected high-BDP burst bandwidth parity in [5..%d), got %d", pZRBurst500, pBWBurst)
	}
}

func TestWritePacketGSOZeroParityEmitsOWDSample(t *testing.T) {
	srvRaw, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srvRaw.Close()
	cliRaw, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cliRaw.Close()

	pc := Wrap(cliRaw, Config{Mode: ModeAuto, Profile: ProfileBandwidth, FirstPktDup: false})
	defer pc.Close()
	// newTXPeer initializes lastOwdNs to time.Now(); backdate to trigger the periodic 100ms OWD sample immediately.
	pc.clientTX.lastOwdNs.Store(time.Now().Add(-2 * owdSendSpacing).UnixNano())

	// Send 4 segments of 1000 bytes each via GSO while P == 0.
	batch := make([]byte, 4000)
	for i := range batch {
		batch[i] = 0x40
	}
	if _, err := pc.WritePacketGSO(batch, srvRaw.LocalAddr(), 1000); err != nil {
		t.Fatalf("WritePacketGSO failed: %v", err)
	}

	_ = srvRaw.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, 2048)
	sawRawSeq := 0
	sawOWD := false
	for i := 0; i < 6; i++ {
		n, _, err := srvRaw.ReadFrom(buf)
		if err != nil {
			break
		}
		if n == owdFrameSize && buf[0] == (headerMagic|(frameFeedback<<frameTypeShift)|fbSubOwd) {
			sawOWD = true
		} else if n == HeaderSize+1000 && ((buf[0]>>frameTypeShift)&frameTypeMask) == frameRawSeq {
			sawRawSeq++
		}
	}
	if sawRawSeq != 4 {
		t.Fatalf("expected 4 RawSeq packets from GSO P==0 write, got %d", sawRawSeq)
	}
	if !sawOWD {
		t.Fatalf("expected forward OWD timestamp frame on GSO P==0 fast path (sawRawSeq=%d, batch=%v, raw=%T)", sawRawSeq, pc.batch != nil, pc.raw)
	}
}
