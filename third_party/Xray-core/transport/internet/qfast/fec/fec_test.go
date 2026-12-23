package fec

import (
	"bytes"
	"encoding/binary"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type lossyPacketConn struct {
	net.PacketConn
	mu      sync.Mutex
	dropFn  func(p []byte, seq int) bool
	txCount int
	maxSize atomic.Int64
	sizes   []int
}

func (l *lossyPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	l.mu.Lock()
	l.txCount++
	seq := l.txCount
	fn := l.dropFn
	l.sizes = append(l.sizes, len(p))
	l.mu.Unlock()
	for {
		cur := l.maxSize.Load()
		if int64(len(p)) <= cur || l.maxSize.CompareAndSwap(cur, int64(len(p))) {
			break
		}
	}
	if fn != nil && fn(p, seq) {
		return len(p), nil
	}
	return l.PacketConn.WriteTo(p, addr)
}

func udpPair(t *testing.T) (*net.UDPConn, *net.UDPConn) {
	t.Helper()
	a, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	b, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		a.Close()
		t.Fatal(err)
	}
	return a, b
}

func makeQUICLike(id int, size int) []byte {
	b := make([]byte, size)
	b[0] = 0x43 // QUIC 1-RTT short header pattern (01xxxxxx)
	binary.BigEndian.PutUint32(b[1:5], uint32(id))
	for i := 5; i < size; i++ {
		b[i] = byte((id*31 + i) & 0xFF)
	}
	return b
}

func TestFECFixedRecoveryFastPathsAndRS(t *testing.T) {
	cases := []struct {
		name string
		d, p int
		drop map[int]bool // 1-based data tx index to drop
	}{
		{"copy_1_1", 1, 1, map[int]bool{1: true}},
		{"xor_4_1", 4, 1, map[int]bool{2: true}},
		{"rs_6_2", 6, 2, map[int]bool{1: true, 4: true}},
		{"rs_8_3", 8, 3, map[int]bool{1: true, 2: true, 7: true}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, b := udpPair(t)
			defer a.Close()
			defer b.Close()

			lossy := &lossyPacketConn{
				PacketConn: a,
				dropFn: func(p []byte, seq int) bool {
					return tc.drop[seq]
				},
			}
			tx := Wrap(lossy, Config{
				Mode:          ModeFixed,
				DataShards:    tc.d,
				ParityShards:  tc.p,
				FlushInterval: 10 * time.Millisecond,
				FirstPktDup:   false,
			})
			defer tx.Close()
			rx := Wrap(b, Config{Mode: ModeFixed, DataShards: tc.d, ParityShards: tc.p, IsServer: true})
			defer rx.Close()

			expected := make(map[int][]byte, tc.d)
			for i := 0; i < tc.d; i++ {
				// Variable lengths inside the large bucket (> 256B) to verify origLen framing.
				pkt := makeQUICLike(i+1, 300+i*57)
				expected[i+1] = pkt
				if _, err := tx.WriteTo(pkt, b.LocalAddr()); err != nil {
					t.Fatalf("WriteTo %d: %v", i, err)
				}
			}

			_ = rx.SetReadDeadline(time.Now().Add(2 * time.Second))
			got := make(map[int][]byte, tc.d)
			buf := make([]byte, 2048)
			for len(got) < tc.d {
				n, _, err := rx.ReadFrom(buf)
				if err != nil {
					t.Fatalf("ReadFrom got %d/%d: %v", len(got), tc.d, err)
				}
				id := int(binary.BigEndian.Uint32(buf[1:5]))
				got[id] = append([]byte(nil), buf[:n]...)
			}
			for id, want := range expected {
				if !bytes.Equal(got[id], want) {
					t.Fatalf("pkt %d mismatch: got len %d want len %d", id, len(got[id]), len(want))
				}
			}
			if st := rx.Stats(); st.RxRecovered != uint64(len(tc.drop)) {
				t.Fatalf("RxRecovered=%d want %d", st.RxRecovered, len(tc.drop))
			}
		})
	}
}

func TestFECDualBucketAndEarlyFlush(t *testing.T) {
	a, b := udpPair(t)
	defer a.Close()
	defer b.Close()

	lossy := &lossyPacketConn{
		PacketConn: a,
		dropFn: func(p []byte, seq int) bool {
			// Drop the very first small packet (seq 1) and verify timeout flush recovers it.
			return seq == 1
		},
	}
	tx := Wrap(lossy, Config{
		Mode:           ModeFixed,
		DataShards:     8,
		ParityShards:   2,
		FlushInterval:  12 * time.Millisecond,
		SmallThreshold: 256,
		FirstPktDup:    false,
	})
	defer tx.Close()
	rx := Wrap(b, Config{Mode: ModeAuto, IsServer: true})
	defer rx.Close()

	// Send 2 tiny ACK-like packets (50B) and 1 huge packet (1100B).
	small1 := makeQUICLike(10, 50)
	small2 := makeQUICLike(11, 52)
	big1 := makeQUICLike(20, 1100)
	_, _ = tx.WriteTo(small1, b.LocalAddr())
	_, _ = tx.WriteTo(small2, b.LocalAddr())
	_, _ = tx.WriteTo(big1, b.LocalAddr())

	_ = rx.SetReadDeadline(time.Now().Add(2 * time.Second))
	got := map[int][]byte{}
	buf := make([]byte, 2048)
	for len(got) < 3 {
		n, _, err := rx.ReadFrom(buf)
		if err != nil {
			t.Fatalf("ReadFrom got %d/3: %v", len(got), err)
		}
		id := int(binary.BigEndian.Uint32(buf[1:5]))
		got[id] = append([]byte(nil), buf[:n]...)
	}
	if !bytes.Equal(got[10], small1) || !bytes.Equal(got[11], small2) || !bytes.Equal(got[20], big1) {
		t.Fatal("payload mismatch after dual-bucket early flush recovery")
	}

	// Verify small-bucket parity shard was NOT inflated to 1100B!
	lossy.mu.Lock()
	sizes := append([]int(nil), lossy.sizes...)
	lossy.mu.Unlock()
	smallParityFound := false
	for _, sz := range sizes {
		if sz == HeaderSize+2+52 {
			smallParityFound = true
		}
	}
	if !smallParityFound {
		t.Fatalf("expected compact small-bucket parity of %d bytes, saw wire sizes %v", HeaderSize+2+52, sizes)
	}
}

func TestFECFirstPktDupAndBarePassthrough(t *testing.T) {
	a, b := udpPair(t)
	defer a.Close()
	defer b.Close()

	// Bare QUIC packet (fec=off) -> fec=auto receiver.
	rx := Wrap(b, Config{Mode: ModeAuto, IsServer: true})
	defer rx.Close()
	bare := makeQUICLike(99, 100)
	_, _ = a.WriteTo(bare, b.LocalAddr())

	_ = rx.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 2048)
	n, _, err := rx.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:n], bare) {
		t.Fatalf("bare passthrough failed: n=%d err=%v", n, err)
	}
	if rx.Stats().RxPassthrough != 1 {
		t.Fatalf("expected RxPassthrough=1, got %d", rx.Stats().RxPassthrough)
	}

	// FirstPktDup drops copy #1, receives copy #2, and deduplicates subsequent packet copies.
	a2, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer a2.Close()
	lossy := &lossyPacketConn{
		PacketConn: a2,
		dropFn: func(p []byte, seq int) bool {
			return seq == 1 // drop original of first packet; dup (seq 2) survives
		},
	}
	tx := Wrap(lossy, Config{Mode: ModeAuto, FirstPktDup: true})
	defer tx.Close()

	p1 := makeQUICLike(101, 400)
	p2 := makeQUICLike(102, 400)
	_, _ = tx.WriteTo(p1, b.LocalAddr())
	_, _ = tx.WriteTo(p2, b.LocalAddr())

	n, _, err = rx.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:n], p1) {
		t.Fatalf("expected p1 via FirstPktDup, err=%v", err)
	}
	n, _, err = rx.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:n], p2) {
		t.Fatalf("expected p2, err=%v", err)
	}
	_ = rx.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
	if n, _, err := rx.ReadFrom(buf); err == nil {
		t.Fatalf("unexpected duplicate delivery of %d bytes", n)
	}
	if rx.Stats().RxDupDropped < 1 {
		t.Fatalf("expected dup drop >= 1, got %d", rx.Stats().RxDupDropped)
	}
}

func TestFECServerNATRebindingAndMalformed(t *testing.T) {
	a1, b := udpPair(t)
	defer a1.Close()
	defer b.Close()
	a2, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer a2.Close()

	rx := Wrap(b, Config{Mode: ModeAuto, IsServer: true})
	defer rx.Close()

	// Feed malformed / out-of-bounds FEC frames first: must not panic.
	badFrames := [][]byte{
		{0xC0, 0x01},                                     // truncated
		{0xD0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 1, 1, 2, 3}, // D=0
		{0xD0, 40, 20, 40, 0, 0, 0, 1, 0, 0, 0, 1, 1, 2, 3},
		{0xC0, 0, 0, 99, 0, 0, 0, 1, 0, 0, 0, 1, 1, 2, 3}, // idx out of bounds
	}
	for _, bf := range badFrames {
		_, _ = a1.WriteTo(bf, b.LocalAddr())
	}

	// Send group (D=2, P=1) with shard 0 dropped, shard 1 from a1, parity from a2 (simulated NAT rebind!).
	sessID := uint32(0x11223344)
	gid := uint32(7)
	d0 := makeQUICLike(1, 320)
	d1 := makeQUICLike(2, 320)
	shardSize := 2 + 320
	s0 := make([]byte, shardSize)
	s1 := make([]byte, shardSize)
	sp := make([]byte, shardSize)
	binary.BigEndian.PutUint16(s0[:2], uint16(len(d0)))
	copy(s0[2:], d0)
	binary.BigEndian.PutUint16(s1[:2], uint16(len(d1)))
	copy(s1[2:], d1)
	if err := encodeParity([][]byte{s0, s1, sp}, 2, 1, shardSize); err != nil {
		t.Fatal(err)
	}

	w1 := make([]byte, HeaderSize+len(d1))
	encodeHeader(w1, frameData, 0, 0, 0, 1, sessID, gid)
	copy(w1[HeaderSize:], d1)
	_, _ = a1.WriteTo(w1, b.LocalAddr())

	wp := make([]byte, HeaderSize+len(sp))
	encodeHeader(wp, frameParity, 0, 2, 1, 2, sessID, gid)
	copy(wp[HeaderSize:], sp)
	_, _ = a2.WriteTo(wp, b.LocalAddr())

	_ = rx.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 2048)
	got := map[int][]byte{}
	for len(got) < 2 {
		n, _, err := rx.ReadFrom(buf)
		if err != nil {
			t.Fatalf("NAT rebind recovery failed (%d/2): %v", len(got), err)
		}
		id := int(binary.BigEndian.Uint32(buf[1:5]))
		got[id] = append([]byte(nil), buf[:n]...)
	}
	if !bytes.Equal(got[1], d0) || !bytes.Equal(got[2], d1) {
		t.Fatal("NAT rebind recovered payload mismatch")
	}
}

func TestAdaptiveControllerRampCongestionGuardAndDecay(t *testing.T) {
	srtt := 30 * time.Millisecond
	minRTT := 28 * time.Millisecond
	cfg := Config{
		Mode:          ModeAuto,
		Profile:       ProfileBalanced,
		MaxOverhead:   50,
		FlushInterval: 8 * time.Millisecond,
		RTTStatsProvider: func() (time.Duration, time.Duration, time.Duration) { return srtt, minRTT, 0 },
	}.normalized()

	ac := newAdaptiveController(cfg)
	_, p, ratio, _ := ac.current()
	if p != 0 || ratio != 1000 {
		t.Fatalf("expected clean start P=0 ratio=1000, got P=%d ratio=%d", p, ratio)
	}

	// Simulate high PPS (~1500 pps) so D scales up automatically (1500 * 0.008 = 12).
	t0 := time.Now()
	ac.ewmaPPS = 1500

	// 1. Random WAN loss (10%, RTT stays flat near minRTT) -> P must ramp up!
	d, p, ratio, changed := ac.onFeedback(feedbackMsg{
		rawLossBps: 1000, // 10%
		maxBurst:   2,
		rxTotal:    90,
		lostTotal:  10,
	}, t0)
	if !changed || p <= 0 || d < 8 || ratio <= 1000 {
		t.Fatalf("expected adaptive ramp up, got d=%d p=%d ratio=%d changed=%v", d, p, ratio, changed)
	}

	// 2. Self-induced congestion (RTT inflated 2.2x minRTT + high unrecovered) -> freeze upward P!
	prevP := p
	srtt = 65 * time.Millisecond
	_, pCong, _, _ := ac.onFeedback(feedbackMsg{
		rawLossBps:  2500, // 25%
		maxBurst:    4,
		rxTotal:     75,
		lostTotal:   25,
		unrecovered: 10,
	}, t0.Add(250*time.Millisecond))
	if pCong > prevP {
		t.Fatalf("congestion guard failed: P rose from %d to %d despite inflated RTT", prevP, pCong)
	}

	// 3. Link recovers to 0% loss -> decays smoothly back to P=0 with hysteresis.
	srtt = 29 * time.Millisecond
	curT := t0.Add(time.Second)
	for i := 0; i < 120; i++ {
		curT = curT.Add(500 * time.Millisecond)
		ac.onFeedback(feedbackMsg{rawLossBps: 0, rxTotal: 100, lostTotal: 0}, curT)
	}
	_, pFinal, ratioFinal, _ := ac.current()
	if pFinal != 0 || ratioFinal != 1000 {
		t.Fatalf("expected decay back to P=0 ratio=1000, got P=%d ratio=%d", pFinal, ratioFinal)
	}
}

func TestFECClosedLoopAutoWakeup(t *testing.T) {
	a, b := udpPair(t)
	defer a.Close()
	defer b.Close()

	var dropEnabled atomic.Bool
	dropEnabled.Store(true)
	lossy := &lossyPacketConn{
		PacketConn: a,
		dropFn: func(p []byte, seq int) bool {
			// Drop every 7th packet (~14% loss) on the client->server path.
			return dropEnabled.Load() && seq%7 == 0
		},
	}

	var paramsChanged atomic.Int64
	tx := Wrap(lossy, Config{
		Mode:          ModeAuto,
		Profile:       ProfileBalanced,
		MaxOverhead:   50,
		FlushInterval: 6 * time.Millisecond,
		FirstPktDup:   false,
		OnParamsChanged: func(d, p int, flush time.Duration, ratio uint64) {
			if p > 0 {
				paramsChanged.Add(1)
			}
		},
	})
	defer tx.Close()
	rx := Wrap(b, Config{Mode: ModeAuto, IsServer: true})
	defer rx.Close()

	// Pump both ReadFrom loops so receiver sends Feedback and sender ingests it.
	stop := make(chan struct{})
	go func() {
		buf := make([]byte, 2048)
		for {
			select {
			case <-stop:
				return
			default:
			}
			_ = rx.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
			_, _, _ = rx.ReadFrom(buf)
		}
	}()
	go func() {
		buf := make([]byte, 2048)
		for {
			select {
			case <-stop:
				return
			default:
			}
			_ = tx.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
			_, _, _ = tx.ReadFrom(buf)
		}
	}()
	defer close(stop)

	for i := 0; i < 80; i++ {
		_, _ = tx.WriteTo(makeQUICLike(i+1, 500), b.LocalAddr())
		time.Sleep(5 * time.Millisecond)
	}

	stTX := tx.Stats()
	stRX := rx.Stats()
	if stTX.CurrentP == 0 || stTX.TxParity == 0 || paramsChanged.Load() == 0 {
		t.Fatalf("expected auto FEC to wake up under 14%% loss: tx=%+v rx=%+v", stTX, stRX)
	}
	if stRX.RxRecovered == 0 {
		t.Fatalf("expected recovered packets after auto wakeup: tx=%+v rx=%+v", stTX, stRX)
	}
}

func TestZeroRetxTieredCapsMicroLossAndIdleReset(t *testing.T) {
	srtt := 100 * time.Millisecond
	minRTT := 100 * time.Millisecond
	meanDev := 2 * time.Millisecond
	cfg := Config{
		Mode:             ModeAuto,
		Profile:          ProfileZeroRetx,
		FlushInterval:    8 * time.Millisecond,
		RTTStatsProvider: func() (time.Duration, time.Duration, time.Duration) { return srtt, minRTT, meanDev },
	}.normalized()
	if cfg.MaxOverhead != 100 {
		t.Fatalf("expected default zero-retx MaxOverhead=100, got %d", cfg.MaxOverhead)
	}

	ac := newAdaptiveController(cfg)
	// Continuous zero-retx starts with a lean Bayesian cold-start escort (6:1).
	d0, p0, _, _ := ac.current()
	if p0 < 1 || d0 != 6 {
		t.Fatalf("expected zero-retx cold-start escort (6, >=1), got (%d, %d)", d0, p0)
	}

	t0 := time.Now()
	// 1. Sustained clean 0% link naturally drops to P=0 via Bayesian posterior decay (no wasted floor).
	for i := 0; i < 30; i++ {
		ac.onFeedback(feedbackMsg{rawLossBps: 0, rxTotal: 100, lostTotal: 0}, t0.Add(time.Duration(i+1)*time.Second))
	}
	dClean, pClean, _, _ := ac.current()
	if pClean != 0 {
		t.Fatalf("expected sustained clean link to relax naturally to P=0, got d=%d p=%d", dClean, pClean)
	}

	// 2. Small interactive flow at 15% physical loss ramps strong parity smoothly.
	tLoss := t0.Add(35 * time.Second)
	for i := 0; i < 6; i++ {
		ac.onFeedback(feedbackMsg{rawLossBps: 1500, rxTotal: 85, lostTotal: 15}, tLoss.Add(time.Duration(i)*100*time.Millisecond))
	}
	dT1, pT1, rT1, _ := ac.current()
	if ac.currentTier() != TierSmall || rT1 < 1500 || pT1 > dT1 {
		t.Fatalf("expected strong interactive parity (>=50%%) at 15%% loss, got tier=%d d=%d p=%d ratio=%d", ac.currentTier(), dT1, pT1, rT1)
	}

	// 3. Sustained high-rate bulk grows D cleanly up to 32 (tighter RS concentration, much lower overhead than small flow).
	tMega := tLoss.Add(time.Second)
	ac.ewmaPPS = 12000
	ac.txBytesSinceIdle.Store(20 * 1024 * 1024)
	ac.ppsWindowStart = tMega
	dMega, pMega, rMega, _ := ac.onFeedback(feedbackMsg{rawLossBps: 1500, rxTotal: 850, lostTotal: 150}, tMega)
	if dMega < 28 || rMega >= rT1 || pMega == 0 {
		t.Fatalf("expected bulk D>=28 with lower overhead than small flow (%d), got d=%d p=%d ratio=%d", rT1, dMega, pMega, rMega)
	}
	// Small bucket must STILL keep strong interactive protection while bulk uses large RS groups.
	sd, sp := ac.smallParity()
	if sp*100/sd < 50 {
		t.Fatalf("expected small bucket to keep strong interactive protection, got (%d, %d)", sd, sp)
	}

	// 4. Clean 0% on bulk drops smoothly to P=0 (GSO eligible).
	tCleanBulk := tMega.Add(5 * time.Second)
	ac.ewmaLoss = 0
	ac.ewmaPhysLoss = 0
	ac.longLost = 0
	ac.longPhysLost = 0
	ac.lastLossAt = time.Time{}
	ac.lastRaiseAt = time.Time{}
	for i := 0; i < 15; i++ {
		ct := tCleanBulk.Add(time.Duration(i) * 2 * time.Second)
		ac.ppsWindowStart = ct
		ac.onFeedback(feedbackMsg{rawLossBps: 0, rxTotal: 1000, lostTotal: 0}, ct)
	}
	dMB, pMB, _, _ := ac.current()
	if pMB != 0 || dMB < 28 {
		t.Fatalf("expected continuous clean bulk GSO (D>=28, P=0), got (%d, %d)", dMB, pMB)
	}

	// 5. Idle resume (>=200ms pause) immediately snaps back to small group size (T1);
	// when a link still carries measured physical loss, small-flow parity rises accordingly.
	dRes, pRes, _, changed := ac.onIdleResume(tCleanBulk.Add(40 * time.Second))
	if !changed || ac.currentTier() != TierSmall || dRes > 8 {
		t.Fatalf("expected immediate T1 snap-back on idle resume, got tier=%d D=%d P=%d changed=%v", ac.currentTier(), dRes, pRes, changed)
	}
	ac.ewmaPhysLoss = 0.05
	_, pLossRes, _, _ := ac.onIdleResume(tCleanBulk.Add(42 * time.Second))
	if pLossRes < 1 {
		t.Fatalf("expected idle resume under 5%% phys loss to keep small-flow parity >=1, got P=%d", pLossRes)
	}
	_ = pMega
}
