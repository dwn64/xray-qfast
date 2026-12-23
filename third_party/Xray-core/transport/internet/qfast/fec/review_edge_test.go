package fec

import (
	"bytes"
	"net"
	"sync"
	"testing"
	"time"
)

func (tp *txPeer) recordWireBytesLocked(payloadBytes, wireBytes uint64, now time.Time) {
	tp.recordWireBytesKindLocked(payloadBytes, wireBytes, payloadBytes > DefaultSmallThreshold, now)
}

func TestRXQueueNoSteadyStateReallocOrLeak(t *testing.T) {
	raw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	pc := Wrap(raw, Config{Mode: ModeOff})
	defer func() { _ = pc.Close() }()

	peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9999}
	payload := bytes.Repeat([]byte("A"), 200)
	dst := make([]byte, 2048)

	// Warm up queue with 2 items so queue stays non-empty (depth 1..2) across 2000 ops.
	pc.enqueueRecovered(payload, peer)
	pc.enqueueRecovered(payload, peer)
	if _, _, ok := pc.popQueuedPacket(dst); !ok {
		t.Fatal("warmup pop failed")
	}

	// Measure allocations across steady-state enqueue+pop with queue depth constantly 1..2.
	allocs := testing.AllocsPerRun(500, func() {
		pc.enqueueRecovered(payload, peer)
		n, _, ok := pc.popQueuedPacket(dst)
		if !ok || n != len(payload) {
			t.Fatalf("unexpected pop ok=%v n=%d", ok, n)
		}
	})
	pc.rxQueueMu.Lock()
	qCap := cap(pc.rxQueue)
	pc.rxQueueMu.Unlock()
	if qCap > 128 {
		t.Fatalf("rxQueue backing slice leaked/grew unboundedly: cap=%d (depth=1)", qCap)
	}
	if allocs > 0.5 {
		t.Fatalf("rxQueue steady-state enqueue+pop allocated %.2f allocs/op (expected ~0)", allocs)
	}
}

func TestRXShardBudgetConcurrentAndNilSafety(t *testing.T) {
	t.Run("NilBudgetRSShard", func(t *testing.T) {
		var g rxGroup
		g.actualD = 4
		g.actualP = 2
		if !g.ingestShard(0, []byte("hello"), true, false, nil, true) {
			t.Fatal("expected ingestShard with nil budget to succeed")
		}
		g.releaseShards(nil)
	})

	t.Run("ConcurrentTryReserveRelease", func(t *testing.T) {
		b := rxShardBudget{authMax: 1 << 30, unauthMax: 1 << 30}
		var wg sync.WaitGroup
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for range 5000 {
					if b.tryReserve(1024, true) {
						b.release(1024, true)
					}
				}
			}()
		}
		wg.Wait()
		if got := b.authUsed.Load(); got != 0 {
			t.Fatalf("rxShardBudget lost updates under concurrency: authUsed=%d want 0", got)
		}
	})
}

func TestBatchLinuxIPv6DualStackAndOver96Segments(t *testing.T) {
	// 1. Pure IPv6 loopback + WritePacketGSO with >96 segments (P=2 -> 120 data + 30 parity = 150 packets).
	srv6, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback, Port: 0})
	if err != nil {
		t.Skipf("IPv6 unavailable: %v", err)
	}
	cli6, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback, Port: 0})
	if err != nil {
		_ = srv6.Close()
		t.Skipf("IPv6 client unavailable: %v", err)
	}
	tx := Wrap(cli6, Config{Mode: ModeFixed, DataShards: 8, ParityShards: 2, FlushInterval: 5 * time.Millisecond, FirstPktDup: false, SmallThreshold: 64})
	rx := Wrap(srv6, Config{Mode: ModeAuto, IsServer: true})
	defer func() { _ = tx.Close() }()
	defer func() { _ = rx.Close() }()

	// Send 110 segments of 120 bytes each in a single WritePacketGSO (>96 txPktsPool slots!).
	const segSz = 120
	const segs = 110
	batch := make([]byte, segSz*segs)
	for i := range segs {
		batch[i*segSz] = 0x40
		batch[i*segSz+1] = byte(i)
	}
	if _, err := tx.WritePacketGSO(batch, srv6.LocalAddr(), segSz); err != nil {
		t.Fatalf("IPv6 WritePacketGSO (>96 segs) failed: %v", err)
	}

	got := make(map[byte]bool)
	buf := make([]byte, 2048)
	_ = rx.SetReadDeadline(time.Now().Add(time.Second))
	for len(got) < segs {
		n, addr, err := rx.ReadFrom(buf)
		if err != nil {
			t.Fatalf("IPv6 ReadFrom got %d/%d: %v", len(got), segs, err)
		}
		if n != segSz || addr == nil {
			t.Fatalf("unexpected IPv6 packet len=%d addr=%v", n, addr)
		}
		got[buf[1]] = true
	}

	// 2. Dual-stack udp6 server receiving/sending to IPv4 client (::ffff:127.0.0.1).
	dualSrv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv6unspecified, Port: 0})
	if err != nil {
		t.Skipf("dual-stack udp unavailable: %v", err)
	}
	cli4, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		_ = dualSrv.Close()
		t.Fatal(err)
	}
	tx4 := Wrap(cli4, Config{Mode: ModeFixed, DataShards: 4, ParityShards: 0, FirstPktDup: false})
	rxDual := Wrap(dualSrv, Config{Mode: ModeFixed, DataShards: 4, ParityShards: 1, IsServer: true, FirstPktDup: false})
	defer func() { _ = tx4.Close() }()
	defer func() { _ = rxDual.Close() }()

	dst4 := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: dualSrv.LocalAddr().(*net.UDPAddr).Port}
	msg := append([]byte{0x40}, bytes.Repeat([]byte("V"), 300)...)
	if _, err := tx4.WritePacketGSO(append(append([]byte{}, msg...), msg...), dst4, uint16(len(msg))); err != nil {
		t.Fatalf("IPv4->dual-stack GSO failed: %v", err)
	}
	_ = rxDual.SetReadDeadline(time.Now().Add(time.Second))
	n, fromAddr, err := rxDual.ReadFrom(buf)
	if err != nil || n != len(msg) {
		t.Fatalf("dual-stack ReadFrom failed: n=%d err=%v", n, err)
	}
	// Reply back via batch sendmmsg/GSO from dual-stack IPv6 socket to unmapped IPv4 addr.
	reply := append([]byte{0x40}, bytes.Repeat([]byte("R"), 300)...)
	if _, err := rxDual.WritePacketGSO(append(append([]byte{}, reply...), reply...), fromAddr, uint16(len(reply))); err != nil {
		t.Fatalf("dual-stack->IPv4 reply GSO failed: %v", err)
	}
	_ = tx4.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err = tx4.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:n], reply) {
		t.Fatalf("IPv4 client read dual-stack reply failed: n=%d err=%v", n, err)
	}
}

func TestProfileExtremeZeroSeedDoesNotDowngrade(t *testing.T) {
	ac := newAdaptiveController(Config{Mode: ModeAuto, Profile: ProfileExtreme}.normalized())
	_, p0, _, _ := ac.current()
	if p0 != 3 {
		t.Fatalf("expected ProfileExtreme cold start p=3, got %d", p0)
	}
	_, p1, _, changed := ac.seedAdaptiveState(AdaptiveSnapshot{}, time.Now())
	if changed || p1 != 3 {
		t.Fatalf("empty seedAdaptiveState downgraded ProfileExtreme: p=%d changed=%v", p1, changed)
	}
}

func TestDynamicDPExtremeLossAndOWDExtremeJump(t *testing.T) {
	// Extreme Bayesian posterior: longPhysRx=0, longPhysLost=10000 -> must NOT invert clampFloat(1/burst, 0.05, 1-pHat).
	d, p, er := solveDynamicDP(dynamicFECInput{
		bias:         TendencyBiasZeroRetx,
		ewmaPPS:      800,
		srtt:         100 * time.Millisecond,
		ewmaPhysLoss: 0.90,
		longPhysRx:   0,
		longPhysLost: 10000,
		meanBurst:    4.0,
	})
	if d < 1 || d > MaxDataShards || p < 0 || p > MaxParityShards || er < 0 || er > 1 {
		t.Fatalf("solveDynamicDP extreme loss produced invalid output: d=%d p=%d er=%v", d, p, er)
	}

	// OWD tracker must handle int32 MinInt32 offset difference without overflow or panic.
	var o owdTracker
	t0 := time.Now()
	o.record(monoMicros(t0), t0)
	if got := o.record(monoMicros(t0)+0x80000000, t0.Add(time.Millisecond)); got != 0 {
		t.Fatalf("expected extreme OWD jump reset to 0, got %d", got)
	}
}

func TestGetOrCreateRXPeerFastPathUpgradesAuth(t *testing.T) {
	raw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	pc := Wrap(raw, Config{Mode: ModeAuto, IsServer: true})
	defer func() { _ = pc.Close() }()

	addr1 := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 10), Port: 40001}
	addr2 := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 10), Port: 40002}
	now := time.Now()

	// Packet 1 from addr1 creates unauthenticated rxPeer and caches it in lastRXPeer/lastRXSess.
	pc.rxMu.Lock()
	rp := pc.getOrCreateRXPeerLocked(777, addr1, now)
	if rp == nil || rp.authenticated || pc.unauthPeers != 1 {
		pc.rxMu.Unlock()
		t.Fatalf("expected unauthenticated peer cached: rp=%v unauth=%d", rp, pc.unauthPeers)
	}
	pc.rxMu.Unlock()

	// Server marks migrated addr2 authenticated (does not match rp.lastAddr==addr1 yet).
	pc.MarkPeerAuthenticated(addr2)

	// Packet 2 with same sessID=777 arrives from addr2 -> hits lastRXPeer fast path!
	// Fast path MUST upgrade rp.authenticated to true and release unauth counters.
	pc.rxMu.Lock()
	rp2 := pc.getOrCreateRXPeerLocked(777, addr2, now.Add(10*time.Millisecond))
	auth := rp2 != nil && rp2.authenticated
	unauth := pc.unauthPeers
	unauthIP := pc.unauthByIP[makePeerIPKey(addr1)]
	pc.rxMu.Unlock()

	if rp2 != rp || !auth || unauth != 0 || unauthIP != 0 {
		t.Fatalf("lastRXPeer fast path failed to upgrade auth: same=%v auth=%v unauth=%d unauthIP=%d",
			rp2 == rp, auth, unauth, unauthIP)
	}
}

func TestUnauthPerIPCapDoesNotEvictOtherIPs(t *testing.T) {
	raw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	pc := Wrap(raw, Config{Mode: ModeAuto, IsServer: true})
	defer func() { _ = pc.Close() }()

	now := time.Now()
	attacker := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 5000}

	pc.rxMu.Lock()
	// Fill UnauthMaxTotalPeers: 4 from attacker + 60 from distinct victim IPs.
	for i := range UnauthMaxPeersPerIP {
		if rp := pc.getOrCreateRXPeerLocked(uint32(100+i), attacker, now.Add(time.Duration(i)*time.Millisecond)); rp == nil {
			pc.rxMu.Unlock()
			t.Fatalf("attacker initial slot %d rejected", i)
		}
	}
	victimCount := UnauthMaxTotalPeers - UnauthMaxPeersPerIP
	for i := range victimCount {
		vAddr := &net.UDPAddr{IP: net.IPv4(203, 0, 113, byte(1+i)), Port: 6000}
		if rp := pc.getOrCreateRXPeerLocked(uint32(1000+i), vAddr, now.Add(time.Duration(10+i)*time.Millisecond)); rp == nil {
			pc.rxMu.Unlock()
			t.Fatalf("victim slot %d rejected", i)
		}
	}
	// Attacker floods 50 more distinct session IDs: must be rejected without evicting any victim!
	for i := range 50 {
		if rp := pc.getOrCreateRXPeerLocked(uint32(9000+i), attacker, now.Add(time.Second)); rp != nil {
			pc.rxMu.Unlock()
			t.Fatalf("attacker flood session %d unexpectedly accepted", i)
		}
	}
	survived := 0
	for i := range victimCount {
		if pc.rxBySess[uint32(1000+i)] != nil {
			survived++
		}
	}
	unauthTotal := pc.unauthPeers
	pc.rxMu.Unlock()

	if survived != victimCount || unauthTotal != UnauthMaxTotalPeers {
		t.Fatalf("per-IP cap breach evicted victim peers: survived=%d/%d unauthTotal=%d",
			survived, victimCount, unauthTotal)
	}
}

func TestOWDBucketExpiryResetsMedian(t *testing.T) {
	var o owdTracker
	t0 := time.Now()
	baseSend := monoMicros(t0)
	if got := o.record(baseSend, t0); got != 0 {
		t.Fatalf("initial sample want 0, got %d", got)
	}
	// Inject 50ms queuing delay samples so the 3-sample median is 50ms.
	for i := 1; i <= 3; i++ {
		now := t0.Add(time.Duration(i) * 100 * time.Millisecond)
		o.record(monoMicros(now)-50_000, now)
	}
	if med := o.median(); med < 45 {
		t.Fatalf("expected elevated median ~50ms, got %d", med)
	}
	// After 25s (> 20s bucket maxAge, < 60s idle reset), all buckets expire -> must reset cleanly to 0!
	tIdle := t0.Add(25 * time.Second)
	if got := o.record(monoMicros(tIdle), tIdle); got != 0 {
		t.Fatalf("expired buckets leaked stale OWD median: got %d want 0", got)
	}
}

func TestUnauthFloodConcurrentAuthAndGC(t *testing.T) {
	raw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	pc := Wrap(raw, Config{Mode: ModeAuto, IsServer: true})
	defer func() { _ = pc.Close() }()

	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		for i := range 400 {
			addr := &net.UDPAddr{IP: net.IPv4(198, 51, 100, byte(1+(i%30))), Port: 10000 + i}
			pc.rxMu.Lock()
			pc.getOrCreateRXPeerLocked(uint32(1+i), addr, time.Now())
			pc.rxMu.Unlock()
		}
	}()
	go func() {
		defer wg.Done()
		for i := range 200 {
			addr := &net.UDPAddr{IP: net.IPv4(198, 51, 100, byte(1+(i%15))), Port: 10000 + i}
			pc.MarkPeerAuthenticated(addr)
		}
	}()
	go func() {
		defer wg.Done()
		for range 30 {
			pc.gcIdlePeers(time.Now().Add(unauthPeerIdleTimeout + time.Second))
		}
	}()
	wg.Wait()

	pc.rxMu.Lock()
	actualUnauth := 0
	for _, rp := range pc.rxBySess {
		if !rp.authenticated {
			actualUnauth++
		}
	}
	sumByIP := 0
	for _, c := range pc.unauthByIP {
		sumByIP += c
	}
	tracked := pc.unauthPeers
	pc.rxMu.Unlock()
	if tracked != actualUnauth || sumByIP != actualUnauth {
		t.Fatalf("unauth counters drifted: tracked=%d sumByIP=%d actual=%d", tracked, sumByIP, actualUnauth)
	}
}

func TestWritePacketGSOConcurrentMigrationAndTailSplit(t *testing.T) {
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	cli, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		_ = srv.Close()
		t.Fatal(err)
	}
	pc := Wrap(srv, Config{Mode: ModeFixed, DataShards: 4, ParityShards: 2, IsServer: true, SmallThreshold: 256})
	defer func() { _ = pc.Close() }()
	defer func() { _ = cli.Close() }()

	addr1 := cli.LocalAddr().(*net.UDPAddr)
	addr2 := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: addr1.Port}
	// 4 large segments (500B each) + 1 small tail (80B <= 256B SmallThreshold).
	buf := bytes.Repeat([]byte{0x42}, 4*500+80)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range 50 {
			_, _ = pc.WritePacketGSO(buf, addr1, 500)
		}
	}()
	go func() {
		defer wg.Done()
		for i := range 25 {
			pc.ConfigurePeerTX(addr1, Config{Mode: ModeFixed, DataShards: 4, ParityShards: 1 + (i % 2)})
			pc.MigrateTXPeer(addr1, addr2)
		}
	}()
	wg.Wait()
}

func TestWritePacketGSOHighSegmentAndGroupCount(t *testing.T) {
	txRaw, rxRaw := udpPair(t)
	defer func() { _ = txRaw.Close() }()
	defer func() { _ = rxRaw.Close() }()

	// D=3, P=3 with 75 segments of 800B = 25 FEC groups (> old 8-slot array) and 150 wire packets (> old 96-slot array).
	tx := Wrap(txRaw, Config{
		Mode:           ModeFixed,
		DataShards:     3,
		ParityShards:   3,
		FirstPktDup:    false,
		SmallThreshold: 256,
	})
	defer func() { _ = tx.Close() }()
	rx := Wrap(rxRaw, Config{
		Mode:         ModeFixed,
		DataShards:   3,
		ParityShards: 3,
		IsServer:     true,
	})
	defer func() { _ = rx.Close() }()

	const segSz, segCnt = 800, 75
	batch := make([]byte, segSz*segCnt)
	for i := range segCnt {
		seg := makeQUICLike(i+1, segSz)
		copy(batch[i*segSz:(i+1)*segSz], seg)
	}
	n, err := tx.WritePacketGSO(batch, rxRaw.LocalAddr(), segSz)
	if err != nil || n != len(batch) {
		t.Fatalf("WritePacketGSO failed: n=%d/%d err=%v", n, len(batch), err)
	}
	st := tx.Stats()
	if st.TxData != segCnt || st.TxParity != segCnt {
		t.Fatalf("expected TxData=%d TxParity=%d, got TxData=%d TxParity=%d", segCnt, segCnt, st.TxData, st.TxParity)
	}

	_ = rx.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 2048)
	for i := range segCnt {
		rn, _, rerr := rx.ReadFrom(buf)
		if rerr != nil || rn != segSz {
			t.Fatalf("ReadFrom[%d] failed: n=%d err=%v", i, rn, rerr)
		}
	}
}

func BenchmarkFECWriteToUDP(b *testing.B) {
	txRaw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		b.Fatal(err)
	}
	rxRaw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		_ = txRaw.Close()
		b.Fatal(err)
	}
	defer func() { _ = txRaw.Close() }()
	defer func() { _ = rxRaw.Close() }()

	var drainWG sync.WaitGroup
	drainWG.Add(1)
	go func() {
		defer drainWG.Done()
		var sink [2048]byte
		for {
			if _, _, _, _, err := rxRaw.ReadMsgUDPAddrPort(sink[:], nil); err != nil {
				return
			}
		}
	}()
	defer func() {
		_ = rxRaw.Close()
		drainWG.Wait()
	}()

	tx := Wrap(txRaw, Config{
		Mode:         ModeFixed,
		DataShards:   4,
		ParityShards: 1,
		FirstPktDup:  false,
	})
	defer func() { _ = tx.Close() }()

	pkt := makeQUICLike(1, 1350)
	dst := rxRaw.LocalAddr()
	b.SetBytes(int64(len(pkt)))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := tx.WriteTo(pkt, dst); err != nil {
			b.Fatal(err)
		}
	}
}

func TestNonBatchUDPReadFromZeroAllocAndMaxGSORawSeqPool(t *testing.T) {
	txRaw, rxRaw := udpPair(t)
	defer func() { _ = txRaw.Close() }()
	defer func() { _ = rxRaw.Close() }()

	tx := Wrap(txRaw, Config{
		Mode:           ModeFixed,
		DataShards:     4,
		ParityShards:   0,
		FirstPktDup:    false,
		SmallThreshold: 256,
	})
	defer func() { _ = tx.Close() }()
	rx := Wrap(rxRaw, Config{
		Mode:         ModeFixed,
		DataShards:   4,
		ParityShards: 0,
		IsServer:     true,
	})
	defer func() { _ = rx.Close() }()
	// Simulate Windows/macOS non-batch path (pc.batch == nil) on real *net.UDPConn.
	rx.batch = nil

	// 1. Verify >64 KiB wire GSO rawSeq batch (55 * 1180B = 64900B + 55*14B = 65670B > 65536B) fits gsoPoolCap.
	const segSz, segCnt = 1180, 55
	bigBatch := make([]byte, segSz*segCnt)
	for i := range segCnt {
		seg := makeQUICLike(i+1, segSz)
		copy(bigBatch[i*segSz:(i+1)*segSz], seg)
	}
	n, err := tx.WritePacketGSO(bigBatch, rxRaw.LocalAddr(), segSz)
	if err != nil || n != len(bigBatch) {
		t.Fatalf("WritePacketGSO(64.9KB rawSeq) failed: n=%d/%d err=%v", n, len(bigBatch), err)
	}

	_ = rx.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 2048)
	var firstAddr net.Addr
	for i := range segCnt {
		rn, raddr, rerr := rx.ReadFrom(buf)
		if rerr != nil || rn != segSz || raddr == nil {
			t.Fatalf("non-batch ReadFrom[%d] failed: n=%d addr=%v err=%v", i, rn, raddr, rerr)
		}
		if i == 0 {
			firstAddr = raddr
		} else if raddr != firstAddr {
			t.Fatalf("expected cached *net.UDPAddr pointer reuse on hit, got %p vs %p", raddr, firstAddr)
		}
	}

	// 2. Measure steady-state allocations on non-batch WriteTo + ReadFrom (Windows/macOS hot path): must be 0 allocs/op.
	tx.batch = nil
	dst := rxRaw.LocalAddr()
	pkt := makeQUICLike(999, 1200)
	allocs := testing.AllocsPerRun(50, func() {
		if _, werr := tx.WriteTo(pkt, dst); werr != nil {
			t.Fatal(werr)
		}
		if _, _, rerr := rx.ReadFrom(buf); rerr != nil {
			t.Fatal(rerr)
		}
	})
	if allocs != 0 {
		t.Fatalf("expected 0 allocs/op on non-batch UDP ReadFrom/WriteTo steady state, got %.2f", allocs)
	}
}

func TestWriteRawUnwrappedIPv4MappedAddrOnUDP4(t *testing.T) {
	txRaw, rxRaw := udpPair(t)
	defer func() { _ = txRaw.Close() }()
	defer func() { _ = rxRaw.Close() }()

	tx := Wrap(txRaw, Config{Mode: ModeOff})
	defer func() { _ = tx.Close() }()

	rxPort := rxRaw.LocalAddr().(*net.UDPAddr).Port
	mappedAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1").To16(), Port: rxPort}
	payload := []byte("ipv4-mapped-unmap-check")
	if n, err := tx.WriteRawUnwrapped(payload, mappedAddr); err != nil || n != len(payload) {
		t.Fatalf("WriteRawUnwrapped failed for 16-byte IPv4-mapped addr on udp4: n=%d err=%v", n, err)
	}
	_ = rxRaw.SetReadDeadline(time.Now().Add(time.Second))
	var buf [64]byte
	n, _, err := rxRaw.ReadFromUDP(buf[:])
	if err != nil || !bytes.Equal(buf[:n], payload) {
		t.Fatalf("udp4 receiver failed to read unwrapped payload: n=%d err=%v", n, err)
	}
}
