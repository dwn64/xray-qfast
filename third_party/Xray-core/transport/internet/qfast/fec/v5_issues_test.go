package fec

import (
	"bytes"
	"net"
	"sync"
	"testing"
	"time"
)

func listenUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func totalShardBytesUsed(pc *PacketConn) int64 {
	a, u := pc.RXShardBytesUsed()
	return a + u
}

func TestIssue22_RXParityChargesFullPoolSlabCapacity(t *testing.T) {
	srvRaw := listenUDP(t)
	defer srvRaw.Close()
	pc := Wrap(srvRaw, Config{Mode: ModeAuto, IsServer: true, MaxRXShardBytes: 32 * 1024})
	defer pc.Close()

	peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 41001}
	pc.MarkPeerAuthenticated(peer)
	now := time.Now()
	tinyParity := []byte{1, 2, 3} // 3 bytes, yet occupies a full MaxShardBufSize (1454B) shardPool slice!

	for gid := uint32(1); gid <= 10; gid++ {
		for idx := 25; idx < 48; idx++ {
			pc.handleRXParity(0x11223344, gid, 25, 23, idx, false, tinyParity, peer, now, nil)
		}
	}
	// Verify BOTH accounted bytes AND actual pooled buffer capacity held across all rxGroups <= 32 KiB.
	var actualCap int64
	pc.rxMu.Lock()
	for _, rp := range pc.rxBySess {
		for _, g := range rp.groups {
			for i := 0; i < g.highestSlot; i++ {
				if g.shards[i] != nil {
					actualCap += int64(cap(*g.shards[i]))
				}
			}
		}
	}
	pc.rxMu.Unlock()

	used := totalShardBytesUsed(pc)
	if actualCap > 32*1024 {
		t.Fatalf("actual held shardPool capacity %d exceeded 32 KiB cap (accounted=%d)", actualCap, used)
	}
	if used != actualCap {
		t.Fatalf("RXShardBytesUsed (%d) != actual held shardPool capacity (%d)", used, actualCap)
	}

	// Evict and confirm quota returns strictly to 0.
	pc.gcIdlePeers(now.Add(peerIdleTimeout + time.Second))
	if got := totalShardBytesUsed(pc); got != 0 {
		t.Fatalf("expected RXShardBytesUsed=0 after GC, got %d", got)
	}
}

func TestIssue23_ActivePeersAtomicUnderConcurrentWriteAndFlush(t *testing.T) {
	srvRaw := listenUDP(t)
	cliRaw := listenUDP(t)
	defer srvRaw.Close()
	defer cliRaw.Close()

	pc := Wrap(cliRaw, Config{
		Mode:          ModeFixed,
		DataShards:    10,
		ParityShards:  2,
		FlushInterval: 3 * time.Millisecond,
	})
	defer pc.Close()

	dst := srvRaw.LocalAddr()
	payload := bytes.Repeat([]byte("a"), 300)

	// Hammer bursty single writes straddling the 3ms flush timer to exercise activePeers transitions.
	var wg sync.WaitGroup
	for g := 0; g < 20; g++ {
		if _, err := pc.WriteTo(payload, dst); err != nil {
			t.Fatal(err)
		}
		time.Sleep(3 * time.Millisecond)
	}
	wg.Wait()

	// Final single tail packet MUST flush its parity even with zero subsequent writes.
	beforePar := pc.Stats().TxParity
	if _, err := pc.WriteTo(payload, dst); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(200 * time.Millisecond)
	for time.Now().Before(deadline) {
		if pc.Stats().TxParity > beforePar {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if pc.Stats().TxParity <= beforePar {
		t.Fatalf("tail group parity never flushed (inActiveSet / activePeers race)")
	}
}

func TestIssue25_DataSeqAndGroupNeverDoubleCountAcrossWindows(t *testing.T) {
	now := time.Now()
	rp := newRXPeer(0xABCDEF01, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5000}, true, now)
	rp.lastFBAt = now.Add(-200 * time.Millisecond)

	// Case A (exact #25 anti-example): D=8/P=2, seq=3 missing, recovered by FEC at t=20ms.
	g1 := rp.getOrCreateGroup(1, now, nil, nil)
	g1.actualD = 8
	g1.actualP = 2
	for i := 0; i < 8; i++ {
		if i == 3 {
			continue
		}
		rp.loss.recordDataSeq(uint16(i))
		g1.receivedMask |= uint64(1) << uint(i)
		g1.deliveredMask |= uint64(1) << uint(i)
		g1.receivedCount++
	}
	// Both parity arrive -> recovered seq=3!
	g1.receivedMask |= (uint64(1) << 8) | (uint64(1) << 9)
	g1.receivedCount += 2
	g1.deliveredMask |= uint64(1) << 3
	g1.done = true
	rp.loss.recovered = 1
	rp.loss.lossSpike = true

	fb1 := rp.maybeBuildFeedback(now.Add(20*time.Millisecond), false, nil)
	if fb1 == nil || fb1.lostTotal != 1 {
		t.Fatalf("expected fb1 lostTotal=1, got %+v", fb1)
	}

	// t=30ms: receive a completely clean D=4/P=1 group (seq=8..11).
	t30 := now.Add(30 * time.Millisecond)
	g2 := rp.getOrCreateGroup(2, t30, nil, nil)
	g2.actualD = 4
	g2.actualP = 1
	for i := 0; i < 4; i++ {
		rp.loss.recordDataSeq(uint16(8 + i))
		g2.receivedMask |= uint64(1) << uint(i)
		g2.deliveredMask |= uint64(1) << uint(i)
		g2.receivedCount++
	}
	g2.receivedMask |= uint64(1) << 4
	g2.receivedCount++
	g2.done = true

	// t=150ms: periodic feedback triggers flushAgedDataSeq(2), discovering old seq=3 hole.
	// Must NOT double-count seq=3!
	fb2 := rp.maybeBuildFeedback(now.Add(150*time.Millisecond), false, nil)
	if fb2 == nil {
		t.Fatal("expected periodic fb2")
	}
	if fb2.lostTotal != 0 {
		t.Fatalf("double-counted seq=3 across windows! fb2=%+v", fb2)
	}
}

func TestIssue26_SeqBitmapSettlesBeforeShift(t *testing.T) {
	// Exact #26 minimal anti-example: 0..31, 64, 65, 66 -> exactly 32 missing (32..63), NOT 33!
	var lt lossTracker
	for s := uint16(0); s <= 31; s++ {
		lt.recordDataSeq(s)
	}
	for s := uint16(64); s <= 66; s++ {
		lt.recordDataSeq(s)
	}
	lt.flushAgedDataSeq(2)
	if lt.dataSeqLost != 32 {
		t.Fatalf("dataSeqLost=%d, want exact 32 (seq=0 must not be shifted out before settle)", lt.dataSeqLost)
	}

	// Same check on 32-bit RawSeq.
	var rlt lossTracker
	for s := uint32(0); s <= 31; s++ {
		rlt.recordRawSeq(s, 100)
	}
	for s := uint32(64); s <= 66; s++ {
		rlt.recordRawSeq(s, 100)
	}
	rlt.flushAgedRawSeq(2)
	if rlt.lostTotal != 32 {
		t.Fatalf("rawSeq lostTotal=%d, want exact 32", rlt.lostTotal)
	}

	// Wrap-around across uint16 boundary with shift=33..63.
	for shift := uint16(1); shift <= 64; shift++ {
		var wlt lossTracker
		base := uint16(65520)
		for i := uint16(0); i < 32; i++ {
			wlt.recordDataSeq(base + i)
		}
		jump := base + 31 + shift
		wlt.recordDataSeq(jump)
		wlt.recordDataSeq(jump + 1)
		wlt.recordDataSeq(jump + 2)
		wlt.flushAgedDataSeq(2)
		wantLost := int(shift - 1)
		if wlt.dataSeqLost != wantLost {
			t.Fatalf("shift=%d: got dataSeqLost=%d, want %d", shift, wlt.dataSeqLost, wantLost)
		}
	}
}

func TestIssue30_ConsumeFreshRawLossBpsOncePerFeedback(t *testing.T) {
	raw := listenUDP(t)
	defer raw.Close()
	pc := Wrap(raw, Config{Mode: ModeAuto, Profile: ProfileZeroRetx})
	defer pc.Close()

	if _, ok := pc.ConsumeFreshRawLossBpsFor(nil); ok {
		t.Fatal("expected fresh=false before any feedback")
	}
	now := time.Now()
	pc.clientTX.controller().onFeedback(feedbackMsg{rawLossBps: 500, rxTotal: 95, lostTotal: 5}, now)
	bps, ok := pc.ConsumeFreshRawLossBpsFor(nil)
	if !ok || bps != 500 {
		t.Fatalf("expected (500, true), got (%d, %v)", bps, ok)
	}
	// Subsequent 500ms ticker polls without new feedback MUST return fresh=false!
	if _, ok := pc.ConsumeFreshRawLossBpsFor(nil); ok {
		t.Fatal("stale loss observation was reported as fresh twice (#30)")
	}
	// New genuine 0% feedback MUST return (0, true) once.
	pc.clientTX.controller().onFeedback(feedbackMsg{rawLossBps: 0, rxTotal: 100, lostTotal: 0}, now.Add(time.Second))
	bps, ok = pc.ConsumeFreshRawLossBpsFor(nil)
	if !ok || bps != 0 {
		t.Fatalf("expected fresh (0, true), got (%d, %v)", bps, ok)
	}
}

func TestIssue31_ModeOffStartsGCAndCleansAuthAddrsAndRX(t *testing.T) {
	raw := listenUDP(t)
	defer raw.Close()
	pc := Wrap(raw, Config{Mode: ModeOff, IsServer: true})
	defer pc.Close()

	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 52001}
	pc.MarkPeerAuthenticated(addr)
	now := time.Now()
	pc.handleRXData(0x7777, 1, 0, false, false, 0, bytes.Repeat([]byte("z"), 200), addr, now)

	pc.rxMu.Lock()
	authBefore := len(pc.authAddrs)
	rxBefore := len(pc.rxBySess)
	pc.rxMu.Unlock()
	if authBefore != 1 || rxBefore != 1 || totalShardBytesUsed(pc) == 0 {
		t.Fatalf("expected populated ModeOff RX/auth state, got auth=%d rx=%d bytes=%d", authBefore, rxBefore, totalShardBytesUsed(pc))
	}

	pc.gcIdlePeers(now.Add(peerIdleTimeout*2 + time.Second))
	pc.rxMu.Lock()
	authAfter := len(pc.authAddrs)
	rxAfter := len(pc.rxBySess)
	pc.rxMu.Unlock()
	if authAfter != 0 || rxAfter != 0 || totalShardBytesUsed(pc) != 0 {
		t.Fatalf("expected ModeOff GC cleanup to 0, got auth=%d rx=%d bytes=%d", authAfter, rxAfter, totalShardBytesUsed(pc))
	}
}

func TestIssue32_MigrateTXPeerUpdatesPoisonedLastTXPeer(t *testing.T) {
	srvRaw := listenUDP(t)
	cliRaw := listenUDP(t)
	defer srvRaw.Close()
	defer cliRaw.Close()

	pc := Wrap(srvRaw, Config{Mode: ModeAuto, IsServer: true, Profile: ProfileZeroRetx})
	defer pc.Close()

	oldAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53001}
	newAddr := cliRaw.LocalAddr().(*net.UDPAddr)

	// Populate oldAddr peer, then write to newAddr so lastTXPeer caches temporary "existing" peer.
	if _, err := pc.WriteTo(bytes.Repeat([]byte("o"), 200), oldAddr); err != nil {
		t.Fatal(err)
	}
	if _, err := pc.WriteTo(bytes.Repeat([]byte("n"), 200), newAddr); err != nil {
		t.Fatal(err)
	}
	pc.txMu.Lock()
	migrating := pc.serverTXByAddr[makePeerAddrKey(oldAddr)]
	existing := pc.serverTXByAddr[makePeerAddrKey(newAddr)]
	if pc.lastTXPeer != existing {
		pc.txMu.Unlock()
		t.Fatal("test setup expected lastTXPeer == existing")
	}
	pc.txMu.Unlock()

	pc.MigrateTXPeer(oldAddr, newAddr)

	if existing.alive.Load() {
		t.Fatal("expected replaced existing peer to be marked dead")
	}
	pc.txMu.Lock()
	got := pc.getOrCreateTXPeerLocked(newAddr)
	pc.txMu.Unlock()
	if got != migrating || !got.alive.Load() {
		t.Fatalf("expected live migrating peer after MigrateTXPeer, got %p (alive=%v)", got, got != nil && got.alive.Load())
	}
	if _, err := pc.WriteTo(bytes.Repeat([]byte("x"), 200), newAddr); err != nil {
		t.Fatalf("WriteTo after MigrateTXPeer failed with %v (dead lastTXPeer regression)", err)
	}
	if r := pc.RatioMilliFor(newAddr); r < 1000 {
		t.Fatalf("unexpected RatioMilliFor=%d", r)
	}
}

func TestIssue34_MeasuredWireRatioExceeds4xForFixedD1P4(t *testing.T) {
	srvRaw := listenUDP(t)
	cliRaw := listenUDP(t)
	defer srvRaw.Close()
	defer cliRaw.Close()

	pc := Wrap(cliRaw, Config{
		Mode:         ModeFixed,
		DataShards:   1,
		ParityShards: 4,
		FirstPktDup:  false,
	})
	defer pc.Close()

	dst := srvRaw.LocalAddr()
	pkt := bytes.Repeat([]byte("p"), 100)
	// Per 100B packet: 112B data + 4*(12+102)=456B parity = 568B -> 5.68x (5680 milli)!
	for i := 0; i < 600; i++ {
		if _, err := pc.WriteTo(pkt, dst); err != nil {
			t.Fatal(err)
		}
	}
	got := pc.RatioMilli()
	if got < 5500 || got > 5800 {
		t.Fatalf("expected effective ratio ~5680 (5.68x) for fixed D=1/P=4 @ 100B, got %d (#34)", got)
	}
}

func TestV5_RunningXORBrokenFoldRejectedAndEarlyDoneDenominator(t *testing.T) {
	// 1. Verify early g.done feedback divides lost data shards ONLY by data shards (actualD - gLost),
	// NOT receivedCount (which includes parity shards).
	now := time.Now()
	rp := newRXPeer(0x9999, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 54000}, true, now)
	rp.lastFBAt = now.Add(-200 * time.Millisecond)
	g := rp.getOrCreateGroup(1, now, nil, nil)
	g.actualD = 20
	g.actualP = 10
	// Lose 2 data shards (0, 1) and 1 parity shard (29) -> 18 data + 9 parity = 27 received (< 30).
	for i := 2; i < 29; i++ {
		g.receivedMask |= uint64(1) << uint(i)
		g.receivedCount++
	}
	g.deliveredMask = (uint64(1) << 20) - 1
	g.done = true
	fb := rp.maybeBuildFeedback(now.Add(20*time.Millisecond), true, nil)
	if fb == nil {
		t.Fatal("expected feedback")
	}
	// 2 / (18 + 2) = 10.00% (1000 bps), NOT 2 / (27 + 2) = 6.89% (689 bps)!
	if fb.rawLossBps != 1000 {
		t.Fatalf("expected unbiased early g.done rawLossBps=1000 (10%%), got %d (rx=%d lost=%d)", fb.rawLossBps, fb.rxTotal, fb.lostTotal)
	}

	// 2. Verify flagXOROnly group with a skipped fold (xorBroken) refuses to emit corrupted garbage
	// and does NOT mark g.done=true.
	srvRaw := listenUDP(t)
	defer srvRaw.Close()
	pc := Wrap(srvRaw, Config{Mode: ModeAuto, IsServer: true, MaxRXShardBytes: 0}) // 0 -> default 64M
	defer pc.Close()
	peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 54001}
	pc.MarkPeerAuthenticated(peer)
	// First data shard has isXOR=true -> group enters xorMode (xorCount=1).
	pc.handleRXData(0x8888, 1, 0, true, false, 0, bytes.Repeat([]byte{0xAA}, 20), peer, now)
	// Second data shard forged with isXOR=false -> marks xorBroken=true!
	pc.handleRXData(0x8888, 1, 1, false, false, 0, bytes.Repeat([]byte{0xBB}, 20), peer, now)
	// Parity arrives with actualD=3, actualP=1 (shard 2 missing): must NOT recover garbage or set g.done!
	var dst [1500]byte
	dn, _, _ := pc.handleRXParity(0x8888, 1, 3, 1, 3, true, bytes.Repeat([]byte{0xCC}, 22), peer, now, dst[:])
	if dn != 0 || pc.Stats().RxRecovered != 0 {
		t.Fatalf("corrupted XOR recovery occurred on broken group: directN=%d rec=%d", dn, pc.Stats().RxRecovered)
	}
	pc.rxMu.Lock()
	grp := pc.rxBySess[0x8888].groups[1]
	done := grp.done
	pc.rxMu.Unlock()
	if done {
		t.Fatal("broken XOR group must not be marked done before missing shard arrives")
	}
}
