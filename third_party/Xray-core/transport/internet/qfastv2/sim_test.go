package qfastv2

import (
	"container/heap"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math/rand"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/internal/quicpsk"
	"github.com/xtls/xray-core/transport/internet/qfastv2/congestion/bbrv3"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// --- Realistic Weak-Network PacketConn Simulator ---

type simDirCfg struct {
	bps            float64       // bottleneck rate in bytes/sec (0 = unlimited)
	queueBytes     int           // shallow FIFO tail-drop buffer in bytes (0 = default BDP)
	policerBps     float64       // optional token-bucket policer rate in bytes/sec
	policerBurst   float64       // policer bucket depth in bytes
	oneWayDelay    time.Duration // base propagation delay
	jitter         time.Duration // uniform [0..jitter] extra delay
	reorderProb    float64       // probability a packet suffers extra reorderDelay
	reorderDelay   time.Duration
	lossRate       float64 // Gilbert-Elliott steady-state physical loss probability
	meanBurst      float64 // mean consecutive lost packets (>= 1.0)
}

type simPacket struct {
	deliverAt time.Time
	seq       uint64
	from      net.Addr
	data      []byte
}

type simPktHeap []simPacket

func (h simPktHeap) Len() int { return len(h) }
func (h simPktHeap) Less(i, j int) bool {
	if h[i].deliverAt.Equal(h[j].deliverAt) {
		return h[i].seq < h[j].seq
	}
	return h[i].deliverAt.Before(h[j].deliverAt)
}
func (h simPktHeap) Swap(i, j int)       { h[i], h[j] = h[j], h[i] }
func (h *simPktHeap) Push(x any)         { *h = append(*h, x.(simPacket)) }
func (h *simPktHeap) Pop() any           { old := *h; n := len(old); v := old[n-1]; *h = old[:n-1]; return v }

type simDir struct {
	mu      sync.Mutex
	cfg     simDirCfg
	rng     *rand.Rand
	inBad   bool
	seq     uint64
	txBusy  time.Time
	tokens  float64
	tokAt   time.Time
	dropped atomic.Uint64
	sent    atomic.Uint64

	dst *simEndpoint
}

func newSimDir(cfg simDirCfg, seed int64, dst *simEndpoint) *simDir {
	if cfg.meanBurst < 1.0 {
		cfg.meanBurst = 1.0
	}
	d := &simDir{
		cfg:    cfg,
		rng:    rand.New(rand.NewSource(seed)),
		tokens: cfg.policerBurst,
		tokAt:  time.Now(),
		dst:    dst,
	}
	return d
}

func (d *simDir) updateCfg(cfg simDirCfg) {
	d.mu.Lock()
	if cfg.meanBurst < 1.0 {
		cfg.meanBurst = 1.0
	}
	d.cfg = cfg
	d.tokens = cfg.policerBurst
	d.tokAt = time.Now()
	d.mu.Unlock()
}

func (d *simDir) transmit(from net.Addr, payload []byte) {
	d.transmitTo(from, d.dst, payload)
}

func (d *simDir) transmitTo(from net.Addr, dst *simEndpoint, payload []byte) {
	d.sent.Add(1)
	d.mu.Lock()
	now := time.Now()
	cfg := d.cfg

	// 1. Token-bucket Policer check (zero queueing, instant drop on overflow).
	if cfg.policerBps > 0 {
		dt := now.Sub(d.tokAt).Seconds()
		if dt > 0 {
			d.tokens = min(cfg.policerBurst, d.tokens+dt*cfg.policerBps)
			d.tokAt = now
		}
		if float64(len(payload)) > d.tokens {
			d.dropped.Add(1)
			d.mu.Unlock()
			return
		}
		d.tokens -= float64(len(payload))
	}

	// 2. Bottleneck link serialization + tail-drop FIFO queue.
	depart := now
	if cfg.bps > 0 {
		if d.txBusy.After(now) {
			queued := int(d.txBusy.Sub(now).Seconds() * cfg.bps)
			qLimit := cfg.queueBytes
			if qLimit <= 0 {
				qLimit = max(int(cfg.bps*max(cfg.oneWayDelay.Seconds()*2, 0.04)), 64*1024)
			}
			if queued+len(payload) > qLimit {
				d.dropped.Add(1)
				d.mu.Unlock()
				return
			}
			depart = d.txBusy
		}
		serDur := time.Duration(float64(len(payload)) / cfg.bps * float64(time.Second))
		d.txBusy = depart.Add(serDur)
	}

	// 3. Gilbert-Elliott bursty physical loss.
	if cfg.lossRate > 0 {
		p := cfg.lossRate
		b := cfg.meanBurst
		p2g := 1.0 / b
		g2b := p / (b * (1.0 - p))
		if d.inBad {
			if d.rng.Float64() < p2g {
				d.inBad = false
			}
		} else if d.rng.Float64() < g2b {
			d.inBad = true
		}
		if d.inBad {
			d.dropped.Add(1)
			d.mu.Unlock()
			return
		}
	}

	// 4. Propagation delay + jitter + optional 5G reordering.
	delay := cfg.oneWayDelay
	if cfg.jitter > 0 {
		delay += time.Duration(d.rng.Int63n(int64(cfg.jitter)))
	}
	if cfg.reorderProb > 0 && cfg.reorderDelay > 0 && d.rng.Float64() < cfg.reorderProb {
		delay += cfg.reorderDelay
	}
	d.seq++
	seq := d.seq
	d.mu.Unlock()

	cp := make([]byte, len(payload))
	copy(cp, payload)
	dst.schedule(simPacket{deliverAt: depart.Add(delay), seq: seq, from: from, data: cp})
}

type simEndpoint struct {
	addr   *net.UDPAddr
	dir    *simDir
	peerFn func(addr net.Addr) (*simDir, *simEndpoint) // optional multi-peer router for server side

	mu      sync.Mutex
	closed  bool
	q       simPktHeap
	ready   chan simPacket
	wake    chan struct{}
	closeCh chan struct{}
	readDL  dlSlot
}

func newSimEndpoint(addr *net.UDPAddr) *simEndpoint {
	ep := &simEndpoint{
		addr:    addr,
		ready:   make(chan simPacket, 4096),
		wake:    make(chan struct{}, 1),
		closeCh: make(chan struct{}),
		readDL:  dlSlot{wake: make(chan struct{})},
	}
	go ep.deliverLoop()
	return ep
}

func (e *simEndpoint) schedule(p simPacket) {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return
	}
	heap.Push(&e.q, p)
	e.mu.Unlock()
	select {
	case e.wake <- struct{}{}:
	default:
	}
}

func (e *simEndpoint) deliverLoop() {
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	defer timer.Stop()
	for {
		e.mu.Lock()
		if e.closed {
			e.mu.Unlock()
			return
		}
		now := time.Now()
		for len(e.q) > 0 && !e.q[0].deliverAt.After(now) {
			p := heap.Pop(&e.q).(simPacket)
			e.mu.Unlock()
			select {
			case e.ready <- p:
			case <-e.closeCh:
				return
			default:
			}
			e.mu.Lock()
			if e.closed {
				e.mu.Unlock()
				return
			}
		}
		var wait time.Duration
		hasNext := len(e.q) > 0
		if hasNext {
			wait = time.Until(e.q[0].deliverAt)
			if wait < 0 {
				wait = 0
			}
		}
		e.mu.Unlock()

		if hasNext {
			timer.Reset(wait)
			select {
			case <-timer.C:
			case <-e.wake:
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
			case <-e.closeCh:
				return
			}
		} else {
			select {
			case <-e.wake:
			case <-e.closeCh:
				return
			}
		}
	}
}

func (e *simEndpoint) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		timer, timerC, wake, expired := e.readDL.arm()
		if expired {
			select {
			case pkt := <-e.ready:
				return copy(p, pkt.data), pkt.from, nil
			default:
				return 0, nil, osTimeoutError{}
			}
		}
		select {
		case pkt := <-e.ready:
			stopTimer(timer)
			return copy(p, pkt.data), pkt.from, nil
		case <-e.closeCh:
			stopTimer(timer)
			return 0, nil, net.ErrClosed
		case <-timerC:
			return 0, nil, osTimeoutError{}
		case <-wake:
			stopTimer(timer)
		}
	}
}

func (e *simEndpoint) WriteTo(p []byte, addr net.Addr) (int, error) {
	e.mu.Lock()
	closed := e.closed
	e.mu.Unlock()
	if closed {
		return 0, net.ErrClosed
	}
	if e.peerFn != nil {
		if d, dst := e.peerFn(addr); d != nil && dst != nil {
			d.transmitTo(e.addr, dst, p)
		}
		return len(p), nil
	}
	if e.dir != nil {
		e.dir.transmit(e.addr, p)
	}
	return len(p), nil
}

func (e *simEndpoint) Close() error {
	e.mu.Lock()
	if !e.closed {
		e.closed = true
		close(e.closeCh)
	}
	e.mu.Unlock()
	return nil
}

func (e *simEndpoint) LocalAddr() net.Addr                { return e.addr }
func (e *simEndpoint) SetDeadline(t time.Time) error      { e.readDL.set(t); return nil }
func (e *simEndpoint) SetReadDeadline(t time.Time) error  { e.readDL.set(t); return nil }
func (e *simEndpoint) SetWriteDeadline(t time.Time) error { return nil }

// --- Shared QFAST V2 Harness over Simulated Weak Link ---

type simPair struct {
	cliEP, srvEP *simEndpoint
	up, down     *simDir
	cliTr, srvTr *quic.Transport
	ln           *quic.PSKListener
	cliConn      *quic.Conn
	srvConn      *quic.Conn
	cliCC, srvCC *bbrv3.Sender
}

func newSimPair(t *testing.T, upCfg, downCfg simDirCfg, cliCfg, srvCfg *Config, rc *resumeCache, seed int64) *simPair {
	t.Helper()
	cliAddr := &net.UDPAddr{IP: net.IPv4(10, 0, 0, 2), Port: 50001}
	srvAddr := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 4433}
	cliEP := newSimEndpoint(cliAddr)
	srvEP := newSimEndpoint(srvAddr)
	up := newSimDir(upCfg, seed, srvEP)
	down := newSimDir(downCfg, seed+999, cliEP)
	cliEP.dir = up
	srvEP.dir = down

	psk := "qfastv2-sim-test-psk-secret"
	srvPSK, srvTr := openQUICStack(srvEP, srvCfg, psk, nil, true)
	ln, err := srvTr.ListenPSK(srvPSK, srvCfg.BuildQUICConfig(true))
	if err != nil {
		t.Fatalf("ListenPSK: %v", err)
	}

	cliPSK, cliTr := openQUICStack(cliEP, cliCfg, psk, nil, false)
	cliConn, err := cliTr.DialPSK(context.Background(), srvAddr, cliPSK, cliCfg.BuildQUICConfig(false))
	if err != nil {
		t.Fatalf("DialPSK: %v", err)
	}

	serverKey := srvAddr.String()
	localPrefix := localAddrPrefix(cliAddr)
	var seedUp, seedDown uint64
	var seedMinRTT time.Duration
	if rc != nil {
		seedUp, seedDown, seedMinRTT, _ = rc.Get(serverKey, localPrefix, time.Now())
	}

	cliUpBps, _ := cliCfg.upAndIdle()
	cliCC := installCongestion(
		cliConn, cliCfg.EffectiveCongestion(), cliCfg.EffectivePriority(),
		cliUpBps, cliCfg.BrutalLossComp, false, seedUp, seedMinRTT,
		func(safeBps uint64, minRTT time.Duration) {
			if rc != nil {
				rc.UpdateUplink(serverKey, localPrefix, safeBps, minRTT, time.Now())
			}
		},
	)
	cliConn.SetQFastSafeRateHooks(nil, func(downSafeBps uint64) {
		if rc != nil && cliConn.HasRTTMeasurement() {
			_, minRTT, _ := cliConn.RTTStats()
			if minRTT > 0 {
				rc.UpdateDownlink(serverKey, localPrefix, downSafeBps, minRTT, time.Now())
			}
		}
	})

	// Client sends TLV v2 0-RTT control stream immediately.
	ust, err := cliConn.OpenUniStream()
	if err != nil {
		t.Fatalf("OpenUniStream: %v", err)
	}
	_, _ = ust.Write(encodeClientProfile(clientProfileFromConfig(cliCfg, seedDown, seedMinRTT)))
	_ = ust.Close()

	// Accept connection on server and apply TLV v2 profile.
	srvAccepted := make(chan *bbrv3.Sender, 1)
	var srvConn *quic.Conn
	var acceptErr error
	doneAccept := make(chan struct{})
	go func() {
		defer close(doneAccept)
		c, aerr := ln.Accept(context.Background())
		if aerr != nil {
			acceptErr = aerr
			return
		}
		srvConn = c
		srvUpBps, _ := srvCfg.upAndIdle()
		cc := installCongestion(c, srvCfg.EffectiveCongestion(), srvCfg.EffectivePriority(), srvUpBps, srvCfg.BrutalLossComp, true, 0, 0, nil)
		if cc != nil {
			c.SetQFastSafeRateHooks(cc.SafeBWBps, nil)
		}
		prof, perr := readControlProfile(c)
		if perr != nil {
			acceptErr = perr
			return
		}
		c.ConfigureQFastFEC(prof.toQFastFECConfig())
		capBps := prof.DownBps
		if srvUpBps > 0 && (capBps == 0 || srvUpBps < capBps) {
			capBps = srvUpBps
		}
		if prof.HintDownBps > 0 && prof.HintMinRTT > 0 || prof.Congestion != srvCfg.EffectiveCongestion() || prof.Priority != srvCfg.EffectivePriority() || capBps != srvUpBps {
			cc = installCongestion(c, prof.Congestion, prof.Priority, capBps, prof.BrutalLossComp, true, prof.HintDownBps, prof.HintMinRTT, nil)
			if cc != nil {
				c.SetQFastSafeRateHooks(cc.SafeBWBps, nil)
			}
		}
		srvAccepted <- cc
	}()

	select {
	case <-doneAccept:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out accepting simulated QFAST V2 connection")
	}
	if acceptErr != nil {
		t.Fatalf("server accept/control failed: %v", acceptErr)
	}
	srvCC := <-srvAccepted

	p := &simPair{
		cliEP: cliEP, srvEP: srvEP, up: up, down: down,
		cliTr: cliTr, srvTr: srvTr, ln: ln,
		cliConn: cliConn, srvConn: srvConn,
		cliCC: cliCC, srvCC: srvCC,
	}
	t.Cleanup(func() {
		_ = cliConn.CloseWithError(0, "")
		_ = srvConn.CloseWithError(0, "")
		_ = ln.Close()
		_ = cliTr.Close()
		_ = srvTr.Close()
		_ = cliEP.Close()
		_ = srvEP.Close()
	})
	return p
}

// Gate 1: Cloudflare 1000-pkt UDP echo test standalone (120ms RTT, 2%/way burst=2 -> <= 0.2% loss).
func TestSim_Cloudflare1000PacketUDPStandalone(t *testing.T) {
	linkCfg := simDirCfg{
		bps:         50_000_000 / 8, // 50 Mbps
		oneWayDelay: 60 * time.Millisecond,
		jitter:      4 * time.Millisecond,
		lossRate:    0.02,
		meanBurst:   2.0,
	}
	cfg := &Config{Priority: PriorityZeroRetx}
	p := newSimPair(t, linkCfg, linkCfg, cfg, cfg, nil, 101)

	// Server echoes every UDP datagram right back.
	go func() {
		for {
			pkt, err := p.srvConn.ReceiveDatagram(p.srvConn.Context())
			if err != nil {
				return
			}
			_ = p.srvConn.SendDatagram(pkt)
		}
	}()

	const total = 1000
	var recvd [total]atomic.Bool
	rxDone := make(chan struct{})
	go func() {
		defer close(rxDone)
		ctx, cancel := context.WithTimeout(p.cliConn.Context(), 5*time.Second)
		defer cancel()
		var got int
		for got < total {
			pkt, err := p.cliConn.ReceiveDatagram(ctx)
			if err != nil {
				return
			}
			if len(pkt) >= 4 {
				seq := binary.BigEndian.Uint32(pkt[:4])
				if seq < total && !recvd[seq].Swap(true) {
					got++
				}
			}
		}
	}()

	// Pace 1000 small 64-byte UDP probes at 500 pkt/s (2ms spacing, ~2s test, matching Cloudflare).
	var payload [64]byte
	for i := range total {
		binary.BigEndian.PutUint32(payload[:4], uint32(i))
		if err := p.cliConn.SendDatagram(payload[:]); err != nil {
			t.Fatalf("SendDatagram %d: %v", i, err)
		}
		time.Sleep(2 * time.Millisecond)
	}
	// Wait up to 450ms after last probe for final RTT + tail repairs.
	select {
	case <-rxDone:
	case <-time.After(450 * time.Millisecond):
	}

	var got int
	for i := range total {
		if recvd[i].Load() {
			got++
		}
	}
	lost := total - got
	lossPct := float64(lost) * 100.0 / float64(total)
	cliFEC := p.cliConn.QFastFECStats()
	srvFEC := p.srvConn.QFastFECStats()
	t.Logf("Gate 1 Cloudflare 1000-pkt UDP (2%%/way B=2, 120ms RTT): received=%d/%d lost=%d (%.2f%%) | cliFEC tx=%d/%d rxRec=%d | srvFEC tx=%d/%d rxRec=%d",
		got, total, lost, lossPct, cliFEC.TxSources, cliFEC.TxRepairs, cliFEC.RxRecovered, srvFEC.TxSources, srvFEC.TxRepairs, srvFEC.RxRecovered)
	if lossPct > 0.20 {
		t.Fatalf("Gate 1 FAILED: UDP loss %.2f%% > 0.20%% (lost %d/%d)", lossPct, lost, total)
	}
}

// Gate 2: Concurrent TCP bulk download + 1000-pkt UDP echo (50 Mbps, 120ms RTT, 2%/way B=2 -> UDP <= 0.3%).
func TestSim_ConcurrentTCPBulkAnd1000PacketUDP(t *testing.T) {
	linkCfg := simDirCfg{
		bps:         50_000_000 / 8, // 50 Mbps
		oneWayDelay: 60 * time.Millisecond,
		jitter:      3 * time.Millisecond,
		lossRate:    0.02,
		meanBurst:   2.0,
	}
	cfg := &Config{Priority: PriorityZeroRetx}
	p := newSimPair(t, linkCfg, linkCfg, cfg, cfg, nil, 202)

	// Server echoes UDP datagrams AND pushes continuous bulk TCP on accepted stream.
	go func() {
		for {
			pkt, err := p.srvConn.ReceiveDatagram(p.srvConn.Context())
			if err != nil {
				return
			}
			_ = p.srvConn.SendDatagram(pkt)
		}
	}()
	bulkStop := make(chan struct{})
	go func() {
		st, err := p.srvConn.AcceptStream(p.srvConn.Context())
		if err != nil {
			return
		}
		defer st.Close()
		chunk := make([]byte, 32*1024)
		for {
			select {
			case <-bulkStop:
				return
			default:
			}
			if _, err := st.Write(chunk); err != nil {
				return
			}
		}
	}()

	// Start bulk download stream first and let it ramp up for 400ms.
	st, err := p.cliConn.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	_, _ = st.Write([]byte("go"))
	var bulkBytes atomic.Uint64
	go func() {
		buf := make([]byte, 32*1024)
		for {
			n, rerr := st.Read(buf)
			bulkBytes.Add(uint64(n))
			if rerr != nil {
				return
			}
		}
	}()
	time.Sleep(400 * time.Millisecond)

	const total = 1000
	var recvd [total]atomic.Bool
	var sentAt [total]int64
	var latSumUs, latCount atomic.Int64
	rxDone := make(chan struct{})
	go func() {
		defer close(rxDone)
		ctx, cancel := context.WithTimeout(p.cliConn.Context(), 5*time.Second)
		defer cancel()
		var got int
		for got < total {
			pkt, err := p.cliConn.ReceiveDatagram(ctx)
			if err != nil {
				return
			}
			if len(pkt) >= 4 {
				seq := binary.BigEndian.Uint32(pkt[:4])
				if seq < total && !recvd[seq].Swap(true) {
					got++
					if ts := sentAt[seq]; ts > 0 {
						latSumUs.Add((time.Now().UnixNano() - ts) / 1000)
						latCount.Add(1)
					}
				}
			}
		}
	}()

	var payload [64]byte
	for i := range total {
		binary.BigEndian.PutUint32(payload[:4], uint32(i))
		sentAt[i] = time.Now().UnixNano()
		if err := p.cliConn.SendDatagram(payload[:]); err != nil {
			t.Fatalf("SendDatagram %d: %v", i, err)
		}
		time.Sleep(2 * time.Millisecond)
	}
	select {
	case <-rxDone:
	case <-time.After(500 * time.Millisecond):
	}
	close(bulkStop)
	_ = st.Close()

	var got int
	for i := range total {
		if recvd[i].Load() {
			got++
		}
	}
	lost := total - got
	lossPct := float64(lost) * 100.0 / float64(total)
	avgLatMs := 0.0
	if c := latCount.Load(); c > 0 {
		avgLatMs = float64(latSumUs.Load()) / float64(c) / 1000.0
	}
	srvStats := p.srvConn.ConnectionStats()
	srvFEC := p.srvConn.QFastFECStats()
	t.Logf("Gate 2 Concurrent Bulk (%.1f MB) + 1000-pkt UDP: received=%d/%d lost=%d (%.2f%%) avgUDP_RTT=%.1fms | srvStreamRetx=%dB srvFEC tx=%d/%d dgramRed=%.1f%%",
		float64(bulkBytes.Load())/1e6, got, total, lost, lossPct, avgLatMs, srvStats.StreamBytesRetransmitted,
		srvFEC.TxSources, srvFEC.TxRepairs, float64(srvFEC.DgramRedundancyBps)/100.0)
	if lossPct > 0.30 {
		t.Fatalf("Gate 2 FAILED: concurrent UDP loss %.2f%% > 0.30%% (lost %d/%d)", lossPct, lost, total)
	}
	if bulkBytes.Load() < 3_000_000 {
		t.Fatalf("Gate 2 FAILED: bulk TCP starved (only %d bytes)", bulkBytes.Load())
	}
}

// Gate 3: 0-RTT Webpage First-Screen Fast Startup (150ms RTT, 3% B=2 loss, 25 streams * 12KB = 300KB).
func TestSim_WebpageFirstScreen0RTTFastStartup(t *testing.T) {
	linkCfg := simDirCfg{
		bps:         50_000_000 / 8, // 50 Mbps
		oneWayDelay: 75 * time.Millisecond,
		jitter:      3 * time.Millisecond,
		lossRate:    0.03,
		meanBurst:   2.0,
	}
	cfg := &Config{Priority: PriorityZeroRetx}
	p := newSimPair(t, linkCfg, linkCfg, cfg, cfg, nil, 303)

	const numStreams = 25
	const respSize = 12 * 1024 // 300 KB total webpage first screen
	respBody := make([]byte, respSize)
	for i := range respBody {
		respBody[i] = byte(i)
	}

	go func() {
		for {
			st, err := p.srvConn.AcceptStream(p.srvConn.Context())
			if err != nil {
				return
			}
			go func(s *quic.Stream) {
				defer s.Close()
				var req [128]byte
				_, _ = io.ReadFull(s, req[:])
				_, _ = s.Write(respBody)
			}(st)
		}
	}()

	start := time.Now()
	var wg sync.WaitGroup
	errCh := make(chan error, numStreams)
	reqBody := make([]byte, 128)
	for range numStreams {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st, err := p.cliConn.OpenStream()
			if err != nil {
				errCh <- err
				return
			}
			if _, err := st.Write(reqBody); err != nil {
				errCh <- err
				return
			}
			_ = st.Close()
			got, err := io.ReadAll(st)
			if err != nil {
				errCh <- err
				return
			}
			if len(got) != respSize {
				errCh <- errors.New("short response")
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)
	close(errCh)
	for err := range errCh {
		t.Fatalf("webpage stream failed: %v", err)
	}

	srvStats := p.srvConn.ConnectionStats()
	retxPct := 0.0
	if srvStats.BytesSent > 0 {
		retxPct = float64(srvStats.StreamBytesRetransmitted) * 100.0 / float64(srvStats.BytesSent)
	}
	rtts := float64(elapsed) / float64(150*time.Millisecond)
	t.Logf("Gate 3 Webpage 0-RTT (25x12KB=300KB, 150ms RTT, 3%% B=2 loss): elapsed=%v (%.2f RTTs) srvStreamRetx=%.2f%% (%d/%d B) srvCC=%+v",
		elapsed.Round(time.Millisecond), rtts, retxPct, srvStats.StreamBytesRetransmitted, srvStats.BytesSent, p.srvCC.Snapshot())
	if elapsed > 850*time.Millisecond {
		t.Fatalf("Gate 3 FAILED: webpage took %v (%.2f RTTs), too slow!", elapsed, rtts)
	}
	if retxPct > 1.5 {
		t.Fatalf("Gate 3 FAILED: stream retx %.2f%% too high", retxPct)
	}
}

// Gate 4: Careful Resume warm reconnect fast-start AND safe retreat on 8x bottleneck drop.
func TestSim_CarefulResumeWarmStartAndSafeRetreat(t *testing.T) {
	rc := newResumeCache()
	cfg := &Config{Priority: PriorityZeroRetx}

	// Phase A: Warm up on 40 Mbps / 60ms RTT path so server calibrates safeBWBps and sends it to client cache.
	fastLink := simDirCfg{
		bps:         40_000_000 / 8, // 40 Mbps = 5 MB/s
		oneWayDelay: 30 * time.Millisecond,
		lossRate:    0.01,
		meanBurst:   1.5,
	}
	p1 := newSimPair(t, fastLink, fastLink, cfg, cfg, rc, 401)
	go func() {
		st, err := p1.srvConn.AcceptStream(p1.srvConn.Context())
		if err != nil {
			return
		}
		defer st.Close()
		buf := make([]byte, 32*1024)
		for range 180 { // ~5.7 MB (~1.2s at 40 Mbps) so ProbeBW calibrates & piggybacks SafeRateBps
			if _, err := st.Write(buf); err != nil {
				return
			}
		}
	}()
	st1, _ := p1.cliConn.OpenStream()
	_, _ = st1.Write([]byte("w"))
	_ = st1.Close()
	_, _ = io.Copy(io.Discard, st1)
	// Wait briefly for server's 500ms SafeRateBps feedback to reach client cache.
	deadline := time.Now().Add(2 * time.Second)
	var cachedDown uint64
	for time.Now().Before(deadline) {
		_, d, _, ok := rc.Get("198.51.100.1:4433", localAddrPrefix(p1.cliEP.addr), time.Now())
		if ok && d > 0 {
			cachedDown = d
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if cachedDown < 2_000_000 {
		t.Fatalf("Gate 4 Phase A FAILED: expected cached downlink safeBps >= 2MB/s, got %d (srvCC=%+v)", cachedDown, p1.srvCC.Snapshot())
	}
	t.Logf("Gate 4 Phase A calibrated cachedDown=%.1f Mbps (srvCC=%+v)", float64(cachedDown)*8/1e6, p1.srvCC.Snapshot())

	// Phase B: Warm reconnect on same 40 Mbps path -> server starts in Careful Resume and blasts 512 KB!
	p2 := newSimPair(t, fastLink, fastLink, cfg, cfg, rc, 402)
	if snap := p2.srvCC.Snapshot(); snap.State != "careful_resume" {
		t.Fatalf("Gate 4 Phase B FAILED: expected server to start in careful_resume, got %+v", snap)
	}
	go func() {
		st, err := p2.srvConn.AcceptStream(p2.srvConn.Context())
		if err != nil {
			return
		}
		defer st.Close()
		_, _ = st.Write(make([]byte, 512*1024))
	}()
	t0 := time.Now()
	st2, _ := p2.cliConn.OpenStream()
	_, _ = st2.Write([]byte("f"))
	_ = st2.Close()
	n2, err := io.Copy(io.Discard, st2)
	warmDur := time.Since(t0)
	if err != nil || n2 != 512*1024 {
		t.Fatalf("Gate 4 Phase B transfer failed: n=%d err=%v", n2, err)
	}
	t.Logf("Gate 4 Phase B warm 512KB download: %v (%.1f Mbps)", warmDur.Round(time.Millisecond), float64(n2)*8/warmDur.Seconds()/1e6)
	if warmDur > 400*time.Millisecond {
		t.Fatalf("Gate 4 Phase B FAILED: warm 512KB took %v > 400ms", warmDur)
	}

	// Phase C: Safe Retreat when bottleneck shrinks 8x to 5 Mbps with shallow queue!
	slowLink := simDirCfg{
		bps:         5_000_000 / 8, // 5 Mbps
		queueBytes:  32 * 1024,
		oneWayDelay: 40 * time.Millisecond,
	}
	p3 := newSimPair(t, slowLink, slowLink, cfg, cfg, rc, 403)
	go func() {
		st, err := p3.srvConn.AcceptStream(p3.srvConn.Context())
		if err != nil {
			return
		}
		defer st.Close()
		_, _ = st.Write(make([]byte, 400*1024))
	}()
	st3, _ := p3.cliConn.OpenStream()
	_, _ = st3.Write([]byte("s"))
	_ = st3.Close()
	n3, err := io.Copy(io.Discard, st3)
	if err != nil || n3 != 400*1024 {
		t.Fatalf("Gate 4 Phase C Safe Retreat transfer failed: n=%d err=%v", n3, err)
	}
	snap3 := p3.srvCC.Snapshot()
	t.Logf("Gate 4 Phase C Safe Retreat (40M hint on 5M link): completed 400KB cleanly, final srvCC=%+v", snap3)
	if snap3.State == "careful_resume" {
		t.Fatalf("Gate 4 Phase C FAILED: stuck in careful_resume on 8x smaller link")
	}
}

// Gate 5: High-loss weak-network bulk (30 Mbps, 160ms RTT, 5% B=2 & 10% B=2 loss -> high goodput, low retx, monotonic FEC).
func TestSim_HighLossWeakNetworkBulk(t *testing.T) {
	runLoss := func(lossRate float64, seed int64) (goodputMbps, retxPct, avgRepairRatio float64) {
		linkCfg := simDirCfg{
			bps:         30_000_000 / 8, // 30 Mbps
			oneWayDelay: 80 * time.Millisecond,
			jitter:      4 * time.Millisecond,
			lossRate:    lossRate,
			meanBurst:   2.0,
		}
		cfg := &Config{Priority: PriorityZeroRetx}
		p := newSimPair(t, linkCfg, linkCfg, cfg, cfg, nil, seed)

		stop := make(chan struct{})
		go func() {
			st, err := p.srvConn.AcceptStream(p.srvConn.Context())
			if err != nil {
				return
			}
			defer st.Close()
			buf := make([]byte, 32*1024)
			for {
				select {
				case <-stop:
					return
				default:
				}
				if _, err := st.Write(buf); err != nil {
					return
				}
			}
		}()

		st, err := p.cliConn.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		_, _ = st.Write([]byte("go"))
		var totalBytes atomic.Uint64
		done := make(chan struct{})
		go func() {
			defer close(done)
			buf := make([]byte, 32*1024)
			for {
				n, rerr := st.Read(buf)
				totalBytes.Add(uint64(n))
				if rerr != nil {
					return
				}
			}
		}()

		dur := 2500 * time.Millisecond
		time.Sleep(dur)
		close(stop)
		_ = st.Close()
		<-done

		bytes := totalBytes.Load()
		goodputMbps = float64(bytes) * 8 / dur.Seconds() / 1e6
		ss := p.srvConn.ConnectionStats()
		fs := p.srvConn.QFastFECStats()
		cfs := p.cliConn.QFastFECStats()
		if ss.BytesSent > 0 {
			retxPct = float64(ss.StreamBytesRetransmitted) * 100.0 / float64(ss.BytesSent)
		}
		if fs.TxSources > 0 {
			avgRepairRatio = float64(fs.TxRepairs) / float64(fs.TxSources)
		}
		t.Logf("Gate 5 High-Loss %.0f%% (B=2, 30M, 160ms RTT): goodput=%.2f Mbps, streamRetx=%.2f%% (retxF=%d lostP=%d/%d netDrop=%d/%d), avgFecRatio=%.1f%% liveRed=%.1f%%, srvTx=%d/%d cliRxRec=%d cliDup=%d, cc=%+v",
			lossRate*100, goodputMbps, retxPct, ss.StreamFramesRetransmitted, ss.PacketsLost, ss.PacketsSent,
			p.down.dropped.Load(), p.down.sent.Load(),
			avgRepairRatio*100, float64(fs.StreamRedundancyBps)/100.0, fs.TxSources, fs.TxRepairs, cfs.RxRecovered, cfs.RxDupDropped, p.srvCC.Snapshot())
		return goodputMbps, retxPct, avgRepairRatio
	}

	gp5, retx5, red5 := runLoss(0.05, 501)
	gp10, retx10, red10 := runLoss(0.10, 502)

	if gp5 < 10.0 {
		t.Fatalf("Gate 5 FAILED at 5%% loss: goodput %.2f Mbps < 10 Mbps", gp5)
	}
	if gp10 < 6.0 {
		t.Fatalf("Gate 5 FAILED at 10%% loss: goodput %.2f Mbps < 6 Mbps", gp10)
	}
	if retx5 > 2.5 || retx10 > 3.5 {
		t.Fatalf("Gate 5 FAILED: excessive stream retx (5%%=%.2f%%, 10%%=%.2f%%)", retx5, retx10)
	}
	if red10 <= red5 {
		t.Fatalf("Gate 5 FAILED: FEC redundancy non-monotonic (10%%=%.1f%% <= 5%%=%.1f%%)", red10*100, red5*100)
	}
}

// Gate 6: Shallow Token-Bucket Policer & 2-Flow Fairness (Jain >= 0.90).
func TestSim_ShallowPolicerAndTwoFlowFairness(t *testing.T) {
	t.Run("shallow_policer_20mbps", func(t *testing.T) {
		policerLink := simDirCfg{
			policerBps:   20_000_000 / 8, // 20 Mbps token-bucket policer
			policerBurst: 28 * 1024,      // shallow 28 KiB burst
			oneWayDelay:  45 * time.Millisecond,
		}
		cfg := &Config{Priority: PriorityZeroRetx}
		p := newSimPair(t, policerLink, policerLink, cfg, cfg, nil, 601)

		stop := make(chan struct{})
		go func() {
			st, err := p.srvConn.AcceptStream(p.srvConn.Context())
			if err != nil {
				return
			}
			defer st.Close()
			buf := make([]byte, 32*1024)
			for {
				select {
				case <-stop:
					return
				default:
				}
				if _, err := st.Write(buf); err != nil {
					return
				}
			}
		}()

		st, _ := p.cliConn.OpenStream()
		_, _ = st.Write([]byte("p"))
		var total atomic.Uint64
		done := make(chan struct{})
		go func() {
			defer close(done)
			buf := make([]byte, 32*1024)
			for {
				n, rerr := st.Read(buf)
				total.Add(uint64(n))
				if rerr != nil {
					return
				}
			}
		}()
		dur := 2500 * time.Millisecond
		time.Sleep(dur)
		close(stop)
		_ = st.Close()
		<-done

		gpMbps := float64(total.Load()) * 8 / dur.Seconds() / 1e6
		snap := p.srvCC.Snapshot()
		t.Logf("Gate 6A Policer 20M (28KB burst, 90ms RTT): goodput=%.2f Mbps, cc=%+v, downDropped=%d/%d",
			gpMbps, snap, p.down.dropped.Load(), p.down.sent.Load())
		if gpMbps < 11.0 {
			t.Fatalf("Gate 6A FAILED: policer goodput %.2f Mbps < 11 Mbps", gpMbps)
		}
	})

	t.Run("two_flow_fairness", func(t *testing.T) {
		// Two independent QFAST V2 connections sharing a single 30 Mbps FIFO bottleneck!
		sharedDown := newSimDir(simDirCfg{
			bps:         30_000_000 / 8,
			queueBytes:  256 * 1024,
			oneWayDelay: 40 * time.Millisecond,
			lossRate:    0.01,
			meanBurst:   1.5,
		}, 602, nil)
		sharedUp := newSimDir(simDirCfg{
			bps:         30_000_000 / 8,
			queueBytes:  256 * 1024,
			oneWayDelay: 40 * time.Millisecond,
			lossRate:    0.01,
			meanBurst:   1.5,
		}, 603, nil)

		srvAddr := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 2), Port: 4434}
		srvEP := newSimEndpoint(srvAddr)
		cliAddr1 := &net.UDPAddr{IP: net.IPv4(10, 0, 1, 1), Port: 50011}
		cliAddr2 := &net.UDPAddr{IP: net.IPv4(10, 0, 1, 2), Port: 50012}
		cliEP1 := newSimEndpoint(cliAddr1)
		cliEP2 := newSimEndpoint(cliAddr2)

		// Wire shared bottleneck router for both clients (race-free per-packet dst routing).
		cliEP1.peerFn = func(net.Addr) (*simDir, *simEndpoint) { return sharedUp, srvEP }
		cliEP2.peerFn = func(net.Addr) (*simDir, *simEndpoint) { return sharedUp, srvEP }
		srvEP.peerFn = func(dstAddr net.Addr) (*simDir, *simEndpoint) {
			if dstAddr.String() == cliAddr2.String() {
				return sharedDown, cliEP2
			}
			return sharedDown, cliEP1
		}

		psk := "fairness-test-psk"
		cfg := &Config{Priority: PriorityZeroRetx}
		srvPSK, srvTr := openQUICStack(srvEP, cfg, psk, nil, true)
		ln, err := srvTr.ListenPSK(srvPSK, cfg.BuildQUICConfig(true))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = ln.Close()
			_ = srvTr.Close()
			_ = srvEP.Close()
			_ = cliEP1.Close()
			_ = cliEP2.Close()
		})

		var ccsMu sync.Mutex
		var srvCCs []*bbrv3.Sender
		stop := make(chan struct{})
		go func() {
			for {
				c, aerr := ln.Accept(context.Background())
				if aerr != nil {
					return
				}
				go func(conn *quic.Conn) {
					cc := installCongestion(conn, CongestionAuto, PriorityZeroRetx, 0, false, true, 0, 0, nil)
					ccsMu.Lock()
					srvCCs = append(srvCCs, cc)
					ccsMu.Unlock()
					if cc != nil {
						conn.SetQFastSafeRateHooks(cc.SafeBWBps, nil)
					}
					_, _ = readControlProfile(conn)
					st, serr := conn.AcceptStream(conn.Context())
					if serr != nil {
						return
					}
					defer st.Close()
					buf := make([]byte, 32*1024)
					for {
						select {
						case <-stop:
							return
						default:
						}
						if _, err := st.Write(buf); err != nil {
							return
						}
					}
				}(c)
			}
		}()

		startClient := func(ep *simEndpoint) (*quic.Conn, *quic.Transport, *atomic.Uint64) {
			cPSK, cTr := openQUICStack(ep, cfg, psk, nil, false)
			qc, derr := cTr.DialPSK(context.Background(), srvAddr, cPSK, cfg.BuildQUICConfig(false))
			if derr != nil {
				t.Fatal(derr)
			}
			installCongestion(qc, CongestionAuto, PriorityZeroRetx, 0, false, false, 0, 0, nil)
			ust, _ := qc.OpenUniStream()
			_, _ = ust.Write(encodeClientProfile(clientProfileFromConfig(cfg, 0, 0)))
			_ = ust.Close()
			st, _ := qc.OpenStream()
			_, _ = st.Write([]byte("g"))
			var bytes atomic.Uint64
			go func() {
				buf := make([]byte, 32*1024)
				for {
					n, rerr := st.Read(buf)
					bytes.Add(uint64(n))
					if rerr != nil {
						return
					}
				}
			}()
			return qc, cTr, &bytes
		}

		c1, tr1, b1 := startClient(cliEP1)
		c2, tr2, b2 := startClient(cliEP2)
		t.Cleanup(func() {
			_ = c1.CloseWithError(0, "")
			_ = c2.CloseWithError(0, "")
			_ = tr1.Close()
			_ = tr2.Close()
		})

		time.Sleep(3500 * time.Millisecond)
		close(stop)

		x1, x2 := float64(b1.Load()), float64(b2.Load())
		jain := (x1 + x2) * (x1 + x2) / (2.0 * (x1*x1 + x2*x2))
		ccsMu.Lock()
		var snaps []bbrv3.Stats
		for _, cc := range srvCCs {
			snaps = append(snaps, cc.Snapshot())
		}
		ccsMu.Unlock()
		t.Logf("Gate 6B 2-Flow Fairness (30M, 80ms RTT, 1%% loss): flow1=%.2f MB flow2=%.2f MB Jain=%.3f snaps=%+v",
			x1/1e6, x2/1e6, jain, snaps)
		if jain < 0.90 {
			t.Fatalf("Gate 6B FAILED: Jain fairness %.3f < 0.90 (%.2f MB vs %.2f MB)", jain, x1/1e6, x2/1e6)
		}
	})
}

type simStaticValidator struct {
	id   string
	key  []byte
	user *protocol.MemoryUser
}

func (v *simStaticValidator) KeyRing() []quic.PSKIdentity {
	return []quic.PSKIdentity{quic.NewPSKIdentityV2(v.id, v.key)}
}

func (v *simStaticValidator) LookupUser(id string) (*protocol.MemoryUser, context.Context) {
	if id == v.id {
		return v.user, nil
	}
	return nil, nil
}

// Gate 7: Server-side (User, ClientIP) memory survives client restart & isolates different client IPs
// sharing the exact same user credential (e.g. PC broadband vs Phone 5G).
func TestSim_ServerMemoryUserIPIsolationAndClientRestartWarmStart(t *testing.T) {
	linkCfg := simDirCfg{
		bps:         50_000_000 / 8, // 50 Mbps
		oneWayDelay: 45 * time.Millisecond,
		lossRate:    0.01,
		meanBurst:   1.5,
	}
	srvAddr := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 77), Port: 4437}
	pcAddr1 := &net.UDPAddr{IP: net.IPv4(10, 10, 1, 10), Port: 51001}
	pcAddr2 := &net.UDPAddr{IP: net.IPv4(10, 10, 1, 10), Port: 51002}   // same PC IP, new UDP port after client restart
	phoneAddr := &net.UDPAddr{IP: net.IPv4(10, 20, 2, 20), Port: 52001} // different client IP (e.g. phone 5G), SAME user!

	srvEP := newSimEndpoint(srvAddr)
	pcEP1 := newSimEndpoint(pcAddr1)
	pcEP2 := newSimEndpoint(pcAddr2)
	phoneEP := newSimEndpoint(phoneAddr)

	upPC1 := newSimDir(linkCfg, 701, srvEP)
	downPC1 := newSimDir(linkCfg, 702, pcEP1)
	upPC2 := newSimDir(linkCfg, 703, srvEP)
	downPC2 := newSimDir(linkCfg, 704, pcEP2)
	upPhone := newSimDir(linkCfg, 705, srvEP)
	downPhone := newSimDir(linkCfg, 706, phoneEP)

	pcEP1.dir = upPC1
	pcEP2.dir = upPC2
	phoneEP.dir = upPhone
	srvEP.peerFn = func(dst net.Addr) (*simDir, *simEndpoint) {
		switch dst.String() {
		case pcAddr1.String():
			return downPC1, pcEP1
		case pcAddr2.String():
			return downPC2, pcEP2
		case phoneAddr.String():
			return downPhone, phoneEP
		}
		return nil, nil
	}

	psk := "shared-node-user-psk"
	val := &simStaticValidator{id: "alice@example.com", key: []byte(psk), user: &protocol.MemoryUser{Email: "alice@example.com"}}
	cfg := &Config{Priority: PriorityZeroRetx}

	srvPSK, srvTr := openQUICStack(srvEP, cfg, "", val, true)
	qln, err := srvTr.ListenPSK(srvPSK, cfg.BuildQUICConfig(true))
	if err != nil {
		t.Fatalf("ListenPSK: %v", err)
	}
	l := &Listener{
		ctx:       context.Background(),
		config:    cfg,
		validator: val,
		addConn: func(_ context.Context, sc stat.Connection) {
			go func() {
				defer sc.Close()
				var cmd [4]byte
				if _, rerr := io.ReadFull(sc, cmd[:]); rerr != nil {
					return
				}
				switch string(cmd[:]) {
				case "warm":
					chunk := make([]byte, 32*1024)
					for range 160 { // ~5 MiB so server calibrates safeBW
						if _, werr := sc.Write(chunk); werr != nil {
							return
						}
					}
				case "ping":
					_, _ = sc.Write([]byte("pong"))
				case "fast":
					_, _ = sc.Write(make([]byte, 512*1024))
				}
			}()
		},
		rawConn:   srvEP,
		tr:        srvTr,
		listener:  qln,
		conns:     make(map[*quic.Conn]struct{}),
		resume:    newServerResumeCache(),
		stopStats: make(chan struct{}),
	}
	go l.acceptLoop()
	t.Cleanup(func() {
		_ = l.Close()
		_ = pcEP1.Close()
		_ = pcEP2.Close()
		_ = phoneEP.Close()
	})

	dialFreshZeroHint := func(ep *simEndpoint) (*quic.Conn, *quic.Transport) {
		cPSK, cTr := openQUICStack(ep, cfg, psk, nil, false)
		qc, derr := cTr.DialPSK(context.Background(), srvAddr, cPSK, cfg.BuildQUICConfig(false))
		if derr != nil {
			t.Fatalf("DialPSK: %v", derr)
		}
		installCongestion(qc, CongestionAuto, PriorityZeroRetx, 0, false, false, 0, 0, nil)
		// Send ZERO client hint (simulating fresh/restarted client with empty local cache).
		ust, _ := qc.OpenUniStream()
		_, _ = ust.Write(encodeClientProfile(clientProfileFromConfig(cfg, 0, 0)))
		_ = ust.Close()
		return qc, cTr
	}

	// Phase 1: PC warms up the server's (alice, 10.10.1.10) memory.
	c1, tr1 := dialFreshZeroHint(pcEP1)
	st1, _ := c1.OpenStream()
	_, _ = st1.Write([]byte("warm"))
	_ = st1.Close()
	if _, err := io.Copy(io.Discard, st1); err != nil {
		t.Fatalf("Phase 1 warm download failed: %v", err)
	}
	_ = c1.CloseWithError(0, "")
	_ = tr1.Close()

	deadline := time.Now().Add(2 * time.Second)
	var memBps uint64
	for time.Now().Before(deadline) {
		if bps, rtt, ok := l.resume.Get("alice@example.com", "10.10.1.10", time.Now()); ok && bps > 0 && rtt > 0 {
			memBps = bps
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if memBps < 2_500_000 {
		t.Fatalf("Phase 1 FAILED: server (user, IP) cache did not record PC safeBW: got %d B/s", memBps)
	}
	t.Logf("Gate 7 Phase 1 server memory recorded (alice, 10.10.1.10) = %.1f Mbps", float64(memBps)*8/1e6)

	// Phase 2: PC restarts completely (ZERO client hint, new port, same IP 10.10.1.10),
	// sends 12 small ping RTTs BEFORE downloading -> server must stay in careful_resume
	// across all 12 small RTTs and blast 512 KB quickly!
	c2, tr2 := dialFreshZeroHint(pcEP2)
	defer func() { _ = c2.CloseWithError(0, ""); _ = tr2.Close() }()
	for range 12 {
		sp, _ := c2.OpenStream()
		_, _ = sp.Write([]byte("ping"))
		_ = sp.Close()
		var pong [4]byte
		if _, err := io.ReadFull(sp, pong[:]); err != nil {
			t.Fatalf("Phase 2 ping failed: %v", err)
		}
	}
	snapBeforeBulk := l.lastCC.Load().Snapshot()
	if snapBeforeBulk.State != "careful_resume" {
		t.Fatalf("Phase 2 FAILED: expected server to remain in careful_resume after 12 small pings, got %+v", snapBeforeBulk)
	}
	t0 := time.Now()
	st2, _ := c2.OpenStream()
	_, _ = st2.Write([]byte("fast"))
	_ = st2.Close()
	n2, err := io.Copy(io.Discard, st2)
	warmDur := time.Since(t0)
	if err != nil || n2 != 512*1024 {
		t.Fatalf("Phase 2 fast download failed: n=%d err=%v", n2, err)
	}
	t.Logf("Gate 7 Phase 2 client-restart warm 512KB after 12 pings: %v (%.1f Mbps), pre-bulk CC=%+v",
		warmDur.Round(time.Millisecond), float64(n2)*8/warmDur.Seconds()/1e6, snapBeforeBulk)
	if warmDur > 450*time.Millisecond {
		t.Fatalf("Phase 2 FAILED: warm 512KB download took %v > 450ms", warmDur)
	}

	// Phase 3: Phone on DIFFERENT IP (10.20.2.20) using the EXACT SAME user credential ("alice@example.com")
	// must NOT inherit PC's server memory (must start in startup, NOT careful_resume)!
	c3, tr3 := dialFreshZeroHint(phoneEP)
	defer func() { _ = c3.CloseWithError(0, ""); _ = tr3.Close() }()
	sp3, _ := c3.OpenStream()
	_, _ = sp3.Write([]byte("ping"))
	_ = sp3.Close()
	var pong3 [4]byte
	if _, err := io.ReadFull(sp3, pong3[:]); err != nil {
		t.Fatalf("Phase 3 phone ping failed: %v", err)
	}
	phoneSnap := l.lastCC.Load().Snapshot()
	if phoneSnap.State == "careful_resume" {
		t.Fatalf("Phase 3 FAILED: phone on different IP inherited PC's server memory! cc=%+v", phoneSnap)
	}
	t.Logf("Gate 7 Phase 3 phone isolation verified (same user, different IP): state=%s", phoneSnap.State)
}

// Gate 8: First-second cold-start throughput under real-world jitter + loss (no <1 MB/s first-second stall!).
func TestSim_FirstSecondFastStartUnderJitter(t *testing.T) {
	linkCfg := simDirCfg{
		bps:         50_000_000 / 8, // 50 Mbps (6.25 MB/s)
		oneWayDelay: 80 * time.Millisecond,
		jitter:      16 * time.Millisecond, // normal WAN/Wi-Fi jitter (previously disabled Round-0 ACK-train!)
		lossRate:    0.01,
		meanBurst:   1.5,
	}
	cfg := &Config{Priority: PriorityZeroRetx}
	p := newSimPair(t, linkCfg, linkCfg, cfg, cfg, nil, 801)

	stop := make(chan struct{})
	go func() {
		st, err := p.srvConn.AcceptStream(p.srvConn.Context())
		if err != nil {
			return
		}
		defer st.Close()
		var req [4]byte
		_, _ = io.ReadFull(st, req[:])
		chunk := make([]byte, 32*1024)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := st.Write(chunk); err != nil {
				return
			}
		}
	}()

	st, err := p.cliConn.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, _ = st.Write([]byte("go!!"))
	var firstSecBytes atomic.Uint64
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 32*1024)
		for {
			n, rerr := st.Read(buf)
			if n > 0 && time.Since(start) <= time.Second {
				firstSecBytes.Add(uint64(n))
			}
			if rerr != nil {
				return
			}
		}
	}()
	time.Sleep(1100 * time.Millisecond)
	close(stop)
	_ = st.Close()
	<-done

	mbFirstSec := float64(firstSecBytes.Load()) / 1e6
	mbpsFirstSec := mbFirstSec * 8.0
	t.Logf("Gate 8 First-Second Cold Start (50M, 160ms RTT, 16ms jitter, 1%% loss): %.2f MB in first 1.0s (%.1f Mbps), cc=%+v",
		mbFirstSec, mbpsFirstSec, p.srvCC.Snapshot())
	if mbFirstSec < 1.8 {
		t.Fatalf("Gate 8 FAILED: first-second cold start stalled at %.2f MB/s (< 1.8 MB/s)", mbFirstSec)
	}
}
