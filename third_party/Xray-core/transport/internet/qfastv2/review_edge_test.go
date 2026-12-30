package qfastv2

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/xtls/xray-core/internal/quicpsk"
	"github.com/xtls/xray-core/transport/internet/qfastv2/congestion/bbrv3"
	"github.com/xtls/xray-core/transport/internet/stat"
)

func TestDatagramConnExtremeWriteDeadlines(t *testing.T) {
	srvUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	cliUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		_ = srvUDP.Close()
		t.Fatal(err)
	}
	cfg := &Config{Psk: "test-psk"}
	pskCfg := cfg.BuildPSKConfig("test-psk")
	srvTr := &quic.Transport{Conn: srvUDP, ConnectionIDLength: quic.PSKConnIDLen}
	cliTr := &quic.Transport{Conn: cliUDP, ConnectionIDLength: quic.PSKConnIDLen}
	defer func() { _ = srvTr.Close() }()
	defer func() { _ = cliTr.Close() }()
	defer func() { _ = srvUDP.Close() }()
	defer func() { _ = cliUDP.Close() }()

	ln, err := srvTr.ListenPSK(pskCfg, cfg.BuildQUICConfig(true))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cliConn, err := cliTr.DialPSK(ctx, srvUDP.LocalAddr(), pskCfg, cfg.BuildQUICConfig(false))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cliConn.CloseWithError(0, "") }()

	dc := newDatagramConn(1, cliConn, nil)
	defer func() { _ = dc.Close() }()

	// 1. Far-future deadline (year 2300, overflows time.Time.UnixNano()!) MUST NOT time out!
	if err := dc.SetWriteDeadline(time.Date(2300, 1, 1, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	pkt := make([]byte, 32)
	if _, err := dc.Write(pkt); err != nil {
		t.Fatalf("DatagramConn.Write failed with far-future year-2300 deadline: %v", err)
	}

	// 2. Pre-1678 past deadline (year 1600, undefined UnixNano()!) MUST immediately time out!
	if err := dc.SetWriteDeadline(time.Date(1600, 1, 1, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if _, err := dc.Write(pkt); err == nil {
		t.Fatalf("DatagramConn.Write unexpectedly succeeded with year-1600 past deadline")
	} else if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		t.Fatalf("expected timeout error for year-1600 past deadline, got %v", err)
	}
}

func TestDecodeClientProfileInvalidReturnsZero(t *testing.T) {
	// Wrong magic / V1 fixed frame must be rejected cleanly.
	prof, err := decodeClientProfile([]byte{0x04, 0x00, 0x00, 0x00})
	if err == nil {
		t.Fatal("expected legacy V1 control frame to be rejected")
	}
	if prof != (clientProfile{}) {
		t.Fatalf("expected zero clientProfile on invalid frame, got %+v", prof)
	}
}

func TestStatsAggregatorDoesNotClobberLiveMetrics(t *testing.T) {
	srvUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	cliUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		_ = srvUDP.Close()
		t.Fatal(err)
	}
	cfg := &Config{Psk: "stats-test"}
	pskCfg := cfg.BuildPSKConfig("stats-test")
	srvTr := &quic.Transport{Conn: srvUDP, ConnectionIDLength: quic.PSKConnIDLen}
	cliTr := &quic.Transport{Conn: cliUDP, ConnectionIDLength: quic.PSKConnIDLen}
	defer func() { _ = srvTr.Close() }()
	defer func() { _ = cliTr.Close() }()
	defer func() { _ = srvUDP.Close() }()
	defer func() { _ = cliUDP.Close() }()

	ln, err := srvTr.ListenPSK(pskCfg, cfg.BuildQUICConfig(true))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	qc, err := cliTr.DialPSK(ctx, srvUDP.LocalAddr(), pskCfg, cfg.BuildQUICConfig(false))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = qc.CloseWithError(0, "") }()

	statsPath := filepath.Join(t.TempDir(), "stats.json")
	agg := &pathStatsAggregator{
		path: statsPath,
		sources: map[string]*statsSource{
			"idle-with-cc": {
				id:   "idle-with-cc",
				role: "client",
				ccSnapFn: func() (bbrv3.Stats, bool) {
					return bbrv3.Stats{State: "probe_bw", PacingBps: 10_000_000}, true
				},
			},
			"active-with-mtu-only": {
				id:         "active-with-mtu-only",
				role:       "client",
				snapshotFn: func() ([]*quic.Conn, quicTotals) { return []*quic.Conn{qc}, quicTotals{} },
			},
		},
	}

	// Run flushLocked repeatedly to exercise both map iteration orders.
	for range 20 {
		agg.mu.Lock()
		agg.lastLive = statsMetrics{}
		agg.flushLocked()
		agg.mu.Unlock()

		raw, err := os.ReadFile(statsPath)
		if err != nil {
			t.Fatal(err)
		}
		var snap runtimeStatsSnapshot
		if err := json.Unmarshal(raw, &snap); err != nil {
			t.Fatal(err)
		}
		if snap.CCState != "probe_bw" || snap.PathMTU == 0 {
			t.Fatalf("live metrics clobbered across sources: CCState=%q PathMTU=%d",
				snap.CCState, snap.PathMTU)
		}
	}
}

func TestStatsAggregatorMultiSourceFECDoesNotClobberAndDecaysToZero(t *testing.T) {
	statsPath := filepath.Join(t.TempDir(), "stats_fec.json")
	// Verify copyLiveFrom + flushLocked semantics directly across repeated iterations:
	// 1. A second active source with 0 FEC MUST NOT clobber an active source with live FEC > 0.
	// 2. When ALL active sources decay to 0 FEC, a.lastLive MUST update to 0 (no stale 18%).
	var src1, src2 statsMetrics
	src1 = statsMetrics{ActiveConns: 1, fecLiveMetrics: fecLiveMetrics{FECStreamRedundancyBps: 1500}}
	src2 = statsMetrics{ActiveConns: 1, fecLiveMetrics: fecLiveMetrics{FECStreamRedundancyBps: 0}}

	// Order A: src1 then src2
	var aggA statsMetrics
	aggA.copyLiveFrom(&src1, false)
	aggA.copyLiveFrom(&src2, false)
	if aggA.FECStreamRedundancyBps != 1500 {
		t.Fatalf("zero-FEC active source clobbered live FEC (order A): got %d want 1500", aggA.FECStreamRedundancyBps)
	}
	// Order B: src2 then src1
	var aggB statsMetrics
	aggB.copyLiveFrom(&src2, false)
	aggB.copyLiveFrom(&src1, false)
	if aggB.FECStreamRedundancyBps != 1500 {
		t.Fatalf("zero-FEC active source clobbered live FEC (order B): got %d want 1500", aggB.FECStreamRedundancyBps)
	}

	// Verify active zero-FEC decay via pathStatsAggregator.flushLocked.
	srvUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	cliUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		_ = srvUDP.Close()
		t.Fatal(err)
	}
	cfg := &Config{Psk: "stats-decay", Fec: &FECConfig{Mode: FECModeOff}}
	pskCfg := cfg.BuildPSKConfig("stats-decay")
	srvTr := &quic.Transport{Conn: srvUDP, ConnectionIDLength: quic.PSKConnIDLen}
	cliTr := &quic.Transport{Conn: cliUDP, ConnectionIDLength: quic.PSKConnIDLen}
	defer func() { _ = srvTr.Close(); _ = cliTr.Close(); _ = srvUDP.Close(); _ = cliUDP.Close() }()
	ln, err := srvTr.ListenPSK(pskCfg, cfg.BuildQUICConfig(true))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	qc, err := cliTr.DialPSK(ctx, srvUDP.LocalAddr(), pskCfg, cfg.BuildQUICConfig(false))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = qc.CloseWithError(0, "") }()

	agg := &pathStatsAggregator{
		path:     statsPath,
		lastLive: statsMetrics{fecLiveMetrics: fecLiveMetrics{FECStreamRedundancyBps: 1800}},
		sources: map[string]*statsSource{
			"active-zero-fec": {
				id:         "active-zero-fec",
				role:       "client",
				snapshotFn: func() ([]*quic.Conn, quicTotals) { return []*quic.Conn{qc}, quicTotals{} },
			},
		},
	}
	agg.mu.Lock()
	agg.flushLocked()
	agg.mu.Unlock()
	raw, err := os.ReadFile(statsPath)
	if err != nil {
		t.Fatal(err)
	}
	var snap runtimeStatsSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatal(err)
	}
	if snap.FECStreamRedundancyBps != 0 {
		t.Fatalf("expected active zero-FEC conn to decay stale lastLive 1800 -> 0, got %d", snap.FECStreamRedundancyBps)
	}
}

func TestServerCongestionRenoReplacesPreinstalledBBRv3(t *testing.T) {
	srvUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	cliUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		_ = srvUDP.Close()
		t.Fatal(err)
	}
	srvCfg := &Config{Psk: "reno-test"} // default Congestion="auto" (BBRv3)
	cliCfg := &Config{Psk: "reno-test", Congestion: CongestionReno}
	psk := "reno-test"

	srvPSK, srvTr := openQUICStack(srvUDP, srvCfg, psk, nil, true)
	ln, err := srvTr.ListenPSK(srvPSK, srvCfg.BuildQUICConfig(true))
	if err != nil {
		t.Fatal(err)
	}
	cliPSK, cliTr := openQUICStack(cliUDP, cliCfg, psk, nil, false)
	defer func() { _ = ln.Close(); _ = srvTr.Close(); _ = cliTr.Close(); _ = srvUDP.Close(); _ = cliUDP.Close() }()

	streamAccepted := make(chan struct{}, 1)
	l := &Listener{
		ctx:    context.Background(),
		config: srvCfg,
		addConn: func(context.Context, stat.Connection) {
			select {
			case streamAccepted <- struct{}{}:
			default:
			}
		},
		conns:    make(map[*quic.Conn]struct{}),
		listener: ln,
		tr:       srvTr,
		rawConn:  srvUDP,
	}
	accepted := make(chan struct{})
	go func() {
		c, aerr := ln.Accept(context.Background())
		if aerr != nil {
			return
		}
		go func() {
			defer close(accepted)
			l.serveConn(c)
		}()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	qc, err := cliTr.DialPSK(ctx, srvUDP.LocalAddr(), cliPSK, cliCfg.BuildQUICConfig(false))
	if err != nil {
		t.Fatal(err)
	}
	ust, err := qc.OpenUniStream()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = ust.Write(encodeClientProfile(clientProfileFromConfig(cliCfg, 0, 0)))
	_ = ust.Close()

	// Send data on a bidi stream so server finishes reading TLV and runs congestion switch.
	st, err := qc.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = st.Write([]byte("ping"))

	select {
	case <-streamAccepted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for server to process TLV and accept stream")
	}
	if cc := l.lastCC.Load(); cc != nil {
		t.Fatalf("server kept stale BBRv3 sender %+v when client requested congestion=reno", cc.Snapshot())
	}
	_ = qc.CloseWithError(0, "")
	<-accepted
}
