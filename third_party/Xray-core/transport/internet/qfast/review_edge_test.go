package qfast

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/xtls/xray-core/internal/quicpsk"
	"github.com/xtls/xray-core/transport/internet/qfast/congestion/adaptive"
	"github.com/xtls/xray-core/transport/internet/qfast/fec"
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
	// Valid version & nibble codes, but invalid MTU=100 (< MinMTU=860).
	var buf [ctrlStreamLen]byte
	buf[0] = ctrlStreamVersion
	buf[13] = 8 // valid D
	buf[16] = 1 // smallThresh = 256
	buf[19] = 100
	prof, ok := decodeClientProfile(buf[:])
	if ok {
		t.Fatal("expected invalid MTU frame to be rejected")
	}
	if prof != (clientProfile{}) {
		t.Fatalf("expected zero clientProfile on invalid frame, got %+v", prof)
	}
}

func TestStatsAggregatorDoesNotClobberLiveMetrics(t *testing.T) {
	raw1, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	fc1 := fec.Wrap(raw1, fec.Config{Mode: fec.ModeFixed, DataShards: 8, ParityShards: 2})
	defer func() { _ = fc1.Close() }()

	// Active connection on source 2 has PathMTU > 0, no CC snapshot, and no FEC.
	// Idle source 1 has non-zero FEC and CCState. Neither may clobber the other's live fields.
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
			"idle-with-fec-and-cc": {
				id:   "idle-with-fec-and-cc",
				role: "client",
				fc:   fc1,
				ccSnapFn: func() (adaptive.Stats, bool) {
					return adaptive.Stats{Mode: "zero-retx", State: "cruise", TargetWireBps: 10_000_000}, true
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
		if snap.FECCurrentD != 8 || snap.CCState != "cruise" || snap.PathMTU == 0 {
			t.Fatalf("live metrics clobbered across sources: D=%d CCState=%q PathMTU=%d",
				snap.FECCurrentD, snap.CCState, snap.PathMTU)
		}
	}
}
