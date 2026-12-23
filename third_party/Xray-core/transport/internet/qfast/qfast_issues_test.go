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
	"github.com/xtls/xray-core/transport/internet/qfast/fec"
)

func TestIssue17_DatagramConnDynamicDeadlineAndClose(t *testing.T) {
	srvUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	cliUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		srvUDP.Close()
		t.Fatal(err)
	}
	defer srvUDP.Close()
	defer cliUDP.Close()

	srvTr := &quic.Transport{Conn: srvUDP}
	defer srvTr.Close()
	cliTr := &quic.Transport{Conn: cliUDP}
	defer cliTr.Close()

	ln, err := srvTr.ListenPSK(&quic.PSKConfig{Key: []byte("dgram-dl")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	qc, err := cliTr.DialPSK(ctx, srvUDP.LocalAddr(), &quic.PSKConfig{Key: []byte("dgram-dl")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer qc.CloseWithError(0, "")

	dc := newDatagramConn(1, qc, nil)

	// 1. Blocked Read with NO initial deadline must wake immediately when SetReadDeadline(past/near) is called!
	readErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 64)
		_, rerr := dc.Read(buf)
		readErr <- rerr
	}()
	time.Sleep(30 * time.Millisecond)
	_ = dc.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	select {
	case rerr := <-readErr:
		if ne, ok := rerr.(net.Error); !ok || !ne.Timeout() {
			t.Fatalf("expected timeout error after dynamic SetReadDeadline (Issue #17), got %v", rerr)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("blocked Read did not wake on dynamic SetReadDeadline (Issue #17)")
	}

	// 2. Expired SetWriteDeadline returns timeout immediately.
	_ = dc.SetWriteDeadline(time.Now().Add(-time.Millisecond))
	if _, werr := dc.Write(make([]byte, 16)); werr == nil {
		t.Fatal("expected timeout on expired write deadline (Issue #17)")
	} else if ne, ok := werr.(net.Error); !ok || !ne.Timeout() {
		t.Fatalf("expected net.Error timeout, got %v", werr)
	}

	// 3. Close prevents subsequent Write without closing shared QUIC conn.
	_ = dc.SetWriteDeadline(time.Time{})
	_ = dc.Close()
	if _, werr := dc.Write(make([]byte, 16)); werr != net.ErrClosed {
		t.Fatalf("expected net.ErrClosed after Close (Issue #17), got %v", werr)
	}
	select {
	case <-qc.Context().Done():
		t.Fatal("DatagramConn.Close must NOT close shared QUIC connection")
	default:
	}
}

func TestIssue20_StatsExporterAggregatesMultipleInstances(t *testing.T) {
	path := filepath.Join(t.TempDir(), "qfast_stats.json")
	t.Setenv(statsEnvVar, path)

	u1, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	u2, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	fc1 := fec.Wrap(u1, fec.Config{Mode: fec.ModeOff})
	fc2 := fec.Wrap(u2, fec.Config{Mode: fec.ModeOff})
	defer fc1.Close()
	defer fc2.Close()

	stop1 := make(chan struct{})
	stop2 := make(chan struct{})
	closed1 := func() quicTotals { return quicTotals{packetsSent: 100, packetsLost: 5, bytesSent: 10000, streamByteRetx: 200, streamFrameRetx: 1} }
	closed2 := func() quicTotals { return quicTotals{packetsSent: 300, packetsLost: 1, bytesSent: 30000, streamByteRetx: 0, streamFrameRetx: 0} }

	done1 := startStatsExporter("client", "client:a", stop1, func() ([]*quic.Conn, quicTotals) { return nil, closed1() }, fc1)
	done2 := startStatsExporter("client", "client:b", stop2, func() ([]*quic.Conn, quicTotals) { return nil, closed2() }, fc2)

	readSnap := func() runtimeStatsSnapshot {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var s runtimeStatsSnapshot
		if err := json.Unmarshal(b, &s); err != nil {
			t.Fatal(err)
		}
		return s
	}

	s := readSnap()
	if len(s.Instances) != 2 {
		t.Fatalf("expected 2 aggregated instances (Issue #20), got %d", len(s.Instances))
	}
	if s.QUICPacketsSent != 400 || s.QUICPacketsLost != 6 || s.QUICStreamBytesRetx != 200 || s.QUICStreamFramesRetx != 1 {
		t.Fatalf("bad aggregated totals: %+v", s)
	}
	if s.QUICLostPct < 1.49 || s.QUICLostPct > 1.51 {
		t.Fatalf("expected quic_lost_pct=1.50, got %.3f", s.QUICLostPct)
	}
	if s.QUICStreamRetxPct < 0.49 || s.QUICStreamRetxPct > 0.51 {
		t.Fatalf("expected quic_stream_retx_pct=0.50, got %.3f", s.QUICStreamRetxPct)
	}

	// Stopping instance 1 must retire its counts without erasing or clobbering instance 2!
	close(stop1)
	<-done1
	s2 := readSnap()
	if len(s2.Instances) != 1 || s2.QUICPacketsSent != 400 || s2.QUICPacketsLost != 6 {
		t.Fatalf("stopping instance 1 clobbered aggregate (Issue #20): instances=%d sent=%d lost=%d",
			len(s2.Instances), s2.QUICPacketsSent, s2.QUICPacketsLost)
	}
	close(stop2)
	<-done2
}
