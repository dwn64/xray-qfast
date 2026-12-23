package qfast

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	quic "github.com/xtls/xray-core/internal/quicpsk"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/qfast/fec"
	"github.com/xtls/xray-core/transport/internet/stat"
)

func TestStatelessControlStreamV4RoundTrip(t *testing.T) {
	cases := []clientProfile{
		{
			Priority:          "zero-retx",
			Congestion:        "auto",
			BBRProfile:        "aggressive",
			DownBps:           0,
			FECMode:           "auto",
			FECProfile:        "zero-retx",
			FECDataShards:     8,
			FECParityShards:   2,
			FECFlushMs:        0, // dynamic auto
			FECSmallThreshold: 256,
			FECFirstPktDup:    true,
			MTU:               1280,
		},
		{
			Priority:          "bandwidth",
			Congestion:        CongestionAutoBandwidth,
			BBRProfile:        "aggressive",
			DownBps:           0,
			FECMode:           "auto",
			FECProfile:        "bandwidth",
			FECMaxOverhead:    40,
			FECDataShards:     8,
			FECParityShards:   2,
			FECFlushMs:        0,
			FECSmallThreshold: 256,
			FECFirstPktDup:    true,
			MTU:               1500,
		},
	}
	for _, in := range cases {
		raw := encodeClientProfile(in)
		if len(raw) != 20 {
			t.Fatalf("expected 20-byte v4 control frame, got %d", len(raw))
		}
		out, ok := decodeClientProfile(raw[:])
		if !ok {
			t.Fatalf("decodeClientProfile v4 failed for %+v", in)
		}
		if out != in {
			t.Fatalf("v4 round-trip mismatch:\n got: %+v\nwant: %+v", out, in)
		}
	}

	// Reject legacy v3 frames and out-of-range outer IP MTUs.
	badVer := encodeClientProfile(cases[0])
	badVer[0] = 0x03
	if _, ok := decodeClientProfile(badVer[:]); ok {
		t.Fatalf("legacy v3 frame must be rejected")
	}
	badMTU := encodeClientProfile(cases[0])
	badMTU[18] = 0x03
	badMTU[19] = 0x20 // 800 < MinMTU (860)
	if _, ok := decodeClientProfile(badMTU[:]); ok {
		t.Fatalf("MTU=800 (<860) must be rejected")
	}
	badMTU[18] = 0x05
	badMTU[19] = 0xDD // 1501 > MaxMTU (1500)
	if _, ok := decodeClientProfile(badMTU[:]); ok {
		t.Fatalf("MTU=1501 (>1500) must be rejected")
	}
}

func TestDefaultOuterIPMTU1280AndStaticPayload(t *testing.T) {
	defCfg := &Config{}
	if got := defCfg.EffectiveMTU(); got != 1280 {
		t.Fatalf("default outer IP MTU must be 1280, got %d", got)
	}
	if got := defCfg.EffectiveQUICPayloadSize(); got != 1220 {
		t.Fatalf("default inner QUIC payload size must be 1220 (1280-60), got %d", got)
	}
	qc := defCfg.BuildQUICConfig(false)
	if qc.InitialPacketSize != 1220 || !qc.DisablePathMTUDiscovery {
		t.Fatalf("unexpected default QUIC config: InitialPacketSize=%d DisablePMTUD=%v",
			qc.InitialPacketSize, qc.DisablePathMTUDiscovery)
	}
	fc := defCfg.BuildFECConfig(false)
	if fc.MaxPayload != 1220 {
		t.Fatalf("expected default FEC MaxPayload=1220, got %d", fc.MaxPayload)
	}

	for _, tc := range []struct {
		inMTU      uint32
		wantOuter  uint16
		wantQUIC   uint16
	}{
		{0, 1280, 1220},
		{860, 860, 800},
		{1400, 1400, 1340},
		{1500, 1500, 1440},
		{500, 860, 800},   // defensive clamp low
		{9000, 1500, 1440}, // defensive clamp high
	} {
		c := &Config{Mtu: tc.inMTU}
		if got := c.EffectiveMTU(); got != tc.wantOuter {
			t.Fatalf("mtu=%d: EffectiveMTU()=%d want %d", tc.inMTU, got, tc.wantOuter)
		}
		if got := c.EffectiveQUICPayloadSize(); got != tc.wantQUIC {
			t.Fatalf("mtu=%d: EffectiveQUICPayloadSize()=%d want %d", tc.inMTU, got, tc.wantQUIC)
		}
	}
}

func TestCipherSuiteAEGIS128LMapping(t *testing.T) {
	if def := (&Config{}).CipherSuiteID(); def != 0x1307 {
		t.Fatalf("default cipher must be aegis-128l (0x1307), got 0x%04x", def)
	}
	if got := (&Config{Cipher: "aegis-128l"}).CipherSuiteID(); got != 0x1307 {
		t.Fatalf("expected AEGIS-128L suite ID 0x1307, got 0x%04x", got)
	}
	if got := (&Config{Cipher: "aes-128-gcm"}).CipherSuiteID(); got != 0x1301 {
		t.Fatalf("expected AES-128-GCM suite ID 0x1301, got 0x%04x", got)
	}
}

func TestBandwidthDefaultClientReceiveWindows(t *testing.T) {
	bwCfg := &Config{Congestion: CongestionAutoBandwidth}
	cq := bwCfg.BuildQUICConfig(false)
	if cq.InitialStreamReceiveWindow != DefaultInitStreamWindow ||
		cq.InitialConnectionReceiveWindow != DefaultInitConnWindow ||
		cq.MaxStreamReceiveWindow != DefaultMaxStreamWindowClient ||
		cq.MaxConnectionReceiveWindow != DefaultMaxConnWindowClient {
		t.Fatalf("expected client dynamic auto-tuned windows init=%d/%d max=%d/%d, got init=%d/%d max=%d/%d",
			DefaultInitStreamWindow, DefaultInitConnWindow,
			DefaultMaxStreamWindowClient, DefaultMaxConnWindowClient,
			cq.InitialStreamReceiveWindow, cq.InitialConnectionReceiveWindow,
			cq.MaxStreamReceiveWindow, cq.MaxConnectionReceiveWindow)
	}
	// Server also auto-tunes from the 0-RTT 8/20 MiB floor with a slightly tighter RAM ceiling.
	sq := bwCfg.BuildQUICConfig(true)
	if sq.InitialStreamReceiveWindow != DefaultInitStreamWindow ||
		sq.InitialConnectionReceiveWindow != DefaultInitConnWindow ||
		sq.MaxStreamReceiveWindow != DefaultMaxStreamWindowServer ||
		sq.MaxConnectionReceiveWindow != DefaultMaxConnWindowServer {
		t.Fatalf("expected server dynamic auto-tuned windows init=%d/%d max=%d/%d, got init=%d/%d max=%d/%d",
			DefaultInitStreamWindow, DefaultInitConnWindow,
			DefaultMaxStreamWindowServer, DefaultMaxConnWindowServer,
			sq.InitialStreamReceiveWindow, sq.InitialConnectionReceiveWindow,
			sq.MaxStreamReceiveWindow, sq.MaxConnectionReceiveWindow)
	}
}

func TestStrictMTUMismatchDisconnects(t *testing.T) {
	runCase := func(t *testing.T, srvMTU, cliMTU uint32, wantMatch bool) {
		t.Helper()
		const psk = "test-strict-mtu-psk-2026"
		srvCfg := &Config{Psk: psk, Cipher: "aegis-128l", Mtu: srvMTU}
		ln, err := Listen(context.Background(), xnet.LocalHostIP, 0, &internet.MemoryStreamConfig{
			ProtocolName:     protocolName,
			ProtocolSettings: srvCfg,
		}, func(_ context.Context, conn stat.Connection) {
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		})
		if err != nil {
			t.Fatalf("Listen: %v", err)
		}
		ql := ln.(*Listener)
		defer ql.Close()

		dest := xnet.TCPDestination(xnet.LocalHostIP, xnet.Port(ql.Addr().(*net.UDPAddr).Port))
		cliCfg := &Config{Psk: psk, Cipher: "aegis-128l", Mtu: cliMTU}
		c, err := Dial(context.Background(), dest, &internet.MemoryStreamConfig{
			ProtocolName:     protocolName,
			ProtocolSettings: cliCfg,
		})
		if err != nil {
			if !wantMatch {
				return
			}
			t.Fatalf("Dial failed unexpectedly: %v", err)
		}
		defer c.Close()

		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		payload := []byte("strict-mtu-echo-check")
		_, werr := c.Write(payload)
		buf := make([]byte, len(payload))
		_, rerr := io.ReadFull(c, buf)

		if wantMatch {
			if werr != nil || rerr != nil || string(buf) != string(payload) {
				t.Fatalf("matched MTU (%d/%d) echo failed: werr=%v rerr=%v got=%q", srvMTU, cliMTU, werr, rerr, buf)
			}
			return
		}
		if rerr == nil {
			t.Fatalf("mismatched MTU (%d/%d) MUST disconnect, but echo succeeded: %q", srvMTU, cliMTU, buf)
		}
		var appErr *quic.ApplicationError
		if errors.As(rerr, &appErr) {
			if appErr.ErrorCode != closeErrMTUMismatch {
				t.Fatalf("expected closeErrMTUMismatch (0x%x), got 0x%x (%q)", closeErrMTUMismatch, appErr.ErrorCode, appErr.ErrorMessage)
			}
		} else if !strings.Contains(rerr.Error(), "mtu mismatch") && !strings.Contains(rerr.Error(), "0x4d54") {
			t.Fatalf("expected mtu mismatch application error, got: %v", rerr)
		}
	}

	t.Run("default-1280-match", func(t *testing.T) { runCase(t, 0, 0, true) })
	t.Run("explicit-1280-matches-default", func(t *testing.T) { runCase(t, 0, 1280, true) })
	t.Run("explicit-1400-match", func(t *testing.T) { runCase(t, 1400, 1400, true) })
	t.Run("client-1400-vs-server-default-1280", func(t *testing.T) { runCase(t, 0, 1400, false) })
	t.Run("client-default-1280-vs-server-1400", func(t *testing.T) { runCase(t, 1400, 0, false) })
	t.Run("client-1350-vs-server-1500", func(t *testing.T) { runCase(t, 1500, 1350, false) })
}

func TestSingleServerMixedZeroRetxAndBandwidthClientsStateless(t *testing.T) {
	const psk = "test-mixed-priority-stateless-2026"
	srvCfg := &Config{Psk: psk, Cipher: "aegis-128l"}
	ln, err := Listen(context.Background(), xnet.LocalHostIP, 0, &internet.MemoryStreamConfig{
		ProtocolName:     protocolName,
		ProtocolSettings: srvCfg,
	}, func(_ context.Context, conn stat.Connection) {
		go func() {
			defer conn.Close()
			_, _ = io.Copy(conn, conn)
		}()
	})
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	ql := ln.(*Listener)
	defer ql.Close()

	dest := xnet.TCPDestination(xnet.LocalHostIP, xnet.Port(ql.Addr().(*net.UDPAddr).Port))

	zrCfg := &Config{
		Psk: psk, Cipher: "aegis-128l", Congestion: "auto",
		Fec: &FECConfig{Mode: fec.ModeAuto, Profile: fec.ProfileZeroRetx},
	}
	bwCfg := &Config{
		Psk: psk, Cipher: "aegis-128l", Congestion: CongestionAutoBandwidth,
		Fec: &FECConfig{Mode: fec.ModeAuto, Profile: fec.ProfileBandwidth},
	}

	echo := func(c stat.Connection, s string) {
		t.Helper()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := c.Write([]byte(s)); err != nil {
			t.Fatalf("write %q: %v", s, err)
		}
		buf := make([]byte, len(s))
		if _, err := io.ReadFull(c, buf); err != nil {
			t.Fatalf("read %q: %v", s, err)
		}
		if string(buf) != s {
			t.Fatalf("echo=%q want %q", string(buf), s)
		}
	}
	normLoop := func(a net.Addr) net.Addr {
		if ua, ok := a.(*net.UDPAddr); ok && (ua.IP == nil || ua.IP.IsUnspecified()) {
			return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: ua.Port}
		}
		return a
	}

	cZR, err := Dial(context.Background(), dest, &internet.MemoryStreamConfig{ProtocolName: protocolName, ProtocolSettings: zrCfg})
	if err != nil {
		t.Fatalf("dial zero-retx: %v", err)
	}
	defer cZR.Close()
	echo(cZR, "zero-retx-ping")

	mZ, _, pZ, _, okZ := ql.fecConn.PeerTXConfig(normLoop(cZR.LocalAddr()))
	if !okZ || mZ != fec.ModeAuto || pZ < 1 {
		t.Fatalf("zero-retx client stateless sync mismatch: ok=%v mode=%s p=%d", okZ, mZ, pZ)
	}
	if as := ql.lastCC.Load(); as == nil || as.Snapshot().Mode != "zero-retx" {
		t.Fatalf("expected server CC mode zero-retx, got %v", as)
	}

	cBW, err := Dial(context.Background(), dest, &internet.MemoryStreamConfig{ProtocolName: protocolName, ProtocolSettings: bwCfg})
	if err != nil {
		t.Fatalf("dial bandwidth: %v", err)
	}
	defer cBW.Close()
	echo(cBW, "bandwidth-ping")

	mZ, dZ, pZ, _, okZ := ql.fecConn.PeerTXConfig(normLoop(cZR.LocalAddr()))
	mB, dB, pB, _, okB := ql.fecConn.PeerTXConfig(normLoop(cBW.LocalAddr()))
	ccMode := ""
	if as := ql.lastCC.Load(); as != nil {
		ccMode = as.Snapshot().Mode
	}
	if !okZ || !okB || mZ != fec.ModeAuto || pZ < 1 || mB != fec.ModeAuto || dB < 4 || pB != 0 || ccMode != "bandwidth" {
		t.Fatalf("mixed priority stateless server sync mismatch: zr=(%v %s %d:%d) bw=(%v %s %d:%d) lastCC=%q",
			okZ, mZ, dZ, pZ, okB, mB, dB, pB, ccMode)
	}
}
