package qfastv2

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/internal/quicpsk"
)

func TestClientStaleAfterCalculation(t *testing.T) {
	cases := []struct {
		name string
		cfg  *Config
		want time.Duration
	}{
		{
			name: "default_30s_idle_10s_keepalive",
			cfg:  nil,
			want: 24 * time.Second, // min(30-5=25s, 2*10+4=24s)
		},
		{
			name: "disable_keepalive_30s_idle",
			cfg:  &Config{IdleTimeoutSec: 30, DisableKeepAlive: true},
			want: 25 * time.Second, // 30 - min(5, 7.5)
		},
		{
			name: "short_idle_12s_4s_keepalive",
			cfg:  &Config{IdleTimeoutSec: 12, KeepAliveSec: 4},
			want: 9 * time.Second, // min(12-3=9s, 2*4+4=12s)
		},
		{
			name: "long_idle_60s_10s_keepalive",
			cfg:  &Config{IdleTimeoutSec: 60, KeepAliveSec: 10},
			want: 24 * time.Second, // min(60-5=55s, 2*10+4=24s)
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cli := &client{config: tc.cfg}
			if got := cli.staleAfter(); got != tc.want {
				t.Fatalf("staleAfter() = %v, want %v", got, tc.want)
			}
		})
	}
}

type toggleDropPacketConn struct {
	net.PacketConn
	drop atomic.Bool
}

func (c *toggleDropPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, addr, err := c.PacketConn.ReadFrom(p)
		if err != nil {
			return n, addr, err
		}
		if c.drop.Load() {
			continue
		}
		return n, addr, nil
	}
}

func (c *toggleDropPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.drop.Load() {
		return len(p), nil
	}
	return c.PacketConn.WriteTo(p, addr)
}

// TestDialerProactivelyReconnectsStaleWallClockConn verifies that when no server
// packets arrive within client.staleAfter() by wall clock (before the QUIC connection's
// own MaxIdleTimeout expires), client.activeLocked() reports false and openTCP()
// proactively replaces the zombie QUIC connection with a fresh 0-RTT connection.
func TestDialerProactivelyReconnectsStaleWallClockConn(t *testing.T) {
	srvRaw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer srvRaw.Close()

	srvDrop := &toggleDropPacketConn{PacketConn: srvRaw}
	psk := "dialer-stale-wall-clock-psk"
	srvTr := &quic.Transport{Conn: srvDrop}
	defer srvTr.Close()
	ln, err := srvTr.ListenPSK(&quic.PSKConfig{ProtocolVersion: 2, Key: []byte(psk)}, &quic.Config{MaxIdleTimeout: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			c, aerr := ln.Accept(context.Background())
			if aerr != nil {
				return
			}
			go func(conn *quic.Conn) {
				for {
					st, serr := conn.AcceptStream(conn.Context())
					if serr != nil {
						return
					}
					go func(s *quic.Stream) {
						buf := make([]byte, 64)
						if n, rerr := s.Read(buf); n > 0 && (rerr == nil || rerr == io.EOF) {
							_, _ = s.Write(buf[:n])
						}
						_ = s.Close()
					}(st)
				}
			}(c)
		}
	}()

	srvAddr := srvRaw.LocalAddr().(*net.UDPAddr)
	// IdleTimeoutSec=2 with DisableKeepAlive=true => staleAfter() = 1.5s, while QUIC MaxIdleTimeout = 2s.
	cli := &client{
		dest: xnet.UDPDestination(xnet.IPAddress(srvAddr.IP.To4()), xnet.Port(srvAddr.Port)),
		psk:  psk,
		config: &Config{
			IdleTimeoutSec:   2,
			DisableKeepAlive: true,
			Fec:              &FECConfig{Mode: "off"},
		},
	}
	defer cli.clean(true)

	// 1. First stream establishes origConn and succeeds.
	sc1, err := cli.openTCP(context.Background())
	if err != nil {
		t.Fatalf("openTCP 1: %v", err)
	}
	if _, err := sc1.Write([]byte("one")); err != nil {
		t.Fatalf("write 1: %v", err)
	}
	_ = sc1.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 3)
	if _, err := io.ReadFull(sc1, buf); err != nil || string(buf) != "one" {
		t.Fatalf("echo 1 failed: buf=%q err=%v", buf, err)
	}
	_ = sc1.Close()

	cli.mu.Lock()
	origConn := cli.conn
	cli.mu.Unlock()
	if origConn == nil {
		t.Fatal("expected non-nil origConn")
	}

	// 2. Blackhole server traffic in both directions and wait 1.65s (> staleAfter=1.5s, < MaxIdleTimeout=2s).
	srvDrop.drop.Store(true)
	time.Sleep(1650 * time.Millisecond)

	cli.mu.Lock()
	stillActive := cli.activeLocked()
	origAlive := origConn.Context().Err() == nil
	cli.mu.Unlock()
	if !origAlive {
		t.Fatal("expected origConn QUIC context to still be alive before 2s MaxIdleTimeout")
	}
	if stillActive {
		t.Fatal("expected client.activeLocked() == false once wall-clock elapsed >= staleAfter()")
	}

	// 3. Re-enable server and openTCP: dialer MUST proactively replace origConn with a fresh 0-RTT conn.
	srvDrop.drop.Store(false)
	sc2, err := cli.openTCP(context.Background())
	if err != nil {
		t.Fatalf("openTCP 2: %v", err)
	}
	defer sc2.Close()

	cli.mu.Lock()
	newConn := cli.conn
	cli.mu.Unlock()
	if newConn == nil || newConn == origConn {
		t.Fatal("expected openTCP to replace stale QUIC connection with a fresh one")
	}

	if _, err := sc2.Write([]byte("two")); err != nil {
		t.Fatalf("write 2: %v", err)
	}
	_ = sc2.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(sc2, buf); err != nil || string(buf) != "two" {
		t.Fatalf("echo 2 over fresh 0-RTT conn failed: buf=%q err=%v", buf, err)
	}
}

type countingPacketConn struct {
	net.PacketConn
	rxPkts atomic.Int64
	txPkts atomic.Int64
}

func (c *countingPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	if err == nil && n > 0 {
		c.rxPkts.Add(1)
	}
	return n, addr, err
}

func (c *countingPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	n, err := c.PacketConn.WriteTo(p, addr)
	if err == nil && n > 0 {
		c.txPkts.Add(1)
	}
	return n, err
}

// TestOnDemandKeepAliveSilencesIdleConnAndProtectsActiveFlows verifies:
//  1. With zero open TCP streams and zero active UDP sessions, KeepAlive PINGs are suppressed
//     so mobile radios can sleep, the QUIC connection silently closes on MaxIdleTimeout, and
//     watchConn releases client resources automatically (0-RTT reconnects on next dial).
//  2. While an open TCP stream or active UDP session exists, KeepAlive PINGs keep the
//     connection alive past MaxIdleTimeout.
func TestOnDemandKeepAliveSilencesIdleConnAndProtectsActiveFlows(t *testing.T) {
	srvRaw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer srvRaw.Close()

	srvCount := &countingPacketConn{PacketConn: srvRaw}
	psk := "on-demand-keepalive-psk"
	srvTr := &quic.Transport{Conn: srvCount}
	defer srvTr.Close()
	ln, err := srvTr.ListenPSK(&quic.PSKConfig{ProtocolVersion: 2, Key: []byte(psk)}, &quic.Config{
		MaxIdleTimeout:  2 * time.Second,
		EnableDatagrams: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			c, aerr := ln.Accept(context.Background())
			if aerr != nil {
				return
			}
			go func(conn *quic.Conn) {
				for {
					st, serr := conn.AcceptStream(conn.Context())
					if serr != nil {
						return
					}
					go func(s *quic.Stream) {
						buf := make([]byte, 64)
						for {
							n, rerr := s.Read(buf)
							if n > 0 {
								_, _ = s.Write(buf[:n])
							}
							if rerr != nil {
								_ = s.Close()
								return
							}
						}
					}(st)
				}
			}(c)
		}
	}()

	srvAddr := srvRaw.LocalAddr().(*net.UDPAddr)
	cli := &client{
		dest: xnet.UDPDestination(xnet.IPAddress(srvAddr.IP.To4()), xnet.Port(srvAddr.Port)),
		psk:  psk,
		config: &Config{
			IdleTimeoutSec: 2,
			KeepAliveSec:   1,
			Fec:            &FECConfig{Mode: "off"},
		},
	}
	defer cli.clean(true)

	// Part 1: Active TCP stream MUST stay alive beyond IdleTimeoutSec=2s via KeepAliveSec=1s.
	scActive, err := cli.openTCP(context.Background())
	if err != nil {
		t.Fatalf("openTCP active: %v", err)
	}
	if _, err := scActive.Write([]byte("ping")); err != nil {
		t.Fatalf("write active 1: %v", err)
	}
	_ = scActive.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(scActive, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo active 1 failed: buf=%q err=%v", buf, err)
	}

	// Keep the stream open and quiet for 2.4s (> 2s IdleTimeoutSec): KeepAlive must preserve it.
	time.Sleep(2400 * time.Millisecond)
	if _, err := scActive.Write([]byte("pong")); err != nil {
		t.Fatalf("active stream died despite KeepAliveSec=1s: %v", err)
	}
	_ = scActive.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(scActive, buf); err != nil || string(buf) != "pong" {
		t.Fatalf("echo active 2 failed: buf=%q err=%v", buf, err)
	}

	// Part 2: Close the last stream -> Wait for FIN/ACK deletion, then verify ZERO idle packets
	// are sent and the connection silently closes and cleans up via watchConn.
	_ = scActive.Close()
	time.Sleep(250 * time.Millisecond)

	cli.mu.Lock()
	origConn := cli.conn
	cli.mu.Unlock()
	if origConn == nil {
		t.Fatal("expected origConn still open immediately after stream close")
	}

	srvCount.rxPkts.Store(0)
	time.Sleep(2400 * time.Millisecond)

	if idleRx := srvCount.rxPkts.Load(); idleRx != 0 {
		t.Fatalf("idle 0-stream connection sent %d wire packet(s) instead of staying silent (battery drain!)", idleRx)
	}
	if origConn.Context().Err() == nil {
		t.Fatal("expected idle 0-stream QUIC connection to close on MaxIdleTimeout")
	}
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		cli.mu.Lock()
		cleaned := cli.conn == nil
		cli.mu.Unlock()
		if cleaned {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	cli.mu.Lock()
	cleaned := cli.conn == nil
	cli.mu.Unlock()
	if !cleaned {
		t.Fatal("expected event-driven watchConn to clean up idle client connection")
	}

	// Part 3: Next Dial transparently reconnects in 0-RTT, and an active UDP session also retains KeepAlive.
	uc, err := cli.openUDP(context.Background())
	if err != nil {
		t.Fatalf("openUDP after idle close: %v", err)
	}
	if _, err := uc.Write(make([]byte, 16)); err != nil {
		t.Fatalf("udp write: %v", err)
	}
	cli.mu.Lock()
	udpConn := cli.conn
	cli.mu.Unlock()
	time.Sleep(2400 * time.Millisecond)
	if udpConn.Context().Err() != nil {
		t.Fatal("expected active UDP session to retain KeepAlive beyond 2s IdleTimeoutSec")
	}
	_ = uc.Close()
	time.Sleep(2400 * time.Millisecond)
	if udpConn.Context().Err() == nil {
		t.Fatal("expected connection to idle-close once UDP session closed")
	}
}
