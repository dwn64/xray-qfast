package quic_test

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	quic "github.com/xtls/xray-core/internal/quicpsk"
)

func TestQFastV1AndV2StrictlyIsolated(t *testing.T) {
	const sharedPSK = "same-secret-must-still-never-interop"

	startServer := func(t *testing.T, ver uint8) (net.Addr, *quic.PSKListener, func()) {
		t.Helper()
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		tr := &quic.Transport{Conn: pc}
		ln, err := tr.ListenPSK(&quic.PSKConfig{
			ProtocolVersion: ver,
			Key:             []byte(sharedPSK),
		}, &quic.Config{MaxIdleTimeout: 5 * time.Second})
		if err != nil {
			pc.Close()
			t.Fatal(err)
		}
		return pc.LocalAddr(), ln, func() {
			_ = ln.Close()
			_ = tr.Close()
			_ = pc.Close()
		}
	}

	dialAndEcho := func(t *testing.T, addr net.Addr, ver uint8) error {
		t.Helper()
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			return err
		}
		defer pc.Close()
		tr := &quic.Transport{Conn: pc}
		defer tr.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
		defer cancel()
		c, err := tr.DialPSK(ctx, addr, &quic.PSKConfig{
			ProtocolVersion: ver,
			Key:             []byte(sharedPSK),
		}, &quic.Config{MaxIdleTimeout: 2 * time.Second})
		if err != nil {
			return err
		}
		defer c.CloseWithError(0, "")
		st, err := c.OpenStream()
		if err != nil {
			return err
		}
		_ = st.SetDeadline(time.Now().Add(350 * time.Millisecond))
		if _, err := st.Write([]byte("ping")); err != nil {
			return err
		}
		buf := make([]byte, 4)
		_, err = io.ReadFull(st, buf)
		return err
	}

	serveOne := func(ln *quic.PSKListener) chan bool {
		accepted := make(chan bool, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			defer cancel()
			c, err := ln.Accept(ctx)
			if err != nil {
				accepted <- false
				return
			}
			accepted <- true
			st, err := c.AcceptStream(ctx)
			if err != nil {
				return
			}
			buf := make([]byte, 4)
			if _, err := io.ReadFull(st, buf); err == nil {
				_, _ = st.Write([]byte("pong"))
				_ = st.Close()
			}
		}()
		return accepted
	}

	// 1. V1 <-> V1 succeeds.
	t.Run("v1_to_v1_ok", func(t *testing.T) {
		addr, ln, cleanup := startServer(t, 1)
		defer cleanup()
		acc := serveOne(ln)
		if err := dialAndEcho(t, addr, 1); err != nil {
			t.Fatalf("V1 -> V1 should succeed, got %v", err)
		}
		if !<-acc {
			t.Fatal("V1 server did not accept V1 client")
		}
	})

	// 2. V2 <-> V2 succeeds.
	t.Run("v2_to_v2_ok", func(t *testing.T) {
		addr, ln, cleanup := startServer(t, 2)
		defer cleanup()
		acc := serveOne(ln)
		if err := dialAndEcho(t, addr, 2); err != nil {
			t.Fatalf("V2 -> V2 should succeed, got %v", err)
		}
		if !<-acc {
			t.Fatal("V2 server did not accept V2 client")
		}
	})

	// 3. V1 client -> V2 server MUST FAIL even with identical PSK.
	t.Run("v1_to_v2_rejected", func(t *testing.T) {
		addr, ln, cleanup := startServer(t, 2)
		defer cleanup()
		acc := serveOne(ln)
		if err := dialAndEcho(t, addr, 1); err == nil {
			t.Fatal("V1 client MUST NOT interoperate with V2 server")
		}
		if <-acc {
			t.Fatal("V2 server MUST NOT accept V1 client")
		}
	})

	// 4. V2 client -> V1 server MUST FAIL even with identical PSK.
	t.Run("v2_to_v1_rejected", func(t *testing.T) {
		addr, ln, cleanup := startServer(t, 1)
		defer cleanup()
		acc := serveOne(ln)
		if err := dialAndEcho(t, addr, 2); err == nil {
			t.Fatal("V2 client MUST NOT interoperate with V1 server")
		}
		if <-acc {
			t.Fatal("V1 server MUST NOT accept V2 client")
		}
	})
}
