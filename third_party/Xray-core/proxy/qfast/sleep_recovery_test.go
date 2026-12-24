package qfast_test

import (
	"bufio"
	"context"
	"fmt"
	"io"
	stdnet "net"
	"testing"
	"time"

	"github.com/xtls/xray-core/proxy"
)

// sendTCPEcho sends msg over TCP to 127.0.0.1:port.
// When halfClose is true, it calls CloseWrite() immediately after Write() and reads until EOF.
// When halfClose is false, it reads a single newline-delimited reply (like HTTP/MeasureDelay)
// without waiting for Xray's UplinkOnly half-open timeout.
func sendTCPEcho(t *testing.T, port int, msg string, halfClose bool) (string, time.Duration, error) {
	t.Helper()
	start := time.Now()
	c, err := stdnet.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
	if err != nil {
		return "", time.Since(start), err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := c.Write([]byte(msg)); err != nil {
		return "", time.Since(start), err
	}
	if halfClose {
		if tc, ok := c.(*stdnet.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		got, err := io.ReadAll(c)
		return string(got), time.Since(start), err
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	return line, time.Since(start), err
}

// TestQFastMultiUserTCPTransparentRetryAfterServerIdleAndRestart verifies end-to-end
// that a client with a cached stale multi-user QUIC connection (already rotated to
// KeyPhaseOne, simulating Android wake after server idle timeout or server restart)
// transparently recovers via per-user Stateless Reset + pre-response 0-RTT retry so
// the very first TCP request (e.g. v2rayNG MeasureDelay) succeeds promptly with zero error.
func TestQFastMultiUserTCPTransparentRetryAfterServerIdleAndRestart(t *testing.T) {
	t.Run("server_idle_timeout_after_keyphase_rotation", func(t *testing.T) {
		tcpEchoPort, _ := startEchoServer(t, "ok")
		qfastPort := freeUDPPort(t)
		cliTCP := freeTCPPort(t)

		// Server uses a short 1s idle timeout; client uses 30s idle with keepalive disabled
		// (simulating mobile OS Doze pausing keepalives so client still holds the stale conn).
		srvJSON := fmt.Sprintf(`{
			"log": {"loglevel": "warning"},
			"inbounds": [{
				"tag": "qfast-in",
				"listen": "127.0.0.1",
				"port": %d,
				"protocol": "qfast",
				"settings": {
					"clients": [
						{"email": "alice@test", "password": "alice-sleep-key-1", "level": 0},
						{"email": "bob@test", "password": "bob-sleep-key-2", "level": 0}
					]
				},
				"streamSettings": {
					"network": "qfast",
					"security": "none",
					"qfastSettings": {
						"cipher": "aegis-128l",
						"mtu": 1200,
						"idleTimeoutSec": 1,
						"fec": {"mode": "off"}
					}
				}
			}],
			"outbounds": [{"protocol": "freedom"}]
		}`, qfastPort)

		cliJSON := fmt.Sprintf(`{
			"log": {"loglevel": "warning"},
			"inbounds": [{
				"listen": "127.0.0.1",
				"port": %d,
				"protocol": "dokodemo-door",
				"settings": {"address": "127.0.0.1", "port": %d, "network": "tcp"}
			}],
			"outbounds": [{
				"protocol": "qfast",
				"settings": {"address": "127.0.0.1", "port": %d, "psk": "alice-sleep-key-1"},
				"streamSettings": {
					"network": "qfast",
					"security": "none",
					"qfastSettings": {
						"cipher": "aegis-128l",
						"mtu": 1200,
						"idleTimeoutSec": 30,
						"keepAliveSec": 0,
						"fec": {"mode": "off"}
					}
				}
			}]
		}`, cliTCP, tcpEchoPort, qfastPort)

		startXrayFromJSON(t, srvJSON)
		startXrayFromJSON(t, cliJSON)

		// 1. Warm up connection (client receives response and rotates to KeyPhaseOne).
		if got, _, err := sendTCPEcho(t, cliTCP, "req1\n", false); err != nil || got != "ok:req1\n" {
			t.Fatalf("req1 failed: got=%q err=%v", got, err)
		}

		// 2. Wait for server's 1s idle timeout to expire while client keeps its 30s conn cached.
		time.Sleep(1400 * time.Millisecond)

		// 3. First post-idle TCP request MUST succeed transparently via StatelessReset + 0-RTT retry!
		got2, elapsed2, err := sendTCPEcho(t, cliTCP, "req2-wake\n", false)
		if err != nil || got2 != "ok:req2-wake\n" {
			t.Fatalf("req2 after server idle timeout failed: got=%q err=%v elapsed=%v", got2, err, elapsed2)
		}
		if elapsed2 > 1*time.Second {
			t.Fatalf("req2 recovery took too long: %v", elapsed2)
		}

		// 4. Repeat with immediate TCP half-close (CloseWrite) right after writing payload.
		time.Sleep(1400 * time.Millisecond)
		got3, elapsed3, err := sendTCPEcho(t, cliTCP, "req3-halfclose\n", true)
		if err != nil || got3 != "ok:req3-halfclose\n" {
			t.Fatalf("req3 half-close after server idle timeout failed: got=%q err=%v elapsed=%v", got3, err, elapsed3)
		}
		if elapsed3 > 1*time.Second {
			t.Fatalf("req3 half-close recovery took too long: %v", elapsed3)
		}
	})

	t.Run("server_restart_after_keyphase_rotation", func(t *testing.T) {
		tcpEchoPort, _ := startEchoServer(t, "ok")
		qfastPort := freeUDPPort(t)
		cliTCP := freeTCPPort(t)

		srvJSON := fmt.Sprintf(`{
			"log": {"loglevel": "warning"},
			"inbounds": [{
				"tag": "qfast-in",
				"listen": "127.0.0.1",
				"port": %d,
				"protocol": "qfast",
				"settings": {
					"clients": [
						{"email": "alice@test", "password": "alice-restart-key-1", "level": 0},
						{"email": "bob@test", "password": "bob-restart-key-2", "level": 0}
					]
				},
				"streamSettings": {
					"network": "qfast",
					"security": "none",
					"qfastSettings": {
						"cipher": "aegis-128l",
						"mtu": 1200,
						"idleTimeoutSec": 30,
						"fec": {"mode": "off"}
					}
				}
			}],
			"outbounds": [{"protocol": "freedom"}]
		}`, qfastPort)

		cliJSON := fmt.Sprintf(`{
			"log": {"loglevel": "warning"},
			"inbounds": [{
				"listen": "127.0.0.1",
				"port": %d,
				"protocol": "dokodemo-door",
				"settings": {"address": "127.0.0.1", "port": %d, "network": "tcp"}
			}],
			"outbounds": [{
				"protocol": "qfast",
				"settings": {"address": "127.0.0.1", "port": %d, "psk": "alice-restart-key-1"},
				"streamSettings": {
					"network": "qfast",
					"security": "none",
					"qfastSettings": {
						"cipher": "aegis-128l",
						"mtu": 1200,
						"idleTimeoutSec": 30,
						"keepAliveSec": 0,
						"fec": {"mode": "off"}
					}
				}
			}]
		}`, cliTCP, tcpEchoPort, qfastPort)

		srv1 := startXrayFromJSON(t, srvJSON)
		startXrayFromJSON(t, cliJSON)

		// 1. Establish session and roll client to KeyPhaseOne.
		if got, _, err := sendTCPEcho(t, cliTCP, "before-restart\n", false); err != nil || got != "ok:before-restart\n" {
			t.Fatalf("before-restart failed: got=%q err=%v", got, err)
		}

		// 2. Restart multi-user server cleanly on the same UDP port (fresh empty resetTokens cache).
		_ = srv1.Close()
		srv2 := startXrayFromJSON(t, srvJSON)

		// 3. First TCP request after server restart MUST succeed transparently in <1s!
		got2, elapsed2, err := sendTCPEcho(t, cliTCP, "after-restart\n", false)
		if err != nil || got2 != "ok:after-restart\n" {
			t.Fatalf("after-restart transparent retry failed: got=%q err=%v elapsed=%v", got2, err, elapsed2)
		}
		if elapsed2 > 1*time.Second {
			t.Fatalf("after-restart recovery took too long: %v", elapsed2)
		}

		// 4. Revoking the user via UserManager must NOT succeed on retry.
		handler, err := srv2.Inbound.GetHandler(context.Background(), "qfast-in")
		if err != nil {
			t.Fatalf("GetHandler: %v", err)
		}
		um, ok := handler.Proxy.(proxy.UserManager)
		if !ok {
			t.Fatal("inbound proxy does not implement proxy.UserManager")
		}
		if err := um.RemoveUser(context.Background(), "alice@test"); err != nil {
			t.Fatalf("RemoveUser: %v", err)
		}
		time.Sleep(100 * time.Millisecond)

		c, err := stdnet.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", cliTCP), 1*time.Second)
		if err == nil {
			_ = c.SetDeadline(time.Now().Add(500 * time.Millisecond))
			_, _ = c.Write([]byte("revoked\n"))
			gotRevoked, _ := bufio.NewReader(c).ReadString('\n')
			_ = c.Close()
			if gotRevoked == "ok:revoked\n" {
				t.Fatal("revoked user unexpectedly succeeded via retry")
			}
		}
	})
}
