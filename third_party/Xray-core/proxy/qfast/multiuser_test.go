package qfast_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	stdnet "net"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/infra/conf"
	_ "github.com/xtls/xray-core/main/distro/all"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/qfast"
)

func startEchoServer(t *testing.T, tag string) (int, int) {
	t.Helper()
	tcpLn, err := stdnet.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tcpLn.Close() })
	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(conn stdnet.Conn) {
				defer conn.Close()
				line, err := bufio.NewReader(conn).ReadString('\n')
				if err != nil && line == "" {
					return
				}
				_, _ = conn.Write([]byte(tag + ":" + line))
			}(c)
		}
	}()

	udpLn, err := stdnet.ListenUDP("udp4", &stdnet.UDPAddr{IP: stdnet.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = udpLn.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := udpLn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = udpLn.WriteToUDP(append([]byte(tag+":"), buf[:n]...), addr)
		}
	}()

	return tcpLn.Addr().(*stdnet.TCPAddr).Port, udpLn.LocalAddr().(*stdnet.UDPAddr).Port
}

func TestQFastMultiUserRoutingStatsAndOnline(t *testing.T) {
	tcpEchoPort, udpEchoPort := startEchoServer(t, "ok")
	qfastPort := freeUDPPort(t)
	aliceTCP := freeTCPPort(t)
	aliceUDP := freeUDPPort(t)
	bobTCP := freeTCPPort(t)
	bobUDP := freeUDPPort(t)

	// Server has two users:
	// - alice@test (password field) -> routed to "allow-out" (freedom)
	// - bob@test (psk field)        -> routed to "block-out" (blackhole) on TCP port, allowed on UDP
	srvJSON := fmt.Sprintf(`{
		"log": {"loglevel": "warning"},
		"stats": {},
		"policy": {
			"levels": {
				"0": {
					"statsUserUplink": true,
					"statsUserDownlink": true,
					"statsUserOnline": true
				}
			}
		},
		"inbounds": [{
			"tag": "qfast-in",
			"listen": "127.0.0.1",
			"port": %d,
			"protocol": "qfast",
			"settings": {
				"clients": [
					{"email": "alice@test", "password": "alice-psk-secret-111", "level": 0},
					{"email": "bob@test", "psk": "bob-psk-secret-222", "level": 0}
				]
			},
			"streamSettings": {
				"network": "qfast",
				"security": "none",
				"qfastSettings": {
					"cipher": "aegis-128l",
					"mtu": 1200,
					"fec": {"mode": "off"}
				}
			}
		}],
		"outbounds": [
			{"tag": "allow-out", "protocol": "freedom"},
			{"tag": "block-out", "protocol": "blackhole"}
		],
		"routing": {
			"rules": [
				{"type": "field", "user": ["bob@test"], "network": "tcp", "outboundTag": "block-out"},
				{"type": "field", "user": ["alice@test"], "outboundTag": "allow-out"},
				{"type": "field", "user": ["bob@test"], "outboundTag": "allow-out"}
			]
		}
	}`, qfastPort)

	makeClientJSON := func(tcpPort, udpPort int, psk string) string {
		return fmt.Sprintf(`{
			"log": {"loglevel": "warning"},
			"inbounds": [
				{
					"listen": "127.0.0.1",
					"port": %d,
					"protocol": "dokodemo-door",
					"settings": {"address": "127.0.0.1", "port": %d, "network": "tcp"}
				},
				{
					"listen": "127.0.0.1",
					"port": %d,
					"protocol": "dokodemo-door",
					"settings": {"address": "127.0.0.1", "port": %d, "network": "udp"}
				}
			],
			"outbounds": [{
				"protocol": "qfast",
				"settings": {"address": "127.0.0.1", "port": %d, "psk": "%s"},
				"streamSettings": {
					"network": "qfast",
					"security": "none",
					"qfastSettings": {"cipher": "aegis-128l", "mtu": 1200, "fec": {"mode": "off"}}
				}
			}]
		}`, tcpPort, tcpEchoPort, udpPort, udpEchoPort, qfastPort, psk)
	}

	srv := startXrayFromJSON(t, srvJSON)
	startXrayFromJSON(t, makeClientJSON(aliceTCP, aliceUDP, "alice-psk-secret-111"))
	startXrayFromJSON(t, makeClientJSON(bobTCP, bobUDP, "bob-psk-secret-222"))

	// 1. Alice TCP succeeds (routed to allow-out).
	ac, err := stdnet.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", aliceTCP), 2*time.Second)
	if err != nil {
		t.Fatalf("alice dial tcp: %v", err)
	}
	_ = ac.SetDeadline(time.Now().Add(4 * time.Second))
	_, _ = ac.Write([]byte("from-alice\n"))
	got, err := io.ReadAll(ac)
	_ = ac.Close()
	if err != nil || string(got) != "ok:from-alice\n" {
		t.Fatalf("alice tcp echo failed: got %q err=%v", string(got), err)
	}

	// 2. Bob TCP is blocked by per-user routing rule (user: ["bob@test"], network: "tcp" -> blackhole).
	bc, err := stdnet.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", bobTCP), 2*time.Second)
	if err != nil {
		t.Fatalf("bob dial tcp: %v", err)
	}
	_ = bc.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = bc.Write([]byte("from-bob\n"))
	bobGot, _ := io.ReadAll(bc)
	_ = bc.Close()
	if string(bobGot) == "ok:from-bob\n" {
		t.Fatalf("bob tcp should have been routed to blackhole, got %q", string(bobGot))
	}

	// 3. Bob UDP succeeds (routed to allow-out) and increments bob@test stats.
	bu, err := stdnet.DialUDP("udp4", nil, &stdnet.UDPAddr{IP: stdnet.IPv4(127, 0, 0, 1), Port: bobUDP})
	if err != nil {
		t.Fatalf("bob dial udp: %v", err)
	}
	defer bu.Close()
	_ = bu.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := bu.Write([]byte("udp-bob")); err != nil {
		t.Fatalf("bob udp write: %v", err)
	}
	rbuf := make([]byte, 256)
	rn, err := bu.Read(rbuf)
	if err != nil || string(rbuf[:rn]) != "ok:udp-bob" {
		t.Fatalf("bob udp echo failed: got %q err=%v", string(rbuf[:rn]), err)
	}

	// 4. Verify per-user traffic counters & online maps.
	for _, name := range []string{
		"user>>>alice@test>>>traffic>>>uplink",
		"user>>>alice@test>>>traffic>>>downlink",
		"user>>>bob@test>>>traffic>>>uplink",
		"user>>>bob@test>>>traffic>>>downlink",
	} {
		c := srv.Stats.GetCounter(name)
		if c == nil || c.Value() == 0 {
			t.Fatalf("expected non-zero stat counter %s, got %v", name, c)
		}
	}
	// Xray's OnlineMap intentionally skips 127.0.0.1/::1 entries, so verifying registration
	// confirms trackOnlineIP executed for both authenticated users.
	for _, name := range []string{
		"user>>>alice@test>>>online",
		"user>>>bob@test>>>online",
	} {
		if om := srv.Stats.GetOnlineMap(name); om == nil {
			t.Fatalf("expected online map %s to be registered", name)
		}
	}
}

func TestQFastUserManagerEmptyStartAddAndRevoke(t *testing.T) {
	tcpEchoPort, _ := startEchoServer(t, "dyn")
	qfastPort := freeUDPPort(t)
	carolTCP := freeTCPPort(t)

	// Start with clients: [] (0 active users) — must start cleanly without error!
	srvJSON := fmt.Sprintf(`{
		"log": {"loglevel": "warning"},
		"inbounds": [{
			"tag": "qfast-dyn",
			"listen": "127.0.0.1",
			"port": %d,
			"protocol": "qfast",
			"settings": {"clients": []},
			"streamSettings": {
				"network": "qfast",
				"security": "none",
				"qfastSettings": {"cipher": "aegis-128l", "mtu": 1200, "fec": {"mode": "off"}}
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
			"settings": {"address": "127.0.0.1", "port": %d, "psk": "carol-dynamic-psk"},
			"streamSettings": {
				"network": "qfast",
				"security": "none",
				"qfastSettings": {"cipher": "aegis-128l", "mtu": 1200, "fec": {"mode": "off"}}
			}
		}]
	}`, carolTCP, tcpEchoPort, qfastPort)

	srv := startXrayFromJSON(t, srvJSON)
	startXrayFromJSON(t, cliJSON)

	handler, err := srv.Inbound.GetHandler(context.Background(), "qfast-dyn")
	if err != nil {
		t.Fatalf("GetHandler: %v", err)
	}
	um, ok := handler.Proxy.(proxy.UserManager)
	if !ok {
		t.Fatalf("qfast inbound proxy does not implement proxy.UserManager")
	}
	if got := um.GetUsersCount(context.Background()); got != 0 {
		t.Fatalf("expected 0 initial users, got %d", got)
	}

	// Add Carol live via UserManager.
	if err := um.AddUser(context.Background(), &protocol.MemoryUser{
		Email:   "carol@test",
		Level:   0,
		Account: &qfast.MemoryAccount{PSK: "carol-dynamic-psk"},
	}); err != nil {
		t.Fatalf("AddUser carol: %v", err)
	}
	if got := um.GetUsersCount(context.Background()); got != 1 {
		t.Fatalf("expected 1 user, got %d", got)
	}
	if u := um.GetUser(context.Background(), "CAROL@TEST"); u == nil || u.Email != "carol@test" {
		t.Fatalf("GetUser case-insensitive failed: %+v", u)
	}

	// Carol succeeds now.
	c1, err := stdnet.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", carolTCP), 2*time.Second)
	if err != nil {
		t.Fatalf("carol dial: %v", err)
	}
	_ = c1.SetDeadline(time.Now().Add(4 * time.Second))
	_, _ = c1.Write([]byte("ping\n"))
	out, err := io.ReadAll(c1)
	_ = c1.Close()
	if err != nil || string(out) != "dyn:ping\n" {
		t.Fatalf("carol echo failed: got %q err=%v", string(out), err)
	}

	// Remove Carol live -> active/future connections must fail.
	if err := um.RemoveUser(context.Background(), "carol@test"); err != nil {
		t.Fatalf("RemoveUser carol: %v", err)
	}
	if got := um.GetUsersCount(context.Background()); got != 0 {
		t.Fatalf("expected 0 users after remove, got %d", got)
	}

	// Give the client transport a brief moment to process CONNECTION_CLOSE, then verify Carol can no longer tunnel.
	time.Sleep(100 * time.Millisecond)
	c2, err := stdnet.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", carolTCP), 1*time.Second)
	if err == nil {
		_ = c2.SetDeadline(time.Now().Add(600 * time.Millisecond))
		_, _ = c2.Write([]byte("should-fail\n"))
		got2, _ := io.ReadAll(c2)
		_ = c2.Close()
		if bytes.Equal(got2, []byte("dyn:should-fail\n")) {
			t.Fatal("revoked user carol@test was still able to tunnel traffic")
		}
	}
}

func TestQFastServerConfigValidation(t *testing.T) {
	cases := []struct {
		name    string
		jsonCfg string
		wantErr string
	}{
		{
			name:    "valid_clients_password_psk_auth",
			jsonCfg: `{"clients":[{"email":"a@t","password":"p1"},{"email":"b@t","psk":"p2"},{"email":"c@t","auth":"p3"}]}`,
		},
		{
			name:    "valid_empty_clients",
			jsonCfg: `{"clients":[]}`,
		},
		{
			name:    "valid_legacy_psk",
			jsonCfg: `{"psk":"legacy-only"}`,
		},
		{
			name:    "reject_duplicate_psk",
			jsonCfg: `{"clients":[{"email":"a@t","password":"same"},{"email":"b@t","password":"same"}]}`,
			wantErr: "duplicate psk",
		},
		{
			name:    "reject_duplicate_email",
			jsonCfg: `{"clients":[{"email":"Alice@t","password":"p1"},{"email":"alice@t","password":"p2"}]}`,
			wantErr: "duplicate email",
		},
		{
			name:    "reject_empty_psk",
			jsonCfg: `{"clients":[{"email":"a@t","password":""}]}`,
			wantErr: "psk/password is required",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var cfg conf.QFastServerConfig
			if err := json.Unmarshal([]byte(tc.jsonCfg), &cfg); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			msg, err := cfg.Build()
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected build error: %v", err)
			}
			if msg == nil {
				t.Fatal("expected non-nil proto message")
			}
		})
	}
}
