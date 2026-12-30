package qfastv2_test

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	stdnet "net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
	_ "github.com/xtls/xray-core/main/distro/all"
	"github.com/xtls/xray-core/proxy/qfastv2"
)

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := stdnet.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*stdnet.TCPAddr).Port
	_ = ln.Close()
	return port
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := stdnet.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := pc.LocalAddr().(*stdnet.UDPAddr).Port
	_ = pc.Close()
	return port
}

func startXrayFromJSON(t *testing.T, raw string) *core.Instance {
	t.Helper()
	var c conf.Config
	if err := json.Unmarshal([]byte(raw), &c); err != nil {
		t.Fatalf("unmarshal config: %v\n%s", err, raw)
	}
	pb, err := c.Build()
	if err != nil {
		t.Fatalf("build config: %v\n%s", err, raw)
	}
	inst, err := core.New(pb)
	if err != nil {
		t.Fatalf("core.New: %v", err)
	}
	if err := inst.Start(); err != nil {
		t.Fatalf("inst.Start: %v", err)
	}
	t.Cleanup(func() { _ = inst.Close() })
	return inst
}

func TestQFastProtocolAddrAndMultiSlotDefrag(t *testing.T) {
	dests := []net.Destination{
		net.TCPDestination(net.IPAddress([]byte{1, 2, 3, 4}), 443),
		net.TCPDestination(net.ParseAddress("2001:db8::1"), 8443),
		net.UDPDestination(net.DomainAddress("example.com"), 53),
	}
	for _, d := range dests {
		raw, err := qfastv2.AppendAddress(nil, d)
		if err != nil {
			t.Fatalf("AppendAddress(%v): %v", d, err)
		}
		got, err := qfastv2.ReadAddress(bytes.NewReader(raw), d.Network)
		if err != nil {
			t.Fatalf("ReadAddress(%v): %v", d, err)
		}
		if got != d {
			t.Fatalf("roundtrip mismatch: got %v want %v", got, d)
		}
		got2, n, err := qfastv2.ParseAddressBytes(raw, d.Network)
		if err != nil || n != len(raw) || got2 != d {
			t.Fatalf("ParseAddressBytes mismatch: got %v n=%d/%d err=%v", got2, n, len(raw), err)
		}
	}

	// Interleaved out-of-order fragments for two concurrent PacketIDs must both reassemble!
	var df qfastv2.Defragger
	dest := net.UDPDestination(net.IPAddress([]byte{8, 8, 8, 8}), 53)
	if m := df.Feed(&qfastv2.UDPMessage{PacketID: 1, FragID: 1, FragCount: 2, Dest: dest, Data: []byte("world")}); m != nil {
		t.Fatal("unexpected early completion")
	}
	if m := df.Feed(&qfastv2.UDPMessage{PacketID: 2, FragID: 0, FragCount: 2, Dest: dest, Data: []byte("foo-")}); m != nil {
		t.Fatal("unexpected early completion")
	}
	r1 := df.Feed(&qfastv2.UDPMessage{PacketID: 1, FragID: 0, FragCount: 2, Dest: dest, Data: []byte("hello-")})
	if r1 == nil || string(r1.Data) != "hello-world" {
		t.Fatalf("pkt1 reassembly failed: %+v", r1)
	}
	r2 := df.Feed(&qfastv2.UDPMessage{PacketID: 2, FragID: 1, FragCount: 2, Dest: dest, Data: []byte("bar")})
	if r2 == nil || string(r2.Data) != "foo-bar" {
		t.Fatalf("pkt2 reassembly failed: %+v", r2)
	}
}

func TestQFastEndToEndTCPAndUDP(t *testing.T) {
	// Start local TCP echo server.
	tcpEcho, err := stdnet.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpEcho.Close()
	go func() {
		for {
			c, err := tcpEcho.Accept()
			if err != nil {
				return
			}
			go func(conn stdnet.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	tcpTargetPort := tcpEcho.Addr().(*stdnet.TCPAddr).Port

	// Start local UDP echo server.
	udpEcho, err := stdnet.ListenUDP("udp4", &stdnet.UDPAddr{IP: stdnet.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer udpEcho.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := udpEcho.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = udpEcho.WriteToUDP(buf[:n], addr)
		}
	}()
	udpTargetPort := udpEcho.LocalAddr().(*stdnet.UDPAddr).Port

	cases := []struct {
		name       string
		srvFEC     string
		cliFEC     string
		congestion string
		priority   string
		upMbps     int
		downMbps   int
	}{
		{"brutal_fec_auto", `{"mode":"auto","maxOverhead":50}`, `{"mode":"auto","maxOverhead":50}`, "brutal", "zero-retx", 100, 200},
		{"bbrv3_fec_auto_bandwidth", `{"mode":"auto"}`, `{"mode":"auto"}`, "auto", "bandwidth", 0, 0},
		{"asymmetric_cli_off_srv_auto", `{"mode":"auto","maxOverhead":50}`, `{"mode":"off"}`, "auto", "zero-retx", 0, 0},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			qfastPort := freeUDPPort(t)
			dokodemoTCP := freeTCPPort(t)
			dokodemoUDP := freeUDPPort(t)

			srvJSON := fmt.Sprintf(`{
				"log": {"loglevel": "warning"},
				"inbounds": [{
					"listen": "127.0.0.1",
					"port": %d,
					"protocol": "qfastv2",
					"settings": {"psk": "test-single-password-123"},
					"streamSettings": {
						"network": "qfastv2",
						"security": "none",
						"qfastv2Settings": {
							"cipher": "aes-128-gcm",
							"priority": "%s",
							"maxMTU": 1350,
							"congestion": "%s",
							"upMbps": %d,
							"fec": %s
						}
					}
				}],
				"outbounds": [{"protocol": "freedom"}]
			}`, qfastPort, tc.priority, tc.congestion, tc.upMbps, tc.srvFEC)

			cliJSON := fmt.Sprintf(`{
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
					"tag": "proxy",
					"protocol": "qfastv2",
					"settings": {
						"address": "127.0.0.1",
						"port": %d,
						"psk": "test-single-password-123"
					},
					"streamSettings": {
						"network": "qfastv2",
						"security": "none",
						"qfastv2Settings": {
							"cipher": "aes-128-gcm",
							"priority": "%s",
							"maxMTU": 1350,
							"congestion": "%s",
							"upMbps": %d,
							"downMbps": %d,
							"fec": %s
						}
					}
				}]
			}`, dokodemoTCP, tcpTargetPort, dokodemoUDP, udpTargetPort, qfastPort, tc.priority, tc.congestion, tc.upMbps, tc.downMbps, tc.cliFEC)

			startXrayFromJSON(t, srvJSON)
			startXrayFromJSON(t, cliJSON)

			// 1. TCP 0-RTT bulk roundtrip (256 KiB).
			conn, err := stdnet.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", dokodemoTCP), 2*time.Second)
			if err != nil {
				t.Fatalf("dial tcp inbound: %v", err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

			payload := make([]byte, 256*1024)
			_, _ = rand.Read(payload)
			go func() {
				_, _ = conn.Write(payload)
				if tc, ok := conn.(*stdnet.TCPConn); ok {
					_ = tc.CloseWrite()
				}
			}()
			got, err := io.ReadAll(conn)
			if err != nil {
				t.Fatalf("tcp read echo: %v", err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("tcp echo mismatch: got %d want %d bytes", len(got), len(payload))
			}

			// 2. UDP small + fragmented (>MTU = 2200B) datagram echo.
			uc, err := stdnet.DialUDP("udp4", nil, &stdnet.UDPAddr{IP: stdnet.IPv4(127, 0, 0, 1), Port: dokodemoUDP})
			if err != nil {
				t.Fatalf("dial udp inbound: %v", err)
			}
			defer uc.Close()
			_ = uc.SetDeadline(time.Now().Add(5 * time.Second))

			// 2. UDP small + fragmented (>1117B MaxDatagramPayloadSize, triggers multi-fragment QUIC datagram reassembly on both sides).
			for _, sz := range []int{64, 1000, 1400} {
				msg := make([]byte, sz)
				_, _ = rand.Read(msg)
				if _, err := uc.Write(msg); err != nil {
					t.Fatalf("udp write %d: %v", sz, err)
				}
				rbuf := make([]byte, 4096)
				rn, err := uc.Read(rbuf)
				if err != nil {
					t.Fatalf("udp read %d: %v", sz, err)
				}
				if !bytes.Equal(rbuf[:rn], msg) {
					t.Fatalf("udp echo %d mismatch: got %d bytes", sz, rn)
				}
			}
		})
	}
}
