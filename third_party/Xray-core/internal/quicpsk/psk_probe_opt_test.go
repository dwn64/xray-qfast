package quic

import (
	"crypto/tls"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/xtls/xray-core/internal/quicpsk/internal/handshake"
	"github.com/xtls/xray-core/internal/quicpsk/internal/protocol"
	"github.com/xtls/xray-core/internal/quicpsk/internal/utils"
	"github.com/xtls/xray-core/internal/quicpsk/internal/wire"
)

func buildEncryptedClientShortHeader(
	t *testing.T, psk []byte, cid protocol.ConnectionID, suite uint16,
	pn protocol.PacketNumber, rollPhase1 bool, payload []byte,
) []byte {
	t.Helper()
	cs := handshake.NewPSKCryptoSetup(
		psk, cid, suite, protocol.PerspectiveClient,
		staticPSKPeerParams(cid, nil, nil), utils.NewRTTStats(), utils.DefaultLogger, protocol.Version1,
	)
	sealer, err := cs.Get1RTTSealer()
	if err != nil {
		t.Fatalf("Get1RTTSealer: %v", err)
	}
	if rollPhase1 {
		cs.SetHandshakeConfirmed()
		// Trigger PSK client immediate roll to KeyPhaseOne by acknowledging a peer packet.
		if err := cs.SetLargest1RTTAcked(0); err != nil {
			t.Fatalf("SetLargest1RTTAcked: %v", err)
		}
		// Force rollKeys by sending 1 packet or verifying kp bit via KeyPhase.
		hdr0 := make([]byte, 0, 64)
		hdr0, _ = wire.AppendShortHeader(hdr0, cid, 0, protocol.PacketNumberLen1, sealer.KeyPhase())
		_ = sealer.Seal(hdr0, []byte{0x01}, 0, hdr0)
		// Second packet after LargestAcked >= firstSentWithCurrentKey rolls to KeyPhaseOne.
		_ = cs.SetLargest1RTTAcked(1)
	}
	pnLen := protocol.PacketNumberLen2
	if pn < 128 {
		pnLen = protocol.PacketNumberLen1
	}
	hdr := make([]byte, 0, 1+cid.Len()+4+len(payload)+16)
	hdr, err = wire.AppendShortHeader(hdr, cid, pn, pnLen, sealer.KeyPhase())
	if err != nil {
		t.Fatalf("AppendShortHeader: %v", err)
	}
	raw := sealer.Seal(hdr, payload, pn, hdr)
	sampleOff := 1 + cid.Len() + 4
	sealer.EncryptHeader(raw[sampleOff:sampleOff+16], &raw[0], raw[1+cid.Len():1+cid.Len()+int(pnLen)])
	return raw
}

func TestProbePSKShortHeaderAllCiphersAndPhase1(t *testing.T) {
	cid, err := GeneratePSKConnID(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	psk := []byte("super-secret-qfast-psk-2026")
	ikm := handshake.PrecomputePSKIKM(psk)
	wrongIKM := handshake.PrecomputePSKIKM([]byte("wrong-user-password"))

	suites := []struct {
		name string
		id   uint16
	}{
		{"aegis-128l", TLS_AEGIS_128L_SHA256},
		{"aes-128-gcm", tls.TLS_AES_128_GCM_SHA256},
		{"aes-256-gcm", tls.TLS_AES_256_GCM_SHA384},
		{"chacha20-poly1305", tls.TLS_CHACHA20_POLY1305_SHA256},
	}

	var scratch [protocol.MaxPacketBufferSize]byte
	for _, tc := range suites {
		t.Run(tc.name, func(t *testing.T) {
			// 1. Valid cold-start STREAM/PING frame at pn=7.
			pkt := buildEncryptedClientShortHeader(t, psk, cid, tc.id, 7, false, []byte{0x01, 0x01, 0x01, 0x01, 0x01})
			pn, coldOK, dec := handshake.ProbePSKShortHeader(ikm, psk, cid, tc.id, pkt, scratch[:], true)
			if !dec || !coldOK || pn != 7 {
				t.Fatalf("valid packet failed: pn=%d coldOK=%v dec=%v", pn, coldOK, dec)
			}
			// 2. Wrong key rejected without mutating pkt.
			pktCopy := append([]byte(nil), pkt...)
			if _, _, wdec := handshake.ProbePSKShortHeader(wrongIKM, nil, cid, tc.id, pkt, scratch[:], true); wdec {
				t.Fatal("wrong key unexpectedly decrypted packet")
			}
			for i := range pkt {
				if pkt[i] != pktCopy[i] {
					t.Fatalf("ProbePSKShortHeader mutated input buffer at byte %d", i)
				}
			}
			// 3. Leading ACK frame (0x02) authenticates (dec=true) but rejects cold-start (coldOK=false).
			ackPkt := buildEncryptedClientShortHeader(t, psk, cid, tc.id, 3, false, []byte{0x00, 0x02, 0x00, 0x00, 0x00, 0x00})
			pnAck, coldAck, decAck := handshake.ProbePSKShortHeader(ikm, psk, cid, tc.id, ackPkt, scratch[:], true)
			if !decAck || coldAck || pnAck != 3 {
				t.Fatalf("leading ACK check failed: pn=%d coldOK=%v dec=%v", pnAck, coldAck, decAck)
			}
			// 4. KeyPhaseOne stale packet authenticates for Stateless Reset when allowPhase1Reset=true.
			p1 := buildEncryptedClientShortHeader(t, psk, cid, tc.id, 50, true, make([]byte, 40))
			_, coldP1, decP1 := handshake.ProbePSKShortHeader(ikm, psk, cid, tc.id, p1, scratch[:], true)
			if !decP1 || coldP1 {
				t.Fatalf("KeyPhaseOne reset auth failed: coldOK=%v dec=%v", coldP1, decP1)
			}
		})
	}
}

func BenchmarkPSKMultiUserProbe500Users(b *testing.B) {
	const numUsers = 500
	users := make([]PSKIdentity, numUsers)
	for i := range numUsers {
		users[i] = NewPSKIdentity(fmt.Sprintf("user-%d", i), []byte(fmt.Sprintf("psk-secret-password-%04d", i)))
	}
	cid, _ := GeneratePSKConnID(time.Now())
	// Target the last user (worst-case linear scan of 500 users).
	cs := handshake.NewPSKCryptoSetup(
		users[numUsers-1].Key, cid, TLS_AEGIS_128L_SHA256, protocol.PerspectiveClient,
		staticPSKPeerParams(cid, nil, nil), utils.NewRTTStats(), utils.DefaultLogger, protocol.Version1,
	)
	sealer, _ := cs.Get1RTTSealer()
	payload := make([]byte, 1100)
	payload[0] = 0x01
	hdr, _ := wire.AppendShortHeader(make([]byte, 0, 1200), cid, 1, protocol.PacketNumberLen1, sealer.KeyPhase())
	raw := sealer.Seal(hdr, payload, 1, hdr)
	sampleOff := 1 + cid.Len() + 4
	sealer.EncryptHeader(raw[sampleOff:sampleOff+16], &raw[0], raw[1+cid.Len():1+cid.Len()+1])

	var scratch [protocol.MaxPacketBufferSize]byte
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		matched := false
		for i := range users {
			if _, ok, dec := handshake.ProbePSKShortHeader(
				users[i].ikm, users[i].Key, cid, TLS_AEGIS_128L_SHA256, raw, scratch[:], true,
			); dec && ok {
				matched = true
				break
			}
		}
		if !matched {
			b.Fatal("expected match on user 499")
		}
	}
}

func TestBlindedCIDTagFastPathLegacyCompatAndPrefixIsolation(t *testing.T) {
	now := time.Now()
	const numUsers = 64
	users := make([]PSKIdentity, numUsers)
	for i := range numUsers {
		users[i] = NewPSKIdentity(fmt.Sprintf("u-%d", i), []byte(fmt.Sprintf("secret-key-%03d", i)))
	}
	target := users[numUsers-1]

	// 1. New client GeneratePSKConnIDForKey matches ONLY target.MatchCIDTag in 0 allocs
	//    and remains 100% valid on legacy single-key ProbePSKShortHeader servers!
	taggedCID, err := GeneratePSKConnIDForKey(now, target.Key)
	if err != nil {
		t.Fatal(err)
	}
	for i := range numUsers - 1 {
		if users[i].MatchCIDTag(taggedCID.Bytes()) {
			t.Fatalf("unexpected false-positive tag match on user %d", i)
		}
	}
	if !target.MatchCIDTag(taggedCID.Bytes()) {
		t.Fatal("target user failed MatchCIDTag on its own blinded ConnID")
	}
	cidBytes := taggedCID.Bytes()
	var tagScratch [16]byte
	allocs := testing.AllocsPerRun(50, func() {
		_ = target.MatchCIDTagScratch(cidBytes, tagScratch[:])
	})
	if allocs != 0 {
		t.Fatalf("MatchCIDTagScratch allocated %.2f allocs/op, want 0", allocs)
	}
	var scratch [protocol.MaxPacketBufferSize]byte
	pktTagged := buildEncryptedClientShortHeader(t, target.Key, taggedCID, TLS_AEGIS_128L_SHA256, 1, false, []byte{0x01, 0x01, 0x01, 0x01})
	if pn, coldOK, dec := handshake.ProbePSKShortHeader(nil, target.Key, taggedCID, TLS_AEGIS_128L_SHA256, pktTagged, scratch[:], false); !dec || !coldOK || pn != 1 {
		t.Fatalf("legacy single-key server failed to decrypt tagged ConnID: pn=%d coldOK=%v dec=%v", pn, coldOK, dec)
	}

	// 2. Legacy untagged ConnID authenticates via shared PSKProbeMidstate across all cipher suites.
	legacyCID, err := GeneratePSKConnID(now)
	if err != nil {
		t.Fatal(err)
	}
	for _, suite := range []uint16{TLS_AEGIS_128L_SHA256, tls.TLS_AES_256_GCM_SHA384} {
		pktLegacy := buildEncryptedClientShortHeader(t, target.Key, legacyCID, suite, 2, false, []byte{0x01, 0x01, 0x01, 0x01})
		mid := handshake.AcquirePSKProbeMidstate(suite, legacyCID)
		if _, _, wdec := handshake.ProbePSKShortHeaderWithMidstate(mid, users[0].ikm, users[0].Key, legacyCID, suite, pktLegacy, scratch[:], true); wdec {
			t.Fatal("wrong user decrypted via midstate")
		}
		pn, coldOK, dec := handshake.ProbePSKShortHeaderWithMidstate(mid, target.ikm, target.Key, legacyCID, suite, pktLegacy, scratch[:], true)
		handshake.ReleasePSKProbeMidstate(mid)
		if !dec || !coldOK || pn != 2 {
			t.Fatalf("midstate fallback failed for suite 0x%x: pn=%d coldOK=%v dec=%v", suite, pn, coldOK, dec)
		}
	}

	// 3. Per-prefix (/24) DoS isolation: exhausting attacker /24 budget MUST NOT block honest /24!
	srv := &pskServer{}
	attacker := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 9), Port: 50000}
	honest := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 7), Port: 50001}
	for range 40 {
		if srv.allowMultiKeyProbe(attacker, numUsers) {
			srv.chargeFailedProbe(attacker, numUsers)
		}
	}
	if srv.allowMultiKeyProbe(attacker, numUsers) {
		t.Fatal("expected flooding /24 attacker to be rate-limited")
	}
	if !srv.allowMultiKeyProbe(honest, numUsers) {
		t.Fatal("attacker /24 flood starved unrelated honest user IP prefix!")
	}
}

func BenchmarkPSKMultiUserBlindedTag500Users(b *testing.B) {
	const numUsers = 500
	users := make([]PSKIdentity, numUsers)
	for i := range numUsers {
		users[i] = NewPSKIdentity(fmt.Sprintf("user-%d", i), []byte(fmt.Sprintf("psk-secret-password-%04d", i)))
	}
	cid, _ := GeneratePSKConnIDForKey(time.Now(), users[numUsers-1].Key)
	cs := handshake.NewPSKCryptoSetup(
		users[numUsers-1].Key, cid, TLS_AEGIS_128L_SHA256, protocol.PerspectiveClient,
		staticPSKPeerParams(cid, nil, nil), utils.NewRTTStats(), utils.DefaultLogger, protocol.Version1,
	)
	sealer, _ := cs.Get1RTTSealer()
	payload := make([]byte, 1100)
	payload[0] = 0x01
	hdr, _ := wire.AppendShortHeader(make([]byte, 0, 1200), cid, 1, protocol.PacketNumberLen1, sealer.KeyPhase())
	raw := sealer.Seal(hdr, payload, 1, hdr)
	sampleOff := 1 + cid.Len() + 4
	sealer.EncryptHeader(raw[sampleOff:sampleOff+16], &raw[0], raw[1+cid.Len():1+cid.Len()+1])

	cidBytes := cid.Bytes()
	var scratch [protocol.MaxPacketBufferSize]byte
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		matched := false
		for i := range users {
			if !users[i].MatchCIDTagScratch(cidBytes, scratch[:16]) {
				continue
			}
			if _, ok, dec := handshake.ProbePSKShortHeader(
				users[i].ikm, users[i].Key, cid, TLS_AEGIS_128L_SHA256, raw, scratch[:], true,
			); dec && ok {
				matched = true
				break
			}
		}
		if !matched {
			b.Fatal("expected blinded tag match on user 499")
		}
	}
}
