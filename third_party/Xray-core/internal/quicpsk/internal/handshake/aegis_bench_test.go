package handshake

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"fmt"
	"testing"

	"github.com/xtls/xray-core/internal/quicpsk/internal/protocol"
	"github.com/xtls/xray-core/internal/quicpsk/internal/utils"
	"github.com/xtls/xray-core/internal/quicpsk/monotime"
)

func TestAEGIS128LInPlaceRoundTripAndKeyUpdate(t *testing.T) {
	suite := getCipherSuite(TLS_AEGIS_128L_SHA256)
	if suite.KeyLen != 16 || suite.IVLen() != 16 {
		t.Fatalf("unexpected AEGIS-128L suite params: key=%d iv=%d", suite.KeyLen, suite.IVLen())
	}
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)

	sender := newUpdatableAEAD(utils.NewRTTStats(), nil, utils.DefaultLogger, protocol.Version1)
	receiver := newUpdatableAEAD(utils.NewRTTStats(), nil, utils.DefaultLogger, protocol.Version1)
	sender.SetWriteKey(suite, secret)
	sender.SetReadKey(suite, secret)
	receiver.SetReadKey(suite, secret)
	receiver.SetWriteKey(suite, secret)
	sender.SetHandshakeConfirmed()
	receiver.SetHandshakeConfirmed()

	if sender.Overhead() != 16 {
		t.Fatalf("expected 16-byte tag overhead, got %d", sender.Overhead())
	}

	ad := []byte{0x43, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 1}
	now := monotime.Now()
	for i := 0; i < 12; i++ {
		pn := protocol.PacketNumber(i)
		plain := make([]byte, 1380-i*17)
		_, _ = rand.Read(plain)
		buf := make([]byte, len(plain), len(plain)+sender.Overhead())
		copy(buf, plain)
		// In-place QUIC seal (exact buffer overlap).
		kp := sender.KeyPhase()
		sealed := sender.Seal(buf[:0], buf, pn, ad)
		if len(sealed) != len(plain)+16 {
			t.Fatalf("pkt %d: unexpected sealed len %d", i, len(sealed))
		}
		// Header protection round-trip.
		hdr := append([]byte(nil), ad...)
		sample := sealed[:16]
		sender.EncryptHeader(sample, &hdr[0], hdr[9:13])
		receiver.DecryptHeader(sample, &hdr[0], hdr[9:13])
		if !bytes.Equal(hdr, ad) {
			t.Fatalf("pkt %d: header protection mismatch", i)
		}
		// In-place QUIC open.
		opened, err := receiver.Open(sealed[:0], sealed, now, pn, kp, ad)
		if err != nil {
			t.Fatalf("pkt %d: Open failed: %v", i, err)
		}
		if !bytes.Equal(opened, plain) {
			t.Fatalf("pkt %d: plaintext mismatch", i)
		}
		// Tampered tag must fail and reject.
		bad := append([]byte(nil), plain...)
		bad = sender.Seal(bad[:0], bad, pn+1000, ad)
		bad[len(bad)-1] ^= 0x01
		if _, err := receiver.Open(bad[:0], bad, now, pn+1000, kp, ad); err != ErrDecryptionFailed {
			t.Fatalf("pkt %d: expected ErrDecryptionFailed on tamper, got %v", i, err)
		}
	}

	// Verify key phase rotation (0 -> 1) derives a fresh 16-byte AEGIS-128L IV & key cleanly.
	sender.rollKeys()
	if sender.KeyPhase() != protocol.KeyPhaseOne {
		t.Fatalf("expected KeyPhaseOne after rollKeys, got %v", sender.KeyPhase())
	}
	plain := bytes.Repeat([]byte("qfast-aegis-128l-key-update!"), 40)
	buf := make([]byte, len(plain), len(plain)+16)
	copy(buf, plain)
	sealed := sender.Seal(buf[:0], buf, 200, ad)
	opened, err := receiver.Open(sealed[:0], sealed, now, 200, protocol.KeyPhaseOne, ad)
	if err != nil || !bytes.Equal(opened, plain) {
		t.Fatalf("key-update Open failed: err=%v eq=%v", err, bytes.Equal(opened, plain))
	}
}

func BenchmarkQUICCiphers(b *testing.B) {
	suites := []struct {
		name string
		id   uint16
	}{
		{"AES-128-GCM", tls.TLS_AES_128_GCM_SHA256},
		{"AEGIS-128L", TLS_AEGIS_128L_SHA256},
		{"AES-256-GCM", tls.TLS_AES_256_GCM_SHA384},
		{"ChaCha20-Poly1305", tls.TLS_CHACHA20_POLY1305_SHA256},
	}
	sizes := []int{64, 512, 1200, 1380, 4096, 16384}
	ad := []byte{0x43, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 1}
	secret := make([]byte, 48)
	_, _ = rand.Read(secret)

	for _, sc := range suites {
		suite := getCipherSuite(sc.id)
		sec := secret[:suite.Hash.Size()]
		for _, sz := range sizes {
			b.Run(fmt.Sprintf("AEAD_Seal/%s/%dB", sc.name, sz), func(b *testing.B) {
				aead := createAEAD(suite, sec, protocol.Version1)
				buf := make([]byte, sz, sz+aead.Overhead())
				_, _ = rand.Read(buf)
				var nonce [8]byte
				b.SetBytes(int64(sz))
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					nonce[7] = byte(i)
					nonce[6] = byte(i >> 8)
					_ = aead.Seal(buf[:0], nonce[:], buf[:sz], ad)
				}
			})
			b.Run(fmt.Sprintf("AEAD_Open/%s/%dB", sc.name, sz), func(b *testing.B) {
				aead := createAEAD(suite, sec, protocol.Version1)
				plain := make([]byte, sz)
				_, _ = rand.Read(plain)
				var nonce [8]byte
				ct := aead.Seal(nil, nonce[:], plain, ad)
				out := make([]byte, 0, sz+aead.Overhead())
				b.SetBytes(int64(sz))
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					if _, err := aead.Open(out[:0], nonce[:], ct, ad); err != nil {
						b.Fatal(err)
					}
				}
			})
		}

		// Exact QFast 1-RTT packet path: AEAD + AES/ChaCha header protection (in-place).
		for _, sz := range []int{64, 1200, 1380} {
			b.Run(fmt.Sprintf("QUIC_1RTT_SealHP/%s/%dB", sc.name, sz), func(b *testing.B) {
				sealer := newUpdatableAEAD(utils.NewRTTStats(), nil, utils.DefaultLogger, protocol.Version1)
				sealer.SetWriteKey(suite, sec)
				hdr := append([]byte(nil), ad...)
				buf := make([]byte, sz, sz+sealer.Overhead())
				_, _ = rand.Read(buf)
				b.SetBytes(int64(sz))
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					sealed := sealer.Seal(buf[:0], buf[:sz], protocol.PacketNumber(i), hdr)
					sealer.EncryptHeader(sealed[:16], &hdr[0], hdr[9:13])
				}
			})
			b.Run(fmt.Sprintf("QUIC_1RTT_OpenHP/%s/%dB", sc.name, sz), func(b *testing.B) {
				sealer := newUpdatableAEAD(utils.NewRTTStats(), nil, utils.DefaultLogger, protocol.Version1)
				opener := newUpdatableAEAD(utils.NewRTTStats(), nil, utils.DefaultLogger, protocol.Version1)
				sealer.SetWriteKey(suite, sec)
				opener.SetReadKey(suite, sec)
				plain := make([]byte, sz)
				_, _ = rand.Read(plain)
				hdrOrig := append([]byte(nil), ad...)
				ct := sealer.Seal(nil, plain, 42, hdrOrig)
				hdrEnc := append([]byte(nil), hdrOrig...)
				sealer.EncryptHeader(ct[:16], &hdrEnc[0], hdrEnc[9:13])
				hdrWork := make([]byte, len(hdrEnc))
				out := make([]byte, 0, len(ct))
				now := monotime.Now()
				b.SetBytes(int64(sz))
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					copy(hdrWork, hdrEnc)
					opener.DecryptHeader(ct[:16], &hdrWork[0], hdrWork[9:13])
					if _, err := opener.Open(out[:0], ct, now, 42, protocol.KeyPhaseZero, hdrWork); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}
