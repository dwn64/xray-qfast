package handshake

import (
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"io"

	"github.com/ericlagergren/aegis"
	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"

	"github.com/xtls/xray-core/internal/quicpsk/internal/protocol"
	"github.com/xtls/xray-core/internal/quicpsk/internal/utils"
	"github.com/xtls/xray-core/internal/quicpsk/internal/wire"
)

const (
	pskIKMPrefix   = "qfast-psk-v1|"
	pskClientLabel = "qfast-c2s-v1"
	pskServerLabel = "qfast-s2c-v1"
	pskResetLabel  = "qfast-reset-key-v1"
)

// PrecomputePSKIKM builds the immutable HKDF input keying material ("qfast-psk-v1|" || psk)
// once per user so multi-user probing avoids repeated per-packet allocations.
func PrecomputePSKIKM(psk []byte) []byte {
	ikm := make([]byte, len(pskIKMPrefix)+len(psk))
	copy(ikm, pskIKMPrefix)
	copy(ikm[len(pskIKMPrefix):], psk)
	return ikm
}

// hkdfExpandSingleBlock performs a 1-block RFC 5869 HKDF-Expand (valid when outLen <= hashSize)
// into dst[:outLen] with minimal allocations.
func hkdfExpandSingleBlock(h crypto.Hash, prk, info, dst []byte) []byte {
	mac := hmac.New(h.New, prk)
	mac.Write(info)
	var one [1]byte
	one[0] = 0x01
	mac.Write(one[:])
	var sum [64]byte
	full := mac.Sum(sum[:0])
	copy(dst, full[:len(dst)])
	return dst
}

// hkdfExpandLabelInto expands a TLS 1.3 / QUIC label (empty context, len <= hashSize) into dst.
func hkdfExpandLabelInto(h crypto.Hash, secret []byte, label string, dst []byte) []byte {
	var info [32]byte
	binary.BigEndian.PutUint16(info[0:2], uint16(len(dst)))
	info[2] = uint8(6 + len(label))
	copy(info[3:9], "tls13 ")
	copy(info[9:9+len(label)], label)
	info[9+len(label)] = 0
	return hkdfExpandSingleBlock(h, secret, info[:10+len(label)], dst)
}

func computeHPMask(suite cipherSuite, hpKey, sample []byte) ([5]byte, bool) {
	var mask [5]byte
	switch suite.ID {
	case tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384, TLS_AEGIS_128L_SHA256:
		blk, err := aes.NewCipher(hpKey)
		if err != nil {
			return mask, false
		}
		var out [16]byte
		blk.Encrypt(out[:], sample)
		copy(mask[:], out[:5])
		return mask, true
	case tls.TLS_CHACHA20_POLY1305_SHA256:
		c, err := chacha20.NewUnauthenticatedCipher(hpKey, sample[4:16])
		if err != nil {
			return mask, false
		}
		c.SetCounter(binary.LittleEndian.Uint32(sample[0:4]))
		c.XORKeyStream(mask[:], mask[:])
		return mask, true
	default:
		return mask, false
	}
}

func openShortHeaderWithSecret(
	suite cipherSuite, secret []byte, pn protocol.PacketNumber,
	dst, ciphertext, ad []byte,
) ([]byte, error) {
	var keyBuf [32]byte
	var ivBuf [16]byte
	key := hkdfExpandLabelInto(suite.Hash, secret, "quic key", keyBuf[:suite.KeyLen])
	ivLen := suite.IVLen()
	iv := hkdfExpandLabelInto(suite.Hash, secret, "quic iv", ivBuf[:ivLen])
	var pnBytes [8]byte
	binary.BigEndian.PutUint64(pnBytes[:], uint64(pn))
	for i := range 8 {
		iv[ivLen-8+i] ^= pnBytes[i]
	}
	var aead cipher.AEAD
	var err error
	switch suite.ID {
	case TLS_AEGIS_128L_SHA256:
		aead, err = aegis.New(key)
	case tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384:
		var blk cipher.Block
		blk, err = aes.NewCipher(key)
		if err == nil {
			aead, err = cipher.NewGCM(blk)
		}
	case tls.TLS_CHACHA20_POLY1305_SHA256:
		aead, err = chacha20poly1305.New(key)
	default:
		return nil, ErrDecryptionFailed
	}
	if err != nil {
		return nil, err
	}
	return aead.Open(dst, iv, ciphertext, ad)
}

// ProbePSKShortHeader authenticates an unknown short-header packet against one PSK candidate.
// Stage 1 derives only the header-protection key and checks RFC 9000 short-header reserved bits
// (firstByte & 0x18 == 0), pruning 75% of mismatched users before any packet copy, traffic-key
// derivation, AEAD initialization, or full-packet decryption.
func ProbePSKShortHeader(
	ikm, psk []byte,
	cid protocol.ConnectionID,
	cipherSuiteID uint16,
	raw, scratch []byte,
	allowPhase1Reset bool,
) (pn protocol.PacketNumber, coldStartOK, decrypted bool) {
	cidLen := cid.Len()
	hdrLen := 1 + cidLen
	if len(raw) < hdrLen+4+16 {
		return 0, false, false
	}
	suite := getCipherSuite(cipherSuiteID)
	hashLen := suite.Hash.Size()

	var ikmStack [128]byte
	if len(ikm) == 0 {
		need := len(pskIKMPrefix) + len(psk)
		if need <= len(ikmStack) {
			copy(ikmStack[:], pskIKMPrefix)
			copy(ikmStack[len(pskIKMPrefix):], psk)
			ikm = ikmStack[:need]
		} else {
			ikm = PrecomputePSKIKM(psk)
		}
	}

	// HKDF-Extract(salt=cid, ikm) + HKDF-Expand(prk, "qfast-c2s-v1", hashLen).
	var prkBuf, secretBuf [64]byte
	ext := hmac.New(suite.Hash.New, cid.Bytes())
	ext.Write(ikm)
	prk := ext.Sum(prkBuf[:0])
	clientSecret := hkdfExpandSingleBlock(suite.Hash, prk, []byte(pskClientLabel), secretBuf[:hashLen])

	// Stage 1: derive ONLY hpKey and unmask first byte to prune 75% via reserved bits (0x18).
	var hpKeyBuf [32]byte
	hpKey := hkdfExpandLabelInto(suite.Hash, clientSecret, "quic hp", hpKeyBuf[:suite.KeyLen])
	mask, ok := computeHPMask(suite, hpKey, raw[hdrLen+4:hdrLen+20])
	if !ok {
		return 0, false, false
	}
	firstByte := raw[0] ^ (mask[0] & 0x1f)
	if firstByte&0x18 != 0 {
		return 0, false, false
	}

	// Stage 2 (25% survivors): unmask packet number bytes and verify AEAD.
	pnLen := int(firstByte&0x03) + 1
	var adBuf [1 + protocol.MaxConnIDLen + 4]byte
	adBuf[0] = firstByte
	copy(adBuf[1:hdrLen], raw[1:hdrLen])
	var wirePN uint64
	for i := range pnLen {
		b := raw[hdrLen+i] ^ mask[1+i]
		adBuf[hdrLen+i] = b
		wirePN = (wirePN << 8) | uint64(b)
	}
	pn = protocol.DecodePacketNumber(protocol.PacketNumberLen(pnLen), protocol.InvalidPacketNumber, protocol.PacketNumber(wirePN))
	ad := adBuf[:hdrLen+pnLen]
	ciphertext := raw[hdrLen+pnLen:]

	if (firstByte & 0x04) == 0 {
		plain, err := openShortHeaderWithSecret(suite, clientSecret, pn, scratch[:0], ciphertext, ad)
		if err != nil || len(plain) == 0 {
			return 0, false, false
		}
		i := 0
		for i < len(plain) && plain[i] == 0x00 {
			i++
		}
		if i >= len(plain) || plain[i] == 0x02 || plain[i] == 0x03 {
			return pn, false, true
		}
		return pn, true, true
	}

	if !allowPhase1Reset || len(raw) <= protocol.MinStatelessResetSize {
		return 0, false, false
	}
	var nextSecretBuf [64]byte
	nextSecret := hkdfExpandLabelInto(suite.Hash, clientSecret, "quic ku", nextSecretBuf[:hashLen])
	plain, err := openShortHeaderWithSecret(suite, nextSecret, pn, scratch[:0], ciphertext, ad)
	if err != nil || len(plain) == 0 {
		return 0, false, false
	}
	return pn, false, true
}

// DerivePSKSecrets derives independent client-to-server and server-to-client
// 1-RTT QUIC traffic secrets from a pre-shared key and 20-byte connection ID.
func DerivePSKSecrets(psk []byte, connID protocol.ConnectionID, cipherSuiteID uint16) (clientSecret, serverSecret []byte) {
	suite := getCipherSuite(cipherSuiteID)
	secretLen := suite.Hash.Size()

	ikm := make([]byte, len(pskIKMPrefix)+len(psk))
	copy(ikm, pskIKMPrefix)
	copy(ikm[len(pskIKMPrefix):], psk)

	prk := hkdf.Extract(suite.Hash.New, ikm, connID.Bytes())
	clientSecret = make([]byte, secretLen)
	serverSecret = make([]byte, secretLen)
	if _, err := io.ReadFull(hkdf.Expand(suite.Hash.New, prk, []byte(pskClientLabel)), clientSecret); err != nil {
		panic(err)
	}
	if _, err := io.ReadFull(hkdf.Expand(suite.Hash.New, prk, []byte(pskServerLabel)), serverSecret); err != nil {
		panic(err)
	}
	return clientSecret, serverSecret
}

// DerivePSKResetKey derives a deterministic 32-byte stateless reset key from PSK
// so server restarts can immediately reset stale client connections.
func DerivePSKResetKey(psk []byte) [32]byte {
	ikm := make([]byte, len(pskIKMPrefix)+len(psk))
	copy(ikm, pskIKMPrefix)
	copy(ikm[len(pskIKMPrefix):], psk)

	prk := hkdf.Extract(sha256.New, ikm, []byte(pskResetLabel))
	var out [32]byte
	if _, err := io.ReadFull(hkdf.Expand(sha256.New, prk, []byte(pskResetLabel)), out[:]); err != nil {
		panic(err)
	}
	return out
}

// DerivePSKClientSecret derives only the client-to-server 1-RTT traffic secret
// (used by NewPSKClientOpener to probe unknown short-header packets with half the HKDF work).
func DerivePSKClientSecret(psk []byte, connID protocol.ConnectionID, cipherSuiteID uint16) []byte {
	suite := getCipherSuite(cipherSuiteID)
	secretLen := suite.Hash.Size()

	ikm := make([]byte, len(pskIKMPrefix)+len(psk))
	copy(ikm, pskIKMPrefix)
	copy(ikm[len(pskIKMPrefix):], psk)

	prk := hkdf.Extract(suite.Hash.New, ikm, connID.Bytes())
	clientSecret := make([]byte, secretLen)
	if _, err := io.ReadFull(hkdf.Expand(suite.Hash.New, prk, []byte(pskClientLabel)), clientSecret); err != nil {
		panic(err)
	}
	return clientSecret
}

// NewPSKClientOpener constructs a lightweight single-use 1-RTT opener for the
// server to probe and authenticate an unknown incoming short-header packet.
func NewPSKClientOpener(psk []byte, connID protocol.ConnectionID, cipherSuiteID uint16, v protocol.Version) ShortHeaderOpener {
	clientSecret := DerivePSKClientSecret(psk, connID, cipherSuiteID)
	return NewPSKClientOpenerFromSecret(clientSecret, cipherSuiteID, v)
}

// NewPSKClientOpenerFromSecret constructs a generation-0 probe opener from a pre-derived clientSecret.
func NewPSKClientOpenerFromSecret(clientSecret []byte, cipherSuiteID uint16, v protocol.Version) ShortHeaderOpener {
	suite := getCipherSuite(cipherSuiteID)
	aead := newUpdatableAEAD(utils.NewRTTStats(), nil, utils.DefaultLogger, v)
	aead.SetReadKeyProbeOnly(suite, clientSecret)
	return aead
}

// OpenPSKClientPhase1FromSecret attempts to decrypt a KeyPhaseOne 1-RTT packet using
// the generation-1 client traffic secret derived from clientSecret. Used only on
// multi-user servers to authenticate stale post-restart packets for per-user Stateless Reset.
func OpenPSKClientPhase1FromSecret(
	clientSecret []byte,
	cipherSuiteID uint16,
	v protocol.Version,
	dst, src []byte,
	pn protocol.PacketNumber,
	ad []byte,
) ([]byte, error) {
	suite := getCipherSuite(cipherSuiteID)
	nextSecret := hkdfExpandLabel(suite.Hash, clientSecret, []byte{}, "quic ku", suite.Hash.Size())
	aead := createAEAD(suite, nextSecret, v)
	nonce := make([]byte, aead.NonceSize())
	binary.BigEndian.PutUint64(nonce[len(nonce)-8:], uint64(pn))
	return aead.Open(dst, nonce, src, ad)
}

type pskCryptoSetup struct {
	cipherSuiteID uint16
	aead          *updatableAEAD
	peerParams    *wire.TransportParameters
	events        []Event
}

var _ CryptoSetup = &pskCryptoSetup{}

// NewPSKCryptoSetup creates a handshake-less 1-RTT CryptoSetup driven by a
// pre-shared key and static peer transport parameters.
func NewPSKCryptoSetup(
	psk []byte,
	connID protocol.ConnectionID,
	cipherSuiteID uint16,
	perspective protocol.Perspective,
	peerParams *wire.TransportParameters,
	rttStats *utils.RTTStats,
	logger utils.Logger,
	v protocol.Version,
) CryptoSetup {
	suite := getCipherSuite(cipherSuiteID)
	clientSecret, serverSecret := DerivePSKSecrets(psk, connID, cipherSuiteID)
	aead := newUpdatableAEAD(rttStats, nil, logger, v)
	// Respect updatableAEAD key installation order documented on SetReadKey/SetWriteKey.
	if perspective == protocol.PerspectiveClient {
		aead.SetReadKey(suite, serverSecret)
		aead.SetWriteKey(suite, clientSecret)
		aead.SetPSKClient()
	} else {
		aead.SetWriteKey(suite, serverSecret)
		aead.SetReadKey(suite, clientSecret)
	}
	return &pskCryptoSetup{
		cipherSuiteID: cipherSuiteID,
		aead:          aead,
		peerParams:    peerParams,
	}
}

func (p *pskCryptoSetup) StartHandshake(context.Context) error {
	p.events = []Event{
		{Kind: EventReceivedTransportParameters, TransportParameters: p.peerParams},
		{Kind: EventReceivedReadKeys},
		{Kind: EventHandshakeComplete},
	}
	return nil
}

func (p *pskCryptoSetup) Close() error                                         { return nil }
func (p *pskCryptoSetup) ChangeConnectionID(protocol.ConnectionID)             {}
func (p *pskCryptoSetup) GetSessionTicket() ([]byte, error)                    { return nil, nil }
func (p *pskCryptoSetup) HandleMessage([]byte, protocol.EncryptionLevel) error { return nil }

func (p *pskCryptoSetup) NextEvent() Event {
	if len(p.events) == 0 {
		return Event{Kind: EventNoEvent}
	}
	ev := p.events[0]
	p.events = p.events[1:]
	return ev
}

func (p *pskCryptoSetup) SetLargest1RTTAcked(pn protocol.PacketNumber) error {
	return p.aead.SetLargestAcked(pn)
}

func (p *pskCryptoSetup) DiscardInitialKeys()    {}
func (p *pskCryptoSetup) SetHandshakeConfirmed() { p.aead.SetHandshakeConfirmed() }

func (p *pskCryptoSetup) ConnectionState() ConnectionState {
	return ConnectionState{
		ConnectionState: tls.ConnectionState{
			Version:           tls.VersionTLS13,
			HandshakeComplete: true,
			CipherSuite:       p.cipherSuiteID,
		},
		Used0RTT: true,
	}
}

func (p *pskCryptoSetup) GetInitialOpener() (LongHeaderOpener, error)   { return nil, ErrKeysDropped }
func (p *pskCryptoSetup) GetHandshakeOpener() (LongHeaderOpener, error) { return nil, ErrKeysDropped }
func (p *pskCryptoSetup) Get0RTTOpener() (LongHeaderOpener, error)      { return nil, ErrKeysDropped }
func (p *pskCryptoSetup) Get1RTTOpener() (ShortHeaderOpener, error)     { return p.aead, nil }

func (p *pskCryptoSetup) GetInitialSealer() (LongHeaderSealer, error)   { return nil, ErrKeysDropped }
func (p *pskCryptoSetup) GetHandshakeSealer() (LongHeaderSealer, error) { return nil, ErrKeysDropped }
func (p *pskCryptoSetup) Get0RTTSealer() (LongHeaderSealer, error)      { return nil, ErrKeysDropped }
func (p *pskCryptoSetup) Get1RTTSealer() (ShortHeaderSealer, error)     { return p.aead, nil }
