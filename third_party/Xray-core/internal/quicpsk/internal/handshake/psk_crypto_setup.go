package handshake

import (
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding"
	"encoding/binary"
	"hash"
	"io"
	"sync"

	"github.com/ericlagergren/aegis"
	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"

	"github.com/xtls/xray-core/internal/quicpsk/internal/protocol"
	"github.com/xtls/xray-core/internal/quicpsk/internal/utils"
	"github.com/xtls/xray-core/internal/quicpsk/internal/wire"
)

type pskDomain struct {
	ikmPrefix       string
	clientLabel     string
	serverLabel     string
	resetLabel      string
	cidTagLabel     string
	clientLabelByte []byte
	cidTagLabelByte []byte
}

var (
	pskDomainV1 = pskDomain{
		ikmPrefix:       "qfast-psk-v1|",
		clientLabel:     "qfast-c2s-v1",
		serverLabel:     "qfast-s2c-v1",
		resetLabel:      "qfast-reset-key-v1",
		cidTagLabel:     "qfast-cid-tag-v1",
		clientLabelByte: []byte("qfast-c2s-v1"),
		cidTagLabelByte: []byte("qfast-cid-tag-v1"),
	}
	pskDomainV2 = pskDomain{
		ikmPrefix:       "qfast-psk-v2|",
		clientLabel:     "qfast-c2s-v2",
		serverLabel:     "qfast-s2c-v2",
		resetLabel:      "qfast-reset-key-v2",
		cidTagLabel:     "qfast-cid-tag-v2",
		clientLabelByte: []byte("qfast-c2s-v2"),
		cidTagLabelByte: []byte("qfast-cid-tag-v2"),
	}
)

func pskDomainForVersion(ver uint8) *pskDomain {
	if ver == 2 {
		return &pskDomainV2
	}
	return &pskDomainV1
}

// DerivePSKCIDTagCipher pre-derives and expands an AES-128 block cipher (QFAST V1 domain) used to stamp and
// verify a 4-byte PRF-blinded user hint in ConnID[16:20] = AES(tagKey, ConnID[0:16])[:4].
func DerivePSKCIDTagCipher(psk []byte) cipher.Block {
	return DerivePSKCIDTagCipherForVersion(psk, 1)
}

// DerivePSKCIDTagCipherForVersion derives the CID-tag AES-128 cipher for protocol version ver (1 or 2).
func DerivePSKCIDTagCipherForVersion(psk []byte, ver uint8) cipher.Block {
	if len(psk) == 0 {
		return nil
	}
	dom := pskDomainForVersion(ver)
	var ikmStack [128]byte
	var ikm []byte
	if need := len(dom.ikmPrefix) + len(psk); need <= len(ikmStack) {
		copy(ikmStack[:], dom.ikmPrefix)
		copy(ikmStack[len(dom.ikmPrefix):], psk)
		ikm = ikmStack[:need]
	} else {
		ikm = PrecomputePSKIKMForVersion(psk, ver)
	}
	prk := hkdf.Extract(sha256.New, ikm, dom.cidTagLabelByte)
	var tagKey [16]byte
	hkdfExpandSingleBlock(crypto.SHA256, prk, dom.cidTagLabelByte, tagKey[:])
	blk, err := aes.NewCipher(tagKey[:])
	if err != nil {
		return nil
	}
	return blk
}

// StampPSKCIDTag writes the 4-byte blinded PRF user tag into raw[16:20] from raw[0:16].
func StampPSKCIDTag(tagCipher cipher.Block, raw *[protocol.MaxConnIDLen]byte) {
	if tagCipher == nil {
		return
	}
	var blk [16]byte
	tagCipher.Encrypt(blk[:], raw[:16])
	copy(raw[16:20], blk[:4])
}

// MatchPSKCIDTag checks whether cid[16:20] matches AES(tagCipher, cid[0:16])[:4].
func MatchPSKCIDTag(tagCipher cipher.Block, cid []byte) bool {
	var blk [16]byte
	return MatchPSKCIDTagScratch(tagCipher, cid, blk[:])
}

// MatchPSKCIDTagScratch checks cid[16:20] using caller-provided 16B scratch memory so
// scanning hundreds of users across cipher.Block incurs zero heap allocations.
func MatchPSKCIDTagScratch(tagCipher cipher.Block, cid, scratch []byte) bool {
	if tagCipher == nil || len(cid) != protocol.MaxConnIDLen || len(scratch) < 16 {
		return false
	}
	tagCipher.Encrypt(scratch[:16], cid[:16])
	return binary.LittleEndian.Uint32(scratch[:4]) == binary.LittleEndian.Uint32(cid[16:20])
}

// PSKProbeMidstate caches the per-packet HMAC(key=cid) inner/outer SHA-256/384 compression
// midstate and reusable hash buffers across all candidate users during legacy fallback probing.
type PSKProbeMidstate struct {
	hash          crypto.Hash
	hashLen       int
	blockSize     int
	hasMid        bool
	inner, outer  hash.Hash
	inUM, outUM   encoding.BinaryUnmarshaler
	ipadSt        []byte
	opadSt        []byte
	macIn, macOut hash.Hash
}

var (
	probeMidPool256 = sync.Pool{New: func() any { return newPSKProbeMidstate(crypto.SHA256) }}
	probeMidPool384 = sync.Pool{New: func() any { return newPSKProbeMidstate(crypto.SHA384) }}
)

func newPSKProbeMidstate(h crypto.Hash) *PSKProbeMidstate {
	inH, outH := h.New(), h.New()
	inUM, ok1 := inH.(encoding.BinaryUnmarshaler)
	outUM, ok2 := outH.(encoding.BinaryUnmarshaler)
	return &PSKProbeMidstate{
		hash:      h,
		hashLen:   h.Size(),
		blockSize: inH.BlockSize(),
		hasMid:    ok1 && ok2,
		inner:     inH,
		outer:     outH,
		inUM:      inUM,
		outUM:     outUM,
		ipadSt:    make([]byte, 0, 128),
		opadSt:    make([]byte, 0, 128),
		macIn:     h.New(),
		macOut:    h.New(),
	}
}

// AcquirePSKProbeMidstate precomputes the HMAC-Extract(salt=cid) ipad/opad block states once per packet.
func AcquirePSKProbeMidstate(cipherSuiteID uint16, cid protocol.ConnectionID) *PSKProbeMidstate {
	suite := getCipherSuite(cipherSuiteID)
	var m *PSKProbeMidstate
	if suite.Hash == crypto.SHA384 {
		m = probeMidPool384.Get().(*PSKProbeMidstate)
	} else {
		m = probeMidPool256.Get().(*PSKProbeMidstate)
	}
	if m.hasMid {
		var pad [128]byte
		bs := m.blockSize
		for i := range bs {
			pad[i] = 0x36
		}
		for i, b := range cid.Bytes() {
			pad[i] ^= b
		}
		m.inner.Reset()
		m.inner.Write(pad[:bs])
		inM, err1 := m.inner.(encoding.BinaryMarshaler).MarshalBinary()

		for i := range bs {
			pad[i] = 0x5c
		}
		for i, b := range cid.Bytes() {
			pad[i] ^= b
		}
		m.outer.Reset()
		m.outer.Write(pad[:bs])
		outM, err2 := m.outer.(encoding.BinaryMarshaler).MarshalBinary()
		if err1 == nil && err2 == nil {
			m.ipadSt = append(m.ipadSt[:0], inM...)
			m.opadSt = append(m.opadSt[:0], outM...)
		} else {
			m.ipadSt = m.ipadSt[:0]
			m.opadSt = m.opadSt[:0]
		}
	}
	return m
}

// ReleasePSKProbeMidstate returns m to its hash-specific pool.
func ReleasePSKProbeMidstate(m *PSKProbeMidstate) {
	if m == nil {
		return
	}
	if m.hash == crypto.SHA384 {
		probeMidPool384.Put(m)
	} else {
		probeMidPool256.Put(m)
	}
}

func (m *PSKProbeMidstate) extractPRK(cidBytes, ikm, dst []byte) []byte {
	if m != nil && m.hasMid && len(m.ipadSt) > 0 && len(m.opadSt) > 0 {
		if m.inUM.UnmarshalBinary(m.ipadSt) == nil && m.outUM.UnmarshalBinary(m.opadSt) == nil {
			m.inner.Write(ikm)
			var innerSum [64]byte
			inRes := m.inner.Sum(innerSum[:0])
			m.outer.Write(inRes)
			return m.outer.Sum(dst[:0])
		}
	}
	ext := hmac.New(m.hash.New, cidBytes)
	ext.Write(ikm)
	return ext.Sum(dst[:0])
}

func (m *PSKProbeMidstate) expandSingleBlock(prk, info, dst []byte) []byte {
	if m == nil {
		return hkdfExpandSingleBlock(crypto.SHA256, prk, info, dst)
	}
	var pad [128]byte
	bs := m.blockSize
	for i := range bs {
		pad[i] = 0x36
	}
	for i, b := range prk {
		pad[i] ^= b
	}
	m.macIn.Reset()
	m.macIn.Write(pad[:bs])
	m.macIn.Write(info)
	var one [1]byte
	one[0] = 0x01
	m.macIn.Write(one[:])
	var innerSum [64]byte
	inRes := m.macIn.Sum(innerSum[:0])

	for i := range bs {
		pad[i] = 0x5c
	}
	for i, b := range prk {
		pad[i] ^= b
	}
	m.macOut.Reset()
	m.macOut.Write(pad[:bs])
	m.macOut.Write(inRes)
	var fullBuf [64]byte
	full := m.macOut.Sum(fullBuf[:0])
	copy(dst, full[:len(dst)])
	return dst
}

func (m *PSKProbeMidstate) expandLabelInto(secret []byte, label string, dst []byte) []byte {
	var info [32]byte
	binary.BigEndian.PutUint16(info[0:2], uint16(len(dst)))
	info[2] = uint8(6 + len(label))
	copy(info[3:9], "tls13 ")
	copy(info[9:9+len(label)], label)
	info[9+len(label)] = 0
	return m.expandSingleBlock(secret, info[:10+len(label)], dst)
}

// PrecomputePSKIKM builds the immutable HKDF input keying material ("qfast-psk-v1|" || psk)
// once per user so multi-user probing avoids repeated per-packet allocations.
func PrecomputePSKIKM(psk []byte) []byte {
	return PrecomputePSKIKMForVersion(psk, 1)
}

// PrecomputePSKIKMForVersion builds domain-separated HKDF input keying material for version ver (1 or 2).
func PrecomputePSKIKMForVersion(psk []byte, ver uint8) []byte {
	dom := pskDomainForVersion(ver)
	ikm := make([]byte, len(dom.ikmPrefix)+len(psk))
	copy(ikm, dom.ikmPrefix)
	copy(ikm[len(dom.ikmPrefix):], psk)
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
	return ProbePSKShortHeaderWithMidstateForVersion(nil, ikm, psk, cid, cipherSuiteID, raw, scratch, allowPhase1Reset, 1)
}

// ProbePSKShortHeaderWithMidstate authenticates an unknown short-header packet against one V1 PSK candidate,
// optionally reusing a precomputed per-packet cid HMAC midstate.
func ProbePSKShortHeaderWithMidstate(
	mid *PSKProbeMidstate,
	ikm, psk []byte,
	cid protocol.ConnectionID,
	cipherSuiteID uint16,
	raw, scratch []byte,
	allowPhase1Reset bool,
) (pn protocol.PacketNumber, coldStartOK, decrypted bool) {
	return ProbePSKShortHeaderWithMidstateForVersion(mid, ikm, psk, cid, cipherSuiteID, raw, scratch, allowPhase1Reset, 1)
}

// ProbePSKShortHeaderWithMidstateForVersion authenticates an unknown short-header packet against one PSK candidate
// under the specified domain-separated protocol version ver (1 or 2).
func ProbePSKShortHeaderWithMidstateForVersion(
	mid *PSKProbeMidstate,
	ikm, psk []byte,
	cid protocol.ConnectionID,
	cipherSuiteID uint16,
	raw, scratch []byte,
	allowPhase1Reset bool,
	ver uint8,
) (pn protocol.PacketNumber, coldStartOK, decrypted bool) {
	cidLen := cid.Len()
	hdrLen := 1 + cidLen
	if len(raw) < hdrLen+4+16 {
		return 0, false, false
	}
	dom := pskDomainForVersion(ver)
	suite := getCipherSuite(cipherSuiteID)
	hashLen := suite.Hash.Size()

	var ikmStack [128]byte
	if len(ikm) == 0 {
		need := len(dom.ikmPrefix) + len(psk)
		if need <= len(ikmStack) {
			copy(ikmStack[:], dom.ikmPrefix)
			copy(ikmStack[len(dom.ikmPrefix):], psk)
			ikm = ikmStack[:need]
		} else {
			ikm = PrecomputePSKIKMForVersion(psk, ver)
		}
	}

	// HKDF-Extract(salt=cid, ikm) + HKDF-Expand(prk, dom.clientLabel, hashLen).
	var prkBuf, secretBuf [64]byte
	var prk, clientSecret []byte
	var hpKeyBuf [32]byte
	var hpKey []byte
	if mid != nil && mid.hash == suite.Hash {
		prk = mid.extractPRK(cid.Bytes(), ikm, prkBuf[:0])
		clientSecret = mid.expandSingleBlock(prk, dom.clientLabelByte, secretBuf[:hashLen])
		hpKey = mid.expandLabelInto(clientSecret, "quic hp", hpKeyBuf[:suite.KeyLen])
	} else {
		ext := hmac.New(suite.Hash.New, cid.Bytes())
		ext.Write(ikm)
		prk = ext.Sum(prkBuf[:0])
		clientSecret = hkdfExpandSingleBlock(suite.Hash, prk, dom.clientLabelByte, secretBuf[:hashLen])
		hpKey = hkdfExpandLabelInto(suite.Hash, clientSecret, "quic hp", hpKeyBuf[:suite.KeyLen])
	}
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
// 1-RTT QUIC traffic secrets (QFAST V1 domain).
func DerivePSKSecrets(psk []byte, connID protocol.ConnectionID, cipherSuiteID uint16) (clientSecret, serverSecret []byte) {
	return DerivePSKSecretsForVersion(psk, connID, cipherSuiteID, 1)
}

// DerivePSKSecretsForVersion derives domain-separated 1-RTT QUIC traffic secrets for version ver (1 or 2).
func DerivePSKSecretsForVersion(psk []byte, connID protocol.ConnectionID, cipherSuiteID uint16, ver uint8) (clientSecret, serverSecret []byte) {
	dom := pskDomainForVersion(ver)
	suite := getCipherSuite(cipherSuiteID)
	secretLen := suite.Hash.Size()

	ikm := make([]byte, len(dom.ikmPrefix)+len(psk))
	copy(ikm, dom.ikmPrefix)
	copy(ikm[len(dom.ikmPrefix):], psk)

	prk := hkdf.Extract(suite.Hash.New, ikm, connID.Bytes())
	clientSecret = make([]byte, secretLen)
	serverSecret = make([]byte, secretLen)
	if _, err := io.ReadFull(hkdf.Expand(suite.Hash.New, prk, []byte(dom.clientLabel)), clientSecret); err != nil {
		panic(err)
	}
	if _, err := io.ReadFull(hkdf.Expand(suite.Hash.New, prk, []byte(dom.serverLabel)), serverSecret); err != nil {
		panic(err)
	}
	return clientSecret, serverSecret
}

// DerivePSKResetKey derives a deterministic 32-byte stateless reset key from PSK (QFAST V1 domain).
func DerivePSKResetKey(psk []byte) [32]byte {
	return DerivePSKResetKeyForVersion(psk, 1)
}

// DerivePSKResetKeyForVersion derives a domain-separated 32-byte stateless reset key for version ver (1 or 2).
func DerivePSKResetKeyForVersion(psk []byte, ver uint8) [32]byte {
	dom := pskDomainForVersion(ver)
	ikm := make([]byte, len(dom.ikmPrefix)+len(psk))
	copy(ikm, dom.ikmPrefix)
	copy(ikm[len(dom.ikmPrefix):], psk)

	prk := hkdf.Extract(sha256.New, ikm, []byte(dom.resetLabel))
	var out [32]byte
	if _, err := io.ReadFull(hkdf.Expand(sha256.New, prk, []byte(dom.resetLabel)), out[:]); err != nil {
		panic(err)
	}
	return out
}

// DerivePSKClientSecret derives only the client-to-server 1-RTT traffic secret (QFAST V1 domain).
func DerivePSKClientSecret(psk []byte, connID protocol.ConnectionID, cipherSuiteID uint16) []byte {
	return DerivePSKClientSecretForVersion(psk, connID, cipherSuiteID, 1)
}

// DerivePSKClientSecretForVersion derives the client-to-server 1-RTT traffic secret for version ver (1 or 2).
func DerivePSKClientSecretForVersion(psk []byte, connID protocol.ConnectionID, cipherSuiteID uint16, ver uint8) []byte {
	dom := pskDomainForVersion(ver)
	suite := getCipherSuite(cipherSuiteID)
	secretLen := suite.Hash.Size()

	ikm := make([]byte, len(dom.ikmPrefix)+len(psk))
	copy(ikm, dom.ikmPrefix)
	copy(ikm[len(dom.ikmPrefix):], psk)

	prk := hkdf.Extract(suite.Hash.New, ikm, connID.Bytes())
	clientSecret := make([]byte, secretLen)
	if _, err := io.ReadFull(hkdf.Expand(suite.Hash.New, prk, []byte(dom.clientLabel)), clientSecret); err != nil {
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
// pre-shared key and static peer transport parameters (QFAST V1 domain).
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
	return NewPSKCryptoSetupForVersion(psk, connID, cipherSuiteID, perspective, peerParams, rttStats, logger, v, 1)
}

// NewPSKCryptoSetupForVersion creates a domain-separated handshake-less 1-RTT CryptoSetup for version ver (1 or 2).
func NewPSKCryptoSetupForVersion(
	psk []byte,
	connID protocol.ConnectionID,
	cipherSuiteID uint16,
	perspective protocol.Perspective,
	peerParams *wire.TransportParameters,
	rttStats *utils.RTTStats,
	logger utils.Logger,
	v protocol.Version,
	ver uint8,
) CryptoSetup {
	suite := getCipherSuite(cipherSuiteID)
	clientSecret, serverSecret := DerivePSKSecretsForVersion(psk, connID, cipherSuiteID, ver)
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
