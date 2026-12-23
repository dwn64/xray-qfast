package handshake

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/fips140"
	"crypto/tls"
	"encoding/binary"
	"fmt"

	"github.com/ericlagergren/aegis"
	"golang.org/x/crypto/chacha20poly1305"
)

// These cipher suite implementations are copied from the standard library crypto/tls package.

const (
	aeadNonceLength = 12

	// TLS_AEGIS_128L_SHA256 is the TLS 1.3 / QUIC cipher suite ID for AEGIS-128L
	// (16-byte key, 16-byte nonce, 16-byte authentication tag, SHA-256 KDF, AES-128 HP).
	TLS_AEGIS_128L_SHA256 uint16 = 0x1307
)

type cipherSuite struct {
	ID     uint16
	Hash   crypto.Hash
	KeyLen int
	ivLen  int
	AEAD   func(key, nonceMask []byte) cipher.AEAD
}

func (s cipherSuite) IVLen() int {
	if s.ivLen > 0 {
		return s.ivLen
	}
	return aeadNonceLength
}

func getCipherSuite(id uint16) cipherSuite {
	switch id {
	case tls.TLS_AES_128_GCM_SHA256:
		return cipherSuite{ID: tls.TLS_AES_128_GCM_SHA256, Hash: crypto.SHA256, KeyLen: 16, AEAD: aeadAESGCMTLS13}
	case tls.TLS_CHACHA20_POLY1305_SHA256:
		// The usual convention is to only panic on fips140.Enforced (and not on fips140.Enabled),
		// but this function panics in the default case anyway, so we might as well panic here.
		if fips140.Enabled() {
			panic("tls: TLS_CHACHA20_POLY1305_SHA256 is not allowed in FIPS 140-3 mode")
		}
		return cipherSuite{ID: tls.TLS_CHACHA20_POLY1305_SHA256, Hash: crypto.SHA256, KeyLen: 32, AEAD: aeadChaCha20Poly1305}
	case tls.TLS_AES_256_GCM_SHA384:
		return cipherSuite{ID: tls.TLS_AES_256_GCM_SHA384, Hash: crypto.SHA384, KeyLen: 32, AEAD: aeadAESGCMTLS13}
	case TLS_AEGIS_128L_SHA256:
		if fips140.Enabled() {
			panic("tls: TLS_AEGIS_128L_SHA256 is not allowed in FIPS 140-3 mode")
		}
		return cipherSuite{
			ID:     TLS_AEGIS_128L_SHA256,
			Hash:   crypto.SHA256,
			KeyLen: aegis.KeySize128L,
			ivLen:  aegis.NonceSize128L,
			AEAD:   aeadAEGIS128L,
		}
	default:
		panic(fmt.Sprintf("unknown cypher suite: %d", id))
	}
}

func aeadAESGCMTLS13(key, nonceMask []byte) cipher.AEAD {
	if fips140.Enabled() {
		return aeadAESGCMTLS13FIPS140(key, nonceMask)
	}

	if len(nonceMask) != aeadNonceLength {
		panic("tls: internal error: wrong nonce length")
	}
	aes, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	aead, err := cipher.NewGCM(aes)
	if err != nil {
		panic(err)
	}

	ret := &xorNonceAEAD{aead: aead}
	copy(ret.nonceMask[:], nonceMask)
	return ret
}

func aeadChaCha20Poly1305(key, nonceMask []byte) cipher.AEAD {
	if len(nonceMask) != aeadNonceLength {
		panic("tls: internal error: wrong nonce length")
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		panic(err)
	}

	ret := &xorNonceAEAD{aead: aead}
	copy(ret.nonceMask[:], nonceMask)
	return ret
}

func aeadAEGIS128L(key, nonceMask []byte) cipher.AEAD {
	if len(nonceMask) != aegis.NonceSize128L {
		panic("tls: internal error: wrong AEGIS-128L nonce length")
	}
	a, err := aegis.New(key)
	if err != nil {
		panic(err)
	}
	ret := &xorNonceAEAD16{aead: a}
	copy(ret.nonceBuf[:8], nonceMask[:8])
	ret.maskLo = binary.LittleEndian.Uint64(nonceMask[8:16])
	return ret
}

// xorNonceAEAD16 adapts a 16-byte-nonce AEAD (AEGIS-128L) to QUIC's 8-byte
// big-endian packet-number nonce convention (RFC 9001 §5.3: left-padded with zeros,
// XORed against the trailing 8 bytes of the 16-byte HKDF IV).
// Like xorNonceAEAD, nonceBuf is stored inside the struct so Seal/Open remain 0 allocs/op.
type xorNonceAEAD16 struct {
	nonceBuf [aegis.NonceSize128L]byte
	maskLo   uint64
	aead     cipher.AEAD
}

func (f *xorNonceAEAD16) NonceSize() int { return 8 }
func (f *xorNonceAEAD16) Overhead() int  { return f.aead.Overhead() }

func (f *xorNonceAEAD16) Seal(out, nonce, plaintext, additionalData []byte) []byte {
	binary.LittleEndian.PutUint64(f.nonceBuf[8:16], f.maskLo^binary.LittleEndian.Uint64(nonce))
	return f.aead.Seal(out, f.nonceBuf[:], plaintext, additionalData)
}

func (f *xorNonceAEAD16) Open(out, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	binary.LittleEndian.PutUint64(f.nonceBuf[8:16], f.maskLo^binary.LittleEndian.Uint64(nonce))
	return f.aead.Open(out, f.nonceBuf[:], ciphertext, additionalData)
}

// xorNonceAEAD wraps an AEAD by XORing in a fixed pattern to the nonce
// before each call.
type xorNonceAEAD struct {
	nonceMask [aeadNonceLength]byte
	aead      cipher.AEAD
}

func (f *xorNonceAEAD) NonceSize() int        { return 8 } // 64-bit sequence number
func (f *xorNonceAEAD) Overhead() int         { return f.aead.Overhead() }
func (f *xorNonceAEAD) explicitNonceLen() int { return 0 }

func (f *xorNonceAEAD) Seal(out, nonce, plaintext, additionalData []byte) []byte {
	for i, b := range nonce {
		f.nonceMask[4+i] ^= b
	}
	result := f.aead.Seal(out, f.nonceMask[:], plaintext, additionalData)
	for i, b := range nonce {
		f.nonceMask[4+i] ^= b
	}

	return result
}

func (f *xorNonceAEAD) Open(out, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	for i, b := range nonce {
		f.nonceMask[4+i] ^= b
	}
	result, err := f.aead.Open(out, f.nonceMask[:], ciphertext, additionalData)
	for i, b := range nonce {
		f.nonceMask[4+i] ^= b
	}

	return result, err
}
