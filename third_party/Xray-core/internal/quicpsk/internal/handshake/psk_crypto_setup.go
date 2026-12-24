package handshake

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"io"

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
