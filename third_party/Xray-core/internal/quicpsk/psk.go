package quic

import (
	"context"
	"crypto/cipher"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/xtls/xray-core/internal/quicpsk/internal/ackhandler"
	"github.com/xtls/xray-core/internal/quicpsk/internal/handshake"
	"github.com/xtls/xray-core/internal/quicpsk/internal/protocol"
	"github.com/xtls/xray-core/internal/quicpsk/internal/utils"
	"github.com/xtls/xray-core/internal/quicpsk/internal/wire"
)

const (
	// PSKConnIDLen is the fixed 20-byte connection ID length used by qfast PSK 0-RTT:
	// [4-byte Unix timestamp BE][16-byte CSPRNG random nonce].
	// Fully stateless and unlinkable across reconnects or network changes.
	PSKConnIDLen = protocol.MaxConnIDLen // 20 bytes

	// PSKDefaultInitPNWindow restricts auto-creation of server connections from unknown
	// short-header packets to the cold-start flight (covers aggressive BBR IW=128 + PTO retries).
	PSKDefaultInitPNWindow protocol.PacketNumber = 256

	// PSKDefaultReplayWindow bounds acceptable timestamp skew for brand-new connections.
	PSKDefaultReplayWindow = 300 * time.Second

	// pskAcceptQueueSize buffers newly accepted 0-RTT connections before Accept() consumes them.
	pskAcceptQueueSize = 256

	// pskSeenCIDMaxEntries caps total tracked CIDs across both cache generations.
	pskSeenCIDMaxEntries = 1 << 17

	// pskResetTokenCacheMaxEntries bounds per-CID Stateless Reset tokens remembered
	// for previously authenticated multi-user connections so idle-expired sessions
	// (including connections that already rotated past KeyPhaseZero or pn >= 256)
	// receive an immediate O(1) Stateless Reset when a sleeping client wakes up.
	pskResetTokenCacheMaxEntries = 1 << 16
	pskResetTokenCacheTTL        = 24 * time.Hour

	// Static v1 peer transport parameters agreed out-of-band by client & server.
	pskStaticStreamWindow = 8 * 1024 * 1024
	pskStaticConnWindow   = 20 * 1024 * 1024
	pskStaticMaxBidi      = 1024
	pskStaticMaxUni       = 16
	pskStaticIdleTimeout  = 30 * time.Second
)

// TLS_AEGIS_128L_SHA256 selects the AEGIS-128L AEAD cipher suite (0x1307,
// 16-byte key, 16-byte IV, 16-byte tag, SHA-256 KDF, AES-128 header protection).
const TLS_AEGIS_128L_SHA256 uint16 = handshake.TLS_AEGIS_128L_SHA256

// PSKIdentity pairs an opaque user identity (e.g. email or account ID) with a PSK.
type PSKIdentity struct {
	ID          string
	Key         []byte
	ikm         []byte
	tagCipher   cipher.Block
	resetKey    StatelessResetKey
	hasResetKey bool
}

// NewPSKIdentity constructs a V1 PSKIdentity with precomputed HKDF IKM, AES CID-tag block cipher,
// and StatelessResetKey so multi-user 0-RTT probing locates users in O(1)-speed hardware AES.
func NewPSKIdentity(id string, key []byte) PSKIdentity {
	return NewPSKIdentityForVersion(id, key, 1)
}

// NewPSKIdentityV2 constructs an isolated QFAST V2 PSKIdentity using the v2 HKDF domain.
func NewPSKIdentityV2(id string, key []byte) PSKIdentity {
	return NewPSKIdentityForVersion(id, key, 2)
}

// NewPSKIdentityForVersion constructs a PSKIdentity scoped to protocol version ver (1 or 2).
func NewPSKIdentityForVersion(id string, key []byte, ver uint8) PSKIdentity {
	k := append([]byte(nil), key...)
	return PSKIdentity{
		ID:          id,
		Key:         k,
		ikm:         handshake.PrecomputePSKIKMForVersion(k, ver),
		tagCipher:   handshake.DerivePSKCIDTagCipherForVersion(k, ver),
		resetKey:    DerivePSKStatelessResetKeyForVersion(k, ver),
		hasResetKey: true,
	}
}

// MatchCIDTag checks whether cid embeds this user's PRF-blinded 4-byte hint in cid[16:20].
func (p PSKIdentity) MatchCIDTag(cid []byte) bool {
	return handshake.MatchPSKCIDTag(p.tagCipher, cid)
}

// MatchCIDTagScratch checks cid[16:20] using caller-supplied 16-byte scratch space (zero allocs).
func (p PSKIdentity) MatchCIDTagScratch(cid, scratch []byte) bool {
	return handshake.MatchPSKCIDTagScratch(p.tagCipher, cid, scratch)
}

func (p PSKIdentity) statelessResetKeyForVersion(ver uint8) StatelessResetKey {
	if p.hasResetKey {
		return p.resetKey
	}
	return DerivePSKStatelessResetKeyForVersion(p.Key, ver)
}

// PSKConfig configures handshake-less 0-RTT PSK mode.
type PSKConfig struct {
	// ProtocolVersion selects the cryptographically isolated wire protocol domain:
	// 0 or 1 = QFAST V1 (legacy v1 HKDF labels, no native In-QUIC FEC frames, PMTUD disabled);
	// 2      = QFAST V2 (isolated v2 HKDF labels, native In-QUIC sliding-window FEC, DPLPMTUD).
	// V1 and V2 are strictly incompatible on the wire.
	ProtocolVersion uint8
	// Key is the pre-shared password/key bytes (required for DialPSK and single-key ListenPSK).
	Key []byte
	// KeyRing, when non-nil on ListenPSK, enables multi-user 0-RTT PSK authentication.
	// Called on unknown short-header packets to obtain the active (ID, Key) candidates.
	// When KeyRing is set, Key may be empty.
	KeyRing func() []PSKIdentity
	// CipherSuite selects the 1-RTT AEAD cipher.
	// Defaults to TLS_AEGIS_128L_SHA256 when 0.
	CipherSuite uint16
	// ReplayWindow bounds |serverNow - cidTimestamp| when creating a new connection.
	// Defaults to PSKDefaultReplayWindow (300s) when 0 unless DisableReplayTimestamp is true.
	ReplayWindow time.Duration
	// DisableReplayTimestamp disables clock-skew timestamp checks and relies only on
	// the rotating in-memory seen-CID cache.
	DisableReplayTimestamp bool
	// InitPNWindow sets the maximum decoded packet number permitted to auto-create
	// a new connection on the server. Defaults to PSKDefaultInitPNWindow (256).
	InitPNWindow int64
	// StrictAntiAmplification retains RFC 9000 3x amplification limits before peer address
	// confirmation. Default false allows full-speed 0-RTT server responses for PSK peers.
	StrictAntiAmplification bool
}

// PSKIdentity returns the matched PSKIdentity.ID for server connections accepted via KeyRing.
func (c *Conn) PSKIdentity() string { return c.pskIdentity }

func normalizePSKConfig(c *PSKConfig) (*PSKConfig, error) {
	if c == nil || (len(c.Key) == 0 && c.KeyRing == nil) {
		return nil, errors.New("quicpsk: PSK key is required")
	}
	cp := *c
	if cp.ProtocolVersion == 0 {
		cp.ProtocolVersion = 1
	}
	if cp.ProtocolVersion != 1 && cp.ProtocolVersion != 2 {
		return nil, errors.New("quicpsk: unsupported protocol version")
	}
	if len(c.Key) > 0 {
		cp.Key = append([]byte(nil), c.Key...)
	}
	if cp.CipherSuite == 0 {
		cp.CipherSuite = TLS_AEGIS_128L_SHA256
	}
	switch cp.CipherSuite {
	case tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256, TLS_AEGIS_128L_SHA256:
	default:
		return nil, errors.New("quicpsk: unsupported cipher suite")
	}
	if !cp.DisableReplayTimestamp && cp.ReplayWindow <= 0 {
		cp.ReplayWindow = PSKDefaultReplayWindow
	}
	if cp.InitPNWindow <= 0 {
		cp.InitPNWindow = int64(PSKDefaultInitPNWindow)
	}
	return &cp, nil
}

// DerivePSKStatelessResetKey returns the deterministic StatelessResetKey derived from psk (V1 domain).
func DerivePSKStatelessResetKey(psk []byte) StatelessResetKey {
	return DerivePSKStatelessResetKeyForVersion(psk, 1)
}

// DerivePSKStatelessResetKeyForVersion returns the domain-separated StatelessResetKey for version ver (1 or 2).
func DerivePSKStatelessResetKeyForVersion(psk []byte, ver uint8) StatelessResetKey {
	return StatelessResetKey(handshake.DerivePSKResetKeyForVersion(psk, ver))
}

// GeneratePSKConnID generates a stateless 20-byte connection ID:
// [4B Unix timestamp BE][16B CSPRNG random nonce].
func GeneratePSKConnID(now time.Time) (protocol.ConnectionID, error) {
	var raw [PSKConnIDLen]byte
	binary.BigEndian.PutUint32(raw[:4], uint32(now.Unix()))
	if _, err := rand.Read(raw[4:]); err != nil {
		return protocol.ConnectionID{}, err
	}
	return protocol.ParseConnectionID(raw[:]), nil
}

// GeneratePSKConnIDForKey generates a 20-byte connection ID embedding a PRF-blinded 4-byte
// user hint in bytes [16:20] = AES(cidTagKey, ts_4B || rand_12B)[:4].
// Indistinguishable from 16 random bytes without psk and 100% backward-compatible with older
// servers (which treat all 20 bytes as an opaque HKDF salt), while enabling O(1)-like server lookup.
func GeneratePSKConnIDForKey(now time.Time, psk []byte) (protocol.ConnectionID, error) {
	return generatePSKConnIDWithTagCipher(now, handshake.DerivePSKCIDTagCipher(psk))
}

func generatePSKConnIDWithTagCipher(now time.Time, tagCipher cipher.Block) (protocol.ConnectionID, error) {
	var raw [PSKConnIDLen]byte
	binary.BigEndian.PutUint32(raw[:4], uint32(now.Unix()))
	if _, err := rand.Read(raw[4:]); err != nil {
		return protocol.ConnectionID{}, err
	}
	handshake.StampPSKCIDTag(tagCipher, &raw)
	return protocol.ParseConnectionID(raw[:]), nil
}

// validatePSKTransportConfig rejects explicit local window/stream limits smaller than
// the static v1 0-RTT peer contract so mismatched limits fail fast at setup instead of
// triggering connection-level FLOW_CONTROL_ERROR / STREAM_LIMIT_ERROR after accepting.
func validatePSKTransportConfig(conf *Config) error {
	if conf == nil {
		return nil
	}
	if conf.InitialStreamReceiveWindow > 0 && conf.InitialStreamReceiveWindow < pskStaticStreamWindow {
		return errors.New("quicpsk: InitialStreamReceiveWindow below static v1 minimum (8 MiB)")
	}
	if conf.MaxStreamReceiveWindow > 0 && conf.MaxStreamReceiveWindow < pskStaticStreamWindow {
		return errors.New("quicpsk: MaxStreamReceiveWindow below static v1 minimum (8 MiB)")
	}
	if conf.InitialConnectionReceiveWindow > 0 && conf.InitialConnectionReceiveWindow < pskStaticConnWindow {
		return errors.New("quicpsk: InitialConnectionReceiveWindow below static v1 minimum (20 MiB)")
	}
	if conf.MaxConnectionReceiveWindow > 0 && conf.MaxConnectionReceiveWindow < pskStaticConnWindow {
		return errors.New("quicpsk: MaxConnectionReceiveWindow below static v1 minimum (20 MiB)")
	}
	if conf.MaxIncomingStreams < 0 || (conf.MaxIncomingStreams > 0 && conf.MaxIncomingStreams < pskStaticMaxBidi) {
		return errors.New("quicpsk: MaxIncomingStreams below static v1 minimum (1024)")
	}
	if conf.MaxIncomingUniStreams < 0 || (conf.MaxIncomingUniStreams > 0 && conf.MaxIncomingUniStreams < pskStaticMaxUni) {
		return errors.New("quicpsk: MaxIncomingUniStreams below static v1 minimum (16)")
	}
	if conf.MaxIdleTimeout < 0 {
		return errors.New("quicpsk: MaxIdleTimeout must be non-negative")
	}
	return nil
}

// applyPSKLocalTransportFloors ensures the local receive flow controller and stream map
// enforce at least the agreed static v1 0-RTT limits while allowing larger max limits to
// be advertised incrementally via authenticated MAX_DATA / MAX_STREAM_DATA / MAX_STREAMS.
func applyPSKLocalTransportFloors(popConf *Config) {
	if popConf.InitialStreamReceiveWindow < pskStaticStreamWindow {
		popConf.InitialStreamReceiveWindow = pskStaticStreamWindow
	}
	if popConf.MaxStreamReceiveWindow < popConf.InitialStreamReceiveWindow {
		popConf.MaxStreamReceiveWindow = popConf.InitialStreamReceiveWindow
	}
	if popConf.InitialConnectionReceiveWindow < pskStaticConnWindow {
		popConf.InitialConnectionReceiveWindow = pskStaticConnWindow
	}
	if popConf.MaxConnectionReceiveWindow < popConf.InitialConnectionReceiveWindow {
		popConf.MaxConnectionReceiveWindow = popConf.InitialConnectionReceiveWindow
	}
	if popConf.MaxIncomingStreams < pskStaticMaxBidi {
		popConf.MaxIncomingStreams = pskStaticMaxBidi
	}
	if popConf.MaxIncomingUniStreams < pskStaticMaxUni {
		popConf.MaxIncomingUniStreams = pskStaticMaxUni
	}
	if popConf.MaxIdleTimeout <= 0 {
		popConf.MaxIdleTimeout = pskStaticIdleTimeout
	}
	if popConf.MaxDatagramFrameSize < int64(wire.MaxDatagramSize) {
		popConf.MaxDatagramFrameSize = int64(wire.MaxDatagramSize)
	}
}

// staticPSKPeerParams returns the fixed v1 out-of-band initial transport parameters assumed
// for the remote peer. Both ends MUST start from identical initial limits regardless of
// asymmetric local max configs; larger receive windows grow via authenticated QUIC frames.
// MaxIdleTimeout is set to 0 (RFC 9000 "peer imposes no extra limit") so each endpoint
// honors its own configured local idleTimeoutSec (default 30s) without silently truncating
// values > 30s (#33).
func staticPSKPeerParams(cid protocol.ConnectionID, _ *Config, resetToken *protocol.StatelessResetToken) *wire.TransportParameters {
	return &wire.TransportParameters{
		InitialMaxStreamDataBidiLocal:   pskStaticStreamWindow,
		InitialMaxStreamDataBidiRemote:  pskStaticStreamWindow,
		InitialMaxStreamDataUni:         pskStaticStreamWindow,
		InitialMaxData:                  pskStaticConnWindow,
		MaxIdleTimeout:                  0,
		MaxBidiStreamNum:                pskStaticMaxBidi,
		MaxUniStreamNum:                 pskStaticMaxUni,
		MaxAckDelay:                     protocol.MaxAckDelayInclGranularity,
		AckDelayExponent:                protocol.AckDelayExponent,
		MaxUDPPayloadSize:               protocol.MaxPacketBufferSize,
		ActiveConnectionIDLimit:         2,
		OriginalDestinationConnectionID: cid,
		InitialSourceConnectionID:       cid,
		StatelessResetToken:             resetToken,
		MaxDatagramFrameSize:            protocol.ByteCount(wire.MaxDatagramSize),
		EnableResetStreamAt:             false,
	}
}

func newPSKConnWithLogger(
	ctx context.Context,
	ctxCancel context.CancelCauseFunc,
	conn sendConn,
	runner connRunner,
	cid protocol.ConnectionID,
	connIDGen ConnectionIDGenerator,
	statelessResetter *statelessResetter,
	conf *Config,
	pskConf *PSKConfig,
	perspective protocol.Perspective,
	resetToken *protocol.StatelessResetToken,
	logger utils.Logger,
) *wrappedConn {
	v := protocol.Version1
	s := &Conn{
		ctx:                 ctx,
		ctxCancel:           ctxCancel,
		conn:                conn,
		config:              conf,
		origDestConnID:      cid,
		handshakeDestConnID: cid,
		srcConnIDLen:        cid.Len(),
		oneRTTStream:        newCryptoStream(),
		perspective:         perspective,
		logID:               cid.String(),
		logger:              logger,
		versionNegotiated:   true,
		version:             v,
		pskMode:             true,
	}
	s.connIDManager = newConnIDManager(
		cid,
		func(token protocol.StatelessResetToken) { runner.AddResetToken(token, s) },
		runner.RemoveResetToken,
		s.queueControlFrame,
	)
	// Pass nil for initialClientDestConnID so server does NOT retire cid (= srcConnID) after 3 PTOs.
	s.connIDGenerator = newConnIDGenerator(
		runner,
		cid,
		nil,
		statelessResetter,
		connRunnerCallbacks{
			AddConnectionID:    func(connID protocol.ConnectionID) { runner.Add(connID, s) },
			RemoveConnectionID: runner.Remove,
			ReplaceWithClosed:  runner.ReplaceWithClosed,
		},
		s.queueControlFrame,
		connIDGen,
	)
	s.preSetup()
	addrValidated := perspective == protocol.PerspectiveClient || !pskConf.StrictAntiAmplification
	s.sentPacketHandler = ackhandler.NewSentPacketHandler(
		0,
		protocol.ByteCount(s.config.InitialPacketSize),
		s.rttStats,
		&s.connStats,
		addrValidated,
		s.conn.capabilities().ECN,
		s.receivedPacketHandler.IgnorePacketsBelow,
		s.perspective,
		false,
		nil,
		s.logger,
	)
	if sp, ok := s.sentPacketHandler.(interface{ DisablePacketNumberSkipping() }); ok {
		sp.DisablePacketNumberSkipping()
	}
	s.receivedPacketHandler.EnableAdaptiveAck()
	s.curPathMTU.Store(uint32(s.config.InitialPacketSize))
	s.maxPayloadSizeEstimate.Store(uint32(estimateMaxPayloadSize(protocol.ByteCount(s.config.InitialPacketSize))))
	peerParams := staticPSKPeerParams(cid, conf, resetToken)
	cs := handshake.NewPSKCryptoSetupForVersion(
		pskConf.Key,
		cid,
		pskConf.CipherSuite,
		perspective,
		peerParams,
		s.rttStats,
		s.logger,
		v,
		pskConf.ProtocolVersion,
	)
	s.cryptoStreamHandler = cs
	s.cryptoStreamManager = newCryptoStreamManager(s.initialStream, s.handshakeStream, s.oneRTTStream)
	s.unpacker = newPacketUnpacker(cs, s.srcConnIDLen)
	s.packer = newPacketPacker(
		cid,
		s.connIDManager.Get,
		s.initialStream,
		s.handshakeStream,
		s.sentPacketHandler,
		s.retransmissionQueue,
		cs,
		s.framer,
		&s.receivedPacketHandler,
		s.datagramQueue,
		s.perspective,
		false,
	)
	if pskConf.ProtocolVersion == 2 {
		// Enable native QFAST V2 In-QUIC sliding-window FEC, expanded datagram queues & telemetry frames exclusively for V2.
		s.datagramQueue.SetLimits(qfastV2DatagramSendQueue, qfastV2DatagramRcvQueue)
		fecCfg := QFastFECConfig{Enabled: true, Priority: QFastPriorityZeroRetx}
		if s.config.QFastFEC != nil {
			fecCfg = *s.config.QFastFEC
		}
		s.qfastFEC = newQFastFECEngine(fecCfg)
		s.frameParser.EnableQFastV2()
		s.sentPacketHandler.SetFECHooks(s.qfastFEC)
		if pp, ok := s.packer.(*packetPacker); ok {
			pp.SetQFastFEC(s.qfastFEC)
		}
	}
	if s.config.InitialConnectionReceiveWindow > pskStaticConnWindow {
		// In 0-RTT PSK mode (no TLS transport parameters handshake), the remote peer starts
		// with static InitialMaxData = pskStaticConnWindow (20 MiB). Advertise any larger local
		// receive window immediately via a reliable MAX_DATA frame so RTT #1 can utilize it and
		// high-loss flows can never deadlock below WindowUpdateThreshold.
		s.framer.QueueControlFrame(&wire.MaxDataFrame{
			MaximumData: protocol.ByteCount(s.config.InitialConnectionReceiveWindow),
		})
	}
	return &wrappedConn{Conn: s}
}

// DialPSK immediately establishes a cold-start 0-RTT QUIC connection using PSK
// without performing a TLS handshake. It returns immediately so the first packet
// sent on the wire already carries application STREAM / DATAGRAM frames.
func (t *Transport) DialPSK(ctx context.Context, addr net.Addr, pskConf *PSKConfig, conf *Config) (*Conn, error) {
	normPSK, err := normalizePSKConfig(pskConf)
	if err != nil {
		return nil, err
	}
	if len(normPSK.Key) == 0 {
		return nil, errors.New("quicpsk: PSK key is required for DialPSK")
	}
	if err := validateConfig(conf); err != nil {
		return nil, err
	}
	if err := validatePSKTransportConfig(conf); err != nil {
		return nil, err
	}
	popConf := populateConfig(conf)
	applyPSKLocalTransportFloors(popConf)
	if normPSK.ProtocolVersion != 2 {
		popConf.DisablePathMTUDiscovery = true
	}
	popConf.EnableDatagrams = true
	popConf.DisablePathManager = true

	t.mutex.Lock()
	t.ConnectionIDLength = PSKConnIDLen
	if t.StatelessResetKey == nil && len(normPSK.Key) > 0 && normPSK.KeyRing == nil {
		rk := DerivePSKStatelessResetKeyForVersion(normPSK.Key, normPSK.ProtocolVersion)
		t.StatelessResetKey = &rk
	}
	t.mutex.Unlock()
	if err := t.init(false); err != nil {
		return nil, err
	}

	var cid protocol.ConnectionID
	var conn *wrappedConn
	tagCipher := handshake.DerivePSKCIDTagCipherForVersion(normPSK.Key, normPSK.ProtocolVersion)
	connCtx, connCancel := context.WithCancelCause(context.Background())
	for attempt := 0; attempt < 4; attempt++ {
		cid, err = generatePSKConnIDWithTagCipher(time.Now(), tagCipher)
		if err != nil {
			connCancel(err)
			return nil, err
		}
		rst := t.statelessResetter.GetStatelessResetToken(cid)
		conn = newPSKConnWithLogger(
			connCtx,
			connCancel,
			newSendConn(t.conn, addr, packetInfo{}, t.logger),
			(*packetHandlerMap)(t),
			cid,
			t.connIDGenerator,
			t.statelessResetter,
			popConf,
			normPSK,
			protocol.PerspectiveClient,
			&rst,
			t.logger,
		)
		if (*packetHandlerMap)(t).Add(cid, conn) {
			break
		}
		conn = nil
	}
	if conn == nil {
		connCancel(errors.New("quicpsk: failed to allocate unique connection ID"))
		return nil, errors.New("quicpsk: failed to allocate unique connection ID")
	}

	errChan := make(chan error, 1)
	go func() {
		errChan <- conn.run()
	}()

	select {
	case <-ctx.Done():
		conn.destroy(ctx.Err())
		return nil, ctx.Err()
	case err := <-errChan:
		return nil, err
	case <-conn.HandshakeComplete():
		return conn.Conn, nil
	}
}

// PSKListener accepts cold-start 0-RTT PSK QUIC connections.
type PSKListener struct {
	s *pskServer
}

// Accept returns the next authenticated 0-RTT PSK connection.
func (l *PSKListener) Accept(ctx context.Context) (*Conn, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-l.s.closed:
		return nil, l.s.closeErr
	case c := <-l.s.acceptQueue:
		return c, nil
	}
}

// Addr returns the listener's local network address.
func (l *PSKListener) Addr() net.Addr {
	return l.s.tr.conn.LocalAddr()
}

// Close closes the PSK listener without closing already-accepted connections.
func (l *PSKListener) Close() error {
	l.s.close(ErrServerClosed)
	return nil
}

// ListenPSK starts accepting incoming 0-RTT PSK short-header packets on t.
func (t *Transport) ListenPSK(pskConf *PSKConfig, conf *Config) (*PSKListener, error) {
	normPSK, err := normalizePSKConfig(pskConf)
	if err != nil {
		return nil, err
	}
	if err := validateConfig(conf); err != nil {
		return nil, err
	}
	if err := validatePSKTransportConfig(conf); err != nil {
		return nil, err
	}
	popConf := populateConfig(conf)
	applyPSKLocalTransportFloors(popConf)
	if normPSK.ProtocolVersion != 2 {
		popConf.DisablePathMTUDiscovery = true
	}
	popConf.EnableDatagrams = true
	popConf.DisablePathManager = true

	t.mutex.Lock()
	t.ConnectionIDLength = PSKConnIDLen
	if t.StatelessResetKey == nil && len(normPSK.Key) > 0 && normPSK.KeyRing == nil {
		rk := DerivePSKStatelessResetKeyForVersion(normPSK.Key, normPSK.ProtocolVersion)
		t.StatelessResetKey = &rk
	}
	t.mutex.Unlock()
	if err := t.init(false); err != nil {
		return nil, err
	}

	t.mutex.Lock()
	defer t.mutex.Unlock()
	if t.closeErr != nil {
		return nil, t.closeErr
	}
	if t.pskServer != nil {
		return nil, errors.New("quicpsk: PSK listener already active on Transport")
	}
	window := normPSK.ReplayWindow
	if window <= 0 {
		window = PSKDefaultReplayWindow
	}
	s := &pskServer{
		tr:          t,
		pskConf:     normPSK,
		conf:        popConf,
		acceptQueue: make(chan *Conn, pskAcceptQueueSize),
		closed:      make(chan struct{}),
		seen:        newSeenCIDCache(window, pskSeenCIDMaxEntries),
	}
	if normPSK.KeyRing != nil {
		s.resetTokens = newResetTokenCache(pskResetTokenCacheMaxEntries)
	}
	t.pskServer = s
	return &PSKListener{s: s}, nil
}

const (
	pskMRUMaxIDs         = 64
	pskPrefixBucketCount = 256
)

type prefixProbeBucket struct {
	mu         sync.Mutex
	budget     float64
	lastRefill time.Time
}

type keyRingIndex struct {
	basePtr *PSKIdentity
	length  int
	byID    map[string]int
}

type pskServer struct {
	tr          *Transport
	pskConf     *PSKConfig
	conf        *Config
	acceptQueue chan *Conn

	closeOnce sync.Once
	closed    chan struct{}
	closeErr  error

	seen        *seenCIDCache
	resetTokens *resetTokenCache

	probeMu         sync.Mutex
	probeBudget     float64
	probeLastRefill time.Time
	prefixBuckets   [pskPrefixBucketCount]prefixProbeBucket

	mruMu     sync.Mutex
	mruSnap   atomic.Pointer[[]string]
	ringIdx   atomic.Pointer[keyRingIndex]
}

func (s *pskServer) indexForCandidates(candidates []PSKIdentity) map[string]int {
	if len(candidates) == 0 {
		return nil
	}
	base := unsafe.SliceData(candidates)
	if cur := s.ringIdx.Load(); cur != nil && cur.basePtr == base && cur.length == len(candidates) {
		return cur.byID
	}
	m := make(map[string]int, len(candidates))
	for i := range candidates {
		if candidates[i].ID != "" {
			m[candidates[i].ID] = i
		}
	}
	s.ringIdx.Store(&keyRingIndex{basePtr: base, length: len(candidates), byID: m})
	return m
}

func (s *pskServer) recordMRU(id string) {
	if id == "" {
		return
	}
	if cur := s.mruSnap.Load(); cur != nil && len(*cur) > 0 && (*cur)[0] == id {
		return
	}
	s.mruMu.Lock()
	var old []string
	if cur := s.mruSnap.Load(); cur != nil {
		old = *cur
	}
	if len(old) > 0 && old[0] == id {
		s.mruMu.Unlock()
		return
	}
	next := make([]string, 0, min(len(old)+1, pskMRUMaxIDs))
	next = append(next, id)
	for _, existing := range old {
		if existing != id && len(next) < pskMRUMaxIDs {
			next = append(next, existing)
		}
	}
	s.mruSnap.Store(&next)
	s.mruMu.Unlock()
}

func probePrefixSlot(addr net.Addr) (int, bool) {
	ua, ok := addr.(*net.UDPAddr)
	if !ok || ua == nil {
		return 0, false
	}
	ip := ua.AddrPort().Addr().Unmap()
	if !ip.IsValid() {
		return 0, false
	}
	if ip.Is4() {
		b := ip.As4()
		// /24 prefix hash
		h := (uint32(b[0])*2654435761 ^ uint32(b[1])*2246822519 ^ uint32(b[2])*3266489917)
		return int(h & (pskPrefixBucketCount - 1)), true
	}
	b := ip.As16()
	// /48 prefix hash
	h := binary.LittleEndian.Uint32(b[0:4])*2654435761 ^ uint32(binary.LittleEndian.Uint16(b[4:6]))*2246822519
	return int(h & (pskPrefixBucketCount - 1)), true
}

func (s *pskServer) allowMultiKeyProbe(remoteAddr net.Addr, numKeys int) bool {
	if numKeys <= 1 {
		return true
	}
	now := time.Now()
	// Per-source-prefix (/24 IPv4, /48 IPv6) isolation prevents a single scanning IP from
	// draining the global probe budget and starving legitimate users on other networks.
	if slot, ok := probePrefixSlot(remoteAddr); ok {
		const (
			prefixBurst  = 24.0
			prefixRefill = 12.0 // failed packets/sec per /24 or /48
		)
		b := &s.prefixBuckets[slot]
		b.mu.Lock()
		if b.lastRefill.IsZero() {
			b.budget, b.lastRefill = prefixBurst, now
		} else if elapsed := now.Sub(b.lastRefill).Seconds(); elapsed > 0 {
			b.budget = min(prefixBurst, b.budget+elapsed*prefixRefill)
			b.lastRefill = now
		}
		allowed := b.budget >= 1.0
		b.mu.Unlock()
		if !allowed {
			return false
		}
	}

	maxBurst := max(16384.0, float64(numKeys)*8.0)
	const refillRate = 200000.0
	s.probeMu.Lock()
	defer s.probeMu.Unlock()
	if s.probeLastRefill.IsZero() {
		s.probeBudget = maxBurst
		s.probeLastRefill = now
		return true
	}
	if elapsed := now.Sub(s.probeLastRefill).Seconds(); elapsed > 0 {
		s.probeBudget = min(maxBurst, s.probeBudget+elapsed*refillRate)
		s.probeLastRefill = now
	}
	return s.probeBudget >= 1.0
}

func (s *pskServer) chargeFailedProbe(remoteAddr net.Addr, numKeys int) {
	if numKeys <= 1 {
		return
	}
	if slot, ok := probePrefixSlot(remoteAddr); ok {
		b := &s.prefixBuckets[slot]
		b.mu.Lock()
		if b.lastRefill.IsZero() {
			b.budget, b.lastRefill = 23.0, time.Now()
		} else {
			b.budget = max(0, b.budget-1.0)
		}
		b.mu.Unlock()
	}
	s.probeMu.Lock()
	s.probeBudget = max(0, s.probeBudget-float64(numKeys))
	s.probeMu.Unlock()
}

func (s *pskServer) close(err error) {
	s.closeOnce.Do(func() {
		s.closeErr = err
		close(s.closed)
		s.tr.mutex.Lock()
		if s.tr.pskServer == s {
			s.tr.pskServer = nil
		}
		s.tr.mutex.Unlock()
	})
}

// handleUnknownShortHeader authenticates an unknown incoming short-header packet
// and instantaneously opens a 1-RTT QUIC connection if valid.
// Returns true if p was consumed (ownership transferred or released).
func (s *pskServer) handleUnknownShortHeader(p receivedPacket, cid protocol.ConnectionID) bool {
	select {
	case <-s.closed:
		return false
	default:
	}
	if cid.Len() != PSKConnIDLen || len(p.data) < 1+PSKConnIDLen+4+16 || len(p.data) > protocol.MaxPacketBufferSize {
		return false
	}

	now := time.Now()
	// Compute exact retention deadline: when timestamp checks are enabled, a CID
	// embedded with timestamp pktSec remains acceptable until pktSec + ReplayWindow + 1s
	// (including future clock skew up to +ReplayWindow). Never evict before deadline!
	deadline := now.Add(s.pskConf.ReplayWindow)
	staleTS := false
	if !s.pskConf.DisableReplayTimestamp {
		pktSec := int64(binary.BigEndian.Uint32(cid.Bytes()[:4]))
		diff := now.Unix() - pktSec
		if diff < 0 {
			diff = -diff
		}
		if time.Duration(diff)*time.Second > s.pskConf.ReplayWindow {
			// Stale connection ID (e.g. after server restart or clock drift).
			staleTS = true
		} else {
			deadline = time.Unix(pktSec, 0).Add(s.pskConf.ReplayWindow + time.Second)
		}
	} else if s.pskConf.ReplayWindow <= 0 {
		deadline = now.Add(PSKDefaultReplayWindow)
	}

	var cidKey [PSKConnIDLen]byte
	copy(cidKey[:], cid.Bytes())
	alreadySeen := !staleTS && s.seen.Contains(cidKey, now)

	var probeBuf [protocol.MaxPacketBufferSize]byte
	var matchedKey []byte
	var matchedID string
	var matchedResetKey StatelessResetKey
	hasMatchedResetKey := false

	if s.pskConf.KeyRing != nil {
		// Fast O(1) path for previously authenticated multi-user sessions that closed
		// (e.g. server idle timeout during client sleep/Doze): works regardless of
		// KeyPhase generation or packet number without scanning KeyRing or reflecting
		// to unknown CIDs.
		if s.resetTokens != nil {
			if token, ok := s.resetTokens.Get(cidKey, now); ok {
				s.tr.sendStatelessResetWithToken(p, token)
				return true
			}
		}
		candidates := s.pskConf.KeyRing()
		if len(candidates) == 0 || !s.allowMultiKeyProbe(p.remoteAddr, len(candidates)) {
			return false
		}
		probed := 0
		tryCandidate := func(cand PSKIdentity, mid *handshake.PSKProbeMidstate) (matched, sentReset bool) {
			if len(cand.Key) == 0 {
				return false, false
			}
			probed++
			pn, coldStartOK, decrypted := handshake.ProbePSKShortHeaderWithMidstateForVersion(
				mid, cand.ikm, cand.Key, cid, s.pskConf.CipherSuite, p.data, probeBuf[:], true, s.pskConf.ProtocolVersion,
			)
			if !decrypted {
				return false, false
			}
			if !staleTS && !alreadySeen && coldStartOK && pn >= 0 && int64(pn) < s.pskConf.InitPNWindow {
				matchedKey = cand.Key
				matchedID = cand.ID
				matchedResetKey = cand.statelessResetKeyForVersion(s.pskConf.ProtocolVersion)
				hasMatchedResetKey = true
				return true, false
			}
			// Authenticated packet from a real user whose CID is stale, already closed, or
			// past the cold-start PN/KeyPhase window (e.g. after server restart): emit a
			// per-user stateless reset so the client reconnects in 1 RTT without reflecting
			// to unauthenticated attackers.
			s.tr.sendStatelessResetWithKey(p, cand.statelessResetKeyForVersion(s.pskConf.ProtocolVersion))
			return false, true
		}

		// Resolve O(1) MRU candidate indices once from the cached KeyRing index.
		var mruIdx [pskMRUMaxIDs]int
		mruCnt := 0
		if len(candidates) > 4 {
			if mruPtr := s.mruSnap.Load(); mruPtr != nil && len(*mruPtr) > 0 {
				byID := s.indexForCandidates(candidates)
				for _, id := range *mruPtr {
					if idx, ok := byID[id]; ok && mruCnt < len(mruIdx) {
						mruIdx[mruCnt] = idx
						mruCnt++
					}
				}
			}
		}

		// Tier 1: O(1)-speed blinded ConnID 4-byte AES tag scan (~2ns/user, 99.99999998% pruning).
		var tagCheckedIdx int = -1
		for j := range mruCnt {
			idx := mruIdx[j]
			if candidates[idx].MatchCIDTagScratch(cidKey[:], probeBuf[:16]) {
				tagCheckedIdx = idx
				matched, sentReset := tryCandidate(candidates[idx], nil)
				if sentReset {
					return true
				}
				if matched {
					break
				}
			}
		}
		if len(matchedKey) == 0 {
			for i := range candidates {
				if i == tagCheckedIdx || !candidates[i].MatchCIDTagScratch(cidKey[:], probeBuf[:16]) {
					continue
				}
				tagCheckedIdx = i
				matched, sentReset := tryCandidate(candidates[i], nil)
				if sentReset {
					return true
				}
				if matched {
					break
				}
			}
		}

		// Tier 2: 100% backward-compatible fallback for legacy clients (pure random rand_16B),
		// sharing a single per-packet HMAC-Extract(salt=cid) SHA midstate across all candidates.
		if len(matchedKey) == 0 {
			mid := handshake.AcquirePSKProbeMidstate(s.pskConf.CipherSuite, cid)
			for j := range mruCnt {
				idx := mruIdx[j]
				if idx == tagCheckedIdx {
					continue
				}
				matched, sentReset := tryCandidate(candidates[idx], mid)
				if sentReset {
					handshake.ReleasePSKProbeMidstate(mid)
					return true
				}
				if matched {
					break
				}
			}
			if len(matchedKey) == 0 {
				for i := range candidates {
					if i == tagCheckedIdx {
						continue
					}
					skipped := false
					for j := range mruCnt {
						if mruIdx[j] == i {
							skipped = true
							break
						}
					}
					if skipped {
						continue
					}
					matched, sentReset := tryCandidate(candidates[i], mid)
					if sentReset {
						handshake.ReleasePSKProbeMidstate(mid)
						return true
					}
					if matched {
						break
					}
				}
			}
			handshake.ReleasePSKProbeMidstate(mid)
		}
		if len(matchedKey) == 0 {
			s.chargeFailedProbe(p.remoteAddr, max(probed, 1))
			return false
		}
		s.recordMRU(matchedID)
	} else {
		if staleTS || alreadySeen {
			return false
		}
		pn, coldStartOK, decrypted := handshake.ProbePSKShortHeaderWithMidstateForVersion(
			nil, nil, s.pskConf.Key, cid, s.pskConf.CipherSuite, p.data, probeBuf[:], false, s.pskConf.ProtocolVersion,
		)
		if !decrypted || !coldStartOK || pn < 0 || int64(pn) >= s.pskConf.InitPNWindow {
			return false
		}
		matchedKey = s.pskConf.Key
	}

	// Mark CID as seen before publishing to eliminate replay races.
	// If the bounded cache is full of unexpired CIDs, fail closed (reject) rather than evicting live entries.
	if !s.seen.MarkIfAbsentUntil(cidKey, now, deadline) {
		if existing, found := (*packetHandlerMap)(s.tr).Get(cid); found {
			existing.handlePacket(p)
			return true
		}
		return false
	}
	if auth, ok := s.tr.Conn.(interface{ MarkPeerAuthenticated(net.Addr) }); ok {
		auth.MarkPeerAuthenticated(p.remoteAddr)
	}

	connPSKConf := *s.pskConf
	connPSKConf.Key = matchedKey
	connResetter := s.tr.statelessResetter
	if s.pskConf.KeyRing != nil {
		rk := matchedResetKey
		if !hasMatchedResetKey {
			rk = DerivePSKStatelessResetKeyForVersion(matchedKey, s.pskConf.ProtocolVersion)
		}
		connResetter = newStatelessResetter(&rk)
	}
	connCtx, connCancel := context.WithCancelCause(context.Background())
	conn := newPSKConnWithLogger(
		connCtx,
		connCancel,
		newSendConn(s.tr.conn, p.remoteAddr, p.info, s.tr.logger),
		(*packetHandlerMap)(s.tr),
		cid,
		s.tr.connIDGenerator,
		connResetter,
		s.conf,
		&connPSKConf,
		protocol.PerspectiveServer,
		nil,
		s.tr.logger,
	)
	conn.Conn.pskIdentity = matchedID

	if !(*packetHandlerMap)(s.tr).Add(cid, conn) {
		connCancel(errors.New("duplicate cid"))
		if existing, found := (*packetHandlerMap)(s.tr).Get(cid); found {
			existing.handlePacket(p)
			return true
		}
		p.buffer.Release()
		return true
	}
	if s.resetTokens != nil {
		s.resetTokens.Put(cidKey, connResetter.GetStatelessResetToken(cid), now, now.Add(pskResetTokenCacheTTL))
	}

	// Queue the unmutated packet before dispatching the connection loop.
	conn.handlePacket(p)
	go conn.run()

	select {
	case s.acceptQueue <- conn.Conn:
	default:
		conn.destroy(errors.New("quicpsk: accept queue full"))
	}
	return true
}

type seenCIDEntry struct {
	key      [PSKConnIDLen]byte
	deadline time.Time
}

type seenCIDHeap []seenCIDEntry

func (h *seenCIDHeap) push(it seenCIDEntry) {
	*h = append(*h, it)
	s := *h
	for i := len(s) - 1; i > 0; {
		p := (i - 1) >> 1
		if !s[i].deadline.Before(s[p].deadline) {
			break
		}
		s[i], s[p] = s[p], s[i]
		i = p
	}
}

func (h *seenCIDHeap) pop() seenCIDEntry {
	s := *h
	n := len(s) - 1
	top := s[0]
	s[0] = s[n]
	s[n] = seenCIDEntry{}
	s = s[:n]
	for i := 0; ; {
		l := i<<1 + 1
		if l >= n {
			break
		}
		smallest := l
		if r := l + 1; r < n && s[r].deadline.Before(s[l].deadline) {
			smallest = r
		}
		if !s[smallest].deadline.Before(s[i].deadline) {
			break
		}
		s[i], s[smallest] = s[smallest], s[i]
		i = smallest
	}
	*h = s
	return top
}

// seenCIDCache is a bounded, zero-false-negative replay filter keyed by each CID's exact
// acceptance deadline. Entries are never dropped before their deadline; when at maxTotal
// capacity with all entries still unexpired, MarkIfAbsentUntil fails closed (returns false).
type seenCIDCache struct {
	mu          sync.Mutex
	entries     map[[PSKConnIDLen]byte]time.Time
	expiry      seenCIDHeap
	defaultTTL  time.Duration
	maxTotal    int
}

func newSeenCIDCache(defaultTTL time.Duration, maxTotal int) *seenCIDCache {
	if defaultTTL <= 0 {
		defaultTTL = PSKDefaultReplayWindow
	}
	if maxTotal < 1024 {
		maxTotal = 1024
	}
	return &seenCIDCache{
		entries:    make(map[[PSKConnIDLen]byte]time.Time, min(maxTotal, 1024)),
		expiry:     make(seenCIDHeap, 0, min(maxTotal, 1024)),
		defaultTTL: defaultTTL,
		maxTotal:   maxTotal,
	}
}

func (c *seenCIDCache) purgeExpiredLocked(now time.Time) {
	for len(c.expiry) > 0 && !now.Before(c.expiry[0].deadline) {
		it := c.expiry.pop()
		if curDL, ok := c.entries[it.key]; ok && !now.Before(curDL) {
			delete(c.entries, it.key)
		}
	}
}

func (c *seenCIDCache) Contains(key [PSKConnIDLen]byte, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.purgeExpiredLocked(now)
	dl, ok := c.entries[key]
	return ok && now.Before(dl)
}

func (c *seenCIDCache) MarkIfAbsent(key [PSKConnIDLen]byte, now time.Time) bool {
	return c.MarkIfAbsentUntil(key, now, now.Add(c.defaultTTL))
}

func (c *seenCIDCache) MarkIfAbsentUntil(key [PSKConnIDLen]byte, now, deadline time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.purgeExpiredLocked(now)
	if dl, ok := c.entries[key]; ok && now.Before(dl) {
		return false
	}
	if !now.Before(deadline) {
		return false
	}
	if len(c.entries) >= c.maxTotal {
		// Refuse to forget unexpired CIDs; caller rejects new connection safely.
		return false
	}
	c.entries[key] = deadline
	c.expiry.push(seenCIDEntry{key: key, deadline: deadline})
	return true
}

type resetTokenEntry struct {
	token    protocol.StatelessResetToken
	deadline time.Time
}

// resetTokenCache remembers per-CID Stateless Reset tokens for previously authenticated
// multi-user sessions with bounded memory (oldest-deadline eviction on overflow).
type resetTokenCache struct {
	mu       sync.Mutex
	entries  map[[PSKConnIDLen]byte]resetTokenEntry
	expiry   seenCIDHeap
	maxTotal int
}

func newResetTokenCache(maxTotal int) *resetTokenCache {
	if maxTotal < 1024 {
		maxTotal = 1024
	}
	return &resetTokenCache{
		entries:  make(map[[PSKConnIDLen]byte]resetTokenEntry, min(maxTotal, 1024)),
		expiry:   make(seenCIDHeap, 0, min(maxTotal, 1024)),
		maxTotal: maxTotal,
	}
}

func (c *resetTokenCache) purgeExpiredLocked(now time.Time) {
	for len(c.expiry) > 0 && !now.Before(c.expiry[0].deadline) {
		it := c.expiry.pop()
		if cur, ok := c.entries[it.key]; ok && !now.Before(cur.deadline) {
			delete(c.entries, it.key)
		}
	}
}

func (c *resetTokenCache) Put(key [PSKConnIDLen]byte, token protocol.StatelessResetToken, now, deadline time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.purgeExpiredLocked(now)
	for len(c.entries) >= c.maxTotal && len(c.expiry) > 0 {
		it := c.expiry.pop()
		if cur, ok := c.entries[it.key]; ok && cur.deadline.Equal(it.deadline) {
			delete(c.entries, it.key)
		}
	}
	c.entries[key] = resetTokenEntry{token: token, deadline: deadline}
	c.expiry.push(seenCIDEntry{key: key, deadline: deadline})
}

func (c *resetTokenCache) Get(key [PSKConnIDLen]byte, now time.Time) (protocol.StatelessResetToken, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.purgeExpiredLocked(now)
	ent, ok := c.entries[key]
	if !ok || !now.Before(ent.deadline) {
		return protocol.StatelessResetToken{}, false
	}
	return ent.token, true
}
