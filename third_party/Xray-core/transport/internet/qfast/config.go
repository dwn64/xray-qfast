package qfast

import (
	"context"
	"crypto/tls"
	"net"
	"strings"
	"time"

	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/internal/quicpsk"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/qfast/congestion/bbr"
	"github.com/xtls/xray-core/transport/internet/qfast/fec"
)

const (
	protocolName = "qfast"

	// OuterHeaderOverhead covers IPv6 (40B) + UDP (8B) + QFast FEC header (12B).
	OuterHeaderOverhead, MinMTU, DefaultMTU, MaxMTU = 60, 860, 1280, 1500

	DefaultInitStreamWindow, DefaultInitConnWindow           = 8 * 1024 * 1024, 20 * 1024 * 1024
	DefaultMaxStreamWindowServer, DefaultMaxConnWindowServer = 128 * 1024 * 1024, 256 * 1024 * 1024
	DefaultMaxStreamWindowClient, DefaultMaxConnWindowClient = 256 * 1024 * 1024, 512 * 1024 * 1024

	DefaultMaxIncomingStream, DefaultIdleTimeoutSec, DefaultKeepAliveSec = 2048, 30, 10
	DefaultUDPIdleTimeoutSec, DefaultReplayWindowSec, udpMessageChanSize = 60, 300, 1024

	CongestionAutoBandwidth = "auto-bandwidth"

	closeErrOK             quic.ApplicationErrorCode = 0
	closeErrMTUMismatch    quic.ApplicationErrorCode = 0x4d54
	closeErrInvalidControl quic.ApplicationErrorCode = 0x4943
	closeErrAuthRevoked    quic.ApplicationErrorCode = 0x4152
	idleCleanupInterval                              = time.Second
)

// UserValidator supplies the active multi-user PSK keyring and resolves authenticated user identities.
type UserValidator interface {
	KeyRing() []quic.PSKIdentity
	LookupUser(id string) (*protocol.MemoryUser, context.Context)
}

type (
	datagramKey  struct{}
	pskKey       struct{}
	validatorKey struct{}
	userKey      struct{}
)

// ContextWithDatagram marks a dial context to open a QUIC datagram session instead of a stream.
func ContextWithDatagram(ctx context.Context, v bool) context.Context {
	return context.WithValue(ctx, datagramKey{}, v)
}

// DatagramFromContext reports whether ctx requested a datagram session.
func DatagramFromContext(ctx context.Context) bool {
	v, _ := ctx.Value(datagramKey{}).(bool)
	return v
}

// ContextWithPSK attaches a PSK override to a dial or listen context.
func ContextWithPSK(ctx context.Context, psk string) context.Context {
	return context.WithValue(ctx, pskKey{}, psk)
}

// PSKFromContext returns any PSK attached to ctx.
func PSKFromContext(ctx context.Context) string {
	v, _ := ctx.Value(pskKey{}).(string)
	return v
}

// ContextWithValidator attaches a multi-user PSK validator to a listen context.
func ContextWithValidator(ctx context.Context, v UserValidator) context.Context {
	return context.WithValue(ctx, validatorKey{}, v)
}

// ValidatorFromContext returns any multi-user PSK validator attached to ctx.
func ValidatorFromContext(ctx context.Context) UserValidator {
	v, _ := ctx.Value(validatorKey{}).(UserValidator)
	return v
}

// ContextWithUser attaches the authenticated user to an accepted connection context.
func ContextWithUser(ctx context.Context, user *protocol.MemoryUser) context.Context {
	return context.WithValue(ctx, userKey{}, user)
}

// UserFromContext returns the authenticated user attached to ctx, if any.
func UserFromContext(ctx context.Context) *protocol.MemoryUser {
	v, _ := ctx.Value(userKey{}).(*protocol.MemoryUser)
	return v
}

func mbpsToBytesPerSec(mbps uint64) uint64 { return min(mbps, 1_000_000) * 1_000_000 / 8 }

// EffectiveMTU returns the clamped outer-IP MTU (defaulting to 1280).
func (c *Config) EffectiveMTU() uint16 {
	if c == nil || c.Mtu == 0 {
		return DefaultMTU
	}
	return uint16(min(max(c.Mtu, MinMTU), MaxMTU))
}

// EffectiveQUICPayloadSize returns the static QUIC datagram payload budget after outer headers.
func (c *Config) EffectiveQUICPayloadSize() uint16 { return c.EffectiveMTU() - OuterHeaderOverhead }

var (
	cipherSuites = map[string]uint16{
		"aes-128-gcm":       tls.TLS_AES_128_GCM_SHA256,
		"aes-256-gcm":       tls.TLS_AES_256_GCM_SHA384,
		"chacha20-poly1305": tls.TLS_CHACHA20_POLY1305_SHA256,
	}
	bbrProfiles = map[string]bbr.Profile{"standard": bbr.ProfileStandard, "conservative": bbr.ProfileConservative}
)

// CipherSuiteID maps c.Cipher to its QUIC TLS/PSK cipher suite ID (default AEGIS-128L).
func (c *Config) CipherSuiteID() uint16 {
	if c != nil {
		if id, ok := cipherSuites[strings.ToLower(strings.TrimSpace(c.Cipher))]; ok {
			return id
		}
	}
	return quic.TLS_AEGIS_128L_SHA256
}

// NormalizeCongestion canonicalizes congestion mode aliases.
func NormalizeCongestion(raw string) string {
	switch s := strings.ToLower(strings.TrimSpace(raw)); s {
	case "", "auto":
		return "auto"
	case CongestionAutoBandwidth, "dynamic-brutal":
		return CongestionAutoBandwidth
	default:
		return s
	}
}

// EffectiveBBRProfile resolves the configured BBR profile (default aggressive).
func (c *Config) EffectiveBBRProfile() bbr.Profile {
	if c != nil {
		if p, ok := bbrProfiles[strings.ToLower(strings.TrimSpace(c.BbrProfile))]; ok {
			return p
		}
	}
	return bbr.ProfileAggressive
}

func defPos[T ~int | ~uint32 | ~uint64 | ~int64](v, d T) T {
	if v > 0 {
		return v
	}
	return d
}

// BuildQUICConfig constructs quicpsk.Config with static MTU and role-tuned flow control windows.
func (c *Config) BuildQUICConfig(isServer bool) *quic.Config {
	payloadSz := c.EffectiveQUICPayloadSize()
	initSW, initCW := uint64(DefaultInitStreamWindow), uint64(DefaultInitConnWindow)
	maxSW, maxCW := uint64(DefaultMaxStreamWindowClient), uint64(DefaultMaxConnWindowClient)
	if isServer {
		maxSW, maxCW = DefaultMaxStreamWindowServer, DefaultMaxConnWindowServer
	}
	idleSec, keepSec := uint32(DefaultIdleTimeoutSec), uint32(DefaultKeepAliveSec)
	maxStreams := int64(DefaultMaxIncomingStream)
	if c != nil {
		if c.StreamReceiveWindow > 0 {
			initSW, maxSW = c.StreamReceiveWindow, c.StreamReceiveWindow
		}
		if c.ConnReceiveWindow > 0 {
			initCW, maxCW = c.ConnReceiveWindow, c.ConnReceiveWindow
		}
		maxCW, initCW = max(maxCW, maxSW), max(initCW, initSW)
		idleSec = defPos(c.IdleTimeoutSec, idleSec)
		maxStreams = defPos(c.MaxIncomingStreams, maxStreams)
		keepSec = defPos(c.KeepAliveSec, keepSec)
		if c.DisableKeepAlive {
			keepSec = 0
		}
	}
	if isServer {
		keepSec = 0
	}
	maxDgram := max(int64(payloadSz)-80, 512)
	return &quic.Config{
		InitialPacketSize: payloadSz, DisablePathMTUDiscovery: true, DisablePathManager: true,
		EnableDatagrams: true, MaxDatagramFrameSize: maxDgram, AssumePeerMaxDatagramFrameSize: maxDgram,
		InitialStreamReceiveWindow: initSW, MaxStreamReceiveWindow: maxSW,
		InitialConnectionReceiveWindow: initCW, MaxConnectionReceiveWindow: maxCW,
		MaxIdleTimeout: time.Duration(idleSec) * time.Second, KeepAlivePeriod: time.Duration(keepSec) * time.Second,
		MaxIncomingStreams: maxStreams, MaxIncomingUniStreams: 16,
	}
}

// BuildPSKConfig builds the QUIC PSK handshake parameters.
func (c *Config) BuildPSKConfig(psk string) *quic.PSKConfig {
	pc := &quic.PSKConfig{Key: []byte(psk), CipherSuite: c.CipherSuiteID()}
	if c != nil {
		pc.StrictAntiAmplification = c.StrictAntiAmplification
		if c.DisableReplayTimestamp || c.ReplayWindowSec < 0 {
			pc.DisableReplayTimestamp = true
		} else {
			pc.ReplayWindow = time.Duration(defPos(int(c.ReplayWindowSec), DefaultReplayWindowSec)) * time.Second
		}
	}
	return pc
}

// BuildFECConfig translates transport FEC settings into fec.Config.
func (c *Config) BuildFECConfig(isServer bool) fec.Config {
	fc := fec.Config{
		Mode: fec.ModeAuto, Profile: fec.ProfileZeroRetx,
		DataShards: fec.DefaultDataShards, ParityShards: fec.DefaultParityShards,
		FirstPktDup: true, SmallThreshold: fec.DefaultSmallThreshold,
		MaxPayload: int(c.EffectiveQUICPayloadSize()), IsServer: isServer,
	}
	if c != nil && c.Fec != nil {
		pf := c.Fec
		if m := strings.ToLower(strings.TrimSpace(pf.Mode)); m != "" {
			fc.Mode = m
		}
		if p := strings.ToLower(strings.TrimSpace(pf.Profile)); p != "" {
			fc.Profile = p
		}
		fc.MaxOverhead, fc.ParityShards = int(pf.MaxOverhead), int(pf.ParityShards)
		fc.FirstPktDup = !pf.DisableFirstPktDup
		fc.FlushInterval = time.Duration(pf.FlushMs) * time.Millisecond
		fc.SmallThreshold = defPos(int(pf.SmallThreshold), fc.SmallThreshold)
		if pf.DataShards > 0 {
			fc.DataShards = int(pf.DataShards)
		} else if fc.Mode == fec.ModeFixed && pf.ParityShards == 0 {
			fc.ParityShards = fec.DefaultParityShards
		}
	}
	return fc
}

func resolveConfigAndPSK(ctx context.Context, ss *internet.MemoryStreamConfig) (*Config, string) {
	cfg, _ := ss.ProtocolSettings.(*Config)
	if cfg == nil {
		cfg = &Config{}
	}
	psk := PSKFromContext(ctx)
	if psk == "" {
		psk = cfg.Psk
	}
	return cfg, psk
}

func openQUICStack(
	rawPkt net.PacketConn, cfg *Config, psk string, validator UserValidator, isServer bool,
) (*fec.PacketConn, *quic.PSKConfig, *quic.Transport) {
	fc := fec.Wrap(rawPkt, cfg.BuildFECConfig(isServer))
	if isServer && validator != nil {
		pskCfg := cfg.BuildPSKConfig("")
		pskCfg.Key = nil
		pskCfg.KeyRing = validator.KeyRing
		return fc, pskCfg, &quic.Transport{Conn: fc, ConnectionIDLength: quic.PSKConnIDLen}
	}
	pskCfg := cfg.BuildPSKConfig(psk)
	resetKey := quic.DerivePSKStatelessResetKey(pskCfg.Key)
	return fc, pskCfg, &quic.Transport{Conn: fc, ConnectionIDLength: quic.PSKConnIDLen, StatelessResetKey: &resetKey}
}

func (c *Config) upAndIdle() (upBps uint64, idle time.Duration) {
	if c != nil {
		if c.UpMbps > 0 {
			upBps = mbpsToBytesPerSec(c.UpMbps)
		}
		idle = time.Duration(c.UdpIdleTimeoutSec) * time.Second
	}
	return
}

func closePktConn(fc *fec.PacketConn, raw net.PacketConn) error {
	if fc != nil {
		return fc.Close()
	}
	if raw != nil {
		return raw.Close()
	}
	return nil
}

func rttStatsProvider(qc *quic.Conn) func() (time.Duration, time.Duration, time.Duration) {
	return func() (time.Duration, time.Duration, time.Duration) {
		if cs := qc.ConnectionStats(); cs.HasRTTMeasurement {
			return cs.SmoothedRTT, cs.MinRTT, cs.MeanDeviation
		}
		return 0, 0, 0
	}
}

func stopStatsCh(stop *chan struct{}, done *<-chan struct{}) {
	if *stop != nil {
		close(*stop)
		*stop = nil
		if *done != nil {
			<-*done
			*done = nil
		}
	}
}
