package qfastv2

import (
	"context"
	"crypto/tls"
	"net"
	"strings"
	"time"

	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/internal/quicpsk"
	"github.com/xtls/xray-core/transport/internet"
)

const (
	protocolName = "qfastv2"

	// OuterHeaderOverhead covers IPv6 (40B) + UDP (8B) — zero outer FEC wrapper header in QFAST V2.
	OuterHeaderOverhead = 48

	// QUIC UDP payload MTU bounds for DPLPMTUD: always start safely at 1200 (outer <= 1248B <= IPv6 min MTU 1280B)
	// and probe up to MaxMTU (default 1452, matching 1500B IPv6 / 1480B IPv4 Ethernet).
	InitialQUICPacketSize = 1200
	MinMaxMTU             = 1200
	DefaultMaxMTU         = 1452

	PriorityZeroRetx  = "zero-retx"
	PriorityBandwidth = "bandwidth"

	CongestionAuto   = "auto"
	CongestionBrutal = "brutal"
	CongestionReno   = "reno"

	FECModeAuto = "auto"
	FECModeOff  = "off"

	DefaultInitStreamWindow, DefaultInitConnWindow           = 8 * 1024 * 1024, 20 * 1024 * 1024
	DefaultMaxStreamWindowServer, DefaultMaxConnWindowServer = 48 * 1024 * 1024, 128 * 1024 * 1024
	DefaultMaxStreamWindowClient, DefaultMaxConnWindowClient = 64 * 1024 * 1024, 160 * 1024 * 1024

	DefaultMaxIncomingStream, DefaultIdleTimeoutSec, DefaultKeepAliveSec = 2048, 30, 10
	DefaultUDPIdleTimeoutSec, DefaultReplayWindowSec, udpMessageChanSize = 60, 300, 1024

	closeErrOK             quic.ApplicationErrorCode = 0
	closeErrInvalidControl quic.ApplicationErrorCode = 0x4943
	closeErrAuthRevoked    quic.ApplicationErrorCode = 0x4152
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

// EffectiveMaxMTU returns the clamped DPLPMTUD QUIC payload ceiling (default 1452, range 1200..1452).
func (c *Config) EffectiveMaxMTU() uint16 {
	if c == nil || c.MaxMtu == 0 {
		return DefaultMaxMTU
	}
	return uint16(min(max(c.MaxMtu, MinMaxMTU), DefaultMaxMTU))
}

var cipherSuites = map[string]uint16{
	"aes-128-gcm":       tls.TLS_AES_128_GCM_SHA256,
	"aes-256-gcm":       tls.TLS_AES_256_GCM_SHA384,
	"chacha20-poly1305": tls.TLS_CHACHA20_POLY1305_SHA256,
}

// CipherSuiteID maps c.Cipher to its QUIC TLS/PSK cipher suite ID (default AEGIS-128L).
func (c *Config) CipherSuiteID() uint16 {
	if c != nil {
		if id, ok := cipherSuites[strings.ToLower(strings.TrimSpace(c.Cipher))]; ok {
			return id
		}
	}
	return quic.TLS_AEGIS_128L_SHA256
}

// EffectivePriority returns the normalized QFAST V2 priority ("zero-retx" or "bandwidth").
func (c *Config) EffectivePriority() string {
	if c != nil && strings.EqualFold(strings.TrimSpace(c.Priority), PriorityBandwidth) {
		return PriorityBandwidth
	}
	return PriorityZeroRetx
}

// EffectiveCongestion returns the normalized QFAST V2 congestion mode ("auto", "brutal", or "reno").
func (c *Config) EffectiveCongestion() string {
	if c != nil {
		switch strings.ToLower(strings.TrimSpace(c.Congestion)) {
		case CongestionBrutal:
			return CongestionBrutal
		case CongestionReno:
			return CongestionReno
		}
	}
	return CongestionAuto
}

// EffectiveFECMode returns the normalized QFAST V2 FEC mode ("auto" or "off").
func (c *Config) EffectiveFECMode() string {
	if c != nil && c.Fec != nil && strings.EqualFold(strings.TrimSpace(c.Fec.Mode), FECModeOff) {
		return FECModeOff
	}
	return FECModeAuto
}

// EffectiveFECMaxOverhead returns the optional max FEC overhead percentage (0 = priority default, 1..200).
func (c *Config) EffectiveFECMaxOverhead() int {
	if c != nil && c.Fec != nil && c.Fec.MaxOverhead > 0 {
		return int(min(c.Fec.MaxOverhead, 200))
	}
	return 0
}

// BuildQFastFECConfig translates transport settings into native In-QUIC FEC config.
func (c *Config) BuildQFastFECConfig() quic.QFastFECConfig {
	prio := quic.QFastPriorityZeroRetx
	if c.EffectivePriority() == PriorityBandwidth {
		prio = quic.QFastPriorityBandwidth
	}
	return quic.QFastFECConfig{
		Enabled:        c.EffectiveFECMode() != FECModeOff,
		Priority:       prio,
		MaxOverheadPct: c.EffectiveFECMaxOverhead(),
	}
}

func defPos[T ~int | ~uint32 | ~uint64 | ~int64](v, d T) T {
	if v > 0 {
		return v
	}
	return d
}

// BuildQUICConfig constructs quicpsk.Config with DPLPMTUD (1200..MaxMTU), native In-QUIC FEC,
// and role-tuned flow control windows.
func (c *Config) BuildQUICConfig(isServer bool) *quic.Config {
	maxMTU := c.EffectiveMaxMTU()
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
	fecCfg := c.BuildQFastFECConfig()
	return &quic.Config{
		InitialPacketSize:              InitialQUICPacketSize,
		MaxPacketSize:                  maxMTU,
		DisablePathMTUDiscovery:        maxMTU <= InitialQUICPacketSize,
		DisablePathManager:             true,
		EnableDatagrams:                true,
		MaxDatagramFrameSize:           1500,
		AssumePeerMaxDatagramFrameSize: 1500,
		QFastFEC:                       &fecCfg,
		InitialStreamReceiveWindow:     initSW,
		MaxStreamReceiveWindow:         maxSW,
		InitialConnectionReceiveWindow: initCW,
		MaxConnectionReceiveWindow:     maxCW,
		MaxIdleTimeout:                 time.Duration(idleSec) * time.Second,
		KeepAlivePeriod:                time.Duration(keepSec) * time.Second,
		KeepAliveOnlyWhenActive:        !isServer && keepSec > 0,
		MaxIncomingStreams:             maxStreams,
		MaxIncomingUniStreams:          16,
	}
}

// BuildPSKConfig builds the isolated QFAST V2 QUIC PSK handshake parameters (ProtocolVersion=2).
func (c *Config) BuildPSKConfig(psk string) *quic.PSKConfig {
	pc := &quic.PSKConfig{ProtocolVersion: 2, Key: []byte(psk), CipherSuite: c.CipherSuiteID()}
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

// openQUICStack binds rawPkt directly to quic.Transport (no outer FEC wrapper), enabling
// native Linux UDP_SEGMENT GSO, DF-bit DPLPMTUD, and ECN on *net.UDPConn sockets.
func openQUICStack(
	rawPkt net.PacketConn, cfg *Config, psk string, validator UserValidator, isServer bool,
) (*quic.PSKConfig, *quic.Transport) {
	if isServer && validator != nil {
		pskCfg := cfg.BuildPSKConfig("")
		pskCfg.Key = nil
		pskCfg.KeyRing = validator.KeyRing
		return pskCfg, &quic.Transport{Conn: rawPkt, ConnectionIDLength: quic.PSKConnIDLen}
	}
	pskCfg := cfg.BuildPSKConfig(psk)
	resetKey := quic.DerivePSKStatelessResetKeyForVersion(pskCfg.Key, 2)
	return pskCfg, &quic.Transport{Conn: rawPkt, ConnectionIDLength: quic.PSKConnIDLen, StatelessResetKey: &resetKey}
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
