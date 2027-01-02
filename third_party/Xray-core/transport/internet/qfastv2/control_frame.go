package qfastv2

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"time"

	"github.com/xtls/xray-core/internal/quicpsk"
	"github.com/xtls/xray-core/internal/quicpsk/quicvarint"
)

const (
	ctrlMagicByte byte = 0x51 // 'Q'
	ctrlVersionV2 byte = 0x02

	maxControlFrameBytes = 1024
	maxClientDownBps     = uint64(1) << 53 // ~9 PB/s overflow-safe upper bound
	ctrlReadTimeout      = 5 * time.Second

	// Forward-compatible TLV v2 registry (unknown types are cleanly skipped).
	tlvPriority       uint64 = 0x01 // 1B: 0=zero-retx, 1=bandwidth
	tlvCongestion     uint64 = 0x02 // 1B: 0=auto (bbrv3), 1=brutal, 2=reno
	tlvDownBps        uint64 = 0x03 // varint: optional server->client wire cap / Brutal rate (B/s)
	tlvBrutalLossComp uint64 = 0x04 // 1B: 0/1
	tlvFECMode        uint64 = 0x05 // 1B: 0=auto, 1=off
	tlvFECMaxOverhead uint64 = 0x06 // 1B: 0..200 (0 = priority default)
	tlvMaxMTU         uint64 = 0x07 // varint: optional DPLPMTUD ceiling (1200..1452)
	tlvHintDownBps    uint64 = 0x08 // varint: Careful Resume remembered downlink safe rate (B/s)
	tlvHintMinRTTUs   uint64 = 0x09 // varint: Careful Resume remembered minRTT (us)
	tlvCaps           uint64 = 0x0A // varint bitmask

	capNativeFECv2   uint64 = 1 << 0
	capOWDv2         uint64 = 1 << 1
	capCarefulResume uint64 = 1 << 2
	defaultV2Caps           = capNativeFECv2 | capOWDv2 | capCarefulResume
)

// clientProfile carries the forward-compatible TLV v2 0-RTT control parameters sent on connect.
type clientProfile struct {
	Priority       string // "zero-retx" | "bandwidth"
	Congestion     string // "auto" | "brutal" | "reno"
	DownBps        uint64
	BrutalLossComp bool
	FECMode        string // "auto" | "off"
	FECMaxOverhead uint8  // 0..200
	MaxMTU         uint16 // 0 or 1200..1452 (informational / ceiling, never hard-rejected)
	HintDownBps    uint64
	HintMinRTT     time.Duration
	Caps           uint64
}

func clientProfileFromConfig(c *Config, hintDownBps uint64, hintMinRTT time.Duration) clientProfile {
	p := clientProfile{
		Priority:       c.EffectivePriority(),
		Congestion:     c.EffectiveCongestion(),
		FECMode:        c.EffectiveFECMode(),
		FECMaxOverhead: uint8(c.EffectiveFECMaxOverhead()),
		MaxMTU:         c.EffectiveMaxMTU(),
		HintDownBps:    min(hintDownBps, maxClientDownBps),
		HintMinRTT:     hintMinRTT,
		Caps:           defaultV2Caps,
	}
	if c != nil {
		if c.DownMbps > 0 {
			p.DownBps = min(mbpsToBytesPerSec(c.DownMbps), maxClientDownBps)
		}
		p.BrutalLossComp = c.BrutalLossComp
	}
	return p
}

func (p clientProfile) toQFastFECConfig() quic.QFastFECConfig {
	prio := quic.QFastPriorityZeroRetx
	if p.Priority == PriorityBandwidth {
		prio = quic.QFastPriorityBandwidth
	}
	return quic.QFastFECConfig{
		Enabled:        p.FECMode != FECModeOff,
		Priority:       prio,
		MaxOverheadPct: int(p.FECMaxOverhead),
	}
}

func appendTLVByte(dst []byte, typ uint64, v byte) []byte {
	dst = quicvarint.Append(dst, typ)
	dst = quicvarint.Append(dst, 1)
	return append(dst, v)
}

func appendTLVVarint(dst []byte, typ, val uint64) []byte {
	dst = quicvarint.Append(dst, typ)
	dst = quicvarint.Append(dst, uint64(quicvarint.Len(val)))
	return quicvarint.Append(dst, val)
}

func encodeClientProfile(p clientProfile) []byte {
	buf := make([]byte, 0, 64)
	buf = append(buf, ctrlMagicByte, ctrlVersionV2)

	var prioB byte
	if p.Priority == PriorityBandwidth {
		prioB = 1
	}
	buf = appendTLVByte(buf, tlvPriority, prioB)

	var ccB byte
	switch p.Congestion {
	case CongestionBrutal:
		ccB = 1
	case CongestionReno:
		ccB = 2
	}
	buf = appendTLVByte(buf, tlvCongestion, ccB)

	if p.DownBps > 0 {
		buf = appendTLVVarint(buf, tlvDownBps, min(p.DownBps, maxClientDownBps))
	}
	if p.BrutalLossComp {
		buf = appendTLVByte(buf, tlvBrutalLossComp, 1)
	}
	var fecB byte
	if p.FECMode == FECModeOff {
		fecB = 1
	}
	buf = appendTLVByte(buf, tlvFECMode, fecB)
	if p.FECMaxOverhead > 0 {
		buf = appendTLVByte(buf, tlvFECMaxOverhead, min(p.FECMaxOverhead, 200))
	}
	if p.MaxMTU > 0 {
		buf = appendTLVVarint(buf, tlvMaxMTU, uint64(p.MaxMTU))
	}
	if p.HintDownBps > 0 && p.HintMinRTT > 0 {
		buf = appendTLVVarint(buf, tlvHintDownBps, min(p.HintDownBps, maxClientDownBps))
		buf = appendTLVVarint(buf, tlvHintMinRTTUs, uint64(p.HintMinRTT.Microseconds()))
	}
	caps := p.Caps
	if caps == 0 {
		caps = defaultV2Caps
	}
	buf = appendTLVVarint(buf, tlvCaps, caps)
	return buf
}

func decodeClientProfile(raw []byte) (clientProfile, error) {
	if len(raw) < 2 || len(raw) > maxControlFrameBytes {
		return clientProfile{}, errors.New("qfastv2: invalid control frame length")
	}
	if raw[0] != ctrlMagicByte || raw[1] != ctrlVersionV2 {
		return clientProfile{}, errors.New("qfastv2: unsupported control stream version")
	}
	p := clientProfile{
		Priority:   PriorityZeroRetx,
		Congestion: CongestionAuto,
		FECMode:    FECModeAuto,
		MaxMTU:     DefaultMaxMTU,
	}
	b := raw[2:]
	for len(b) > 0 {
		typ, l, err := quicvarint.Parse(b)
		if err != nil {
			return clientProfile{}, err
		}
		b = b[l:]
		valLen, l, err := quicvarint.Parse(b)
		if err != nil {
			return clientProfile{}, err
		}
		b = b[l:]
		if valLen > uint64(len(b)) {
			return clientProfile{}, io.ErrUnexpectedEOF
		}
		val := b[:valLen]
		b = b[valLen:]

		switch typ {
		case tlvPriority:
			if len(val) != 1 || val[0] > 1 {
				return clientProfile{}, errors.New("qfastv2: invalid priority TLV")
			}
			if val[0] == 1 {
				p.Priority = PriorityBandwidth
			} else {
				p.Priority = PriorityZeroRetx
			}
		case tlvCongestion:
			if len(val) != 1 || val[0] > 2 {
				return clientProfile{}, errors.New("qfastv2: invalid congestion TLV")
			}
			switch val[0] {
			case 0:
				p.Congestion = CongestionAuto
			case 1:
				p.Congestion = CongestionBrutal
			case 2:
				p.Congestion = CongestionReno
			}
		case tlvDownBps:
			v, vl, err := quicvarint.Parse(val)
			if err != nil || vl != len(val) {
				return clientProfile{}, errors.New("qfastv2: invalid downBps TLV")
			}
			p.DownBps = min(v, maxClientDownBps)
		case tlvBrutalLossComp:
			if len(val) != 1 || val[0] > 1 {
				return clientProfile{}, errors.New("qfastv2: invalid brutalLossComp TLV")
			}
			p.BrutalLossComp = val[0] == 1
		case tlvFECMode:
			if len(val) != 1 || val[0] > 1 {
				return clientProfile{}, errors.New("qfastv2: invalid fecMode TLV")
			}
			if val[0] == 1 {
				p.FECMode = FECModeOff
			} else {
				p.FECMode = FECModeAuto
			}
		case tlvFECMaxOverhead:
			if len(val) != 1 || val[0] > 200 {
				return clientProfile{}, errors.New("qfastv2: invalid fecMaxOverhead TLV")
			}
			p.FECMaxOverhead = val[0]
		case tlvMaxMTU:
			v, vl, err := quicvarint.Parse(val)
			if err != nil || vl != len(val) {
				return clientProfile{}, errors.New("qfastv2: invalid maxMTU TLV")
			}
			if v >= MinMaxMTU && v <= DefaultMaxMTU {
				p.MaxMTU = uint16(v)
			}
		case tlvHintDownBps:
			v, vl, err := quicvarint.Parse(val)
			if err != nil || vl != len(val) {
				return clientProfile{}, errors.New("qfastv2: invalid hintDownBps TLV")
			}
			p.HintDownBps = min(v, maxClientDownBps)
		case tlvHintMinRTTUs:
			v, vl, err := quicvarint.Parse(val)
			if err != nil || vl != len(val) {
				return clientProfile{}, errors.New("qfastv2: invalid hintMinRTT TLV")
			}
			// Clamp sanity bounds [1ms .. 5s] for Careful Resume minRTT hint.
			if v >= 1000 && v <= 5_000_000 {
				p.HintMinRTT = time.Duration(v) * time.Microsecond
			}
		case tlvCaps:
			v, vl, err := quicvarint.Parse(val)
			if err != nil || vl != len(val) {
				return clientProfile{}, errors.New("qfastv2: invalid caps TLV")
			}
			p.Caps = v
		default:
			// Forward-compatible: silently skip unrecognized future TLV types!
		}
	}
	return p, nil
}

func netPrefixFingerprint(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	var ip netip.Addr
	if ua, ok := addr.(*net.UDPAddr); ok {
		ip = ua.AddrPort().Addr().Unmap()
	} else if host, _, err := net.SplitHostPort(addr.String()); err == nil {
		if parsed, perr := netip.ParseAddr(host); perr == nil {
			ip = parsed.Unmap()
		}
	}
	if !ip.IsValid() || ip.IsUnspecified() {
		return ""
	}
	if ip.IsLoopback() {
		return "lo"
	}
	bits := 48
	if ip.Is4() {
		bits = 24
	}
	return netip.PrefixFrom(ip, bits).Masked().String()
}

// probeOutboundLocalPrefix resolves the kernel-selected outbound local IP prefix for remote
// using a connected UDP socket (performs only route-table lookup; transmits zero packets).
// Ensures Careful Resume invalidates cached hints across Wi-Fi / cellular switches even when
// the listener socket binds 0.0.0.0:0 / [::]:0 (unset sendThrough).
func probeOutboundLocalPrefix(remote net.Addr) string {
	ra, ok := remote.(*net.UDPAddr)
	if !ok || ra == nil || ra.IP == nil || ra.IP.IsUnspecified() || ra.Port <= 0 {
		return ""
	}
	c, err := net.DialUDP("udp", nil, ra)
	if err != nil {
		return ""
	}
	la := c.LocalAddr()
	_ = c.Close()
	return netPrefixFingerprint(la)
}
