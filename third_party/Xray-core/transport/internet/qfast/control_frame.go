package qfast

import (
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/xtls/xray-core/transport/internet/qfast/congestion/bbr"
	"github.com/xtls/xray-core/transport/internet/qfast/fec"
)

const (
	ctrlStreamVersion      byte   = 0x04
	ctrlStreamLen                 = 20
	ctrlFlagBrutalLossComp byte   = 1 << 0
	ctrlFlagFirstPktDup    byte   = 1 << 1
	maxClientDownBps       uint64 = 125_000_000_000
	ctrlReadTimeout               = 5 * time.Second
)

var (
	ctrlCCNames  = []string{"auto", "brutal", "bbr", "reno", CongestionAutoBandwidth}
	ctrlBBRNames = []string{string(bbr.ProfileAggressive), string(bbr.ProfileStandard), string(bbr.ProfileConservative)}
	ctrlFECModes = []string{fec.ModeAuto, fec.ModeFixed, fec.ModeOff}
	ctrlFECProfs = []string{fec.ProfileZeroRetx, fec.ProfileBalanced, fec.ProfileExtreme, fec.ProfileBandwidth}
)

// clientProfile carries the stateless v4 control stream parameters sent by clients on connect.
type clientProfile struct {
	Priority, Congestion, BBRProfile string
	FECMode, FECProfile              string
	DownBps                          uint64
	BrutalLossComp, FECFirstPktDup   bool
	FECMaxOverhead, FECDataShards    uint8
	FECParityShards, FECFlushMs      uint8
	FECSmallThreshold, MTU           uint16
}

func inferProfilePriority(cc, fecMode, fecProf string) string {
	if fecMode != fec.ModeAuto {
		return ""
	}
	if cc == CongestionAutoBandwidth && fecProf == fec.ProfileBandwidth {
		return "bandwidth"
	}
	if (cc == "" || cc == "auto") && (fecProf == "" || fecProf == fec.ProfileZeroRetx) {
		return "zero-retx"
	}
	return ""
}

func clientProfileFromConfig(c *Config) clientProfile {
	fc := c.BuildFECConfig(false)
	cc, bbrProf := "auto", string(bbr.ProfileAggressive)
	var downBps uint64
	lossComp, flushMs := false, 0
	if c != nil {
		if norm := NormalizeCongestion(c.Congestion); slices.Contains(ctrlCCNames, norm) {
			cc = norm
		}
		bbrProf, lossComp = string(c.EffectiveBBRProfile()), c.BrutalLossComp
		if c.DownMbps > 0 {
			downBps = mbpsToBytesPerSec(c.DownMbps)
		}
		if c.Fec != nil && c.Fec.FlushMs > 0 {
			flushMs = min(int(c.Fec.FlushMs), 100)
		}
	}
	d := min(max(fc.DataShards, 1), fec.MaxDataShards)
	if fc.DataShards < 1 {
		d = fec.DefaultDataShards
	}
	mode, prof := fc.Mode, fc.Profile
	if !slices.Contains(ctrlFECModes, mode) {
		mode = fec.ModeAuto
	}
	if prof == fec.ProfileEco {
		prof = fec.ProfileBalanced
	} else if !slices.Contains(ctrlFECProfs, prof) {
		prof = fec.ProfileZeroRetx
	}
	maxP := min(fec.MaxParityShards, fec.MaxTotalShards-d)
	return clientProfile{
		Priority: inferProfilePriority(cc, mode, prof), Congestion: cc, BBRProfile: bbrProf,
		DownBps: min(downBps, maxClientDownBps), BrutalLossComp: lossComp, FECMode: mode, FECProfile: prof,
		FECMaxOverhead: uint8(min(max(fc.MaxOverhead, 0), 100)), FECDataShards: uint8(d),
		FECParityShards: uint8(min(max(fc.ParityShards, 0), maxP)), FECFlushMs: uint8(flushMs),
		FECSmallThreshold: uint16(min(max(fc.SmallThreshold, 64), 600)),
		FECFirstPktDup:    fc.FirstPktDup, MTU: c.EffectiveMTU(),
	}
}

func (p clientProfile) valid() bool {
	return (p.Congestion == "" || slices.Contains(ctrlCCNames, p.Congestion)) &&
		slices.Contains(ctrlBBRNames, p.BBRProfile) && slices.Contains(ctrlFECModes, p.FECMode) &&
		slices.Contains(ctrlFECProfs, p.FECProfile) && p.FECMaxOverhead <= 100 &&
		p.FECDataShards >= 1 && p.FECDataShards <= fec.MaxDataShards &&
		p.FECParityShards <= fec.MaxParityShards &&
		int(p.FECDataShards)+int(p.FECParityShards) <= fec.MaxTotalShards &&
		p.FECFlushMs <= 100 && p.FECSmallThreshold >= 64 && p.FECSmallThreshold <= 600 &&
		p.MTU >= MinMTU && p.MTU <= MaxMTU
}

func (p clientProfile) toFECConfig() fec.Config {
	return fec.Config{
		Mode: p.FECMode, Profile: p.FECProfile, MaxOverhead: int(p.FECMaxOverhead),
		DataShards: int(p.FECDataShards), ParityShards: int(p.FECParityShards),
		FlushInterval: time.Duration(p.FECFlushMs) * time.Millisecond, FirstPktDup: p.FECFirstPktDup,
		SmallThreshold: int(p.FECSmallThreshold), MaxPayload: int(p.MTU - OuterHeaderOverhead), IsServer: true,
	}
}

func idxByte(tbl []string, v string) byte { return byte(max(slices.Index(tbl, v), 0)) }

func encodeClientProfile(p clientProfile) [ctrlStreamLen]byte {
	var buf [ctrlStreamLen]byte
	buf[0] = ctrlStreamVersion
	if p.BrutalLossComp {
		buf[1] |= ctrlFlagBrutalLossComp
	}
	if p.FECFirstPktDup {
		buf[1] |= ctrlFlagFirstPktDup
	}
	buf[2] = (idxByte(ctrlCCNames, p.Congestion) << 4) | idxByte(ctrlBBRNames, p.BBRProfile)
	buf[3] = (idxByte(ctrlFECModes, p.FECMode) << 4) | idxByte(ctrlFECProfs, p.FECProfile)
	binary.BigEndian.PutUint64(buf[4:12], min(p.DownBps, maxClientDownBps))
	buf[12], buf[13], buf[14], buf[15] = p.FECMaxOverhead, p.FECDataShards, p.FECParityShards, p.FECFlushMs
	binary.BigEndian.PutUint16(buf[16:18], p.FECSmallThreshold)
	binary.BigEndian.PutUint16(buf[18:20], p.MTU)
	return buf
}

func decodeClientProfile(buf []byte) (clientProfile, bool) {
	if len(buf) != ctrlStreamLen || buf[0] != ctrlStreamVersion {
		return clientProfile{}, false
	}
	if buf[1]&^(ctrlFlagBrutalLossComp|ctrlFlagFirstPktDup) != 0 {
		return clientProfile{}, false
	}
	ccIdx, bbrIdx := int(buf[2]>>4), int(buf[2]&0x0F)
	modeIdx, profIdx := int(buf[3]>>4), int(buf[3]&0x0F)
	if ccIdx >= len(ctrlCCNames) || bbrIdx >= len(ctrlBBRNames) ||
		modeIdx >= len(ctrlFECModes) || profIdx >= len(ctrlFECProfs) {
		return clientProfile{}, false
	}
	cc, fecMode, fecProf := ctrlCCNames[ccIdx], ctrlFECModes[modeIdx], ctrlFECProfs[profIdx]
	p := clientProfile{
		Priority: inferProfilePriority(cc, fecMode, fecProf), Congestion: cc, BBRProfile: ctrlBBRNames[bbrIdx],
		DownBps:        min(binary.BigEndian.Uint64(buf[4:12]), maxClientDownBps),
		BrutalLossComp: buf[1]&ctrlFlagBrutalLossComp != 0,
		FECMode:        fecMode, FECProfile: fecProf,
		FECMaxOverhead: buf[12], FECDataShards: buf[13], FECParityShards: buf[14], FECFlushMs: buf[15],
		FECSmallThreshold: binary.BigEndian.Uint16(buf[16:18]),
		FECFirstPktDup:    buf[1]&ctrlFlagFirstPktDup != 0,
		MTU:               binary.BigEndian.Uint16(buf[18:20]),
	}
	if !p.valid() {
		return clientProfile{}, false
	}
	return p, true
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
