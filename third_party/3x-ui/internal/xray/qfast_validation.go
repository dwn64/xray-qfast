package xray

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/mhsanaei/3x-ui/v3/internal/util/common"
)

const (
	qfastMinMTU = 860
	qfastMaxMTU = 1500
)

type qfastFECConfig struct {
	Mode           string `json:"mode"`
	Profile        string `json:"profile"`
	MaxOverhead    uint32 `json:"maxOverhead"`
	DataShards     uint32 `json:"dataShards"`
	ParityShards   uint32 `json:"parityShards"`
	FlushMs        uint32 `json:"flushMs"`
	FirstPktDup    *bool  `json:"firstPktDup"`
	SmallThreshold uint32 `json:"smallThreshold"`
}

type qfastTransportConfig struct {
	PSK                     string          `json:"psk"`
	Cipher                  string          `json:"cipher"`
	Priority                string          `json:"priority"`
	MTU                     uint32          `json:"mtu"`
	Congestion              string          `json:"congestion"`
	BBRProfile              string          `json:"bbrProfile"`
	UpMbps                  uint64          `json:"upMbps"`
	DownMbps                uint64          `json:"downMbps"`
	MaxUpMbps               uint64          `json:"maxUpMbps"`
	MaxDownMbps             uint64          `json:"maxDownMbps"`
	BrutalLossComp          bool            `json:"brutalLossComp"`
	FEC                     *qfastFECConfig `json:"fec"`
	ReplayWindowSec         *int32          `json:"replayWindowSec"`
	IdleTimeoutSec          uint32          `json:"idleTimeoutSec"`
	KeepAliveSec            *uint32         `json:"keepAliveSec"`
	UDPIdleTimeoutSec       uint32          `json:"udpIdleTimeoutSec"`
	StreamReceiveWindow     uint64          `json:"streamReceiveWindow"`
	ConnReceiveWindow       uint64          `json:"connReceiveWindow"`
	MaxIncomingStreams      int64           `json:"maxIncomingStreams"`
	StrictAntiAmplification bool            `json:"strictAntiAmplification"`
}

type qfastStreamConfig struct {
	Network         string                `json:"network"`
	Method          string                `json:"method"`
	Security        string                `json:"security"`
	QFastSettings   *qfastTransportConfig `json:"qfastSettings"`
	QFastV2Settings json.RawMessage       `json:"qfastv2Settings"`
}

func isQFastConfig(raw []byte) bool {
	var head struct {
		Protocol       string `json:"protocol"`
		StreamSettings struct {
			Network string `json:"network"`
			Method  string `json:"method"`
		} `json:"streamSettings"`
	}
	if json.Unmarshal(raw, &head) != nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(head.Protocol), "qfast") ||
		strings.EqualFold(strings.TrimSpace(head.StreamSettings.Network), "qfast") ||
		strings.EqualFold(strings.TrimSpace(head.StreamSettings.Method), "qfast")
}

func normQFastOpt(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

func checkQFastOpt(name, raw, val string, allowed ...string) error {
	if !slices.Contains(allowed, val) {
		return common.NewErrorf("qfast: unsupported %s %q", name, raw)
	}
	return nil
}

type qfastUserConfig struct {
	PSK      string `json:"psk"`
	Password string `json:"password"`
	Auth     string `json:"auth"`
	Email    string `json:"email"`
}

// ValidateQFastInboundConfig checks a qfast inbound against the xray-qfast Xray-core schema.
func ValidateQFastInboundConfig(inbound []byte) error {
	var parsed struct {
		Protocol       string             `json:"protocol"`
		Port           int                `json:"port"`
		Settings       json.RawMessage    `json:"settings"`
		StreamSettings *qfastStreamConfig `json:"streamSettings"`
	}
	if err := json.Unmarshal(inbound, &parsed); err != nil {
		return err
	}
	if !strings.EqualFold(strings.TrimSpace(parsed.Protocol), "qfast") {
		return common.NewErrorf("qfast transport requires protocol \"qfast\", got %q", parsed.Protocol)
	}
	var rawMap map[string]json.RawMessage
	if len(parsed.Settings) > 0 {
		if err := json.Unmarshal(parsed.Settings, &rawMap); err != nil {
			return err
		}
	}
	rawUsers, hasUsers := rawMap["clients"]
	if !hasUsers || strings.TrimSpace(string(rawUsers)) == "null" {
		rawUsers, hasUsers = rawMap["users"]
		if hasUsers && strings.TrimSpace(string(rawUsers)) == "null" {
			hasUsers = false
		}
	}
	if hasUsers {
		var users []*qfastUserConfig
		if err := json.Unmarshal(rawUsers, &users); err != nil {
			return err
		}
		seenPSKs := make(map[string]struct{}, len(users))
		seenEmails := make(map[string]struct{}, len(users))
		for _, u := range users {
			if u == nil {
				return common.NewError("qfast: nil user entry in clients/users")
			}
			psk := u.PSK
			if psk == "" {
				psk = u.Password
			}
			if psk == "" {
				psk = u.Auth
			}
			if psk == "" {
				return common.NewErrorf("qfast: psk/password is required for user %q", u.Email)
			}
			if _, dup := seenPSKs[psk]; dup {
				return common.NewError("qfast: duplicate psk in inbound clients")
			}
			seenPSKs[psk] = struct{}{}
			if u.Email != "" {
				le := strings.ToLower(u.Email)
				if _, dup := seenEmails[le]; dup {
					return common.NewErrorf("qfast: duplicate email %q", u.Email)
				}
				seenEmails[le] = struct{}{}
			}
		}
		return validateQFastStream(parsed.StreamSettings)
	}

	var settings struct {
		PSK string `json:"psk"`
	}
	if len(parsed.Settings) > 0 {
		if err := json.Unmarshal(parsed.Settings, &settings); err != nil {
			return err
		}
	}
	psk := strings.TrimSpace(settings.PSK)
	if psk == "" && parsed.StreamSettings != nil && parsed.StreamSettings.QFastSettings != nil {
		psk = strings.TrimSpace(parsed.StreamSettings.QFastSettings.PSK)
	}
	if psk == "" {
		return common.NewError("qfast: settings.psk or settings.clients is required")
	}
	return validateQFastStream(parsed.StreamSettings)
}

// ValidateQFastOutboundConfig checks a qfast outbound against the xray-qfast Xray-core schema.
func ValidateQFastOutboundConfig(outbound []byte) error {
	var parsed struct {
		Protocol       string             `json:"protocol"`
		Settings       json.RawMessage    `json:"settings"`
		StreamSettings *qfastStreamConfig `json:"streamSettings"`
	}
	if err := json.Unmarshal(outbound, &parsed); err != nil {
		return err
	}
	if !strings.EqualFold(strings.TrimSpace(parsed.Protocol), "qfast") {
		return common.NewErrorf("qfast transport requires protocol \"qfast\", got %q", parsed.Protocol)
	}
	var settings struct {
		Address string `json:"address"`
		Port    uint16 `json:"port"`
		PSK     string `json:"psk"`
	}
	if len(parsed.Settings) > 0 {
		if err := json.Unmarshal(parsed.Settings, &settings); err != nil {
			return err
		}
	}
	if strings.TrimSpace(settings.Address) == "" || settings.Port == 0 {
		return common.NewError("qfast: address and port (>0) are required")
	}
	psk := strings.TrimSpace(settings.PSK)
	if psk == "" && parsed.StreamSettings != nil && parsed.StreamSettings.QFastSettings != nil {
		psk = strings.TrimSpace(parsed.StreamSettings.QFastSettings.PSK)
	}
	if psk == "" {
		return common.NewError("qfast: settings.psk is required")
	}
	return validateQFastStream(parsed.StreamSettings)
}

func validateQFastStream(stream *qfastStreamConfig) error {
	if stream == nil {
		return nil
	}
	network := normQFastOpt(stream.Network)
	if stream.Method != "" {
		network = normQFastOpt(stream.Method)
	}
	if err := checkQFastOpt("network", stream.Network, network, "", "qfast"); err != nil {
		return err
	}
	security := normQFastOpt(stream.Security)
	if err := checkQFastOpt("security", stream.Security, security, "", "none"); err != nil {
		return err
	}
	if !isEmptyJSONValue(stream.QFastV2Settings) {
		return common.NewError("qfast: qfastv2Settings is not supported on qfast (V1); use qfastSettings")
	}
	if stream.QFastSettings == nil {
		return nil
	}
	return validateQFastTransport(stream.QFastSettings)
}

func validateQFastTransport(c *qfastTransportConfig) error {
	cipher := normQFastOpt(c.Cipher)
	priority := normQFastOpt(c.Priority)
	bbrProf := normQFastOpt(c.BBRProfile)
	cc := normQFastOpt(c.Congestion)
	if cc == "dynamic-brutal" {
		cc = "auto-bandwidth"
	}
	for _, err := range []error{
		checkQFastOpt("cipher", c.Cipher, cipher, "", "aes-128-gcm", "aes-256-gcm", "chacha20-poly1305", "aegis-128l"),
		checkQFastOpt("priority", c.Priority, priority, "", "zero-retx", "bandwidth"),
		checkQFastOpt("congestion", c.Congestion, cc, "", "auto", "auto-bandwidth", "brutal", "bbr", "reno"),
		checkQFastOpt("bbrProfile", c.BBRProfile, bbrProf, "", "aggressive", "standard", "conservative"),
	} {
		if err != nil {
			return err
		}
	}
	if c.MTU != 0 && (c.MTU < qfastMinMTU || c.MTU > qfastMaxMTU) {
		return common.NewErrorf("qfast: mtu must be 0 (default 1280) or within %d..%d, got %d", qfastMinMTU, qfastMaxMTU, c.MTU)
	}
	if c.ReplayWindowSec != nil && *c.ReplayWindowSec < 0 {
		return common.NewErrorf("qfast: replayWindowSec must be >= 0, got %d", *c.ReplayWindowSec)
	}
	if c.FEC != nil {
		return validateQFastFEC(c.FEC)
	}
	return nil
}

func validateQFastFEC(f *qfastFECConfig) error {
	mode := normQFastOpt(f.Mode)
	profile := normQFastOpt(f.Profile)
	if mode == "eco" {
		mode = "auto"
		if profile == "" {
			profile = "balanced"
		}
	}
	if profile == "eco" {
		profile = "balanced"
	}
	for _, err := range []error{
		checkQFastOpt("fec.mode", f.Mode, mode, "", "auto", "fixed", "off"),
		checkQFastOpt("fec.profile", f.Profile, profile, "", "zero-retx", "balanced", "bandwidth", "extreme"),
	} {
		if err != nil {
			return err
		}
	}
	if f.MaxOverhead > 100 || f.DataShards > 32 || f.ParityShards > 32 || f.DataShards+f.ParityShards > 48 {
		return common.NewError("qfast: fec config out of range (maxOverhead<=100, D<=32, P<=32, D+P<=48)")
	}
	if f.FlushMs > 100 {
		return common.NewErrorf("qfast: fec.flushMs must be 0..100, got %d", f.FlushMs)
	}
	if f.SmallThreshold != 0 && (f.SmallThreshold < 64 || f.SmallThreshold > 600) {
		return common.NewErrorf("qfast: fec.smallThreshold must be 0 or 64..600, got %d", f.SmallThreshold)
	}
	return nil
}
