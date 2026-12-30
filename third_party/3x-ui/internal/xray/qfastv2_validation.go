package xray

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"

	"github.com/mhsanaei/3x-ui/v3/internal/util/common"
)

const (
	qfastV2MinMaxMTU = 1200
	qfastV2MaxMaxMTU = 1452
)

type qfastV2FECConfig struct {
	Mode        string `json:"mode"`
	MaxOverhead uint32 `json:"maxOverhead"`
}

type qfastV2TransportConfig struct {
	PSK                     string            `json:"psk"`
	Cipher                  string            `json:"cipher"`
	Priority                string            `json:"priority"`
	MaxMTU                  uint32            `json:"maxMTU"`
	Congestion              string            `json:"congestion"`
	UpMbps                  uint64            `json:"upMbps"`
	DownMbps                uint64            `json:"downMbps"`
	MaxUpMbps               uint64            `json:"maxUpMbps"`
	MaxDownMbps             uint64            `json:"maxDownMbps"`
	BrutalLossComp          bool              `json:"brutalLossComp"`
	FEC                     *qfastV2FECConfig `json:"fec"`
	ReplayWindowSec         *int32            `json:"replayWindowSec"`
	IdleTimeoutSec          uint32            `json:"idleTimeoutSec"`
	KeepAliveSec            *uint32           `json:"keepAliveSec"`
	UDPIdleTimeoutSec       uint32            `json:"udpIdleTimeoutSec"`
	StreamReceiveWindow     uint64            `json:"streamReceiveWindow"`
	ConnReceiveWindow       uint64            `json:"connReceiveWindow"`
	MaxIncomingStreams      int64             `json:"maxIncomingStreams"`
	StrictAntiAmplification bool              `json:"strictAntiAmplification"`
}

type qfastV2StreamConfig struct {
	Network             string          `json:"network"`
	Method              string          `json:"method"`
	Security            string          `json:"security"`
	QFastV2Settings     json.RawMessage `json:"qfastv2Settings"`
	QFastLegacySettings json.RawMessage `json:"qfastSettings"`
}

func isQFastV2Config(raw []byte) bool {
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
	return strings.EqualFold(strings.TrimSpace(head.Protocol), "qfastv2") ||
		strings.EqualFold(strings.TrimSpace(head.StreamSettings.Network), "qfastv2") ||
		strings.EqualFold(strings.TrimSpace(head.StreamSettings.Method), "qfastv2")
}

func checkQFastV2Opt(name, raw, val string, allowed ...string) error {
	if !slices.Contains(allowed, val) {
		return common.NewErrorf("qfastv2: unsupported %s %q", name, raw)
	}
	return nil
}

func isEmptyJSONValue(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null"))
}

func decodeQFastV2TransportConfig(raw json.RawMessage) (*qfastV2TransportConfig, error) {
	if isEmptyJSONValue(raw) {
		return nil, nil
	}
	var cfg qfastV2TransportConfig
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, common.NewErrorf("qfastv2: invalid qfastv2Settings: %v", err)
	}
	return &cfg, nil
}

// ValidateQFastV2InboundConfig checks a qfastv2 inbound against the xray-qfast Xray-core V2 schema.
func ValidateQFastV2InboundConfig(inbound []byte) error {
	var parsed struct {
		Protocol       string               `json:"protocol"`
		Port           int                  `json:"port"`
		Settings       json.RawMessage      `json:"settings"`
		StreamSettings *qfastV2StreamConfig `json:"streamSettings"`
	}
	if err := json.Unmarshal(inbound, &parsed); err != nil {
		return err
	}
	if !strings.EqualFold(strings.TrimSpace(parsed.Protocol), "qfastv2") {
		return common.NewErrorf("qfastv2 transport requires protocol \"qfastv2\", got %q", parsed.Protocol)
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
				return common.NewError("qfastv2: nil user entry in clients/users")
			}
			psk := u.PSK
			if psk == "" {
				psk = u.Password
			}
			if psk == "" {
				psk = u.Auth
			}
			if psk == "" {
				return common.NewErrorf("qfastv2: psk/password is required for user %q", u.Email)
			}
			if _, dup := seenPSKs[psk]; dup {
				return common.NewError("qfastv2: duplicate psk in inbound clients")
			}
			seenPSKs[psk] = struct{}{}
			if u.Email != "" {
				le := strings.ToLower(u.Email)
				if _, dup := seenEmails[le]; dup {
					return common.NewErrorf("qfastv2: duplicate email %q", u.Email)
				}
				seenEmails[le] = struct{}{}
			}
		}
		_, err := validateQFastV2Stream(parsed.StreamSettings)
		return err
	}

	var settings struct {
		PSK string `json:"psk"`
	}
	if len(parsed.Settings) > 0 {
		if err := json.Unmarshal(parsed.Settings, &settings); err != nil {
			return err
		}
	}
	transport, err := validateQFastV2Stream(parsed.StreamSettings)
	if err != nil {
		return err
	}
	psk := strings.TrimSpace(settings.PSK)
	if psk == "" && transport != nil {
		psk = strings.TrimSpace(transport.PSK)
	}
	if psk == "" {
		return common.NewError("qfastv2: settings.psk or settings.clients is required")
	}
	return nil
}

// ValidateQFastV2OutboundConfig checks a qfastv2 outbound against the xray-qfast Xray-core V2 schema.
func ValidateQFastV2OutboundConfig(outbound []byte) error {
	var parsed struct {
		Protocol       string               `json:"protocol"`
		Settings       json.RawMessage      `json:"settings"`
		StreamSettings *qfastV2StreamConfig `json:"streamSettings"`
	}
	if err := json.Unmarshal(outbound, &parsed); err != nil {
		return err
	}
	if !strings.EqualFold(strings.TrimSpace(parsed.Protocol), "qfastv2") {
		return common.NewErrorf("qfastv2 transport requires protocol \"qfastv2\", got %q", parsed.Protocol)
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
		return common.NewError("qfastv2: address and port (>0) are required")
	}
	transport, err := validateQFastV2Stream(parsed.StreamSettings)
	if err != nil {
		return err
	}
	psk := strings.TrimSpace(settings.PSK)
	if psk == "" && transport != nil {
		psk = strings.TrimSpace(transport.PSK)
	}
	if psk == "" {
		return common.NewError("qfastv2: settings.psk is required")
	}
	return nil
}

func validateQFastV2Stream(stream *qfastV2StreamConfig) (*qfastV2TransportConfig, error) {
	if stream == nil {
		return nil, nil
	}
	network := normQFastOpt(stream.Network)
	if stream.Method != "" {
		network = normQFastOpt(stream.Method)
	}
	if err := checkQFastV2Opt("network", stream.Network, network, "", "qfastv2"); err != nil {
		return nil, err
	}
	security := normQFastOpt(stream.Security)
	if err := checkQFastV2Opt("security", stream.Security, security, "", "none"); err != nil {
		return nil, err
	}
	if !isEmptyJSONValue(stream.QFastLegacySettings) {
		return nil, common.NewError("qfastv2: legacy qfastSettings is not supported; use qfastv2Settings")
	}
	cfg, err := decodeQFastV2TransportConfig(stream.QFastV2Settings)
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		return nil, nil
	}
	if err := validateQFastV2Transport(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

func validateQFastV2Transport(c *qfastV2TransportConfig) error {
	cipher := normQFastOpt(c.Cipher)
	priority := normQFastOpt(c.Priority)
	cc := normQFastOpt(c.Congestion)
	for _, err := range []error{
		checkQFastV2Opt("cipher", c.Cipher, cipher, "", "aes-128-gcm", "aes-256-gcm", "chacha20-poly1305", "aegis-128l"),
		checkQFastV2Opt("priority", c.Priority, priority, "", "zero-retx", "bandwidth"),
		checkQFastV2Opt("congestion", c.Congestion, cc, "", "auto", "brutal", "reno"),
	} {
		if err != nil {
			return err
		}
	}
	if c.MaxMTU != 0 && (c.MaxMTU < qfastV2MinMaxMTU || c.MaxMTU > qfastV2MaxMaxMTU) {
		return common.NewErrorf("qfastv2: maxMTU must be 0 (default %d) or within %d..%d, got %d", qfastV2MaxMaxMTU, qfastV2MinMaxMTU, qfastV2MaxMaxMTU, c.MaxMTU)
	}
	if c.ReplayWindowSec != nil && *c.ReplayWindowSec < 0 {
		return common.NewErrorf("qfastv2: replayWindowSec must be >= 0, got %d", *c.ReplayWindowSec)
	}
	if c.FEC != nil {
		return validateQFastV2FEC(c.FEC)
	}
	return nil
}

func validateQFastV2FEC(f *qfastV2FECConfig) error {
	mode := normQFastOpt(f.Mode)
	if err := checkQFastV2Opt("fec.mode", f.Mode, mode, "", "auto", "off"); err != nil {
		return err
	}
	if f.MaxOverhead > 100 {
		return common.NewErrorf("qfastv2: fec.maxOverhead must be within 0..100, got %d", f.MaxOverhead)
	}
	return nil
}
