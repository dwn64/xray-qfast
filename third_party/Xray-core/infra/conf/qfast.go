package conf

import (
	"slices"
	"strings"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/proxy/qfast"
	qfasttr "github.com/xtls/xray-core/transport/internet/qfast"
	"google.golang.org/protobuf/proto"
)

// QFastClientConfig configures the qfast outbound proxy.
type QFastClientConfig struct {
	Address *Address `json:"address"`
	Port    uint16   `json:"port"`
	PSK     string   `json:"psk"`
}

// QFastUserConfig configures one multi-user qfast inbound account.
type QFastUserConfig struct {
	PSK      string `json:"psk"`
	Password string `json:"password"`
	Auth     string `json:"auth"`
	Level    uint32 `json:"level"`
	Email    string `json:"email"`
}

// QFastServerConfig configures the qfast inbound proxy.
type QFastServerConfig struct {
	PSK     string             `json:"psk"`
	Users   []*QFastUserConfig `json:"users"`
	Clients []*QFastUserConfig `json:"clients"`
}

func (c *QFastClientConfig) Build() (proto.Message, error) {
	if c.Address == nil || c.Port == 0 {
		return nil, errors.New("qfast: address and port (>0) are required")
	}
	return &qfast.ClientConfig{
		Server: &protocol.ServerEndpoint{Address: c.Address.Build(), Port: uint32(c.Port)},
		Psk:    c.PSK,
	}, nil
}

func (c *QFastServerConfig) Build() (proto.Message, error) {
	if c.Clients != nil || c.Users != nil {
		rawUsers := c.Users
		if c.Clients != nil {
			rawUsers = c.Clients
		}
		cfg := &qfast.ServerConfig{
			HasUsers: true,
			Users:    make([]*protocol.User, 0, len(rawUsers)),
		}
		seenEmails := make(map[string]struct{}, len(rawUsers))
		seenPSKs := make(map[string]struct{}, len(rawUsers))
		for _, user := range rawUsers {
			if user == nil {
				return nil, errors.New("qfast: nil user entry in clients/users")
			}
			psk := user.PSK
			if psk == "" {
				psk = user.Password
			}
			if psk == "" {
				psk = user.Auth
			}
			if psk == "" {
				return nil, errors.New("qfast: psk/password is required for user ", user.Email)
			}
			if _, dup := seenPSKs[psk]; dup {
				return nil, errors.New("qfast: duplicate psk in inbound clients")
			}
			seenPSKs[psk] = struct{}{}
			if user.Email != "" {
				le := strings.ToLower(user.Email)
				if _, dup := seenEmails[le]; dup {
					return nil, errors.New("qfast: duplicate email ", user.Email)
				}
				seenEmails[le] = struct{}{}
			}
			cfg.Users = append(cfg.Users, &protocol.User{
				Email:   user.Email,
				Level:   user.Level,
				Account: serial.ToTypedMessage(&qfast.Account{Psk: psk}),
			})
		}
		return cfg, nil
	}
	return &qfast.ServerConfig{Psk: c.PSK}, nil
}

// QFastFECConfig holds optional FEC tuning parameters in JSON config.
type QFastFECConfig struct {
	Mode           string `json:"mode"`
	Profile        string `json:"profile"`
	MaxOverhead    uint32 `json:"maxOverhead"`
	DataShards     uint32 `json:"dataShards"`
	ParityShards   uint32 `json:"parityShards"`
	FlushMs        uint32 `json:"flushMs"`
	FirstPktDup    *bool  `json:"firstPktDup"`
	SmallThreshold uint32 `json:"smallThreshold"`
}

// QFastTransportConfig holds streamSettings.qfastSettings JSON options.
type QFastTransportConfig struct {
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
	FEC                     *QFastFECConfig `json:"fec"`
	ReplayWindowSec         *int32          `json:"replayWindowSec"`
	IdleTimeoutSec          uint32          `json:"idleTimeoutSec"`
	KeepAliveSec            *uint32         `json:"keepAliveSec"`
	UDPIdleTimeoutSec       uint32          `json:"udpIdleTimeoutSec"`
	StreamReceiveWindow     uint64          `json:"streamReceiveWindow"`
	ConnReceiveWindow       uint64          `json:"connReceiveWindow"`
	MaxIncomingStreams      int64           `json:"maxIncomingStreams"`
	StrictAntiAmplification bool            `json:"strictAntiAmplification"`
}

func normQFastOpt(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

func checkQFastOpt(name, raw, val string, allowed ...string) error {
	if !slices.Contains(allowed, val) {
		return errors.New("qfast: unsupported ", name, " ", raw)
	}
	return nil
}

func (c *QFastTransportConfig) Build() (proto.Message, error) {
	cipher := normQFastOpt(c.Cipher)
	priority := normQFastOpt(c.Priority)
	bbrProf := normQFastOpt(c.BBRProfile)
	cc := normQFastOpt(c.Congestion)
	if cc == "dynamic-brutal" {
		cc = qfasttr.CongestionAutoBandwidth
	}
	for _, err := range []error{
		checkQFastOpt("cipher", c.Cipher, cipher, "", "aes-128-gcm", "aes-256-gcm", "chacha20-poly1305", "aegis-128l"),
		checkQFastOpt("priority", c.Priority, priority, "", "zero-retx", "bandwidth"),
		checkQFastOpt("congestion", c.Congestion, cc, "", "auto", qfasttr.CongestionAutoBandwidth, "brutal", "bbr", "reno"),
		checkQFastOpt("bbrProfile", c.BBRProfile, bbrProf, "", "aggressive", "standard", "conservative"),
	} {
		if err != nil {
			return nil, err
		}
	}
	if cc == "" {
		if priority == "bandwidth" {
			cc = qfasttr.CongestionAutoBandwidth
		} else {
			cc = "auto"
		}
	}
	if c.MTU != 0 && (c.MTU < qfasttr.MinMTU || c.MTU > qfasttr.MaxMTU) {
		return nil, errors.New("qfast: mtu must be 0 (default 1280) or within 860..1500, got ", c.MTU)
	}
	up, down := c.UpMbps, c.DownMbps
	if c.MaxUpMbps > 0 {
		up = c.MaxUpMbps
	}
	if c.MaxDownMbps > 0 {
		down = c.MaxDownMbps
	}
	out := &qfasttr.Config{
		Psk:                     c.PSK,
		Cipher:                  cipher,
		Mtu:                     c.MTU,
		Congestion:              cc,
		BbrProfile:              bbrProf,
		UpMbps:                  up,
		DownMbps:                down,
		BrutalLossComp:          c.BrutalLossComp,
		IdleTimeoutSec:          c.IdleTimeoutSec,
		UdpIdleTimeoutSec:       c.UDPIdleTimeoutSec,
		StreamReceiveWindow:     c.StreamReceiveWindow,
		ConnReceiveWindow:       c.ConnReceiveWindow,
		MaxIncomingStreams:      c.MaxIncomingStreams,
		StrictAntiAmplification: c.StrictAntiAmplification,
	}
	if c.ReplayWindowSec != nil {
		out.DisableReplayTimestamp = *c.ReplayWindowSec <= 0
		out.ReplayWindowSec = max(*c.ReplayWindowSec, 0)
	}
	if c.KeepAliveSec != nil {
		out.DisableKeepAlive = *c.KeepAliveSec == 0
		out.KeepAliveSec = *c.KeepAliveSec
	}
	if c.FEC != nil {
		fecCfg, err := c.FEC.build(priority)
		if err != nil {
			return nil, err
		}
		out.Fec = fecCfg
	} else if priority == "bandwidth" {
		out.Fec = &qfasttr.FECConfig{Mode: "auto", Profile: "bandwidth"}
	}
	return out, nil
}

func (f *QFastFECConfig) build(priority string) (*qfasttr.FECConfig, error) {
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
			return nil, err
		}
	}
	if profile == "" && (mode == "" || mode == "auto") && priority == "bandwidth" {
		profile = "bandwidth"
	}
	if f.MaxOverhead > 100 || f.DataShards > 32 || f.ParityShards > 32 || f.DataShards+f.ParityShards > 48 {
		return nil, errors.New("qfast: fec config out of range (maxOverhead<=100, D<=32, P<=32, D+P<=48)")
	}
	return &qfasttr.FECConfig{
		Mode:               mode,
		Profile:            profile,
		MaxOverhead:        f.MaxOverhead,
		DataShards:         f.DataShards,
		ParityShards:       f.ParityShards,
		FlushMs:            f.FlushMs,
		SmallThreshold:     f.SmallThreshold,
		DisableFirstPktDup: f.FirstPktDup != nil && !*f.FirstPktDup,
	}, nil
}
