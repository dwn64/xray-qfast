package conf

import (
	"slices"
	"strings"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/proxy/qfastv2"
	qfastv2tr "github.com/xtls/xray-core/transport/internet/qfastv2"
	"google.golang.org/protobuf/proto"
)

// QFastV2ClientConfig configures the isolated qfastv2 outbound proxy.
type QFastV2ClientConfig struct {
	Address *Address `json:"address"`
	Port    uint16   `json:"port"`
	PSK     string   `json:"psk"`
}

// QFastV2UserConfig configures one multi-user qfastv2 inbound account.
type QFastV2UserConfig struct {
	PSK      string `json:"psk"`
	Password string `json:"password"`
	Auth     string `json:"auth"`
	Level    uint32 `json:"level"`
	Email    string `json:"email"`
}

// QFastV2ServerConfig configures the isolated qfastv2 inbound proxy.
type QFastV2ServerConfig struct {
	PSK     string               `json:"psk"`
	Users   []*QFastV2UserConfig `json:"users"`
	Clients []*QFastV2UserConfig `json:"clients"`
}

func (c *QFastV2ClientConfig) Build() (proto.Message, error) {
	if c.Address == nil || c.Port == 0 {
		return nil, errors.New("qfastv2: address and port (>0) are required")
	}
	return &qfastv2.ClientConfig{
		Server: &protocol.ServerEndpoint{Address: c.Address.Build(), Port: uint32(c.Port)},
		Psk:    c.PSK,
	}, nil
}

func (c *QFastV2ServerConfig) Build() (proto.Message, error) {
	if c.Clients != nil || c.Users != nil {
		rawUsers := c.Users
		if c.Clients != nil {
			rawUsers = c.Clients
		}
		cfg := &qfastv2.ServerConfig{
			HasUsers: true,
			Users:    make([]*protocol.User, 0, len(rawUsers)),
		}
		seenEmails := make(map[string]struct{}, len(rawUsers))
		seenPSKs := make(map[string]struct{}, len(rawUsers))
		for _, user := range rawUsers {
			if user == nil {
				return nil, errors.New("qfastv2: nil user entry in clients/users")
			}
			psk := user.PSK
			if psk == "" {
				psk = user.Password
			}
			if psk == "" {
				psk = user.Auth
			}
			if psk == "" {
				return nil, errors.New("qfastv2: psk/password is required for user ", user.Email)
			}
			if _, dup := seenPSKs[psk]; dup {
				return nil, errors.New("qfastv2: duplicate psk in inbound clients")
			}
			seenPSKs[psk] = struct{}{}
			if user.Email != "" {
				le := strings.ToLower(user.Email)
				if _, dup := seenEmails[le]; dup {
					return nil, errors.New("qfastv2: duplicate email ", user.Email)
				}
				seenEmails[le] = struct{}{}
			}
			cfg.Users = append(cfg.Users, &protocol.User{
				Email:   user.Email,
				Level:   user.Level,
				Account: serial.ToTypedMessage(&qfastv2.Account{Psk: psk}),
			})
		}
		return cfg, nil
	}
	return &qfastv2.ServerConfig{Psk: c.PSK}, nil
}

// QFastV2FECConfig holds optional QFAST V2 native In-QUIC FEC tuning parameters in JSON config.
type QFastV2FECConfig struct {
	Mode        string `json:"mode"`        // "auto" (default), "off"
	MaxOverhead uint32 `json:"maxOverhead"` // optional cap percent (0 = priority default, 1..200)
}

// QFastV2TransportConfig holds streamSettings.qfastv2Settings JSON options.
type QFastV2TransportConfig struct {
	PSK                     string            `json:"psk"`
	Cipher                  string            `json:"cipher"`
	Priority                string            `json:"priority"`   // "zero-retx" (default), "bandwidth"
	MaxMTU                  uint32            `json:"maxMTU"`     // 0 (default 1452) or 1200..1452
	Congestion              string            `json:"congestion"` // "auto" (default BBRv3-QFast), "brutal", "reno"
	UpMbps                  uint64            `json:"upMbps"`
	DownMbps                uint64            `json:"downMbps"`
	MaxUpMbps               uint64            `json:"maxUpMbps"`
	MaxDownMbps             uint64            `json:"maxDownMbps"`
	BrutalLossComp          bool              `json:"brutalLossComp"`
	FEC                     *QFastV2FECConfig `json:"fec"`
	ReplayWindowSec         *int32            `json:"replayWindowSec"`
	IdleTimeoutSec          uint32            `json:"idleTimeoutSec"`
	KeepAliveSec            *uint32           `json:"keepAliveSec"`
	UDPIdleTimeoutSec       uint32            `json:"udpIdleTimeoutSec"`
	StreamReceiveWindow     uint64            `json:"streamReceiveWindow"`
	ConnReceiveWindow       uint64            `json:"connReceiveWindow"`
	MaxIncomingStreams      int64             `json:"maxIncomingStreams"`
	StrictAntiAmplification bool              `json:"strictAntiAmplification"`
}

func normQFastV2Opt(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

func checkQFastV2Opt(name, raw, val string, allowed ...string) error {
	if !slices.Contains(allowed, val) {
		return errors.New("qfastv2: unsupported ", name, " ", raw)
	}
	return nil
}

func (c *QFastV2TransportConfig) Build() (proto.Message, error) {
	cipher := normQFastV2Opt(c.Cipher)
	priority := normQFastV2Opt(c.Priority)
	cc := normQFastV2Opt(c.Congestion)
	for _, err := range []error{
		checkQFastV2Opt("cipher", c.Cipher, cipher, "", "aes-128-gcm", "aes-256-gcm", "chacha20-poly1305", "aegis-128l"),
		checkQFastV2Opt("priority", c.Priority, priority, "", qfastv2tr.PriorityZeroRetx, qfastv2tr.PriorityBandwidth),
		checkQFastV2Opt("congestion", c.Congestion, cc, "", qfastv2tr.CongestionAuto, qfastv2tr.CongestionBrutal, qfastv2tr.CongestionReno),
	} {
		if err != nil {
			return nil, err
		}
	}
	if priority == "" {
		priority = qfastv2tr.PriorityZeroRetx
	}
	if cc == "" {
		cc = qfastv2tr.CongestionAuto
	}
	if c.MaxMTU != 0 && (c.MaxMTU < qfastv2tr.MinMaxMTU || c.MaxMTU > qfastv2tr.DefaultMaxMTU) {
		return nil, errors.New("qfastv2: maxMTU must be 0 (default 1452) or within 1200..1452, got ", c.MaxMTU)
	}
	up, down := c.UpMbps, c.DownMbps
	if c.MaxUpMbps > 0 {
		up = c.MaxUpMbps
	}
	if c.MaxDownMbps > 0 {
		down = c.MaxDownMbps
	}
	out := &qfastv2tr.Config{
		Psk:                     c.PSK,
		Cipher:                  cipher,
		Priority:                priority,
		MaxMtu:                  c.MaxMTU,
		Congestion:              cc,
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
		fecCfg, err := c.FEC.build()
		if err != nil {
			return nil, err
		}
		out.Fec = fecCfg
	}
	return out, nil
}

func (f *QFastV2FECConfig) build() (*qfastv2tr.FECConfig, error) {
	mode := normQFastV2Opt(f.Mode)
	if err := checkQFastV2Opt("fec.mode", f.Mode, mode, "", qfastv2tr.FECModeAuto, qfastv2tr.FECModeOff); err != nil {
		return nil, err
	}
	if f.MaxOverhead > 200 {
		return nil, errors.New("qfastv2: fec.maxOverhead must be within 0..200, got ", f.MaxOverhead)
	}
	return &qfastv2tr.FECConfig{
		Mode:        mode,
		MaxOverhead: f.MaxOverhead,
	}, nil
}
