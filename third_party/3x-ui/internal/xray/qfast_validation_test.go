package xray

import (
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/util/json_util"
)

func TestValidateQFastInboundConfig(t *testing.T) {
	valid := []struct {
		name string
		raw  string
	}{
		{
			name: "minimal default",
			raw: `{
				"listen": "0.0.0.0",
				"port": 443,
				"protocol": "qfast",
				"tag": "in-443-udp",
				"settings": {"psk": "secret-key"},
				"streamSettings": {
					"network": "qfast",
					"security": "none",
					"qfastSettings": {"cipher": "aegis-128l", "priority": "zero-retx"}
				}
			}`,
		},
		{
			name: "full custom tuning",
			raw: `{
				"listen": "0.0.0.0",
				"port": 8443,
				"protocol": "qfast",
				"tag": "in-8443-udp",
				"settings": {"psk": "my pass+1"},
				"streamSettings": {
					"network": "qfast",
					"security": "none",
					"qfastSettings": {
						"cipher": "chacha20-poly1305",
						"priority": "bandwidth",
						"mtu": 1400,
						"congestion": "brutal",
						"upMbps": 50,
						"downMbps": 200,
						"brutalLossComp": true,
						"fec": {
							"mode": "fixed",
							"dataShards": 8,
							"parityShards": 2,
							"flushMs": 6,
							"firstPktDup": false,
							"smallThreshold": 256
						},
						"replayWindowSec": 0,
						"idleTimeoutSec": 60,
						"keepAliveSec": 0,
						"udpIdleTimeoutSec": 120,
						"streamReceiveWindow": 33554432,
						"connReceiveWindow": 67108864,
						"maxIncomingStreams": 2048,
						"strictAntiAmplification": true
					}
				}
			}`,
		},
	}

	for _, tc := range valid {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateInboundConfig([]byte(tc.raw), true); err != nil {
				t.Fatalf("ValidateInboundConfig rejected valid qfast inbound: %v", err)
			}
		})
	}

	invalid := []struct {
		name string
		raw  string
	}{
		{
			name: "missing psk",
			raw:  `{"protocol":"qfast","port":443,"settings":{},"streamSettings":{"network":"qfast","security":"none"}}`,
		},
		{
			name: "unsupported cipher",
			raw:  `{"protocol":"qfast","port":443,"settings":{"psk":"k"},"streamSettings":{"network":"qfast","security":"none","qfastSettings":{"cipher":"rc4"}}}`,
		},
		{
			name: "tls security rejected",
			raw:  `{"protocol":"qfast","port":443,"settings":{"psk":"k"},"streamSettings":{"network":"qfast","security":"tls"}}`,
		},
		{
			name: "mtu below minimum",
			raw:  `{"protocol":"qfast","port":443,"settings":{"psk":"k"},"streamSettings":{"network":"qfast","security":"none","qfastSettings":{"mtu":500}}}`,
		},
		{
			name: "mtu above maximum",
			raw:  `{"protocol":"qfast","port":443,"settings":{"psk":"k"},"streamSettings":{"network":"qfast","security":"none","qfastSettings":{"mtu":1600}}}`,
		},
		{
			name: "fec shards sum exceeds 48",
			raw:  `{"protocol":"qfast","port":443,"settings":{"psk":"k"},"streamSettings":{"network":"qfast","security":"none","qfastSettings":{"fec":{"mode":"fixed","dataShards":30,"parityShards":20}}}}`,
		},
		{
			name: "negative replayWindowSec",
			raw:  `{"protocol":"qfast","port":443,"settings":{"psk":"k"},"streamSettings":{"network":"qfast","security":"none","qfastSettings":{"replayWindowSec":-1}}}`,
		},
	}

	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateInboundConfig([]byte(tc.raw), true); err == nil {
				t.Fatalf("ValidateInboundConfig accepted invalid qfast inbound %s", tc.name)
			}
		})
	}
}

func TestValidateQFastOutboundConfig(t *testing.T) {
	valid := `{"protocol":"qfast","tag":"proxy","settings":{"address":"example.com","port":443,"psk":"secret"},"streamSettings":{"network":"qfast","security":"none","qfastSettings":{"cipher":"aegis-128l","priority":"zero-retx"}}}`
	if err := ValidateOutboundConfig([]byte(valid)); err != nil {
		t.Fatalf("ValidateOutboundConfig rejected valid qfast outbound: %v", err)
	}
	noAddr := `{"protocol":"qfast","tag":"proxy","settings":{"port":443,"psk":"secret"},"streamSettings":{"network":"qfast","security":"none"}}`
	if err := ValidateOutboundConfig([]byte(noAddr)); err == nil {
		t.Fatal("ValidateOutboundConfig accepted qfast outbound without address")
	}
}

func TestComputeHotDiffForcesRestartForQFast(t *testing.T) {
	base := &Config{
		InboundConfigs:  []InboundConfig{{Tag: "api", Protocol: "dokodemo-door", Port: 62789}},
		OutboundConfigs: json_util.RawMessage(`[{"tag":"direct","protocol":"freedom"}]`),
	}
	withQFastInbound := &Config{
		InboundConfigs: []InboundConfig{
			{Tag: "api", Protocol: "dokodemo-door", Port: 62789},
			{Tag: "in-443-udp", Protocol: "qfast", Port: 443, Settings: json_util.RawMessage(`{"psk":"k"}`)},
		},
		OutboundConfigs: json_util.RawMessage(`[{"tag":"direct","protocol":"freedom"}]`),
	}
	if _, ok := ComputeHotDiff(base, withQFastInbound); ok {
		t.Fatal("ComputeHotDiff must force restart when adding a qfast inbound")
	}
	if _, ok := ComputeHotDiff(withQFastInbound, base); ok {
		t.Fatal("ComputeHotDiff must force restart when removing a qfast inbound")
	}
	withQFastOutbound := &Config{
		InboundConfigs: base.InboundConfigs,
		OutboundConfigs: json_util.RawMessage(`[
			{"tag":"direct","protocol":"freedom"},
			{"tag":"qf-out","protocol":"qfast","settings":{"address":"example.com","port":443,"psk":"k"}}
		]`),
	}
	if _, ok := ComputeHotDiff(base, withQFastOutbound); ok {
		t.Fatal("ComputeHotDiff must force restart when adding a qfast outbound")
	}
}
