package xray

import (
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/util/json_util"
	"google.golang.org/protobuf/encoding/protowire"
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
			name: "multi-user clients empty",
			raw: `{
				"listen": "0.0.0.0",
				"port": 443,
				"protocol": "qfast",
				"tag": "in-443-udp",
				"settings": {"clients": []},
				"streamSettings": {"network": "qfast", "security": "none"}
			}`,
		},
		{
			name: "multi-user clients password psk auth",
			raw: `{
				"listen": "0.0.0.0",
				"port": 443,
				"protocol": "qfast",
				"tag": "in-443-udp",
				"settings": {"clients": [
					{"email": "a@t", "password": "pw1"},
					{"email": "b@t", "psk": "pw2"},
					{"email": "c@t", "auth": "pw3"}
				]},
				"streamSettings": {"network": "qfast", "security": "none"}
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
			name: "duplicate client psk",
			raw:  `{"protocol":"qfast","port":443,"settings":{"clients":[{"email":"a@t","password":"dup"},{"email":"b@t","password":"dup"}]},"streamSettings":{"network":"qfast","security":"none"}}`,
		},
		{
			name: "duplicate client email",
			raw:  `{"protocol":"qfast","port":443,"settings":{"clients":[{"email":"A@t","password":"p1"},{"email":"a@t","password":"p2"}]},"streamSettings":{"network":"qfast","security":"none"}}`,
		},
		{
			name: "client empty psk",
			raw:  `{"protocol":"qfast","port":443,"settings":{"clients":[{"email":"a@t","password":""}]},"streamSettings":{"network":"qfast","security":"none"}}`,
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

	// Client-only changes on an existing multi-user qfast inbound hot-diff cleanly.
	multiV1 := &Config{
		InboundConfigs: []InboundConfig{
			{Tag: "api", Protocol: "dokodemo-door", Port: 62789},
			{Tag: "in-443-udp", Protocol: "qfast", Port: 443, Settings: json_util.RawMessage(`{"clients":[{"email":"a@t","password":"p1"}]}`)},
		},
		OutboundConfigs: base.OutboundConfigs,
	}
	multiV2 := &Config{
		InboundConfigs: []InboundConfig{
			{Tag: "api", Protocol: "dokodemo-door", Port: 62789},
			{Tag: "in-443-udp", Protocol: "qfast", Port: 443, Settings: json_util.RawMessage(`{"clients":[{"email":"a@t","password":"p1"},{"email":"b@t","password":"p2"}]}`)},
		},
		OutboundConfigs: base.OutboundConfigs,
	}
	diff, ok := ComputeHotDiff(multiV1, multiV2)
	if !ok {
		t.Fatal("client-only add on existing multi-user qfast inbound should be hot-diffable")
	}
	if len(diff.AddedInbounds) != 0 || len(diff.RemovedInboundTags) != 0 || len(diff.AddedUsers) != 1 || diff.AddedUsers[0].Email != "b@t" {
		t.Fatalf("unexpected qfast hot diff: %+v", diff)
	}
}

func TestBuildUserAccountQFast(t *testing.T) {
	msg, err := buildUserAccount("qfast", map[string]any{"email": "a@t", "password": "secret-psk"})
	if err != nil {
		t.Fatalf("buildUserAccount(qfast): %v", err)
	}
	if msg.Type != "xray.proxy.qfast.Account" {
		t.Fatalf("Type = %q, want xray.proxy.qfast.Account", msg.Type)
	}
	num, typ, n := protowire.ConsumeTag(msg.Value)
	if n <= 0 || num != 1 || typ != protowire.BytesType {
		t.Fatalf("unexpected proto tag: num=%d typ=%d n=%d", num, typ, n)
	}
	gotPSK, m := protowire.ConsumeString(msg.Value[n:])
	if m <= 0 || gotPSK != "secret-psk" {
		t.Fatalf("decoded psk = %q (m=%d), want secret-psk", gotPSK, m)
	}
	if _, err := buildUserAccount("qfast", map[string]any{"email": "a@t"}); err == nil {
		t.Fatal("buildUserAccount(qfast) must fail when password/psk is empty")
	}
}
