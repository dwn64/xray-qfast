package xray

import (
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/util/json_util"
	"google.golang.org/protobuf/encoding/protowire"
)

func TestValidateQFastV2InboundConfig(t *testing.T) {
	valid := []struct {
		name string
		raw  string
	}{
		{
			name: "minimal default",
			raw: `{
				"listen": "0.0.0.0",
				"port": 443,
				"protocol": "qfastv2",
				"tag": "in-443-udp",
				"settings": {"psk": "secret-key"},
				"streamSettings": {
					"network": "qfastv2",
					"security": "none",
					"qfastv2Settings": {"cipher": "aegis-128l", "priority": "zero-retx"}
				}
			}`,
		},
		{
			name: "multi-user clients empty",
			raw: `{
				"listen": "0.0.0.0",
				"port": 443,
				"protocol": "qfastv2",
				"tag": "in-443-udp",
				"settings": {"clients": []},
				"streamSettings": {"network": "qfastv2", "security": "none"}
			}`,
		},
		{
			name: "multi-user clients password psk auth",
			raw: `{
				"listen": "0.0.0.0",
				"port": 443,
				"protocol": "qfastv2",
				"tag": "in-443-udp",
				"settings": {"clients": [
					{"email": "a@t", "password": "pw1"},
					{"email": "b@t", "psk": "pw2"},
					{"email": "c@t", "auth": "pw3"}
				]},
				"streamSettings": {"network": "qfastv2", "security": "none"}
			}`,
		},
		{
			name: "full custom V2 tuning",
			raw: `{
				"listen": "0.0.0.0",
				"port": 8443,
				"protocol": "qfastv2",
				"tag": "in-8443-udp",
				"settings": {"psk": "my pass+1"},
				"streamSettings": {
					"network": "qfastv2",
					"security": "none",
					"qfastv2Settings": {
						"cipher": "chacha20-poly1305",
						"priority": "bandwidth",
						"maxMTU": 1360,
						"congestion": "brutal",
						"upMbps": 50,
						"downMbps": 200,
						"brutalLossComp": true,
						"fec": {
							"mode": "auto",
							"maxOverhead": 40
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
				t.Fatalf("ValidateInboundConfig rejected valid qfastv2 inbound: %v", err)
			}
		})
	}

	invalid := []struct {
		name string
		raw  string
	}{
		{
			name: "missing psk",
			raw:  `{"protocol":"qfastv2","port":443,"settings":{},"streamSettings":{"network":"qfastv2","security":"none"}}`,
		},
		{
			name: "unsupported cipher",
			raw:  `{"protocol":"qfastv2","port":443,"settings":{"psk":"k"},"streamSettings":{"network":"qfastv2","security":"none","qfastv2Settings":{"cipher":"rc4"}}}`,
		},
		{
			name: "tls security rejected",
			raw:  `{"protocol":"qfastv2","port":443,"settings":{"psk":"k"},"streamSettings":{"network":"qfastv2","security":"tls"}}`,
		},
		{
			name: "maxMTU below minimum",
			raw:  `{"protocol":"qfastv2","port":443,"settings":{"psk":"k"},"streamSettings":{"network":"qfastv2","security":"none","qfastv2Settings":{"maxMTU":1199}}}`,
		},
		{
			name: "maxMTU above maximum",
			raw:  `{"protocol":"qfastv2","port":443,"settings":{"psk":"k"},"streamSettings":{"network":"qfastv2","security":"none","qfastv2Settings":{"maxMTU":1453}}}`,
		},
		{
			name: "legacy mtu field rejected on qfastv2",
			raw:  `{"protocol":"qfastv2","port":443,"settings":{"psk":"k"},"streamSettings":{"network":"qfastv2","security":"none","qfastv2Settings":{"mtu":1400}}}`,
		},
		{
			name: "legacy bbrProfile rejected on qfastv2",
			raw:  `{"protocol":"qfastv2","port":443,"settings":{"psk":"k"},"streamSettings":{"network":"qfastv2","security":"none","qfastv2Settings":{"bbrProfile":"aggressive"}}}`,
		},
		{
			name: "legacy congestion bbr rejected on qfastv2",
			raw:  `{"protocol":"qfastv2","port":443,"settings":{"psk":"k"},"streamSettings":{"network":"qfastv2","security":"none","qfastv2Settings":{"congestion":"bbr"}}}`,
		},
		{
			name: "legacy fec fixed mode rejected on qfastv2",
			raw:  `{"protocol":"qfastv2","port":443,"settings":{"psk":"k"},"streamSettings":{"network":"qfastv2","security":"none","qfastv2Settings":{"fec":{"mode":"fixed"}}}}`,
		},
		{
			name: "fec maxOverhead > 100 rejected",
			raw:  `{"protocol":"qfastv2","port":443,"settings":{"psk":"k"},"streamSettings":{"network":"qfastv2","security":"none","qfastv2Settings":{"fec":{"mode":"auto","maxOverhead":101}}}}`,
		},
		{
			name: "legacy qfastSettings rejected on qfastv2",
			raw:  `{"protocol":"qfastv2","port":443,"settings":{"psk":"k"},"streamSettings":{"network":"qfastv2","security":"none","qfastSettings":{"cipher":"aegis-128l"}}}`,
		},
		{
			name: "qfastv2Settings rejected on qfast V1",
			raw:  `{"protocol":"qfast","port":443,"settings":{"psk":"k"},"streamSettings":{"network":"qfast","security":"none","qfastv2Settings":{"cipher":"aegis-128l"}}}`,
		},
		{
			name: "cross protocol qfast with qfastv2 network rejected",
			raw:  `{"protocol":"qfast","port":443,"settings":{"psk":"k"},"streamSettings":{"network":"qfastv2","security":"none"}}`,
		},
		{
			name: "cross protocol qfastv2 with qfast network rejected",
			raw:  `{"protocol":"qfastv2","port":443,"settings":{"psk":"k"},"streamSettings":{"network":"qfast","security":"none"}}`,
		},
		{
			name: "duplicate client psk",
			raw:  `{"protocol":"qfastv2","port":443,"settings":{"clients":[{"email":"a@t","password":"dup"},{"email":"b@t","password":"dup"}]},"streamSettings":{"network":"qfastv2","security":"none"}}`,
		},
		{
			name: "duplicate client email",
			raw:  `{"protocol":"qfastv2","port":443,"settings":{"clients":[{"email":"A@t","password":"p1"},{"email":"a@t","password":"p2"}]},"streamSettings":{"network":"qfastv2","security":"none"}}`,
		},
		{
			name: "client empty psk",
			raw:  `{"protocol":"qfastv2","port":443,"settings":{"clients":[{"email":"a@t","password":""}]},"streamSettings":{"network":"qfastv2","security":"none"}}`,
		},
		{
			name: "negative replayWindowSec",
			raw:  `{"protocol":"qfastv2","port":443,"settings":{"psk":"k"},"streamSettings":{"network":"qfastv2","security":"none","qfastv2Settings":{"replayWindowSec":-1}}}`,
		},
	}

	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateInboundConfig([]byte(tc.raw), true); err == nil {
				t.Fatalf("ValidateInboundConfig accepted invalid inbound %s", tc.name)
			}
		})
	}
}

func TestValidateQFastV2OutboundConfig(t *testing.T) {
	valid := `{"protocol":"qfastv2","tag":"proxy","settings":{"address":"example.com","port":443,"psk":"secret"},"streamSettings":{"network":"qfastv2","security":"none","qfastv2Settings":{"cipher":"aegis-128l","priority":"zero-retx","maxMTU":1360}}}`
	if err := ValidateOutboundConfig([]byte(valid)); err != nil {
		t.Fatalf("ValidateOutboundConfig rejected valid qfastv2 outbound: %v", err)
	}
	noAddr := `{"protocol":"qfastv2","tag":"proxy","settings":{"port":443,"psk":"secret"},"streamSettings":{"network":"qfastv2","security":"none"}}`
	if err := ValidateOutboundConfig([]byte(noAddr)); err == nil {
		t.Fatal("ValidateOutboundConfig accepted qfastv2 outbound without address")
	}
	legacyField := `{"protocol":"qfastv2","tag":"proxy","settings":{"address":"example.com","port":443,"psk":"secret"},"streamSettings":{"network":"qfastv2","security":"none","qfastv2Settings":{"mtu":1400}}}`
	if err := ValidateOutboundConfig([]byte(legacyField)); err == nil {
		t.Fatal("ValidateOutboundConfig accepted qfastv2 outbound with V1 mtu field")
	}
}

func TestComputeHotDiffForcesRestartForQFastV2(t *testing.T) {
	base := &Config{
		InboundConfigs:  []InboundConfig{{Tag: "api", Protocol: "dokodemo-door", Port: 62789}},
		OutboundConfigs: json_util.RawMessage(`[{"tag":"direct","protocol":"freedom"}]`),
	}
	withQFastV2Inbound := &Config{
		InboundConfigs: []InboundConfig{
			{Tag: "api", Protocol: "dokodemo-door", Port: 62789},
			{Tag: "in-443-udp", Protocol: "qfastv2", Port: 443, Settings: json_util.RawMessage(`{"psk":"k"}`)},
		},
		OutboundConfigs: json_util.RawMessage(`[{"tag":"direct","protocol":"freedom"}]`),
	}
	if _, ok := ComputeHotDiff(base, withQFastV2Inbound); ok {
		t.Fatal("ComputeHotDiff must force restart when adding a qfastv2 inbound")
	}
	if _, ok := ComputeHotDiff(withQFastV2Inbound, base); ok {
		t.Fatal("ComputeHotDiff must force restart when removing a qfastv2 inbound")
	}

	// Switching protocol from qfast (V1) to qfastv2 (V2) on the same tag MUST force a restart.
	withQFastV1Inbound := &Config{
		InboundConfigs: []InboundConfig{
			{Tag: "api", Protocol: "dokodemo-door", Port: 62789},
			{Tag: "in-443-udp", Protocol: "qfast", Port: 443, Settings: json_util.RawMessage(`{"clients":[{"email":"a@t","password":"p1"}]}`)},
		},
		OutboundConfigs: base.OutboundConfigs,
	}
	withQFastV2SameTag := &Config{
		InboundConfigs: []InboundConfig{
			{Tag: "api", Protocol: "dokodemo-door", Port: 62789},
			{Tag: "in-443-udp", Protocol: "qfastv2", Port: 443, Settings: json_util.RawMessage(`{"clients":[{"email":"a@t","password":"p1"}]}`)},
		},
		OutboundConfigs: base.OutboundConfigs,
	}
	if _, ok := ComputeHotDiff(withQFastV1Inbound, withQFastV2SameTag); ok {
		t.Fatal("ComputeHotDiff must force restart when changing protocol between qfast and qfastv2")
	}

	withQFastV2Outbound := &Config{
		InboundConfigs: base.InboundConfigs,
		OutboundConfigs: json_util.RawMessage(`[
			{"tag":"direct","protocol":"freedom"},
			{"tag":"qf2-out","protocol":"qfastv2","settings":{"address":"example.com","port":443,"psk":"k"}}
		]`),
	}
	if _, ok := ComputeHotDiff(base, withQFastV2Outbound); ok {
		t.Fatal("ComputeHotDiff must force restart when adding a qfastv2 outbound")
	}

	// Client-only changes on an existing multi-user qfastv2 inbound hot-diff cleanly.
	multi1 := &Config{
		InboundConfigs: []InboundConfig{
			{Tag: "api", Protocol: "dokodemo-door", Port: 62789},
			{Tag: "in-443-udp", Protocol: "qfastv2", Port: 443, Settings: json_util.RawMessage(`{"clients":[{"email":"a@t","password":"p1"}]}`)},
		},
		OutboundConfigs: base.OutboundConfigs,
	}
	multi2 := &Config{
		InboundConfigs: []InboundConfig{
			{Tag: "api", Protocol: "dokodemo-door", Port: 62789},
			{Tag: "in-443-udp", Protocol: "qfastv2", Port: 443, Settings: json_util.RawMessage(`{"clients":[{"email":"a@t","password":"p1"},{"email":"b@t","password":"p2"}]}`)},
		},
		OutboundConfigs: base.OutboundConfigs,
	}
	diff, ok := ComputeHotDiff(multi1, multi2)
	if !ok {
		t.Fatal("client-only add on existing multi-user qfastv2 inbound should be hot-diffable")
	}
	if len(diff.AddedInbounds) != 0 || len(diff.RemovedInboundTags) != 0 || len(diff.AddedUsers) != 1 || diff.AddedUsers[0].Email != "b@t" {
		t.Fatalf("unexpected qfastv2 hot diff: %+v", diff)
	}
}

func TestBuildUserAccountQFastV2(t *testing.T) {
	msg, err := buildUserAccount("qfastv2", map[string]any{"email": "a@t", "password": "secret-psk-v2"})
	if err != nil {
		t.Fatalf("buildUserAccount(qfastv2): %v", err)
	}
	if msg.Type != "xray.proxy.qfastv2.Account" {
		t.Fatalf("Type = %q, want xray.proxy.qfastv2.Account", msg.Type)
	}
	num, typ, n := protowire.ConsumeTag(msg.Value)
	if n <= 0 || num != 1 || typ != protowire.BytesType {
		t.Fatalf("unexpected proto tag: num=%d typ=%d n=%d", num, typ, n)
	}
	gotPSK, m := protowire.ConsumeString(msg.Value[n:])
	if m <= 0 || gotPSK != "secret-psk-v2" {
		t.Fatalf("decoded psk = %q (m=%d), want secret-psk-v2", gotPSK, m)
	}
	if _, err := buildUserAccount("qfastv2", map[string]any{"email": "a@t"}); err == nil {
		t.Fatal("buildUserAccount(qfastv2) must fail when password/psk is empty")
	}
}
