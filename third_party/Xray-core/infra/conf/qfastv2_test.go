package conf

import (
	"testing"

	quic "github.com/xtls/xray-core/internal/quicpsk"
	qfastv2tr "github.com/xtls/xray-core/transport/internet/qfastv2"
)

func TestQFastV2PriorityAndConfigMapping(t *testing.T) {
	// 1. Default & zero-retx priority.
	for _, prio := range []string{"", "zero-retx"} {
		msg, err := (&QFastV2TransportConfig{Priority: prio}).Build()
		if err != nil {
			t.Fatalf("priority=%q failed: %v", prio, err)
		}
		c := msg.(*qfastv2tr.Config)
		if c.Priority != qfastv2tr.PriorityZeroRetx || c.Congestion != qfastv2tr.CongestionAuto {
			t.Fatalf("priority=%q: got priority=%q cc=%q", prio, c.Priority, c.Congestion)
		}
		fc := c.BuildQFastFECConfig()
		if !fc.Enabled || fc.Priority != quic.QFastPriorityZeroRetx {
			t.Fatalf("priority=%q: unexpected fec=%+v", prio, fc)
		}
	}

	// 2. Single-knob bandwidth priority.
	msg, err := (&QFastV2TransportConfig{Priority: "bandwidth"}).Build()
	if err != nil {
		t.Fatalf("priority=bandwidth failed: %v", err)
	}
	cfg := msg.(*qfastv2tr.Config)
	if cfg.Priority != qfastv2tr.PriorityBandwidth || cfg.Congestion != qfastv2tr.CongestionAuto {
		t.Fatalf("expected bandwidth/auto, got %q/%q", cfg.Priority, cfg.Congestion)
	}
	if fc := cfg.BuildQFastFECConfig(); !fc.Enabled || fc.Priority != quic.QFastPriorityBandwidth {
		t.Fatalf("expected native FEC bandwidth priority, got %+v", fc)
	}

	// 3. Reject V1-only options inside qfastv2 (strict isolation).
	for _, badCC := range []string{"bbr", "auto-bandwidth", "dynamic-brutal"} {
		if _, err := (&QFastV2TransportConfig{Congestion: badCC}).Build(); err == nil {
			t.Fatalf("V1 congestion=%q must be rejected in qfastv2", badCC)
		}
	}
	for _, badFEC := range []string{"fixed", "eco"} {
		if _, err := (&QFastV2TransportConfig{FEC: &QFastV2FECConfig{Mode: badFEC}}).Build(); err == nil {
			t.Fatalf("V1 fec.mode=%q must be rejected in qfastv2", badFEC)
		}
	}
	if _, err := (&QFastV2TransportConfig{Priority: "turbo"}).Build(); err == nil {
		t.Fatalf("expected error for unsupported priority")
	}

	// 4. MaxMTU validation: 0 (default 1452) or [1200..1452].
	for _, okMTU := range []uint32{0, 1200, 1360, 1452} {
		msg, err := (&QFastV2TransportConfig{MaxMTU: okMTU}).Build()
		if err != nil {
			t.Fatalf("maxMTU=%d should be accepted, got %v", okMTU, err)
		}
		got := msg.(*qfastv2tr.Config)
		want := uint16(okMTU)
		if okMTU == 0 {
			want = 1452
		}
		if got.EffectiveMaxMTU() != want {
			t.Fatalf("maxMTU=%d: EffectiveMaxMTU()=%d want %d", okMTU, got.EffectiveMaxMTU(), want)
		}
	}
	for _, badMTU := range []uint32{1, 1199, 1453, 1500} {
		if _, err := (&QFastV2TransportConfig{MaxMTU: badMTU}).Build(); err == nil {
			t.Fatalf("maxMTU=%d should be rejected", badMTU)
		}
	}

	// 5. fec.maxOverhead validation: 0 (default) or [1..200] (up to 1:2 dynamic FEC); >200 rejected.
	for _, okCap := range []uint32{0, 20, 100, 150, 200} {
		msg, err := (&QFastV2TransportConfig{FEC: &QFastV2FECConfig{Mode: "auto", MaxOverhead: okCap}}).Build()
		if err != nil {
			t.Fatalf("fec.maxOverhead=%d should be accepted, got %v", okCap, err)
		}
		fc := msg.(*qfastv2tr.Config).BuildQFastFECConfig()
		if fc.MaxOverheadPct != int(okCap) {
			t.Fatalf("fec.maxOverhead=%d: got MaxOverheadPct=%d", okCap, fc.MaxOverheadPct)
		}
	}
	if _, err := (&QFastV2TransportConfig{FEC: &QFastV2FECConfig{Mode: "auto", MaxOverhead: 201}}).Build(); err == nil {
		t.Fatalf("fec.maxOverhead=201 should be rejected")
	}

	// 6. Both "qfast" (V1) and "qfastv2" (V2) coexist as distinct transport protocols.
	if got, err := TransportProtocol("qfast").Build(); err != nil || got != "qfast" {
		t.Fatalf("TransportProtocol(\"qfast\") = (%q, %v)", got, err)
	}
	if got, err := TransportProtocol("qfastv2").Build(); err != nil || got != "qfastv2" {
		t.Fatalf("TransportProtocol(\"qfastv2\") = (%q, %v)", got, err)
	}
}
