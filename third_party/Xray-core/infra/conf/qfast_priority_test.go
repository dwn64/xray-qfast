package conf

import (
	"testing"

	qfasttr "github.com/xtls/xray-core/transport/internet/qfast"
)

func TestQFastPriorityConfigMapping(t *testing.T) {
	// 1. Single-knob bandwidth priority (zero manual Mbps needed).
	msg, err := (&QFastTransportConfig{Priority: "bandwidth"}).Build()
	if err != nil {
		t.Fatalf("priority=bandwidth failed: %v", err)
	}
	cfg := msg.(*qfasttr.Config)
	if cfg.Congestion != qfasttr.CongestionAutoBandwidth {
		t.Fatalf("expected congestion=%q, got %q", qfasttr.CongestionAutoBandwidth, cfg.Congestion)
	}
	if cfg.Fec == nil || cfg.Fec.Mode != "auto" || cfg.Fec.Profile != "bandwidth" {
		t.Fatalf("expected fec auto/bandwidth, got %+v", cfg.Fec)
	}
	if cfg.UpMbps != 0 || cfg.DownMbps != 0 {
		t.Fatalf("expected unlimited auto Mbps (0/0), got %d/%d", cfg.UpMbps, cfg.DownMbps)
	}

	// 2. Single-knob zero-retx priority (default).
	for _, prio := range []string{"", "zero-retx"} {
		msg, err := (&QFastTransportConfig{Priority: prio}).Build()
		if err != nil {
			t.Fatalf("priority=%q failed: %v", prio, err)
		}
		c := msg.(*qfasttr.Config)
		if c.Congestion != "auto" {
			t.Fatalf("priority=%q: expected congestion=auto, got %q", prio, c.Congestion)
		}
		if fc := c.BuildFECConfig(false); fc.Mode != "auto" || fc.Profile != "zero-retx" {
			t.Fatalf("priority=%q: expected fec auto/zero-retx, got %s/%s", prio, fc.Mode, fc.Profile)
		}
	}

	// 3. Explicit FEC profile overrides priority's FEC default while keeping dynamic Brutal CC.
	msg, err = (&QFastTransportConfig{
		Priority: "bandwidth",
		FEC:      &QFastFECConfig{Mode: "auto", Profile: "zero-retx"},
	}).Build()
	if err != nil {
		t.Fatalf("explicit FEC override failed: %v", err)
	}
	cfg = msg.(*qfasttr.Config)
	if cfg.Congestion != qfasttr.CongestionAutoBandwidth || cfg.Fec.Profile != "zero-retx" {
		t.Fatalf("expected mixed auto-bandwidth + zero-retx, got cc=%q fec=%+v", cfg.Congestion, cfg.Fec)
	}

	// 4. dynamic-brutal alias normalizes to auto-bandwidth.
	msg, err = (&QFastTransportConfig{Congestion: "dynamic-brutal"}).Build()
	if err != nil {
		t.Fatalf("dynamic-brutal alias failed: %v", err)
	}
	if got := msg.(*qfasttr.Config).Congestion; got != qfasttr.CongestionAutoBandwidth {
		t.Fatalf("expected %q, got %q", qfasttr.CongestionAutoBandwidth, got)
	}

	// 5. Invalid priority rejected.
	if _, err := (&QFastTransportConfig{Priority: "turbo"}).Build(); err == nil {
		t.Fatalf("expected error for unsupported priority")
	}

	// 6. Strict outer-IP MTU validation: 0 (default 1280) or [860..1500].
	for _, okMTU := range []uint32{0, 860, 1280, 1400, 1500} {
		msg, err := (&QFastTransportConfig{MTU: okMTU}).Build()
		if err != nil {
			t.Fatalf("mtu=%d should be accepted, got %v", okMTU, err)
		}
		got := msg.(*qfasttr.Config)
		wantOuter := uint16(okMTU)
		if okMTU == 0 {
			wantOuter = 1280
		}
		if got.EffectiveMTU() != wantOuter {
			t.Fatalf("mtu=%d: EffectiveMTU()=%d want %d", okMTU, got.EffectiveMTU(), wantOuter)
		}
	}
	for _, badMTU := range []uint32{1, 800, 859, 1501, 9000} {
		if _, err := (&QFastTransportConfig{MTU: badMTU}).Build(); err == nil {
			t.Fatalf("mtu=%d should be rejected", badMTU)
		}
	}
}
