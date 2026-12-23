package brutal

import (
	"testing"
	"time"

	"github.com/xtls/xray-core/internal/quicpsk/congestion"
	"github.com/xtls/xray-core/internal/quicpsk/monotime"
)

func TestBrutalNilRTTStatsAndLossComp(t *testing.T) {
	// Must not panic when GetCongestionWindow is called before SetRTTStatsProvider.
	bs := NewBrutalSenderWithFEC(10_000_000, false, func() uint64 { return 1250 })
	if cwnd := bs.GetCongestionWindow(); cwnd <= 0 {
		t.Fatalf("expected positive cold CWND with nil rttStats, got %d", cwnd)
	}
	// Negative monotime (mock clock edge) must not panic on slot indexing.
	bs.OnCongestionEventEx(0, monotime.Time(-2*time.Second),
		make([]congestion.AckedPacketInfo, 40), make([]congestion.LostPacketInfo, 20))
	if bs.ackRate < minAckRate || bs.ackRate > 1.0 {
		t.Fatalf("unexpected ackRate=%v", bs.ackRate)
	}
	// With 20/60 loss (ackRate clamped to minAckRate=0.8) and FEC ratio=1.25:
	// effectivePayloadBps = 10_000_000 / (1.25 * 0.8) = 10_000_000.
	if got := bs.effectivePayloadBps(); got != 10_000_000 {
		t.Fatalf("effectivePayloadBps=%d want 10000000", got)
	}
}
