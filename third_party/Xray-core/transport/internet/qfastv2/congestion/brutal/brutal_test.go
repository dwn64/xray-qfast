package brutal

import (
	"testing"
	"time"

	"github.com/xtls/xray-core/internal/quicpsk/congestion"
	"github.com/xtls/xray-core/internal/quicpsk/monotime"
)

func TestBrutalNilRTTStatsAndLossComp(t *testing.T) {
	// Must not panic when GetCongestionWindow is called before SetRTTStatsProvider.
	bs := NewBrutalSender(10_000_000, false)
	if cwnd := bs.GetCongestionWindow(); cwnd <= 0 {
		t.Fatalf("expected positive cold CWND with nil rttStats, got %d", cwnd)
	}
	// Negative monotime (mock clock edge) must not panic on slot indexing.
	bs.OnCongestionEventEx(0, monotime.Time(-2*time.Second),
		make([]congestion.AckedPacketInfo, 40), make([]congestion.LostPacketInfo, 20))
	if bs.ackRate < minAckRate || bs.ackRate > 1.0 {
		t.Fatalf("unexpected ackRate=%v", bs.ackRate)
	}
	// With 20/60 loss (ackRate clamped to minAckRate=0.8):
	// effectiveWireBps = 10_000_000 / 0.8 = 12_500_000.
	if got := bs.effectiveWireBps(); got != 12_500_000 {
		t.Fatalf("effectiveWireBps=%d want 12500000", got)
	}
}
