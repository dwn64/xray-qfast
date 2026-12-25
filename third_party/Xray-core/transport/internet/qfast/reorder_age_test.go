package qfast

import (
	"testing"
	"time"
)

func TestReorderSyncerAppliesReorderAgeMsAtZeroParity(t *testing.T) {
	// Verify reorderSyncer updates both reorder packet count and reorder age even when P == 0.
	var gotPkt int
	rs := reorderSyncer{
		onPktThresh: func(p int) { gotPkt = p },
	}
	// Apply P=0 with 5G reordering (40 pkts, 85ms reorder age); conn==nil tests state tracking without panic.
	rs.apply(nil, false, 0, 0, 0, 40, 85)
	if rs.reorder != 40 || rs.reorderAgeMs != 85 {
		t.Fatalf("expected reorder=(40, 85ms), got (%d, %dms)", rs.reorder, rs.reorderAgeMs)
	}
	// Re-applying identical (rp, rageMs) is a no-op; changing only rageMs updates state.
	rs.apply(nil, false, 0, 0, 0, 40, 120)
	if rs.reorderAgeMs != 120 {
		t.Fatalf("expected updated reorderAgeMs=120, got %d", rs.reorderAgeMs)
	}
	_ = gotPkt
	_ = time.Millisecond
}
