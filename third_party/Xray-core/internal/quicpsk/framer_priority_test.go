package quic

import (
	"testing"

	"github.com/xtls/xray-core/internal/quicpsk/internal/ackhandler"
	"github.com/xtls/xray-core/internal/quicpsk/internal/protocol"
	"github.com/xtls/xray-core/internal/quicpsk/internal/wire"
)

type fakePrioStream struct {
	id       protocol.StreamID
	highPrio bool
	frames   int
}

func (s *fakePrioStream) isHighPriority() bool { return s.highPrio }

func (s *fakePrioStream) popStreamFrame(_ protocol.ByteCount, _ protocol.Version) (ackhandler.StreamFrame, *wire.StreamDataBlockedFrame, bool) {
	if s.frames <= 0 {
		return ackhandler.StreamFrame{}, nil, false
	}
	s.frames--
	sf := ackhandler.StreamFrame{
		Frame: &wire.StreamFrame{
			StreamID: s.id,
			Data:     []byte("x"),
		},
	}
	return sf, nil, s.frames > 0
}

func TestFramerWeightedPriorityAndPromotion(t *testing.T) {
	f := newFramer(nil)
	bulk := &fakePrioStream{id: 4, highPrio: false, frames: 10}
	inter := &fakePrioStream{id: 8, highPrio: true, frames: 10}

	f.AddActiveStream(bulk.id, bulk)
	f.AddActiveStream(inter.id, inter)

	// Expect exact 4:1 weighted scheduling even with a single active high-priority stream.
	var got []protocol.StreamID
	for i := 0; i < 10; i++ {
		f.mutex.Lock()
		sf, _ := f.getNextStreamFrame(1200, protocol.Version1)
		f.mutex.Unlock()
		if sf.Frame == nil {
			t.Fatalf("step %d: got nil frame", i)
		}
		got = append(got, sf.Frame.StreamID)
	}
	want := []protocol.StreamID{8, 8, 8, 8, 4, 8, 8, 8, 8, 4}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("4:1 schedule mismatch: got %v, want %v", got, want)
		}
	}

	// Promoting an already-active bulk stream (e.g., queued retransmission) jumps ahead of peer bulk stream.
	f2 := newFramer(nil)
	b1 := &fakePrioStream{id: 12, highPrio: false, frames: 3}
	b2 := &fakePrioStream{id: 16, highPrio: false, frames: 3}
	f2.AddActiveStream(b1.id, b1)
	f2.AddActiveStream(b2.id, b2)

	b2.highPrio = true
	f2.AddActiveStream(b2.id, b2)

	f2.mutex.Lock()
	sf, _ := f2.getNextStreamFrame(1200, protocol.Version1)
	f2.mutex.Unlock()
	if sf.Frame == nil || sf.Frame.StreamID != b2.id {
		t.Fatalf("expected promoted stream %d first, got %+v", b2.id, sf.Frame)
	}
}
