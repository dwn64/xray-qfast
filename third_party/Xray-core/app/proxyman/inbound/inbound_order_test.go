package inbound

import (
	"context"
	"fmt"
	"testing"

	"github.com/xtls/xray-core/common/serial"
)

type fakeOrderedInbound struct {
	tag      string
	priority bool
	onStart  func(string)
	onClose  func(string)
}

func (f *fakeOrderedInbound) Type() interface{}                     { return nil }
func (f *fakeOrderedInbound) Tag() string                           { return f.tag }
func (f *fakeOrderedInbound) ReceiverSettings() *serial.TypedMessage { return nil }
func (f *fakeOrderedInbound) ProxySettings() *serial.TypedMessage    { return nil }
func (f *fakeOrderedInbound) StartBeforeOtherInbounds() bool        { return f.priority }
func (f *fakeOrderedInbound) Start() error {
	if f.onStart != nil {
		f.onStart(f.tag)
	}
	return nil
}
func (f *fakeOrderedInbound) Close() error {
	if f.onClose != nil {
		f.onClose(f.tag)
	}
	return nil
}

func TestManagerStartsPriorityInboundsFirstDeterministically(t *testing.T) {
	// Repeat many times to prove Go's randomized map iteration cannot cause
	// listener inbounds (socks/mixed) to start before TUN registers dialer controllers.
	for iter := 0; iter < 50; iter++ {
		mgr, err := New(context.Background(), nil)
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		var started []string
		var closed []string
		onStart := func(tag string) { started = append(started, tag) }
		onClose := func(tag string) { closed = append(closed, tag) }

		// Register several normal listener inbounds BEFORE the priority (TUN) inbound.
		for i := 0; i < 8; i++ {
			tag := fmt.Sprintf("socks-%d", i)
			if err := mgr.AddHandler(context.Background(), &fakeOrderedInbound{
				tag:      tag,
				priority: false,
				onStart:  onStart,
				onClose:  onClose,
			}); err != nil {
				t.Fatalf("AddHandler(%s): %v", tag, err)
			}
		}
		if err := mgr.AddHandler(context.Background(), &fakeOrderedInbound{
			tag:      "tun",
			priority: true,
			onStart:  onStart,
			onClose:  onClose,
		}); err != nil {
			t.Fatalf("AddHandler(tun): %v", err)
		}

		if err := mgr.Start(); err != nil {
			t.Fatalf("Start: %v", err)
		}
		if len(started) != 9 || started[0] != "tun" {
			t.Fatalf("iter %d: expected tun to start strictly first, got order %v", iter, started)
		}
		for i := 0; i < 8; i++ {
			want := fmt.Sprintf("socks-%d", i)
			if started[i+1] != want {
				t.Fatalf("iter %d: expected deterministic order at %d: got %s, want %s (full=%v)", iter, i+1, started[i+1], want, started)
			}
		}

		if err := mgr.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if len(closed) != 9 || closed[len(closed)-1] != "tun" {
			t.Fatalf("iter %d: expected tun to close strictly last, got order %v", iter, closed)
		}
	}
}
