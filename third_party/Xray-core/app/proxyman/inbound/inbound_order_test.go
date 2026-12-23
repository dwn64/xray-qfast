package inbound

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/stat"
)

type fakeOrderedProxy struct {
	tag      string
	priority bool
	onStart  func(string)
	onClose  func(string)
}

func (f *fakeOrderedProxy) Network() []net.Network { return nil }
func (f *fakeOrderedProxy) Process(context.Context, net.Network, stat.Connection, routing.Dispatcher) error {
	return nil
}
func (f *fakeOrderedProxy) StartBeforeOtherInbounds() bool { return f.priority }
func (f *fakeOrderedProxy) Start() error {
	if f.onStart != nil {
		f.onStart(f.tag)
	}
	return nil
}
func (f *fakeOrderedProxy) Close() error {
	if f.onClose != nil {
		f.onClose(f.tag)
	}
	return nil
}

func newFakeOrderedHandler(tag string, priority bool, onStart, onClose func(string)) *AlwaysOnInboundHandler {
	ctx, cancel := context.WithCancel(context.Background())
	h := &AlwaysOnInboundHandler{
		Ctx:    ctx,
		cancel: cancel,
		Tag:    tag,
		Proxy:  &fakeOrderedProxy{tag: tag, priority: priority, onStart: onStart, onClose: onClose},
	}
	h.closeOnce = sync.OnceValue(h.closeResources)
	return h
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
			if err := mgr.AddHandler(context.Background(), newFakeOrderedHandler(tag, false, onStart, onClose)); err != nil {
				t.Fatalf("AddHandler(%s): %v", tag, err)
			}
		}
		if err := mgr.AddHandler(context.Background(), newFakeOrderedHandler("tun", true, onStart, onClose)); err != nil {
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
