package libv2ray

import (
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The guard helpers are what stand between a gomobile call and a process abort,
// so they must be tested directly: their real trigger is a bug elsewhere.

const minimalCoreJSON = `{"log":{"loglevel":"none"},"stats":{},"outbounds":[{"protocol":"freedom","tag":"direct"}]}`

type testCallback struct{}

func (testCallback) Startup() int                 { return 0 }
func (testCallback) Shutdown() int                { return 0 }
func (testCallback) OnEmitStatus(int, string) int { return 0 }

func panickingErrorOperation() (err error) {
	defer guardBridgeError("test error operation", &err)
	panic("boom")
}

func cleanErrorOperation() (err error) {
	defer guardBridgeError("clean error operation", &err)
	return nil
}

func panickingStringOperation() (out string) {
	defer guardBridgeString("test string operation", &out)
	panic("boom")
}

func TestGuardBridgeErrorConvertsPanic(t *testing.T) {
	err := panickingErrorOperation()
	if err == nil {
		t.Fatal("guardBridgeError did not convert a panic into an error")
	}
	if !strings.Contains(err.Error(), "test error operation") || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("panic error = %q, want the operation and panic value", err.Error())
	}

	if err := cleanErrorOperation(); err != nil {
		t.Fatalf("guardBridgeError changed a clean result: %v", err)
	}
}

func TestGuardBridgeStringConvertsPanic(t *testing.T) {
	if got := panickingStringOperation(); got != "" {
		t.Fatalf("guarded string operation returned %q, want the empty string", got)
	}
}

func panickingInt64ErrorOperation() (val int64, err error) {
	defer guardBridgeInt64Error("test int64 operation", &val, -1, &err)
	panic("boom")
}

func panickingControllerOperation(s CoreCallbackHandler) (c *CoreController) {
	defer guardBridgeController("NewCoreController", s, &c)
	panic("boom")
}

func TestGuardBridgeInt64ErrorAndControllerConvertPanic(t *testing.T) {
	val, err := panickingInt64ErrorOperation()
	if val != -1 || err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("got (%d, %v), want (-1, panic error)", val, err)
	}
	cb := testCallback{}
	ctrl := panickingControllerOperation(cb)
	if ctrl == nil || ctrl.GetCallbackHandler() != cb {
		t.Fatalf("panicking NewCoreController returned %+v, want non-nil controller", ctrl)
	}
}

// TestConcurrentQueryStatsAndStopLoopSafe verifies H1: concurrent stats reads
// and StopLoop/StartLoop transitions have zero data races or nil dereferences.
func TestConcurrentQueryStatsAndStopLoopSafe(t *testing.T) {
	dir := t.TempDir()
	InitCoreEnv(dir, "")

	ctrl := NewCoreController(testCallback{})
	var stop atomic.Bool
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				_ = ctrl.QueryAllOutboundTrafficStats()
			}
		}()
	}

	for i := 0; i < 10; i++ {
		if err := ctrl.StartLoop(minimalCoreJSON, 0); err != nil {
			stop.Store(true)
			wg.Wait()
			t.Fatalf("StartLoop %d: %v", i, err)
		}
		if err := ctrl.StopLoop(); err != nil {
			stop.Store(true)
			wg.Wait()
			t.Fatalf("StopLoop %d: %v", i, err)
		}
	}
	stop.Store(true)
	wg.Wait()
}

type reentrantCallback struct {
	ctrl       *CoreController
	startCalls atomic.Int32
	stopCalls  atomic.Int32
	emitCalls  atomic.Int32
}

func (c *reentrantCallback) Startup() int {
	c.startCalls.Add(1)
	// Re-enter CoreController methods that acquire coreMutex: must not deadlock.
	_ = c.ctrl.QueryAllOutboundTrafficStats()
	_ = c.ctrl.StartLoop(minimalCoreJSON, 999)
	return 0
}

func (c *reentrantCallback) Shutdown() int {
	c.stopCalls.Add(1)
	_ = c.ctrl.QueryAllOutboundTrafficStats()
	_ = c.ctrl.StopLoop()
	return 0
}

func (c *reentrantCallback) OnEmitStatus(int, string) int {
	c.emitCalls.Add(1)
	_ = c.ctrl.QueryAllOutboundTrafficStats()
	return 0
}

// TestCallbacksRunOutsideCoreMutexAndTunFdPreserved verifies M11.
func TestCallbacksRunOutsideCoreMutexAndTunFdPreserved(t *testing.T) {
	dir := t.TempDir()
	InitCoreEnv(dir, "")

	cb := &reentrantCallback{}
	ctrl := NewCoreController(cb)
	cb.ctrl = ctrl

	done := make(chan error, 1)
	go func() {
		if err := ctrl.StartLoop(minimalCoreJSON, 42); err != nil {
			done <- err
			return
		}
		// Second StartLoop while running must NOT overwrite tunFdKey.
		if err := ctrl.StartLoop(minimalCoreJSON, 99); err != nil {
			done <- err
			return
		}
		if got := os.Getenv(tunFdKey); got != "42" {
			done <- os.ErrInvalid
			return
		}
		done <- ctrl.StopLoop()
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("reentrant lifecycle failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("StartLoop/StopLoop deadlocked on re-entrant callback")
	}

	if cb.startCalls.Load() != 1 || cb.stopCalls.Load() != 1 || cb.emitCalls.Load() != 2 {
		t.Fatalf("callback counts = start:%d stop:%d emit:%d, want 1/1/2",
			cb.startCalls.Load(), cb.stopCalls.Load(), cb.emitCalls.Load())
	}
}

func TestNilControllerAndNilCallbackSafe(t *testing.T) {
	var nilCtrl *CoreController
	if got := nilCtrl.QueryAllOutboundTrafficStats(); got != "" {
		t.Fatalf("nil QueryAllOutboundTrafficStats = %q", got)
	}
	if _, err := nilCtrl.MeasureDelay(""); err == nil {
		t.Fatal("nil MeasureDelay returned nil error")
	}
	if err := nilCtrl.StartLoop(minimalCoreJSON, 0); err == nil {
		t.Fatal("nil StartLoop returned nil error")
	}
	if err := nilCtrl.StopLoop(); err != nil {
		t.Fatalf("nil StopLoop = %v", err)
	}

	// Non-nil controller with nil CallbackHandler must not panic on Start/Stop.
	dir := t.TempDir()
	InitCoreEnv(dir, "")
	ctrl := NewCoreController(nil)
	if err := ctrl.StartLoop(minimalCoreJSON, 0); err != nil {
		t.Fatalf("StartLoop(nil cb): %v", err)
	}
	if err := ctrl.StopLoop(); err != nil {
		t.Fatalf("StopLoop(nil cb): %v", err)
	}
}
