package main

import (
	"io"
	"testing"
	"time"
)

func TestWatchStdinEOFSignalsOnClose(t *testing.T) {
	r, w := io.Pipe()
	stopCh := make(chan struct{}, 1)
	go watchStdinEOF(r, stopCh)

	// Writing bytes should not trigger shutdown.
	if _, err := w.Write([]byte("keepalive\n")); err != nil {
		t.Fatalf("write: %v", err)
	}
	select {
	case <-stopCh:
		t.Fatal("watchStdinEOF fired before pipe closed")
	case <-time.After(30 * time.Millisecond):
	}

	// Closing the writer must trigger graceful shutdown immediately.
	if err := w.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	select {
	case <-stopCh:
	case <-time.After(time.Second):
		t.Fatal("watchStdinEOF did not fire after stdin EOF")
	}
}
