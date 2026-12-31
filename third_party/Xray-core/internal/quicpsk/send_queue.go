package quic

import (
	"errors"
	"net"
	"time"

	"github.com/xtls/xray-core/internal/quicpsk/internal/monotime"
	"github.com/xtls/xray-core/internal/quicpsk/internal/protocol"
)

type sender interface {
	Send(p *packetBuffer, gsoSize uint16, ecn protocol.ECN)
	SendPaced(p *packetBuffer, gsoSize uint16, ecn protocol.ECN, paceRateBps uint64)
	SendPacedBatch(p *packetBuffer, gsoSize uint16, ecn protocol.ECN, paceRateBps uint64, splitGSO bool)
	SendProbe(*packetBuffer, net.Addr, packetInfo)
	Run() error
	WouldBlock() bool
	Available() <-chan struct{}
	Close()
}

type queueEntry struct {
	buf      *packetBuffer
	gsoSize  uint16
	ecn      protocol.ECN
	paceRate uint64
	splitGSO bool
}

type sendQueue struct {
	queue       chan queueEntry
	closeCalled chan struct{} // runStopped when Close() is called
	runStopped  chan struct{} // runStopped when the run loop returns
	available   chan struct{}
	conn        sendConn
}

var _ sender = &sendQueue{}

const sendQueueCapacity = 8

func newSendQueue(conn sendConn) sender {
	return &sendQueue{
		conn:        conn,
		runStopped:  make(chan struct{}),
		closeCalled: make(chan struct{}),
		available:   make(chan struct{}, 1),
		queue:       make(chan queueEntry, sendQueueCapacity),
	}
}

// Send sends out a packet. It's guaranteed to not block.
// Callers need to make sure that there's actually space in the send queue by calling WouldBlock.
// Otherwise Send will panic.
func (h *sendQueue) Send(p *packetBuffer, gsoSize uint16, ecn protocol.ECN) {
	h.SendPaced(p, gsoSize, ecn, 0)
}

// SendPaced queues a packet/GSO batch with an optional sub-millisecond inter-chunk pacing rate
// (bytes/sec) used when locked onto a shallow token-bucket policer.
func (h *sendQueue) SendPaced(p *packetBuffer, gsoSize uint16, ecn protocol.ECN, paceRateBps uint64) {
	h.SendPacedBatch(p, gsoSize, ecn, paceRateBps, false)
}

// SendPacedBatch queues a packet batch with optional sub-ms pacing and independent-sk_buff
// sendmmsg splitting (used for active-FEC batches to prevent GSO super-packet drop amplification).
func (h *sendQueue) SendPacedBatch(p *packetBuffer, gsoSize uint16, ecn protocol.ECN, paceRateBps uint64, splitGSO bool) {
	select {
	case h.queue <- queueEntry{buf: p, gsoSize: gsoSize, ecn: ecn, paceRate: paceRateBps, splitGSO: splitGSO}:
		// clear available channel if we've reached capacity
		if len(h.queue) == sendQueueCapacity {
			select {
			case <-h.available:
			default:
			}
		}
	case <-h.runStopped:
	default:
		panic("sendQueue.Send would have blocked")
	}
}

func (h *sendQueue) SendProbe(p *packetBuffer, addr net.Addr, info packetInfo) {
	h.conn.WriteTo(p.Data, addr, info)
}

func (h *sendQueue) WouldBlock() bool {
	return len(h.queue) == sendQueueCapacity
}

func (h *sendQueue) Available() <-chan struct{} {
	return h.available
}

func (h *sendQueue) Run() error {
	defer close(h.runStopped)
	var shouldClose bool
	var nextPaceAt monotime.Time
	for {
		if shouldClose && len(h.queue) == 0 {
			return nil
		}
		select {
		case <-h.closeCalled:
			h.closeCalled = nil // prevent this case from being selected again
			// make sure that all queued packets are actually sent out
			shouldClose = true
		case e := <-h.queue:
			select {
			case h.available <- struct{}{}:
			default:
			}
			if e.paceRate > 0 && !shouldClose {
				now := monotime.Now()
				isGSOChunk := len(e.buf.Data) > 2048
				minSleep := 60 * time.Microsecond
				if isGSOChunk {
					minSleep = 0
				}
				if !nextPaceAt.IsZero() && nextPaceAt.After(now) {
					sleepPrecise(min(nextPaceAt.Sub(now), 2*time.Millisecond), minSleep)
					now = monotime.Now()
				}
				txDur := time.Duration((uint64(len(e.buf.Data)) * uint64(time.Second)) / e.paceRate)
				if txDur > 2*time.Millisecond {
					txDur = 2 * time.Millisecond
				}
				// Anchor next departure to nextPaceAt across kernel timer slack (<=300us) so
				// constant nanosleep overhead cancels cleanly without burst catch-up, while
				// preserving un-slept debt across deferred sub-threshold waits.
				base := now
				if !nextPaceAt.IsZero() {
					if now.Before(nextPaceAt) {
						if nextPaceAt.Sub(now) <= 2*time.Millisecond {
							base = nextPaceAt
						} else {
							base = now.Add(2 * time.Millisecond)
						}
					} else if now.Sub(nextPaceAt) <= 300*time.Microsecond {
						base = nextPaceAt
					}
				}
				nextPaceAt = base.Add(txDur)
			} else {
				nextPaceAt = 0
			}
			var writeErr error
			if e.splitGSO && e.gsoSize > 0 && len(e.buf.Data) > int(e.gsoSize) {
				if bs, ok := h.conn.(batchSendConn); ok {
					writeErr = bs.WriteBatch(e.buf.Data, e.gsoSize, e.ecn)
				} else {
					writeErr = h.conn.Write(e.buf.Data, e.gsoSize, e.ecn)
				}
			} else {
				writeErr = h.conn.Write(e.buf.Data, e.gsoSize, e.ecn)
			}
			if writeErr != nil {
				// This additional check enables:
				// 1. Checking for "datagram too large" message from the kernel, as such,
				// 2. Path MTU discovery,and
				// 3. Eventual detection of loss PingFrame.
				var tooLarge *DatagramTooLargeError
				if !isSendMsgSizeErr(writeErr) && !errors.As(writeErr, &tooLarge) {
					return writeErr
				}
			}
			e.buf.Release()
		}
	}
}

func (h *sendQueue) Close() {
	close(h.closeCalled)
	// wait until the run loop returned
	<-h.runStopped
}
