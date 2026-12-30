package quic

import (
	"context"
	"sync"
	"time"

	"github.com/xtls/xray-core/internal/quicpsk/internal/utils"
	"github.com/xtls/xray-core/internal/quicpsk/internal/utils/ringbuffer"
	"github.com/xtls/xray-core/internal/quicpsk/internal/wire"
)

const (
	maxDatagramSendQueueLen   = 32
	maxDatagramRcvQueueLen    = 128
	qfastV2DatagramSendQueue  = 256
	qfastV2DatagramRcvQueue   = 1024
)

type datagramQueue struct {
	sendMx     sync.Mutex
	sendQueue  ringbuffer.RingBuffer[*wire.DatagramFrame]
	maxSendLen int
	sent       chan struct{} // used to notify Add that a datagram was dequeued

	rcvMx     sync.Mutex
	rcvQueue  ringbuffer.RingBuffer[[]byte]
	maxRcvLen int
	rcvd      chan struct{} // used to notify Receive that a new datagram was received

	closeErr error
	closed   chan struct{}

	hasData func()

	logger utils.Logger
}

func newDatagramQueue(hasData func(), logger utils.Logger) *datagramQueue {
	return &datagramQueue{
		maxSendLen: maxDatagramSendQueueLen,
		maxRcvLen:  maxDatagramRcvQueueLen,
		hasData:    hasData,
		rcvd:       make(chan struct{}, 1),
		sent:       make(chan struct{}, 1),
		closed:     make(chan struct{}),
		logger:     logger,
	}
}

func (h *datagramQueue) SetLimits(sendLen, rcvLen int) {
	if sendLen > 0 {
		h.sendMx.Lock()
		h.maxSendLen = sendLen
		h.sendMx.Unlock()
	}
	if rcvLen > 0 {
		h.rcvMx.Lock()
		h.maxRcvLen = rcvLen
		h.rcvMx.Unlock()
	}
}

// TryAdd attempts to enqueue f without blocking. Returns (true, nil) if queued,
// (false, nil) if the queue is full, or (false, closeErr) if closed (#24).
func (h *datagramQueue) TryAdd(f *wire.DatagramFrame) (bool, error) {
	h.sendMx.Lock()
	select {
	case <-h.closed:
		h.sendMx.Unlock()
		return false, h.closeErr
	default:
	}
	if h.sendQueue.Len() < h.maxSendLen {
		h.sendQueue.PushBack(f)
		if h.sendQueue.Len() < h.maxSendLen {
			select {
			case h.sent <- struct{}{}:
			default:
			}
		}
		h.sendMx.Unlock()
		h.hasData()
		return true, nil
	}
	select {
	case <-h.sent:
	default:
	}
	h.sendMx.Unlock()
	return false, nil
}

// TryAddBytes copies p into a new DatagramFrame only when queue space is immediately available.
func (h *datagramQueue) TryAddBytes(p []byte) (bool, error) {
	h.sendMx.Lock()
	select {
	case <-h.closed:
		h.sendMx.Unlock()
		return false, h.closeErr
	default:
	}
	if h.sendQueue.Len() < h.maxSendLen {
		data := make([]byte, len(p))
		copy(data, p)
		h.sendQueue.PushBack(&wire.DatagramFrame{DataLenPresent: true, Data: data})
		if h.sendQueue.Len() < h.maxSendLen {
			select {
			case h.sent <- struct{}{}:
			default:
			}
		}
		h.sendMx.Unlock()
		h.hasData()
		return true, nil
	}
	select {
	case <-h.sent:
	default:
	}
	h.sendMx.Unlock()
	return false, nil
}

// NotifySpaceIfAvailable re-signals a waiting sender if sendQueue currently has free capacity.
func (h *datagramQueue) NotifySpaceIfAvailable() {
	h.sendMx.Lock()
	hasSpace := h.sendQueue.Len() < h.maxSendLen
	h.sendMx.Unlock()
	if hasSpace {
		select {
		case h.sent <- struct{}{}:
		default:
		}
	}
}

// WaitSpace blocks until sendQueue has room (0), the connection/session closes (1),
// timerC fires (2), or wake signals a dynamic deadline update (0).
func (h *datagramQueue) WaitSpace(
	connDone, sessionClosed <-chan struct{}, timerC <-chan time.Time, wake <-chan struct{},
) int {
	h.sendMx.Lock()
	select {
	case <-h.closed:
		h.sendMx.Unlock()
		return 1
	default:
	}
	hasSpace := h.sendQueue.Len() < h.maxSendLen
	h.sendMx.Unlock()
	if hasSpace {
		return 0
	}
	select {
	case <-h.sent:
		return 0
	case <-wake:
		return 0
	case <-timerC:
		return 2
	case <-sessionClosed:
		return 1
	case <-connDone:
		return 1
	case <-h.closed:
		return 1
	}
}

// Add queues a new DATAGRAM frame for sending.
// Up to 32 DATAGRAM frames will be queued.
// Once that limit is reached, Add blocks until the queue size has reduced.
func (h *datagramQueue) Add(f *wire.DatagramFrame) error {
	return h.AddContext(nil, f)
}

// AddContext queues a new DATAGRAM frame for sending, returning ctx.Err() without
// enqueueing if ctx is canceled while waiting for queue space (#24).
func (h *datagramQueue) AddContext(ctx context.Context, f *wire.DatagramFrame) error {
	if ctx != nil {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
	}
	h.sendMx.Lock()

	for {
		select {
		case <-h.closed:
			h.sendMx.Unlock()
			return h.closeErr
		default:
		}
		if ctx != nil {
			select {
			case <-ctx.Done():
				if h.sendQueue.Len() < h.maxSendLen {
					select {
					case h.sent <- struct{}{}:
					default:
					}
				}
				h.sendMx.Unlock()
				return ctx.Err()
			default:
			}
		}
		if h.sendQueue.Len() < h.maxSendLen {
			h.sendQueue.PushBack(f)
			if h.sendQueue.Len() < h.maxSendLen {
				select {
				case h.sent <- struct{}{}:
				default:
				}
			}
			h.sendMx.Unlock()
			h.hasData()
			return nil
		}
		select {
		case <-h.sent: // drain the queue so we don't loop immediately
		default:
		}
		h.sendMx.Unlock()
		if ctx == nil {
			select {
			case <-h.closed:
				return h.closeErr
			case <-h.sent:
			}
		} else {
			select {
			case <-h.closed:
				return h.closeErr
			case <-ctx.Done():
				return ctx.Err()
			case <-h.sent:
			}
		}
		h.sendMx.Lock()
	}
}

// Peek gets the next DATAGRAM frame for sending.
// If actually sent out, Pop needs to be called before the next call to Peek.
func (h *datagramQueue) Peek() *wire.DatagramFrame {
	h.sendMx.Lock()
	defer h.sendMx.Unlock()
	if h.sendQueue.Empty() {
		return nil
	}
	return h.sendQueue.PeekFront()
}

func (h *datagramQueue) Pop() {
	h.sendMx.Lock()
	defer h.sendMx.Unlock()
	_ = h.sendQueue.PopFront()
	select {
	case h.sent <- struct{}{}:
	default:
	}
}

// HandleDatagramFrame handles a received DATAGRAM frame.
func (h *datagramQueue) HandleDatagramFrame(f *wire.DatagramFrame) {
	var queued bool
	h.rcvMx.Lock()
	if h.rcvQueue.Len() < h.maxRcvLen {
		data := make([]byte, len(f.Data))
		copy(data, f.Data)
		h.rcvQueue.PushBack(data)
		queued = true
		select {
		case h.rcvd <- struct{}{}:
		default:
		}
	}
	h.rcvMx.Unlock()
	if !queued && h.logger.Debug() {
		h.logger.Debugf("Discarding received DATAGRAM frame (%d bytes payload)", len(f.Data))
	}
}

// Receive gets a received DATAGRAM frame.
func (h *datagramQueue) Receive(ctx context.Context) ([]byte, error) {
	for {
		h.rcvMx.Lock()
		if !h.rcvQueue.Empty() {
			data := h.rcvQueue.PopFront()
			if !h.rcvQueue.Empty() {
				select {
				case h.rcvd <- struct{}{}:
				default:
				}
			}
			h.rcvMx.Unlock()
			return data, nil
		}
		h.rcvMx.Unlock()
		select {
		case <-h.rcvd:
			continue
		case <-h.closed:
			return nil, h.closeErr
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (h *datagramQueue) CloseWithError(e error) {
	h.closeErr = e
	close(h.closed)
}
