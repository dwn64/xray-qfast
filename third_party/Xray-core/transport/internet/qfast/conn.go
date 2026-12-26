package qfast

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/internal/quicpsk"
	"github.com/xtls/xray-core/transport/internet/qfast/congestion"
	"github.com/xtls/xray-core/transport/internet/qfast/congestion/adaptive"
	"github.com/xtls/xray-core/transport/internet/qfast/congestion/bbr"
	"github.com/xtls/xray-core/transport/internet/qfast/fec"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// StreamConn adapts a QUIC bidirectional stream to stat.Connection.
type StreamConn struct {
	stream        *quic.Stream
	local, remote net.Addr
}

func (c *StreamConn) Read(b []byte) (int, error)         { return c.stream.Read(b) }
func (c *StreamConn) Write(b []byte) (int, error)        { return c.stream.Write(b) }
func (c *StreamConn) CloseWrite() error                  { return c.stream.Close() }
func (c *StreamConn) AbortWrite()                        { c.stream.CancelWrite(0) }
func (c *StreamConn) LocalAddr() net.Addr                { return c.local }
func (c *StreamConn) RemoteAddr() net.Addr               { return c.remote }
func (c *StreamConn) SetDeadline(t time.Time) error      { return c.stream.SetDeadline(t) }
func (c *StreamConn) SetReadDeadline(t time.Time) error  { return c.stream.SetReadDeadline(t) }
func (c *StreamConn) SetWriteDeadline(t time.Time) error { return c.stream.SetWriteDeadline(t) }

func (c *StreamConn) Close() error {
	c.stream.CancelRead(0)
	return c.stream.Close()
}

const maxServerUDPSessions = 1024

// dlSlot coordinates dynamic read/write deadlines without leaking timers or goroutines.
type dlSlot struct {
	mu    sync.Mutex
	dlPtr atomic.Pointer[time.Time]
	wake  chan struct{}
}

func (s *dlSlot) set(t time.Time) {
	s.mu.Lock()
	if t.IsZero() {
		s.dlPtr.Store(nil)
	} else {
		s.dlPtr.Store(&t)
	}
	close(s.wake)
	s.wake = make(chan struct{})
	s.mu.Unlock()
}

func (s *dlSlot) arm() (*time.Timer, <-chan time.Time, chan struct{}, bool) {
	s.mu.Lock()
	dp, wake := s.dlPtr.Load(), s.wake
	s.mu.Unlock()
	if dp == nil {
		return nil, nil, wake, false
	}
	if wait := time.Until(*dp); wait <= 0 {
		return nil, nil, wake, true
	} else {
		t := time.NewTimer(wait)
		return t, t.C, wake, false
	}
}

func stopTimer(t *time.Timer) {
	if t != nil {
		t.Stop()
	}
}

// DatagramConn multiplexes a single UDP session over QUIC DATAGRAM frames.
type DatagramConn struct {
	id              uint32
	conn            *quic.Conn
	ch              chan []byte
	closeOnce       sync.Once
	closed          chan struct{}
	closedAtom      atomic.Bool
	onClose         func(uint32)
	lastActive      atomic.Int64
	readDL, writeDL dlSlot
}

func newDatagramConn(id uint32, conn *quic.Conn, onClose func(uint32)) *DatagramConn {
	dc := &DatagramConn{
		id: id, conn: conn, ch: make(chan []byte, udpMessageChanSize),
		closed: make(chan struct{}), onClose: onClose,
		readDL: dlSlot{wake: make(chan struct{})}, writeDL: dlSlot{wake: make(chan struct{})},
	}
	dc.touch()
	return dc
}

const touchCoalesceNs = int64(50 * time.Millisecond)

func (d *DatagramConn) touch() {
	now := time.Now().UnixNano()
	if prev := d.lastActive.Load(); prev == 0 || now-prev >= touchCoalesceNs {
		d.lastActive.Store(now)
	}
}

func (d *DatagramConn) MaxDatagramSize() int { return d.conn.MaxDatagramPayloadSize() }

func (d *DatagramConn) enqueue(pkt []byte) {
	d.touch()
	select {
	case d.ch <- pkt:
	default:
	}
}

func mapDgramErr(err error) (int, error) {
	var tooLarge *quic.DatagramTooLargeError
	if errors.As(err, &tooLarge) {
		return 0, &DatagramTooLargeError{MaxSize: int(tooLarge.MaxDatagramPayloadSize)}
	}
	return 0, err
}

func (d *DatagramConn) Read(b []byte) (int, error) {
	if !d.closedAtom.Load() && d.readDL.dlPtr.Load() == nil {
		select {
		case pkt := <-d.ch:
			d.touch()
			return copy(b, pkt), nil
		default:
		}
	}
	for {
		timer, timerC, wake, expired := d.readDL.arm()
		if expired {
			select {
			case pkt := <-d.ch:
				d.touch()
				return copy(b, pkt), nil
			default:
				return 0, osTimeoutError{}
			}
		}
		select {
		case pkt := <-d.ch:
			stopTimer(timer)
			d.touch()
			return copy(b, pkt), nil
		case <-d.closed:
			stopTimer(timer)
			return 0, io.EOF
		case <-d.conn.Context().Done():
			stopTimer(timer)
			return 0, io.EOF
		case <-timerC:
			return 0, osTimeoutError{}
		case <-wake:
			stopTimer(timer)
		}
	}
}

func (d *DatagramConn) Write(b []byte) (int, error) {
	if len(b) < 4 {
		return 0, errors.New("qfast: datagram shorter than 4-byte session header")
	}
	if d.closedAtom.Load() || d.conn.Context().Err() != nil {
		return 0, net.ErrClosed
	}
	if dp := d.writeDL.dlPtr.Load(); dp != nil && !time.Now().Before(*dp) {
		return 0, osTimeoutError{}
	}
	d.touch()
	binary.BigEndian.PutUint32(b[:4], d.id)
	waited := false
	for {
		if sent, err := d.conn.TrySendDatagram(b); err != nil {
			if waited {
				d.conn.NotifyDatagramSpace()
			}
			if d.closedAtom.Load() || d.conn.Context().Err() != nil {
				return 0, net.ErrClosed
			}
			return mapDgramErr(err)
		} else if sent {
			return len(b), nil
		}
		timer, timerC, wake, expired := d.writeDL.arm()
		if expired {
			if waited {
				d.conn.NotifyDatagramSpace()
			}
			return 0, osTimeoutError{}
		}
		reason := d.conn.WaitDatagramSpace(d.closed, timerC, wake)
		stopTimer(timer)
		switch {
		case reason == 2:
			d.conn.NotifyDatagramSpace()
			return 0, osTimeoutError{}
		case reason == 1 || d.closedAtom.Load() || d.conn.Context().Err() != nil:
			d.conn.NotifyDatagramSpace()
			return 0, net.ErrClosed
		default:
			waited = true
		}
	}
}

func (d *DatagramConn) Close() error {
	d.closeOnce.Do(func() {
		d.closedAtom.Store(true)
		close(d.closed)
		if d.onClose != nil {
			d.onClose(d.id)
		}
	})
	return nil
}

func (d *DatagramConn) LocalAddr() net.Addr  { return d.conn.LocalAddr() }
func (d *DatagramConn) RemoteAddr() net.Addr { return d.conn.RemoteAddr() }

func (d *DatagramConn) SetReadDeadline(t time.Time) error {
	d.readDL.set(t)
	return nil
}

func (d *DatagramConn) SetWriteDeadline(t time.Time) error {
	d.writeDL.set(t)
	return nil
}

func (d *DatagramConn) SetDeadline(t time.Time) error {
	d.readDL.set(t)
	d.writeDL.set(t)
	return nil
}

// DatagramTooLargeError reports the current QUIC max datagram payload size.
type DatagramTooLargeError struct{ MaxSize int }

type osTimeoutError struct{}

func (e *DatagramTooLargeError) Error() string { return "qfast: datagram too large" }
func (osTimeoutError) Error() string           { return "i/o timeout" }
func (osTimeoutError) Timeout() bool           { return true }
func (osTimeoutError) Temporary() bool         { return true }

type udpSessionManager struct {
	mu          sync.RWMutex
	conn        *quic.Conn
	sessions    map[uint32]*DatagramConn
	nextID      uint32
	addConn     func(stat.Connection)
	idleTimeout time.Duration
	wake        chan struct{}
}

func startUDPSessions(
	conn *quic.Conn, addConn func(stat.Connection), idleTimeout time.Duration, alwaysClean bool,
) *udpSessionManager {
	effIdle := idleTimeout
	if effIdle <= 0 {
		effIdle = DefaultUDPIdleTimeoutSec * time.Second
	}
	sm := &udpSessionManager{
		conn: conn, sessions: make(map[uint32]*DatagramConn), nextID: 1,
		addConn: addConn, idleTimeout: effIdle, wake: make(chan struct{}, 1),
	}
	if alwaysClean || idleTimeout > 0 {
		go sm.cleanLoop()
	}
	go sm.run()
	return sm
}

func (m *udpSessionManager) signalClean() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

func (m *udpSessionManager) hasActiveSessions(now time.Time) bool {
	if m == nil {
		return false
	}
	cutoff := now.Add(-m.idleTimeout).UnixNano()
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, dc := range m.sessions {
		if dc.lastActive.Load() >= cutoff {
			return true
		}
	}
	return false
}

func (m *udpSessionManager) remove(id uint32) {
	m.mu.Lock()
	delete(m.sessions, id)
	m.mu.Unlock()
}

func (m *udpSessionManager) openClientSession() *DatagramConn {
	m.mu.Lock()
	id := m.nextID
	if m.nextID++; m.nextID == 0 {
		m.nextID = 1
	}
	dc := newDatagramConn(id, m.conn, m.remove)
	m.sessions[id] = dc
	m.mu.Unlock()
	m.signalClean()
	return dc
}

func (m *udpSessionManager) run() {
	for ctx := m.conn.Context(); ; {
		pkt, err := m.conn.ReceiveDatagram(ctx)
		if err != nil {
			m.mu.Lock()
			old := m.sessions
			m.sessions = make(map[uint32]*DatagramConn)
			m.mu.Unlock()
			for _, dc := range old {
				_ = dc.Close()
			}
			return
		}
		if len(pkt) < 12 {
			continue
		}
		id := binary.BigEndian.Uint32(pkt[:4])
		m.mu.RLock()
		dc := m.sessions[id]
		m.mu.RUnlock()
		if dc != nil {
			dc.enqueue(pkt)
			continue
		}
		if m.addConn == nil {
			continue
		}
		m.mu.Lock()
		created := false
		if dc = m.sessions[id]; dc == nil && len(m.sessions) < maxServerUDPSessions {
			dc, created = newDatagramConn(id, m.conn, m.remove), true
			m.sessions[id] = dc
		}
		m.mu.Unlock()
		if dc != nil {
			dc.enqueue(pkt)
			if created {
				m.signalClean()
				m.addConn(dc)
			}
		}
	}
}

func (m *udpSessionManager) cleanLoop() {
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	defer timer.Stop()
	armed := false
	for ctx := m.conn.Context(); ; {
		var timerC <-chan time.Time
		if armed {
			timerC = timer.C
		}
		select {
		case <-ctx.Done():
			return
		case <-m.wake:
			if !armed {
				timer.Reset(5 * time.Second)
				armed = true
			}
		case now := <-timerC:
			armed = false
			cutoff := now.Add(-m.idleTimeout).UnixNano()
			var stale []*DatagramConn
			m.mu.RLock()
			for _, dc := range m.sessions {
				if dc.lastActive.Load() < cutoff {
					stale = append(stale, dc)
				}
			}
			remaining := len(m.sessions) - len(stale)
			m.mu.RUnlock()
			for _, dc := range stale {
				_ = dc.Close()
			}
			if remaining > 0 {
				timer.Reset(5 * time.Second)
				armed = true
			}
		}
	}
}

func installCongestion(
	conn *quic.Conn, mode string, bbrProf bbr.Profile, capBps uint64,
	lossComp, isServer bool, ratioFn func() uint64,
) (*adaptive.Sender, func(int)) {
	switch NormalizeCongestion(mode) {
	case "reno":
		return nil, nil
	case "bbr":
		_, setReorder := congestion.UseBBRWithFECReorder(conn, bbrProf, ratioFn, 0, 0)
		return nil, setReorder
	case "brutal":
		if capBps > 0 {
			congestion.UseBrutalWithFEC(conn, capBps, lossComp, ratioFn)
			return nil, nil
		}
		return congestion.UseAdaptiveWithFECMode(conn, 0, 0, isServer, adaptive.ModeBandwidth, ratioFn), nil
	case CongestionAutoBandwidth:
		return congestion.UseAdaptiveWithFECMode(conn, 0, capBps, isServer, adaptive.ModeBandwidth, ratioFn), nil
	default:
		return congestion.UseAdaptiveWithFECMode(conn, 0, capBps, isServer, adaptive.ModeZeroRetx, ratioFn), nil
	}
}

func bindCCAndFEC(fc *fec.PacketConn, addrFn func() net.Addr, as *adaptive.Sender, capBps uint64) {
	if fc == nil {
		return
	}
	if as != nil {
		as.SetOnRateChanged(func(wireBps uint64) { fc.SetPeerLinkRate(addrFn(), wireBps) })
		fc.SetPeerQueueExcessFn(addrFn(), as.QueueExcessFrac)
		fc.SetPeerFastOWDFn(addrFn(), as.InFastProbe)
	} else if capBps > 0 {
		fc.SetPeerLinkRate(addrFn(), capBps)
	}
}
