package qfastv2

import (
	"context"
	goerrors "errors"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/internal/quicpsk"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/qfastv2/congestion/bbrv3"
	"github.com/xtls/xray-core/transport/internet/stat"
)

var globalResumeCache = newResumeCache()

type client struct {
	mu           sync.Mutex
	forced       bool
	dest         net.Destination
	psk          string
	config       *Config
	socketConfig *internet.SocketConfig
	resume       *resumeCache
	conn         *quic.Conn
	tr           *quic.Transport
	rawConn      net.PacketConn
	udpSM        *udpSessionManager
	stopStats    chan struct{}
	statsDone    <-chan struct{}
}

func (c *client) getResumeCache() *resumeCache {
	if c.resume != nil {
		return c.resume
	}
	return globalResumeCache
}

func (c *client) idleStaleAfter() time.Duration {
	idleSec := uint32(DefaultIdleTimeoutSec)
	if c.config != nil {
		idleSec = defPos(c.config.IdleTimeoutSec, idleSec)
	}
	idle := time.Duration(idleSec) * time.Second
	margin := min(5*time.Second, idle/4)
	return idle - margin
}

func (c *client) staleAfter() time.Duration {
	idleSec, keepSec := uint32(DefaultIdleTimeoutSec), uint32(DefaultKeepAliveSec)
	disableKA := false
	if c.config != nil {
		idleSec = defPos(c.config.IdleTimeoutSec, idleSec)
		keepSec = defPos(c.config.KeepAliveSec, keepSec)
		disableKA = c.config.DisableKeepAlive
	}
	idle := time.Duration(idleSec) * time.Second
	margin := min(5*time.Second, idle/4)
	stale := idle - margin
	if !disableKA && keepSec > 0 {
		effKeep := min(time.Duration(keepSec)*time.Second, idle/2)
		if kaStale := 2*effKeep + 4*time.Second; kaStale < stale {
			stale = kaStale
		}
	}
	return stale
}

func (c *client) hasActiveFlowsLocked() bool {
	if c.conn != nil && c.conn.HasOpenStreams() {
		return true
	}
	return c.udpSM != nil && c.udpSM.hasActiveSessions(time.Now())
}

func (c *client) activeLocked() bool {
	if c.conn == nil || c.conn.Context().Err() != nil {
		return false
	}
	stale := c.idleStaleAfter()
	if c.hasActiveFlowsLocked() {
		stale = c.staleAfter()
	}
	if stale > 0 {
		wallElapsed := time.Duration(time.Now().UnixNano() - c.conn.LastPacketReceivedWallTime().UnixNano())
		if wallElapsed >= stale {
			return false
		}
	}
	return true
}

func (c *client) watchConn(qc *quic.Conn) {
	<-qc.Context().Done()
	c.mu.Lock()
	if c.conn == qc {
		c.closeLocked()
	}
	c.mu.Unlock()
}

func (c *client) closeLocked() {
	stopStatsCh(&c.stopStats, &c.statsDone)
	if c.conn != nil {
		_ = c.conn.CloseWithError(closeErrOK, "")
	}
	if c.tr != nil {
		_ = c.tr.Close()
	}
	if c.rawConn != nil {
		_ = c.rawConn.Close()
	}
	c.conn, c.tr, c.rawConn, c.udpSM = nil, nil, nil, nil
}

func (c *client) ensureConnLocked(ctx context.Context) error {
	if c.forced {
		return errors.New("qfastv2: client is closed")
	}
	if c.activeLocked() {
		return nil
	}
	if c.conn != nil {
		c.closeLocked()
	}
	rawNetConn, err := internet.DialSystem(ctx, c.dest, c.socketConfig)
	if err != nil {
		return errors.New("qfastv2: failed to dial UDP destination").Base(err)
	}
	var rawPkt net.PacketConn
	var udpAddr net.Addr
	switch rc := rawNetConn.(type) {
	case *net.PacketConnWrapper:
		rawPkt, udpAddr = rc.PacketConn, rc.RemoteAddr()
	case *cnc.Connection:
		rawPkt, udpAddr = &internet.FakePacketConn{Conn: rc}, &net.UDPAddr{IP: []byte{0, 0, 0, 0}}
	default:
		_ = rawNetConn.Close()
		return errors.New("qfastv2: unsupported system UDP conn type ", reflect.TypeOf(rawNetConn))
	}

	pskCfg, tr := openQUICStack(rawPkt, c.config, c.psk, nil, false)
	var udpSMPtr atomic.Pointer[udpSessionManager]
	qcfg := c.config.BuildQUICConfig(false)
	if qcfg.KeepAliveOnlyWhenActive {
		qcfg.KeepAliveShouldSend = func() bool {
			return udpSMPtr.Load().hasActiveSessions(time.Now())
		}
	}
	qc, err := tr.DialPSK(ctx, udpAddr, pskCfg, qcfg)
	if err != nil {
		_ = tr.Close()
		_ = rawPkt.Close()
		return err
	}

	rc := c.getResumeCache()
	serverKey := c.dest.NetAddr()
	localPrefix := localAddrPrefix(rawPkt.LocalAddr())
	if localPrefix == "" {
		localPrefix = probeOutboundLocalPrefix(udpAddr)
	}
	seedUpBps, seedDownBps, seedMinRTT, _ := rc.Get(serverKey, localPrefix, time.Now())

	upBps, clientUDPIdle := c.config.upAndIdle()
	lossComp := c.config != nil && c.config.BrutalLossComp
	cc := installCongestion(
		qc, c.config.EffectiveCongestion(), c.config.EffectivePriority(),
		upBps, lossComp, false, seedUpBps, seedMinRTT,
		func(safeBps uint64, minRTT time.Duration) {
			rc.UpdateUplink(serverKey, localPrefix, safeBps, minRTT, time.Now())
		},
	)
	qc.SetQFastSafeRateHooks(nil, func(downSafeBps uint64) {
		if !qc.HasRTTMeasurement() {
			return
		}
		_, minRTT, _ := qc.RTTStats()
		if minRTT > 0 {
			rc.UpdateDownlink(serverKey, localPrefix, downSafeBps, minRTT, time.Now())
		}
	})

	if ust, uerr := qc.OpenUniStream(); uerr == nil {
		frame := encodeClientProfile(clientProfileFromConfig(c.config, seedDownBps, seedMinRTT))
		_, _ = ust.Write(frame)
		_ = ust.Close()
	}

	c.rawConn, c.tr, c.conn = rawPkt, tr, qc
	c.udpSM = startUDPSessions(qc, nil, clientUDPIdle, false)
	udpSMPtr.Store(c.udpSM)
	go c.watchConn(qc)
	c.stopStats = make(chan struct{})
	var ccSnapFn func() (bbrv3.Stats, bool)
	if cc != nil {
		ccSnapFn = func() (bbrv3.Stats, bool) { return cc.Snapshot(), true }
	}
	c.statsDone = startStatsExporter(
		"client", "client:"+c.dest.NetAddr(), c.stopStats,
		func() ([]*quic.Conn, quicTotals) { return []*quic.Conn{qc}, quicTotals{} }, ccSnapFn,
	)
	return nil
}

func wrapStream(conn *quic.Conn, st *quic.Stream) stat.Connection {
	return &StreamConn{stream: st, local: conn.LocalAddr(), remote: conn.RemoteAddr()}
}

func (c *client) openTCP(ctx context.Context) (stat.Connection, error) {
	c.mu.Lock()
	if err := c.ensureConnLocked(ctx); err != nil {
		c.mu.Unlock()
		return nil, err
	}
	conn := c.conn
	st, err := conn.OpenStream()
	if err == nil {
		c.mu.Unlock()
		return wrapStream(conn, st), nil
	}
	var limitErr *quic.StreamLimitReachedError
	if goerrors.As(err, &limitErr) {
		c.mu.Unlock()
		if st, err = conn.OpenStreamSync(ctx); err == nil {
			return wrapStream(conn, st), nil
		}
		if ctx.Err() != nil {
			return nil, err
		}
		c.mu.Lock()
		if c.conn != conn || c.activeLocked() {
			c.mu.Unlock()
			return nil, err
		}
	}
	c.closeLocked()
	if derr := c.ensureConnLocked(ctx); derr != nil {
		c.mu.Unlock()
		return nil, derr
	}
	conn = c.conn
	st, err = conn.OpenStream()
	c.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return wrapStream(conn, st), nil
}

func (c *client) openUDP(ctx context.Context) (stat.Connection, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.ensureConnLocked(ctx); err != nil {
		return nil, err
	}
	return c.udpSM.openClientSession(), nil
}

func (c *client) clean(force bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if force {
		c.forced = true
		c.closeLocked()
	} else if c.conn != nil && !c.activeLocked() {
		c.closeLocked()
	}
}

type dialerKey struct {
	dest   net.Destination
	stream *internet.MemoryStreamConfig
	psk    string
}

type dialer struct {
	ctx      context.Context
	cancel   context.CancelFunc
	settings *internet.MemoryStreamConfig

	mu      sync.RWMutex
	closed  bool
	clients map[dialerKey]*client
}

// NewDialer constructs a stateful QFAST V2 transport dialer bound to an outbound's stream settings.
func NewDialer(ctx context.Context, streamSettings *internet.MemoryStreamConfig) (internet.Dialer, error) {
	dialCtx, cancel := context.WithCancel(ctx)
	d := &dialer{
		ctx:      dialCtx,
		cancel:   cancel,
		settings: streamSettings,
		clients:  make(map[dialerKey]*client),
	}
	return d, nil
}

func (d *dialer) Close() error {
	d.cancel()
	d.mu.Lock()
	d.closed = true
	clients := d.clients
	d.clients = nil
	d.mu.Unlock()
	for _, c := range clients {
		c.clean(true)
	}
	return nil
}

func (d *dialer) Dial(ctx context.Context, dest net.Destination) (stat.Connection, error) {
	cfg, psk := resolveConfigAndPSK(ctx, d.settings)
	if psk == "" {
		return nil, errors.New("qfastv2: psk is required")
	}
	dest.Network = net.Network_UDP
	key := dialerKey{dest: dest, stream: d.settings, psk: psk}

	d.mu.RLock()
	if err := d.ctx.Err(); err != nil {
		d.mu.RUnlock()
		return nil, err
	}
	if d.closed {
		d.mu.RUnlock()
		return nil, errors.New("qfastv2: dialer closed")
	}
	c := d.clients[key]
	d.mu.RUnlock()

	if c == nil {
		d.mu.Lock()
		if err := d.ctx.Err(); err != nil {
			d.mu.Unlock()
			return nil, err
		}
		if d.closed {
			d.mu.Unlock()
			return nil, errors.New("qfastv2: dialer closed")
		}
		if c = d.clients[key]; c == nil {
			c = &client{
				dest: dest, psk: psk,
				config: cfg, socketConfig: d.settings.SocketSettings,
			}
			d.clients[key] = c
		}
		d.mu.Unlock()
	}
	if DatagramFromContext(ctx) {
		return c.openUDP(ctx)
	}
	return c.openTCP(ctx)
}

var (
	mgrOnce sync.Once
	mgrMu   sync.RWMutex
	mgrMap  map[dialerKey]*client
)

// Dial opens or reuses a multiplexed QFAST V2 QUIC connection and returns a stream or datagram conn.
func Dial(
	ctx context.Context, dest net.Destination, streamSettings *internet.MemoryStreamConfig,
) (stat.Connection, error) {
	cfg, psk := resolveConfigAndPSK(ctx, streamSettings)
	if psk == "" {
		return nil, errors.New("qfastv2: psk is required")
	}
	dest.Network = net.Network_UDP
	mgrOnce.Do(func() {
		mgrMap = make(map[dialerKey]*client)
	})
	key := dialerKey{dest: dest, stream: streamSettings, psk: psk}
	mgrMu.RLock()
	c := mgrMap[key]
	mgrMu.RUnlock()
	if c == nil {
		mgrMu.Lock()
		if c = mgrMap[key]; c == nil {
			c = &client{
				dest: dest, psk: psk,
				config: cfg, socketConfig: streamSettings.SocketSettings,
			}
			mgrMap[key] = c
		}
		mgrMu.Unlock()
	}
	if DatagramFromContext(ctx) {
		return c.openUDP(ctx)
	}
	return c.openTCP(ctx)
}
