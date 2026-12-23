package qfast

import (
	"context"
	goerrors "errors"
	"reflect"
	"sync"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/internal/quicpsk"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/qfast/congestion/adaptive"
	"github.com/xtls/xray-core/transport/internet/qfast/fec"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// reorderSyncer keeps QUIC loss-detection thresholds aligned with FEC group size and link reorder.
type reorderSyncer struct {
	mu      sync.Mutex
	d, p    int
	flush   time.Duration
	reorder uint16
	applied bool
}

func (r *reorderSyncer) apply(conn *quic.Conn, setFEC bool, d, p int, flush time.Duration, rp uint16) {
	r.mu.Lock()
	if setFEC {
		r.d, r.p, r.flush = d, p, flush
	} else {
		if r.reorder == rp && r.applied {
			r.mu.Unlock()
			return
		}
		r.reorder = rp
	}
	r.applied = true
	d, p, flush, rp = r.d, r.p, r.flush, r.reorder
	r.mu.Unlock()
	if conn == nil {
		return
	}
	pktThresh, delayOff := 3, time.Duration(0)
	if p > 0 {
		extra := 32
		if d >= 16 {
			extra = 48
		}
		pktThresh, delayOff = d+p+extra, flush+12*time.Millisecond
	}
	if rp >= 8 {
		pktThresh = max(pktThresh, min(int(rp)+24, 224))
	}
	conn.SetReorderThreshold(pktThresh, delayOff)
}

func (r *reorderSyncer) hooks(
	qc *quic.Conn, getAS func() *adaptive.Sender,
) (func(int, int, time.Duration, uint64), func(fec.LinkFeedback)) {
	onParams := func(d, p int, fl time.Duration, _ uint64) { r.apply(qc, true, d, p, fl, 0) }
	onFeedback := func(fb fec.LinkFeedback) {
		r.apply(qc, false, 0, 0, 0, fb.ReorderPkts)
		if as := getAS(); as != nil {
			as.OnLinkFeedback(fb)
		}
	}
	return onParams, onFeedback
}

type client struct {
	mu           sync.Mutex
	instance     *core.Instance
	forced       bool
	dest         net.Destination
	psk          string
	config       *Config
	socketConfig *internet.SocketConfig
	conn         *quic.Conn
	tr           *quic.Transport
	fecConn      *fec.PacketConn
	rawConn      net.PacketConn
	udpSM        *udpSessionManager
	stopStats    chan struct{}
	statsDone    <-chan struct{}
}

func (c *client) activeLocked() bool { return c.conn != nil && c.conn.Context().Err() == nil }

func (c *client) closeLocked() {
	stopStatsCh(&c.stopStats, &c.statsDone)
	if c.conn != nil {
		_ = c.conn.CloseWithError(closeErrOK, "")
	}
	if c.tr != nil {
		_ = c.tr.Close()
	}
	_ = closePktConn(c.fecConn, c.rawConn)
	c.conn, c.tr, c.fecConn, c.rawConn, c.udpSM = nil, nil, nil, nil, nil
}

func (c *client) ensureConnLocked(ctx context.Context) error {
	if c.forced {
		return errors.New("qfast: client is closed")
	}
	if c.activeLocked() {
		return nil
	}
	if c.conn != nil {
		c.closeLocked()
	}
	rawNetConn, err := internet.DialSystem(ctx, c.dest, c.socketConfig)
	if err != nil {
		return errors.New("qfast: failed to dial UDP destination").Base(err)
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
		return errors.New("qfast: unsupported system UDP conn type ", reflect.TypeOf(rawNetConn))
	}

	fc, pskCfg, tr := openQUICStack(rawPkt, c.config, c.psk, false)
	qc, err := tr.DialPSK(ctx, udpAddr, pskCfg, c.config.BuildQUICConfig(false))
	if err != nil {
		_ = tr.Close()
		_ = fc.Close()
		return err
	}

	var ratioFn func() uint64
	if c.config.BuildFECConfig(false).Mode != fec.ModeOff {
		ratioFn = fc.RatioMilli
	}
	upBps, clientUDPIdle := c.config.upAndIdle()
	ccMode, lossComp := "", false
	if c.config != nil {
		ccMode, lossComp = c.config.Congestion, c.config.BrutalLossComp
	}
	as := installCongestion(qc, ccMode, c.config.EffectiveBBRProfile(), upBps, lossComp, false, ratioFn)
	bindCCAndFEC(fc, func() net.Addr { return udpAddr }, as, upBps)

	var rs reorderSyncer
	paramsFn, fbFn := rs.hooks(qc, func() *adaptive.Sender { return as })
	fc.SetRTTStatsProvider(rttStatsProvider(qc))
	fc.SetOnParamsChanged(paramsFn)
	fc.SetOnLinkFeedback(fbFn)

	if ust, uerr := qc.OpenUniStream(); uerr == nil {
		frame := encodeClientProfile(clientProfileFromConfig(c.config))
		_, _ = ust.Write(frame[:])
		_ = ust.Close()
	}

	c.rawConn, c.fecConn, c.tr, c.conn = rawPkt, fc, tr, qc
	c.udpSM = startUDPSessions(qc, nil, clientUDPIdle, false)
	c.stopStats = make(chan struct{})
	var ccSnapFn func() (adaptive.Stats, bool)
	if as != nil {
		ccSnapFn = func() (adaptive.Stats, bool) { return as.Snapshot(), true }
	}
	c.statsDone = startStatsExporter(
		"client", "client:"+c.dest.NetAddr(), c.stopStats,
		func() ([]*quic.Conn, quicTotals) { return []*quic.Conn{qc}, quicTotals{} }, fc, ccSnapFn,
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

var (
	mgrOnce sync.Once
	mgrMu   sync.RWMutex
	mgrMap  map[dialerKey]*client
)

func cleanClientsLoop() {
	for range time.NewTicker(idleCleanupInterval).C {
		mgrMu.RLock()
		keys, clients := make([]dialerKey, 0, len(mgrMap)), make([]*client, 0, len(mgrMap))
		for k, c := range mgrMap {
			keys, clients = append(keys, k), append(clients, c)
		}
		mgrMu.RUnlock()
		for i, c := range clients {
			force := c.instance != nil && !c.instance.IsRunning()
			c.clean(force)
			if force {
				mgrMu.Lock()
				delete(mgrMap, keys[i])
				mgrMu.Unlock()
			}
		}
	}
}

// Dial opens or reuses a multiplexed QFast QUIC connection and returns a stream or datagram conn.
func Dial(
	ctx context.Context, dest net.Destination, streamSettings *internet.MemoryStreamConfig,
) (stat.Connection, error) {
	cfg, psk := resolveConfigAndPSK(ctx, streamSettings)
	if psk == "" {
		return nil, errors.New("qfast: psk is required")
	}
	dest.Network = net.Network_UDP
	mgrOnce.Do(func() {
		mgrMap = make(map[dialerKey]*client)
		go cleanClientsLoop()
	})
	key := dialerKey{dest: dest, stream: streamSettings, psk: psk}
	mgrMu.RLock()
	c := mgrMap[key]
	mgrMu.RUnlock()
	if c == nil {
		mgrMu.Lock()
		if c = mgrMap[key]; c == nil {
			c = &client{
				instance: core.FromContext(ctx), dest: dest, psk: psk,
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

func init() {
	common.Must(internet.RegisterTransportDialer(protocolName, Dial))
}
