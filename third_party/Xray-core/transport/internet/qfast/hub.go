package qfast

import (
	"context"
	"io"
	"sync"
	"sync/atomic"
	"time"

	xctx "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/internal/quicpsk"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/qfast/congestion/adaptive"
	"github.com/xtls/xray-core/transport/internet/qfast/congestion/bbr"
	"github.com/xtls/xray-core/transport/internet/qfast/fec"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// Listener accepts incoming QFast QUIC-PSK connections and dispatches TCP streams and UDP sessions.
type Listener struct {
	ctx        context.Context
	config     *Config
	validator  UserValidator
	addConn    internet.ConnHandler
	rawConn    net.PacketConn
	fecConn    *fec.PacketConn
	tr         *quic.Transport
	listener   *quic.PSKListener
	connsMu    sync.RWMutex
	conns      map[*quic.Conn]struct{}
	lastCC     atomic.Pointer[adaptive.Sender]
	closedQUIC quicTotals
	closeOnce  sync.Once
	stopStats  chan struct{}
	statsDone  <-chan struct{}
}

func (l *Listener) Addr() net.Addr { return l.listener.Addr() }

func (l *Listener) Close() error {
	var retErr error
	l.closeOnce.Do(func() {
		l.connsMu.Lock()
		for c := range l.conns {
			_ = c.CloseWithError(closeErrOK, "")
			l.closedQUIC.addConnStats(c.ConnectionStats())
		}
		l.conns = nil
		l.connsMu.Unlock()
		stopStatsCh(&l.stopStats, &l.statsDone)
		retErr = errors.Combine(l.listener.Close(), l.tr.Close(), closePktConn(l.fecConn, l.rawConn))
	})
	return retErr
}

func (l *Listener) trackConn(c *quic.Conn) {
	l.connsMu.Lock()
	if l.conns != nil {
		l.conns[c] = struct{}{}
	}
	l.connsMu.Unlock()
}

func (l *Listener) untrackConn(c *quic.Conn) {
	l.connsMu.Lock()
	if _, existed := l.conns[c]; existed {
		l.closedQUIC.addConnStats(c.ConnectionStats())
		delete(l.conns, c)
	}
	l.connsMu.Unlock()
}

func (l *Listener) snapshotStats() ([]*quic.Conn, quicTotals) {
	l.connsMu.RLock()
	closed, out := l.closedQUIC, make([]*quic.Conn, 0, len(l.conns))
	for c := range l.conns {
		out = append(out, c)
	}
	l.connsMu.RUnlock()
	return out, closed
}

func (l *Listener) acceptLoop() {
	for {
		conn, err := l.listener.Accept(l.ctx)
		if err != nil {
			if err != quic.ErrServerClosed && l.ctx.Err() == nil {
				errors.LogErrorInner(l.ctx, err, "qfast listener accept failed")
			}
			return
		}
		go l.serveConn(conn)
	}
}

func (l *Listener) serveConn(conn *quic.Conn) {
	var user *protocol.MemoryUser
	var userCtx context.Context
	if l.validator != nil {
		user, userCtx = l.validator.LookupUser(conn.PSKIdentity())
		if user == nil || (userCtx != nil && userCtx.Err() != nil) {
			_ = conn.CloseWithError(closeErrAuthRevoked, "user revoked")
			return
		}
	}
	clientCtx, cancel := xctx.ContextWithParents(l.ctx, conn.Context())
	defer cancel()
	if userCtx != nil {
		var cancelUser context.CancelFunc
		clientCtx, cancelUser = xctx.ContextWithParents(clientCtx, userCtx)
		defer cancelUser()
	}
	if user != nil {
		clientCtx = ContextWithUser(clientCtx, user)
	}
	l.trackConn(conn)
	closeCode, closeMsg := closeErrOK, ""
	defer func() {
		l.untrackConn(conn)
		_ = conn.CloseWithError(closeCode, closeMsg)
	}()
	if userCtx != nil {
		stopRevoke := context.AfterFunc(userCtx, func() {
			_ = conn.CloseWithError(closeErrAuthRevoked, "user revoked")
		})
		defer stopRevoke()
	}

	if l.fecConn != nil {
		l.fecConn.MarkPeerAuthenticated(conn.RemoteAddr())
	}

	var adaptivePtr atomic.Pointer[adaptive.Sender]
	var setReorderWinPtr atomic.Pointer[func(int)]
	var rs reorderSyncer
	rs.onPktThresh = func(pkts int) {
		if fn := setReorderWinPtr.Load(); fn != nil && *fn != nil {
			(*fn)(pkts)
		}
	}
	var ratioFn func() uint64
	var initAddr net.Addr
	var setBound func(net.Addr)
	if fc := l.fecConn; fc != nil {
		var boundAddr atomic.Pointer[net.Addr]
		initAddr = conn.RemoteAddr()
		setBound = func(a net.Addr) { boundAddr.Store(&a) }
		setBound(initAddr)
		conn.SetOnRemoteAddrChanged(func(oldAddr, newAddr net.Addr) {
			setBound(newAddr)
			fc.MigrateTXPeer(oldAddr, newAddr)
			oldP, newP := netPrefixFingerprint(oldAddr), netPrefixFingerprint(newAddr)
			if oldP != "" && newP != "" && oldP != newP {
				if as := adaptivePtr.Load(); as != nil {
					as.ResetForNetworkChange(0)
				}
			}
		})
		if l.config.BuildFECConfig(true).Mode != fec.ModeOff {
			ratioFn = fc.RatioFuncFor(conn.RemoteAddr)
		}
		rs.interleaveFn = func() int { return fc.CurrentInterleaveFor(conn.RemoteAddr()) }
		paramsFn, fbFn := rs.hooks(conn, adaptivePtr.Load)
		fc.BindPeerHooks(initAddr, rttStatsProvider(conn), paramsFn)
		fc.BindPeerFeedback(initAddr, fbFn)
		defer func() {
			if ap := boundAddr.Load(); ap != nil && *ap != nil {
				fc.UnbindPeerHooks(*ap)
			}
			fc.UnbindPeerHooks(conn.RemoteAddr())
		}()
	}

	// Pre-install default zero-retx adaptive CC + FEC hooks immediately before awaiting the
	// 0-RTT control stream so out-of-order first-flight arrivals never fall back to Reno.
	srvUpBps, udpIdle := l.config.upAndIdle()
	as, setReorderWin := installCongestion(conn, "auto", bbr.ProfileAggressive, srvUpBps, false, true, ratioFn)
	if setReorderWin != nil {
		setReorderWinPtr.Store(&setReorderWin)
	}
	if as != nil {
		adaptivePtr.Store(as)
		l.lastCC.Store(as)
	}
	bindCCAndFEC(l.fecConn, conn.RemoteAddr, as, srvUpBps)

	prof, err := readControlProfile(conn)
	if err != nil {
		if conn.Context().Err() == nil {
			closeCode, closeMsg = closeErrInvalidControl, "invalid control frame"
		}
		return
	}
	if prof.MTU != l.config.EffectiveMTU() {
		closeCode, closeMsg = closeErrMTUMismatch, "mtu mismatch"
		return
	}

	hadRatioFn := ratioFn != nil
	if fc := l.fecConn; fc != nil {
		curAddr := conn.RemoteAddr()
		if curAddr != nil && initAddr != nil && curAddr.String() != initAddr.String() {
			setBound(curAddr)
			fc.MigrateTXPeer(initAddr, curAddr)
		}
		fc.ConfigurePeerTX(curAddr, prof.toFECConfig())
		if prof.FECMode == fec.ModeOff {
			ratioFn = nil
		} else if ratioFn == nil {
			ratioFn = fc.RatioFuncFor(conn.RemoteAddr)
		}
	}

	capBps := prof.DownBps
	if srvUpBps > 0 && (capBps == 0 || srvUpBps < capBps) {
		capBps = srvUpBps
	}
	needReinstallCC := NormalizeCongestion(prof.Congestion) != "auto" || capBps != srvUpBps ||
		hadRatioFn != (ratioFn != nil)
	if needReinstallCC {
		as, setReorderWin = installCongestion(
			conn, prof.Congestion, bbr.Profile(prof.BBRProfile), capBps, prof.BrutalLossComp, true, ratioFn,
		)
		if setReorderWin != nil {
			setReorderWinPtr.Store(&setReorderWin)
		} else {
			setReorderWinPtr.Store(nil)
		}
		adaptivePtr.Store(as)
		if as != nil {
			l.lastCC.Store(as)
		}
		bindCCAndFEC(l.fecConn, conn.RemoteAddr, as, capBps)
	}

	startUDPSessions(conn, func(sc stat.Connection) { l.addConn(clientCtx, sc) }, udpIdle, true)
	for {
		st, err := conn.AcceptStream(clientCtx)
		if err != nil {
			return
		}
		l.addConn(clientCtx, wrapStream(conn, st))
	}
}

func readControlProfile(conn *quic.Conn) (clientProfile, error) {
	ctx, cancel := context.WithTimeout(conn.Context(), ctrlReadTimeout)
	defer cancel()
	ust, err := conn.AcceptUniStream(ctx)
	if err != nil {
		return clientProfile{}, err
	}
	_ = ust.SetReadDeadline(time.Now().Add(ctrlReadTimeout))
	var frame [ctrlStreamLen]byte
	if _, err := io.ReadFull(ust, frame[:]); err != nil {
		return clientProfile{}, err
	}
	if prof, ok := decodeClientProfile(frame[:]); ok {
		return prof, nil
	}
	return clientProfile{}, errors.New("qfast: invalid v4 control frame")
}

// Listen binds a UDP socket and starts a QFast QUIC-PSK listener.
func Listen(
	ctx context.Context, address net.Address, port net.Port,
	streamSettings *internet.MemoryStreamConfig, handler internet.ConnHandler,
) (internet.Listener, error) {
	if address.Family().IsDomain() {
		return nil, errors.New("qfast: listen address cannot be a domain")
	}
	cfg, psk := resolveConfigAndPSK(ctx, streamSettings)
	validator := ValidatorFromContext(ctx)
	if validator == nil && psk == "" {
		return nil, errors.New("qfast: psk is required on inbound")
	}
	rawPkt, err := internet.ListenSystemUDP(
		ctx, &net.UDPAddr{IP: address.IP(), Port: int(port)}, streamSettings.SocketSettings,
	)
	if err != nil {
		return nil, err
	}
	fc, pskCfg, tr := openQUICStack(rawPkt, cfg, psk, validator, true)
	ln, err := tr.ListenPSK(pskCfg, cfg.BuildQUICConfig(true))
	if err != nil {
		_ = tr.Close()
		_ = fc.Close()
		return nil, err
	}
	l := &Listener{
		ctx: ctx, config: cfg, validator: validator, addConn: handler, rawConn: rawPkt, fecConn: fc,
		tr: tr, listener: ln, conns: make(map[*quic.Conn]struct{}), stopStats: make(chan struct{}),
	}
	l.statsDone = startStatsExporter("server", "server:"+ln.Addr().String(), l.stopStats, l.snapshotStats, fc,
		func() (adaptive.Stats, bool) {
			if as := l.lastCC.Load(); as != nil {
				return as.Snapshot(), true
			}
			return adaptive.Stats{}, false
		})
	go l.acceptLoop()
	return l, nil
}
