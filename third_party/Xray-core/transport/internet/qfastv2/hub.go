package qfastv2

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
	"github.com/xtls/xray-core/transport/internet/qfastv2/congestion/bbrv3"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// Listener accepts incoming QFAST V2 QUIC-PSK connections and dispatches TCP streams and UDP sessions.
type Listener struct {
	ctx        context.Context
	config     *Config
	validator  UserValidator
	addConn    internet.ConnHandler
	rawConn    net.PacketConn
	tr         *quic.Transport
	listener   *quic.PSKListener
	connsMu    sync.RWMutex
	conns      map[*quic.Conn]struct{}
	resume     *serverResumeCache
	lastCC     atomic.Pointer[bbrv3.Sender]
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
			l.closedQUIC.addFECStats(c.QFastFECStats())
		}
		l.conns = nil
		l.connsMu.Unlock()
		stopStatsCh(&l.stopStats, &l.statsDone)
		retErr = errors.Combine(l.listener.Close(), l.tr.Close(), l.rawConn.Close())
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
		l.closedQUIC.addFECStats(c.QFastFECStats())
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
				errors.LogErrorInner(l.ctx, err, "qfastv2 listener accept failed")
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

	// Pre-install server default BBRv3-QFast CC immediately before awaiting the 0-RTT
	// TLV v2 control stream so any out-of-order first-flight replies never fall back to Reno.
	// Seed from server-side (userID, clientIP) Careful Resume memory immediately so clients
	// that restarted or lost local memory still warm-start cleanly without cross-device pollution.
	userID := conn.PSKIdentity()
	if userID == "" && user != nil {
		userID = user.Email
	}
	clientIP := clientIPFingerprint(conn.RemoteAddr())
	srvSeedBps, srvSeedRTT, _ := l.resume.Get(userID, clientIP, time.Now())
	onServerSafeBW := func(safeBps uint64, minRTT time.Duration) {
		if curIP := clientIPFingerprint(conn.RemoteAddr()); curIP != "" {
			l.resume.Update(userID, curIP, safeBps, minRTT, time.Now())
		}
	}

	var activeCC atomic.Pointer[bbrv3.Sender]
	defer func() {
		if curCC := activeCC.Load(); curCC != nil {
			snap := curCC.Snapshot()
			if snap.SafeBps > 0 && snap.MinRTT > 0 {
				onServerSafeBW(snap.SafeBps, snap.MinRTT)
			}
		}
	}()

	srvUpBps, udpIdle := l.config.upAndIdle()
	defCC := l.config.EffectiveCongestion()
	defPrio := l.config.EffectivePriority()
	defLossComp := l.config != nil && l.config.BrutalLossComp
	cc := installCongestion(conn, defCC, defPrio, srvUpBps, defLossComp, true, srvSeedBps, srvSeedRTT, onServerSafeBW)
	if cc != nil {
		activeCC.Store(cc)
		l.lastCC.Store(cc)
		conn.SetQFastSafeRateHooks(cc.SafeBWBps, nil)
	}

	prof, err := readControlProfile(conn)
	if err != nil {
		if conn.Context().Err() == nil {
			closeCode, closeMsg = closeErrInvalidControl, "invalid control frame"
		}
		return
	}

	// Apply peer's native In-QUIC FEC configuration and optional MaxMTU cap cleanly (zero MTU-mismatch disconnects!).
	conn.ConfigureQFastFEC(prof.toQFastFECConfig())
	if prof.MaxMTU >= MinMaxMTU && prof.MaxMTU <= DefaultMaxMTU {
		if srvCap := l.config.EffectiveMaxMTU(); prof.MaxMTU < srvCap {
			conn.SetQFastMaxMTUCap(prof.MaxMTU)
		}
	}

	capBps := prof.DownBps
	if srvUpBps > 0 && (capBps == 0 || srvUpBps < capBps) {
		capBps = srvUpBps
	}
	seedBps, seedRTT := srvSeedBps, srvSeedRTT
	if prof.HintDownBps > 0 && prof.HintMinRTT > 0 {
		// Prefer fresh client-side device hint when available (distinguishes devices behind the
		// same NAT IP), falling back seamlessly to server (userID, clientIP) memory otherwise.
		seedBps, seedRTT = prof.HintDownBps, prof.HintMinRTT
	}
	needReinstallCC := prof.Congestion != defCC || prof.Priority != defPrio ||
		capBps != srvUpBps || prof.BrutalLossComp != defLossComp ||
		seedBps != srvSeedBps || seedRTT != srvSeedRTT
	if needReinstallCC {
		prevCC := cc
		cc = installCongestion(
			conn, prof.Congestion, prof.Priority, capBps, prof.BrutalLossComp, true,
			seedBps, seedRTT, onServerSafeBW,
		)
		activeCC.Store(cc)
		if cc != nil {
			l.lastCC.Store(cc)
			conn.SetQFastSafeRateHooks(cc.SafeBWBps, nil)
		} else {
			if prevCC != nil {
				l.lastCC.CompareAndSwap(prevCC, nil)
			}
			conn.SetQFastSafeRateHooks(nil, nil)
		}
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
	raw, err := io.ReadAll(io.LimitReader(ust, maxControlFrameBytes+1))
	if err != nil {
		return clientProfile{}, err
	}
	return decodeClientProfile(raw)
}

// Listen binds a UDP socket and starts a QFAST V2 QUIC-PSK listener.
func Listen(
	ctx context.Context, address net.Address, port net.Port,
	streamSettings *internet.MemoryStreamConfig, handler internet.ConnHandler,
) (internet.Listener, error) {
	if address.Family().IsDomain() {
		return nil, errors.New("qfastv2: listen address cannot be a domain")
	}
	cfg, psk := resolveConfigAndPSK(ctx, streamSettings)
	validator := ValidatorFromContext(ctx)
	if validator == nil && psk == "" {
		return nil, errors.New("qfastv2: psk is required on inbound")
	}
	rawPkt, err := internet.ListenSystemUDP(
		ctx, &net.UDPAddr{IP: address.IP(), Port: int(port)}, streamSettings.SocketSettings,
	)
	if err != nil {
		return nil, err
	}
	pskCfg, tr := openQUICStack(rawPkt, cfg, psk, validator, true)
	ln, err := tr.ListenPSK(pskCfg, cfg.BuildQUICConfig(true))
	if err != nil {
		_ = tr.Close()
		_ = rawPkt.Close()
		return nil, err
	}
	l := &Listener{
		ctx: ctx, config: cfg, validator: validator, addConn: handler, rawConn: rawPkt,
		tr: tr, listener: ln, conns: make(map[*quic.Conn]struct{}), resume: newServerResumeCache(),
		stopStats: make(chan struct{}),
	}
	l.statsDone = startStatsExporter("server", "server:"+ln.Addr().String(), l.stopStats, l.snapshotStats,
		func() (bbrv3.Stats, bool) {
			if cc := l.lastCC.Load(); cc != nil {
				return cc.Snapshot(), true
			}
			return bbrv3.Stats{}, false
		})
	go l.acceptLoop()
	return l, nil
}
