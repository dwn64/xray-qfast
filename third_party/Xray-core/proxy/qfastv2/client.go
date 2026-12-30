package qfastv2

import (
	"bytes"
	"context"
	"encoding/binary"
	goerrors "errors"
	"io"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/app/policy"
	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/core/runtime"
	"github.com/xtls/xray-core/internal/quicpsk"
	"github.com/xtls/xray-core/transport/internet"
	qfasttr "github.com/xtls/xray-core/transport/internet/qfastv2"
	"github.com/xtls/xray-core/transport/internet/stat"
)

const (
	// 4ms captures local-inbound client-first payloads (TLS ClientHello / HTTP) for 0-RTT
	// coalescing while avoiding a 25ms stall on server-first protocols (SSH/MySQL/SMTP).
	firstPayloadWait     = 4 * time.Millisecond
	maxRetryFirstPayload = 16 * 1024
	preRespPollInit      = 25 * time.Millisecond
	preRespPollMax       = 100 * time.Millisecond
)

var errRetryAbort = goerrors.New("qfastv2: abort attempt for 0-RTT retry")

type interruptibleErrReader interface {
	ReturnAnError(error)
	Recover() error
}

const (
	retryWaitIdle int32 = iota
	retryWaitReading
	retryWaitConsumed
	retryWaitAborted
)

func extractQFastPSK(ss *internet.MemoryStreamConfig, cfgPSK, role string) (string, error) {
	if ss == nil {
		return "", errors.New("qfastv2: streamSettings missing")
	}
	tcfg, ok := ss.ProtocolSettings.(*qfasttr.Config)
	if !ok {
		return "", errors.New("qfastv2: ", role, " requires network \"qfastv2\"")
	}
	if cfgPSK == "" && tcfg != nil {
		cfgPSK = tcfg.Psk
	}
	if cfgPSK == "" {
		return "", errors.New("qfastv2: psk password is required")
	}
	return cfgPSK, nil
}

// Client is the qfast outbound proxy handler.
type Client struct {
	parent        *proxyman.Handler
	server        *protocol.ServerSpec
	psk           string
	policyManager *policy.Instance
	nextPktID     atomic.Uint32
}

// NewClient constructs a qfast outbound handler from ClientConfig.
func NewClient(ctx context.Context, config *ClientConfig) (*Client, error) {
	parent := proxyman.FromContext(ctx)
	instance := runtime.MustFromContext(ctx)
	if parent == nil {
		return nil, errors.New("qfastv2: outbound handler context missing")
	}
	psk, err := extractQFastPSK(parent.StreamSettings, config.Psk, "outbound")
	if err != nil {
		return nil, err
	}
	if config.Server == nil {
		return nil, errors.New("qfastv2: server address is required")
	}
	server, err := protocol.NewServerSpecFromPB(config.Server)
	if err != nil {
		return nil, errors.New("qfastv2: invalid server spec").Base(err)
	}
	return &Client{parent: parent, server: server, psk: psk, policyManager: instance.Policy}, nil
}

// Process tunnels an outbound TCP stream or UDP datagram session through qfast.
func (c *Client) Process(ctx context.Context, link *buf.Link) error {
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]
	if !ob.Target.IsValid() {
		return errors.New("qfastv2: target not specified")
	}
	ob.Name = "qfastv2"
	ob.CanSpliceCopy = 3
	target := ob.Target
	isUDP := target.Network == net.Network_UDP

	dialCtx := qfasttr.ContextWithPSK(qfasttr.ContextWithDatagram(ctx, isUDP), c.psk)
	sp := c.policyManager.ForLevel(0)
	baseCtx, cancel := context.WithCancel(ctx)
	runCtx := baseCtx
	if session.TimeoutOnlyFromContext(ctx) {
		var bgCancel context.CancelFunc
		runCtx, bgCancel = context.WithCancel(context.Background())
		origCancel := cancel
		cancel = func() {
			origCancel()
			bgCancel()
		}
	}
	timer := signal.CancelAfterInactivity(baseCtx, cancel, sp.Timeouts.ConnectionIdle)
	defer timer.SetTimeout(0)

	switch target.Network {
	case net.Network_UDP:
		conn, err := c.parent.Transport.Dial(dialCtx, c.server.Destination)
		if err != nil {
			return errors.New("qfastv2: failed to dial server").Base(err)
		}
		conn = c.parent.WrapStatConn(conn)
		defer func() { _ = conn.Close() }()
		errors.LogInfo(ctx, "tunneling request to ", target, " via qfastv2:", c.server.Destination.NetAddr())
		if _, ok := stat.TryUnwrapStatsConn(conn).(*qfasttr.DatagramConn); !ok {
			return errors.New("qfastv2: udp requires qfastv2 datagram transport")
		}
		req := func() error {
			defer timer.SetTimeout(sp.Timeouts.DownlinkOnly)
			w := &udpWriter{writer: conn, dest: target, nextPktID: &c.nextPktID}
			return buf.Copy(link.Reader, w, buf.UpdateActivity(timer))
		}
		resp := func() error {
			defer timer.SetTimeout(sp.Timeouts.UplinkOnly)
			return buf.Copy(&udpReader{reader: conn}, link.Writer, buf.UpdateActivity(timer))
		}
		if err := task.Run(runCtx, req, task.OnSuccess(resp, task.Close(link.Writer))); err != nil {
			return errors.New("qfastv2: connection ends").Base(err)
		}
		return nil
	case net.Network_TCP:
		return c.processTCP(ctx, runCtx, dialCtx, target, link, timer, sp)
	default:
		return nil
	}
}

func isRetryableDeadConnErr(err error) bool {
	if err == nil {
		return false
	}
	var resetErr *quic.StatelessResetError
	if goerrors.As(err, &resetErr) {
		return true
	}
	var idleErr *quic.IdleTimeoutError
	return goerrors.As(err, &idleErr)
}

type countingWriter struct {
	writer buf.Writer
	bytes  *atomic.Int64
}

func (w *countingWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	n := int64(mb.Len())
	err := w.writer.WriteMultiBuffer(mb)
	if n > 0 {
		w.bytes.Add(n)
	}
	return err
}

func isServerFirstTCPPort(port net.Port) bool {
	switch uint16(port) {
	case 21, 22, 25, 110, 143, 587, 3306, 5432:
		return true
	default:
		return false
	}
}

func (c *Client) processTCP(
	ctx, runCtx, dialCtx context.Context, target net.Destination,
	link *buf.Link, timer *signal.ActivityTimer, sp policy.Session,
) error {
	var hdrStack [300]byte
	addrBytes, err := AppendAddress(hdrStack[:0], target)
	if err != nil {
		return err
	}

	// Read and optionally buffer the first payload chunk before dialing so that if
	// the reused QUIC connection turns out to be dead (StatelessReset / IdleTimeout
	// before any server response arrives), we can transparently redial 0-RTT once.
	// Known server-first protocols (SSH/SMTP/IMAP/POP3/FTP/MySQL/PostgreSQL) use a
	// non-blocking 0ms poll to eliminate the guaranteed 4ms timeout while preserving retry.
	var firstMB buf.MultiBuffer
	var readErr error
	tr, isTimeoutReader := link.Reader.(buf.TimeoutReader)
	if isTimeoutReader {
		waitDur := firstPayloadWait
		if isServerFirstTCPPort(target.Port) {
			waitDur = 0
		}
		if firstMB, readErr = tr.ReadMultiBufferTimeout(waitDur); readErr == buf.ErrReadTimeout {
			readErr = nil
		}
	}
	firstEOF := readErr == io.EOF
	var firstPayload []byte
	canRetry := false
	if isTimeoutReader && (readErr == nil || firstEOF) {
		if firstMB.IsEmpty() {
			canRetry = true
		} else if n := int(firstMB.Len()); n <= maxRetryFirstPayload {
			firstPayload = make([]byte, n)
			firstMB.Copy(firstPayload)
			buf.ReleaseMulti(firstMB)
			firstMB = nil
			canRetry = true
		}
	}

	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			timer.SetTimeout(sp.Timeouts.ConnectionIdle)
			timer.Update()
		}
		conn, derr := c.parent.Transport.Dial(dialCtx, c.server.Destination)
		if derr != nil {
			buf.ReleaseMulti(firstMB)
			return errors.New("qfastv2: failed to dial server").Base(derr)
		}
		conn = c.parent.WrapStatConn(conn)
		errors.LogInfo(ctx, "tunneling request to ", target, " via qfastv2:", c.server.Destination.NetAddr())

		var respBytes atomic.Int64
		var consumedMore atomic.Bool
		var sawEOF atomic.Bool
		var waitState atomic.Int32
		var abortedMB buf.MultiBuffer
		er, hasErrReader := link.Reader.(interruptibleErrReader)
		stopPolling := make(chan struct{})
		reqDone := make(chan struct{})
		attemptCanRetry := attempt == 0 && canRetry
		attemptFirstMB := firstMB
		firstMB = nil

		req := func() error {
			defer close(reqDone)
			return c.copyTCPRequestAttempt(
				conn, addrBytes, firstPayload, attemptFirstMB, readErr, firstEOF,
				link.Reader, tr, er, hasErrReader, timer, sp, attemptCanRetry,
				&respBytes, &consumedMore, &sawEOF, &waitState, &abortedMB, stopPolling,
			)
		}
		resp := func() error {
			cw := &countingWriter{writer: link.Writer, bytes: &respBytes}
			rerr := buf.Copy(buf.NewReader(conn), cw, buf.UpdateActivity(timer))
			if rerr == nil || !attemptCanRetry || respBytes.Load() > 0 || !isRetryableDeadConnErr(rerr) {
				timer.SetTimeout(sp.Timeouts.UplinkOnly)
			}
			return rerr
		}

		runErr := task.Run(runCtx, req, task.OnSuccess(resp, task.Close(link.Writer)))
		if runErr == nil {
			_ = conn.Close()
			return nil
		}

		close(stopPolling)
		_ = conn.Close()
		if attemptCanRetry && respBytes.Load() == 0 && isRetryableDeadConnErr(runErr) &&
			ctx.Err() == nil && runCtx.Err() == nil {
			if hasErrReader {
				// Event-driven cancellation: wake blocked ReadMultiBuffer() immediately without polling.
				if !waitState.CompareAndSwap(retryWaitIdle, retryWaitAborted) &&
					waitState.CompareAndSwap(retryWaitReading, retryWaitAborted) {
					er.ReturnAnError(errRetryAbort)
				}
			}
			<-reqDone
			if hasErrReader {
				_ = er.Recover()
			}
			if !consumedMore.Load() {
				if sawEOF.Load() {
					firstEOF = true
				}
				if !abortedMB.IsEmpty() {
					firstMB = abortedMB
					abortedMB = nil
				}
				continue
			}
			buf.ReleaseMulti(abortedMB)
		}
		return errors.New("qfastv2: connection ends").Base(runErr)
	}
	return errors.New("qfastv2: connection ends")
}

func (c *Client) copyTCPRequestAttempt(
	conn stat.Connection, addrBytes, firstPayload []byte, firstMB buf.MultiBuffer,
	readErr error, firstEOF bool, reader buf.Reader, tr buf.TimeoutReader,
	er interruptibleErrReader, hasErrReader bool,
	timer *signal.ActivityTimer, sp policy.Session,
	pollUntilFirstResp bool, respBytes *atomic.Int64, consumedMore, sawEOF *atomic.Bool,
	waitState *atomic.Int32, abortedMB *buf.MultiBuffer, stopPolling <-chan struct{},
) (retErr error) {
	abortedForRetry := false
	defer func() {
		if !abortedForRetry {
			timer.SetTimeout(sp.Timeouts.DownlinkOnly)
		}
		if retErr != nil {
			abortStreamWrite(conn)
		}
	}()

	rawWriter := buf.NewWriter(conn)
	if len(firstPayload) > 0 {
		bw := buf.NewBufferedWriter(rawWriter)
		if _, err := bw.Write(addrBytes); err != nil {
			buf.ReleaseMulti(firstMB)
			return err
		}
		if _, err := bw.Write(firstPayload); err != nil {
			buf.ReleaseMulti(firstMB)
			return err
		}
		if !firstMB.IsEmpty() {
			if err := bw.WriteMultiBuffer(firstMB); err != nil {
				return err
			}
		}
		timer.Update()
		if err := bw.SetBuffered(false); err != nil {
			return err
		}
	} else if !firstMB.IsEmpty() {
		bw := buf.NewBufferedWriter(rawWriter)
		if _, err := bw.Write(addrBytes); err != nil {
			buf.ReleaseMulti(firstMB)
			return err
		}
		if err := bw.WriteMultiBuffer(firstMB); err != nil {
			return err
		}
		timer.Update()
		if err := bw.SetBuffered(false); err != nil {
			return err
		}
	} else {
		if err := buf.WriteAllBytes(conn, addrBytes, nil); err != nil {
			return err
		}
	}

	if firstEOF {
		closeStreamWrite(conn)
		return nil
	}
	if readErr != nil {
		return readErr
	}

	// Until the server sends its first response byte (or the client writes more data),
	// wait cleanly so a pre-response StatelessReset can cancel attempt 0 without racing on link.Reader.
	if pollUntilFirstResp {
		if hasErrReader {
			if !waitState.CompareAndSwap(retryWaitIdle, retryWaitReading) {
				abortedForRetry = true
				return nil
			}
			mb, rerr := reader.ReadMultiBuffer()
			if goerrors.Is(rerr, errRetryAbort) {
				buf.ReleaseMulti(mb)
				abortedForRetry = true
				return nil
			}
			if !waitState.CompareAndSwap(retryWaitReading, retryWaitConsumed) {
				// Main goroutine already aborted attempt 0 for 0-RTT retry: preserve any read bytes/EOF.
				if !mb.IsEmpty() {
					*abortedMB = mb
				}
				if rerr == io.EOF {
					sawEOF.Store(true)
				} else if rerr != nil {
					consumedMore.Store(true)
					return rerr
				}
				abortedForRetry = true
				return nil
			}
			if !mb.IsEmpty() {
				consumedMore.Store(true)
				timer.Update()
				if werr := rawWriter.WriteMultiBuffer(mb); werr != nil {
					return werr
				}
			}
			if rerr == io.EOF {
				sawEOF.Store(true)
				closeStreamWrite(conn)
				return nil
			}
			if rerr != nil {
				consumedMore.Store(true)
				return rerr
			}
		} else if tr != nil {
			pollWait := preRespPollInit
			for respBytes.Load() == 0 {
				select {
				case <-stopPolling:
					abortedForRetry = true
					return nil
				default:
				}
				mb, rerr := tr.ReadMultiBufferTimeout(pollWait)
				if rerr == buf.ErrReadTimeout {
					pollWait = min(pollWait*2, preRespPollMax)
					continue
				}
				if !mb.IsEmpty() {
					consumedMore.Store(true)
					timer.Update()
					if werr := rawWriter.WriteMultiBuffer(mb); werr != nil {
						return werr
					}
					break
				}
				if rerr == io.EOF {
					sawEOF.Store(true)
					closeStreamWrite(conn)
					return nil
				}
				if rerr != nil {
					consumedMore.Store(true)
					return rerr
				}
			}
			select {
			case <-stopPolling:
				abortedForRetry = true
				return nil
			default:
			}
		}
	}

	if err := buf.Copy(reader, rawWriter, buf.UpdateActivity(timer)); err != nil {
		return err
	}
	closeStreamWrite(conn)
	return nil
}

func closeStreamWrite(conn stat.Connection) {
	if cw, ok := stat.TryUnwrapStatsConn(conn).(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

func abortStreamWrite(conn stat.Connection) {
	if aw, ok := stat.TryUnwrapStatsConn(conn).(interface{ AbortWrite() }); ok {
		aw.AbortWrite()
	}
}

type udpWriter struct {
	writer          io.Writer
	dest            net.Destination
	nextPktID       *atomic.Uint32
	mdsProvider     interface{ MaxDatagramSize() int }
	maxDatagramSize int
	probedMax       bool
	lastDest        net.Destination
	lastAddrRaw     [maxDomainLen + 4]byte
	lastAddrLen     int
	buf             [buf.Size + 320]byte
}

func (w *udpWriter) encodeAddrCached(dest net.Destination) ([]byte, error) {
	if w.lastAddrLen > 0 && dest == w.lastDest {
		return w.lastAddrRaw[:w.lastAddrLen], nil
	}
	s, err := AppendAddress(w.lastAddrRaw[:0], dest)
	if err != nil {
		w.lastAddrLen = 0
		return nil, err
	}
	w.lastDest = dest
	w.lastAddrLen = len(s)
	return w.lastAddrRaw[:w.lastAddrLen], nil
}

func (w *udpWriter) resolveMaxDatagramSize() int {
	if !w.probedMax {
		w.probedMax = true
		target := any(w.writer)
		if sc, ok := w.writer.(stat.Connection); ok {
			target = stat.TryUnwrapStatsConn(sc)
		}
		if mds, ok := target.(interface{ MaxDatagramSize() int }); ok {
			w.mdsProvider = mds
		}
	}
	// Dynamically query active QUIC MaxDatagramSize so DPLPMTUD growth (1200 -> 1452)
	// immediately avoids fragmenting normal 1200-1380B UDP packets.
	if w.mdsProvider != nil {
		if ms := w.mdsProvider.MaxDatagramSize(); ms > 32 {
			return ms
		}
	}
	return w.maxDatagramSize
}

func (w *udpWriter) writeFragmented(maxSize int, dest net.Destination, full []byte) error {
	if len(full) > maxUDPAssembledBytes {
		return nil
	}
	addrBytes, err := w.encodeAddrCached(dest)
	hdrLen := 8 + len(addrBytes)
	maxPay := min(maxSize-hdrLen, len(w.buf)-hdrLen)
	if err != nil || maxPay <= 0 {
		return nil
	}
	count := (len(full) + maxPay - 1) / maxPay
	if count <= 0 || count > maxUDPFragments {
		return nil
	}
	pktID := uint16(w.nextPktID.Add(1))
	if pktID == 0 {
		pktID = uint16(w.nextPktID.Add(1))
	}
	binary.BigEndian.PutUint32(w.buf[0:4], 0)
	binary.BigEndian.PutUint16(w.buf[4:6], pktID)
	w.buf[7] = uint8(count)
	copy(w.buf[8:], addrBytes)
	// Balanced fragmentation: split evenly across count fragments so the tail fragment
	// does not shrink below FEC SmallThreshold and get routed into a separate FEC bucket.
	baseChunk := len(full) / count
	rem := len(full) % count
	off := 0
	for fi := 0; fi < count; fi++ {
		chunkLen := baseChunk
		if fi < rem {
			chunkLen++
		}
		w.buf[6] = uint8(fi)
		n := hdrLen + copy(w.buf[hdrLen:], full[off:off+chunkLen])
		off += chunkLen
		if _, werr := w.writer.Write(w.buf[:n]); werr != nil {
			return werr
		}
	}
	return nil
}

func (w *udpWriter) writeOne(dest net.Destination, data []byte) error {
	if len(data) > maxUDPAssembledBytes {
		return nil
	}
	addrBytes, err := w.encodeAddrCached(dest)
	if err != nil {
		return nil
	}
	hdrLen := 8 + len(addrBytes)
	totalLen := hdrLen + len(data)
	if maxSz := w.resolveMaxDatagramSize(); maxSz > 32 && totalLen > maxSz {
		return w.writeFragmented(maxSz, dest, data)
	}
	var out []byte
	if totalLen <= len(w.buf) {
		out = w.buf[:totalLen]
	} else {
		out = make([]byte, totalLen)
	}
	clear(out[:7])
	out[7] = 1
	copy(out[8:hdrLen], addrBytes)
	copy(out[hdrLen:], data)
	if _, err = w.writer.Write(out); err != nil {
		var tooLarge *qfasttr.DatagramTooLargeError
		if goerrors.As(err, &tooLarge) && tooLarge.MaxSize > 32 {
			w.maxDatagramSize = tooLarge.MaxSize
			return w.writeFragmented(tooLarge.MaxSize, dest, data)
		}
		return err
	}
	return nil
}

func (w *udpWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	for i, b := range mb {
		dest := w.dest
		if b.UDP != nil {
			dest = *b.UDP
		}
		if err := w.writeOne(dest, b.Bytes()); err != nil {
			buf.ReleaseMulti(mb[i:])
			return err
		}
		b.Release()
	}
	return nil
}

type udpReader struct {
	reader      io.Reader
	df          Defragger
	firstBuf    *buf.Buffer
	lastAddrRaw [maxDomainLen + 4]byte
	lastAddrLen int
	lastDest    net.Destination
	pktBuf      [2048]byte
}

func (r *udpReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if r.firstBuf != nil {
		mb := buf.MultiBuffer{r.firstBuf}
		r.firstBuf = nil
		return mb, nil
	}
	for {
		n, err := r.reader.Read(r.pktBuf[:])
		if err != nil {
			return nil, err
		}
		if n < 12 {
			continue
		}
		pkt := r.pktBuf[:n]
		fragID, fragCount := pkt[6], pkt[7]
		if fragCount == 0 || fragID >= fragCount {
			continue
		}
		need, aerr := addrWireLen(pkt[8:])
		if aerr != nil || n < 8+need {
			continue
		}
		var dest net.Destination
		if r.lastAddrLen == need && bytes.Equal(pkt[8:8+need], r.lastAddrRaw[:need]) {
			dest = r.lastDest
		} else {
			var perr error
			dest, _, perr = ParseAddressBytes(pkt[8:8+need], net.Network_UDP)
			if perr != nil {
				continue
			}
			r.lastAddrLen = copy(r.lastAddrRaw[:], pkt[8:8+need])
			r.lastDest = dest
		}
		data := pkt[8+need:]
		if fragCount > 1 {
			b := r.df.FeedIntoBuffer(&UDPMessage{
				SessionID: binary.BigEndian.Uint32(pkt[0:4]),
				PacketID:  binary.BigEndian.Uint16(pkt[4:6]),
				FragID:    fragID,
				FragCount: fragCount,
				Dest:      dest,
				Data:      data,
			})
			if b == nil {
				continue
			}
			return buf.MultiBuffer{b}, nil
		}
		var b *buf.Buffer
		if len(data) <= buf.Size {
			b = buf.New()
		} else {
			b = buf.NewWithSize(int32(len(data)))
		}
		_, _ = b.Write(data)
		d := dest
		b.UDP = &d
		return buf.MultiBuffer{b}, nil
	}
}
