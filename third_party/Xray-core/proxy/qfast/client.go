package qfast

import (
	"bytes"
	"context"
	"encoding/binary"
	goerrors "errors"
	"io"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	qfasttr "github.com/xtls/xray-core/transport/internet/qfast"
	"github.com/xtls/xray-core/transport/internet/stat"
)

const firstPayloadWait = 25 * time.Millisecond

func extractQFastContext(ctx context.Context, cfgPSK, role string) (policy.Manager, string, error) {
	p := core.MustFromContext(ctx).GetFeature(policy.ManagerType()).(policy.Manager)
	ss, _ := session.StreamSettingsFromContext(ctx).(*internet.MemoryStreamConfig)
	if ss == nil {
		return nil, "", errors.New("qfast: streamSettings missing")
	}
	tcfg, ok := ss.ProtocolSettings.(*qfasttr.Config)
	if !ok {
		return nil, "", errors.New("qfast: ", role, " requires network \"qfast\"")
	}
	if cfgPSK == "" && tcfg != nil {
		cfgPSK = tcfg.Psk
	}
	if cfgPSK == "" {
		return nil, "", errors.New("qfast: psk password is required")
	}
	return p, cfgPSK, nil
}

// Client is the qfast outbound proxy handler.
type Client struct {
	server        *protocol.ServerSpec
	psk           string
	policyManager policy.Manager
	nextPktID     atomic.Uint32
}

// NewClient constructs a qfast outbound handler from ClientConfig.
func NewClient(ctx context.Context, config *ClientConfig) (*Client, error) {
	p, psk, err := extractQFastContext(ctx, config.Psk, "outbound")
	if err != nil {
		return nil, err
	}
	if config.Server == nil {
		return nil, errors.New("qfast: server address is required")
	}
	server, err := protocol.NewServerSpecFromPB(config.Server)
	if err != nil {
		return nil, errors.New("qfast: invalid server spec").Base(err)
	}
	return &Client{server: server, psk: psk, policyManager: p}, nil
}

// Process tunnels an outbound TCP stream or UDP datagram session through qfast.
func (c *Client) Process(ctx context.Context, link *transport.Link, dialer internet.Dialer) error {
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]
	if !ob.Target.IsValid() {
		return errors.New("qfast: target not specified")
	}
	ob.Name = "qfast"
	ob.CanSpliceCopy = 3
	target := ob.Target
	isUDP := target.Network == net.Network_UDP

	dialCtx := qfasttr.ContextWithPSK(qfasttr.ContextWithDatagram(ctx, isUDP), c.psk)
	conn, err := dialer.Dial(dialCtx, c.server.Destination)
	if err != nil {
		return errors.New("qfast: failed to dial server").Base(err)
	}
	defer func() { _ = conn.Close() }()
	errors.LogInfo(ctx, "tunneling request to ", target, " via qfast:", c.server.Destination.NetAddr())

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

	var req, resp func() error
	switch target.Network {
	case net.Network_UDP:
		if _, ok := stat.TryUnwrapStatsConn(conn).(*qfasttr.DatagramConn); !ok {
			return errors.New("qfast: udp requires qfast datagram transport")
		}
		req = func() error {
			defer timer.SetTimeout(sp.Timeouts.DownlinkOnly)
			w := &udpWriter{writer: conn, dest: target, nextPktID: &c.nextPktID}
			return buf.Copy(link.Reader, w, buf.UpdateActivity(timer))
		}
		resp = func() error {
			defer timer.SetTimeout(sp.Timeouts.UplinkOnly)
			return buf.Copy(&udpReader{reader: conn}, link.Writer, buf.UpdateActivity(timer))
		}
	case net.Network_TCP:
		req = func() error { return c.copyTCPRequest(conn, target, link.Reader, timer, sp) }
		resp = func() error {
			defer timer.SetTimeout(sp.Timeouts.UplinkOnly)
			return buf.Copy(buf.NewReader(conn), link.Writer, buf.UpdateActivity(timer))
		}
	default:
		return nil
	}

	if err := task.Run(runCtx, req, task.OnSuccess(resp, task.Close(link.Writer))); err != nil {
		return errors.New("qfast: connection ends").Base(err)
	}
	return nil
}

func (c *Client) copyTCPRequest(
	conn stat.Connection, target net.Destination,
	reader buf.Reader, timer *signal.ActivityTimer, sp policy.Session,
) (retErr error) {
	defer timer.SetTimeout(sp.Timeouts.DownlinkOnly)
	defer func() {
		if retErr != nil {
			abortStreamWrite(conn)
		}
	}()

	var hdrStack [300]byte
	addrBytes, err := AppendAddress(hdrStack[:0], target)
	if err != nil {
		return err
	}
	// Coalesce the destination header with the first payload chunk to save a round-trip frame.
	var firstMB buf.MultiBuffer
	var readErr error
	if tr, ok := reader.(buf.TimeoutReader); ok {
		if firstMB, readErr = tr.ReadMultiBufferTimeout(firstPayloadWait); readErr == buf.ErrReadTimeout {
			readErr = nil
		}
	}
	rawWriter := buf.NewWriter(conn)
	if firstMB.IsEmpty() {
		if err := buf.WriteAllBytes(conn, addrBytes, nil); err != nil {
			return err
		}
	} else {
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
	}
	if readErr == nil {
		if err := buf.Copy(reader, rawWriter, buf.UpdateActivity(timer)); err != nil {
			return err
		}
	} else if readErr != io.EOF {
		return readErr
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
	if w.maxDatagramSize > 32 {
		return w.maxDatagramSize
	}
	if !w.probedMax {
		w.probedMax = true
		target := any(w.writer)
		if sc, ok := w.writer.(stat.Connection); ok {
			target = stat.TryUnwrapStatsConn(sc)
		}
		if mds, ok := target.(interface{ MaxDatagramSize() int }); ok {
			if ms := mds.MaxDatagramSize(); ms > 32 {
				w.maxDatagramSize = ms
			}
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
	for fi := 0; fi < count; fi++ {
		w.buf[6] = uint8(fi)
		n := hdrLen + copy(w.buf[hdrLen:], full[fi*maxPay:min((fi+1)*maxPay, len(full))])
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
			ready := r.df.Feed(&UDPMessage{
				SessionID: binary.BigEndian.Uint32(pkt[0:4]),
				PacketID:  binary.BigEndian.Uint16(pkt[4:6]),
				FragID:    fragID,
				FragCount: fragCount,
				Dest:      dest,
				Data:      data,
			})
			if ready == nil {
				continue
			}
			b := buf.FromBytes(ready.Data)
			d := ready.Dest
			b.UDP = &d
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

func init() {
	common.Must(common.RegisterConfig(
		(*ClientConfig)(nil),
		func(ctx context.Context, config interface{}) (interface{}, error) {
			return NewClient(ctx, config.(*ClientConfig))
		},
	))
}
