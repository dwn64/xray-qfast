package qfast

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
	qfasttr "github.com/xtls/xray-core/transport/internet/qfast"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// Server is the qfast inbound proxy handler.
type Server struct {
	psk           string
	policyManager policy.Manager
	nextPktID     atomic.Uint32
}

// NewServer constructs a qfast inbound handler from ServerConfig.
func NewServer(ctx context.Context, config *ServerConfig) (*Server, error) {
	p, psk, err := extractQFastContext(ctx, config.Psk, "inbound")
	if err != nil {
		return nil, err
	}
	return &Server{psk: psk, policyManager: p}, nil
}

func (s *Server) QFastPSK() string       { return s.psk }
func (s *Server) Network() []net.Network { return []net.Network{net.Network_TCP} }

// Process dispatches an accepted TCP stream or UDP datagram session.
func (s *Server) Process(
	ctx context.Context, network net.Network, conn stat.Connection, dispatcher routing.Dispatcher,
) error {
	inbound := session.InboundFromContext(ctx)
	inbound.Name = "qfast"
	inbound.CanSpliceCopy = 3
	inbound.User = &protocol.MemoryUser{}

	if _, ok := stat.TryUnwrapStatsConn(conn).(*qfasttr.DatagramConn); ok {
		r := &udpReader{reader: conn}
		mb, err := r.ReadMultiBuffer()
		if err != nil {
			return err
		}
		r.firstBuf = mb[0]
		dest := *mb[0].UDP
		w := &udpWriter{writer: conn, dest: dest, nextPktID: &s.nextPktID}
		return dispatcher.DispatchLink(ctx, dest, &transport.Link{Reader: r, Writer: w})
	}

	_ = conn.SetReadDeadline(time.Now().Add(s.policyManager.ForLevel(0).Timeouts.Handshake))
	dest, firstBuf, err := readAddressAndFirstBuffer(conn, net.Network_TCP)
	if err != nil {
		log.Record(&log.AccessMessage{From: conn.RemoteAddr(), Status: log.AccessRejected, Reason: err})
		return errors.New("qfast: failed to read target address from ", conn.RemoteAddr()).Base(err)
	}
	_ = conn.SetReadDeadline(time.Time{})
	ctx = log.ContextWithAccessMessage(ctx, &log.AccessMessage{
		From:   conn.RemoteAddr(),
		To:     dest,
		Status: log.AccessAccepted,
	})
	errors.LogInfo(ctx, "tunneling request to ", dest)
	reader := buf.NewReader(conn)
	if firstBuf != nil {
		reader = &buf.BufferedReader{Reader: reader, Buffer: buf.MultiBuffer{firstBuf}}
	}
	link := &transport.Link{Reader: reader, Writer: buf.NewWriter(conn)}
	if err = dispatcher.DispatchLink(ctx, dest, link); err != nil || ctx.Err() != nil {
		abortStreamWrite(conn)
	}
	return err
}

func init() {
	common.Must(common.RegisterConfig(
		(*ServerConfig)(nil),
		func(ctx context.Context, config interface{}) (interface{}, error) {
			return NewServer(ctx, config.(*ServerConfig))
		},
	))
}
