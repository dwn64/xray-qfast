package qfastv2

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/app/policy"
	proxyman "github.com/xtls/xray-core/app/proxyman/inbound"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core/runtime"
	qfasttr "github.com/xtls/xray-core/transport/internet/qfastv2"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// Server is the qfast inbound proxy handler.
type Server struct {
	psk           string
	validator     *Validator
	policyManager *policy.Instance
	nextPktID     atomic.Uint32
}

// NewServer constructs a qfast inbound handler from ServerConfig.
func NewServer(ctx context.Context, config *ServerConfig) (*Server, error) {
	parent := proxyman.FromContext(ctx)
	instance := runtime.MustFromContext(ctx)
	if parent == nil {
		return nil, errors.New("qfastv2: inbound handler context missing")
	}
	if config.HasUsers || len(config.Users) > 0 {
		if parent.StreamSettings == nil {
			return nil, errors.New("qfastv2: streamSettings missing")
		}
		if _, ok := parent.StreamSettings.ProtocolSettings.(*qfasttr.Config); !ok {
			return nil, errors.New("qfastv2: inbound requires network \"qfastv2\"")
		}
		validator := NewValidator(ctx)
		for _, user := range config.Users {
			u, err := user.ToMemoryUser()
			if err != nil {
				return nil, errors.New("qfastv2: failed to parse user ", user.GetEmail()).Base(err)
			}
			if err := validator.Add(u); err != nil {
				return nil, errors.New("qfastv2: failed to add user ", u.Email).Base(err)
			}
		}
		return &Server{validator: validator, policyManager: instance.Policy}, nil
	}
	psk, err := extractQFastPSK(parent.StreamSettings, config.Psk, "inbound")
	if err != nil {
		return nil, err
	}
	return &Server{psk: psk, policyManager: instance.Policy}, nil
}

func (s *Server) QFastPSK() string { return s.psk }
func (s *Server) ListenerContext(ctx context.Context) context.Context {
	if s.validator != nil {
		return qfasttr.ContextWithValidator(ctx, s.validator)
	}
	return qfasttr.ContextWithPSK(ctx, s.psk)
}
func (s *Server) Network() []net.Network { return []net.Network{net.Network_TCP} }

// AddUser implements proxy.UserManager.AddUser().
func (s *Server) AddUser(ctx context.Context, user *protocol.MemoryUser) error {
	if s.validator == nil {
		return errors.New("qfastv2: inbound is in single-psk mode; configure clients/users for user management")
	}
	return s.validator.Add(user)
}

// RemoveUser implements proxy.UserManager.RemoveUser().
func (s *Server) RemoveUser(ctx context.Context, email string) error {
	if s.validator == nil {
		return errors.New("qfastv2: inbound is in single-psk mode; configure clients/users for user management")
	}
	return s.validator.DelByEmail(email)
}

// GetUser implements proxy.UserManager.GetUser().
func (s *Server) GetUser(ctx context.Context, email string) *protocol.MemoryUser {
	if s.validator == nil {
		return nil
	}
	return s.validator.GetByEmail(email)
}

// GetUsers implements proxy.UserManager.GetUsers().
func (s *Server) GetUsers(ctx context.Context) []*protocol.MemoryUser {
	if s.validator == nil {
		return nil
	}
	return s.validator.GetAll()
}

// GetUsersCount implements proxy.UserManager.GetUsersCount().
func (s *Server) GetUsersCount(context.Context) int64 {
	if s.validator == nil {
		return 0
	}
	return s.validator.GetCount()
}

// Process dispatches an accepted TCP stream or UDP datagram session.
func (s *Server) Process(
	ctx context.Context, network net.Network, conn stat.Connection, dispatcher routing.Dispatcher,
) error {
	inbound := session.InboundFromContext(ctx)
	inbound.Name = "qfastv2"
	inbound.CanSpliceCopy = 3
	inbound.User = &protocol.MemoryUser{}
	if user := qfasttr.UserFromContext(ctx); user != nil {
		inbound.User = user
	}

	if _, ok := stat.TryUnwrapStatsConn(conn).(*qfasttr.DatagramConn); ok {
		r := &udpReader{reader: conn}
		mb, err := r.ReadMultiBuffer()
		if err != nil {
			return err
		}
		r.firstBuf = mb[0]
		dest := *mb[0].UDP
		ctx = log.ContextWithAccessMessage(ctx, &log.AccessMessage{
			From:   conn.RemoteAddr(),
			To:     dest,
			Status: log.AccessAccepted,
			Email:  inbound.User.Email,
		})
		errors.LogInfo(ctx, "tunneling request to ", dest)
		w := &udpWriter{writer: conn, dest: dest, nextPktID: &s.nextPktID}
		return dispatcher.DispatchLink(ctx, dest, &buf.Link{Reader: r, Writer: w})
	}

	sessionPolicy := s.policyManager.ForLevel(inbound.User.Level)
	_ = conn.SetReadDeadline(time.Now().Add(sessionPolicy.Timeouts.Handshake))
	dest, firstBuf, err := readAddressAndFirstBuffer(conn, net.Network_TCP)
	if err != nil {
		log.Record(&log.AccessMessage{From: conn.RemoteAddr(), Status: log.AccessRejected, Reason: err, Email: inbound.User.Email})
		return errors.New("qfastv2: failed to read target address from ", conn.RemoteAddr()).Base(err)
	}
	_ = conn.SetReadDeadline(time.Time{})
	ctx = log.ContextWithAccessMessage(ctx, &log.AccessMessage{
		From:   conn.RemoteAddr(),
		To:     dest,
		Status: log.AccessAccepted,
		Email:  inbound.User.Email,
	})
	errors.LogInfo(ctx, "tunneling request to ", dest)
	reader := buf.NewReader(conn)
	if firstBuf != nil {
		reader = &buf.BufferedReader{Reader: reader, Buffer: buf.MultiBuffer{firstBuf}}
	}
	link := &buf.Link{Reader: reader, Writer: buf.NewWriter(conn)}
	if err = dispatcher.DispatchLink(ctx, dest, link); err != nil || ctx.Err() != nil {
		abortStreamWrite(conn)
	}
	return err
}
