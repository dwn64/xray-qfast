package inbound

import (
	"context"
	"sync"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core/configpb"
)

// Manager manages all inbound handlers.
type Manager struct {
	access           sync.RWMutex
	untaggedHandlers []*AlwaysOnInboundHandler
	taggedHandlers   map[string]*AlwaysOnInboundHandler
	taggedOrder      []string
	running          bool
}

func startsBeforeOtherInbounds(h *AlwaysOnInboundHandler) bool {
	return h != nil && h.StartBeforeOtherInbounds()
}

// New returns a new Manager for inbound handlers.
func New(ctx context.Context, config *proxyman.InboundConfig) (*Manager, error) {
	m := &Manager{
		taggedHandlers: make(map[string]*AlwaysOnInboundHandler),
	}
	return m, nil
}

// AddHandler registers an inbound handler and starts it if the manager is already running.
func (m *Manager) AddHandler(ctx context.Context, handler *AlwaysOnInboundHandler) error {
	tag := handler.Tag
	m.access.Lock()
	if existing := m.taggedHandlers[tag]; existing != nil {
		m.access.Unlock()
		if existing != handler {
			if err := handler.Close(); err != nil {
				errors.LogWarningInner(ctx, err, "failed to close handler ", tag)
			}
		}
		return errors.New("existing tag found: " + tag)
	}
	defer m.access.Unlock()

	if len(tag) > 0 {
		m.taggedHandlers[tag] = handler
		m.taggedOrder = append(m.taggedOrder, tag)
	} else {
		m.untaggedHandlers = append(m.untaggedHandlers, handler)
	}

	if m.running {
		if err := handler.Start(); err != nil {
			if len(tag) > 0 {
				delete(m.taggedHandlers, tag)
				m.removeTaggedOrderLocked(tag)
			} else {
				m.untaggedHandlers = m.untaggedHandlers[:len(m.untaggedHandlers)-1]
			}
			if err := handler.Close(); err != nil {
				errors.LogWarningInner(ctx, err, "failed to close handler ", tag)
			}
			return err
		}
	}

	return nil
}

func (m *Manager) removeTaggedOrderLocked(tag string) {
	for i, existing := range m.taggedOrder {
		if existing == tag {
			m.taggedOrder = append(m.taggedOrder[:i], m.taggedOrder[i+1:]...)
			return
		}
	}
}

// GetHandler returns the registered inbound handler with the given tag.
func (m *Manager) GetHandler(ctx context.Context, tag string) (*AlwaysOnInboundHandler, error) {
	m.access.RLock()
	defer m.access.RUnlock()

	handler, found := m.taggedHandlers[tag]
	if !found {
		return nil, errors.New("handler not found: ", tag)
	}
	return handler, nil
}

// RemoveHandler closes and unregisters the inbound handler with the given tag.
func (m *Manager) RemoveHandler(ctx context.Context, tag string) error {
	if tag == "" {
		return common.ErrNoClue
	}

	m.access.Lock()
	defer m.access.Unlock()

	if handler, found := m.taggedHandlers[tag]; found {
		if err := handler.Close(); err != nil {
			errors.LogWarningInner(ctx, err, "failed to close handler ", tag)
		}
		delete(m.taggedHandlers, tag)
		m.removeTaggedOrderLocked(tag)
		return nil
	}

	return common.ErrNoClue
}

// ListHandlers returns all registered inbound handlers.
func (m *Manager) ListHandlers(ctx context.Context) []*AlwaysOnInboundHandler {
	m.access.RLock()
	defer m.access.RUnlock()

	response := make([]*AlwaysOnInboundHandler, len(m.untaggedHandlers))
	copy(response, m.untaggedHandlers)

	for _, v := range m.taggedHandlers {
		response = append(response, v)
	}

	return response
}

func (m *Manager) orderedHandlersLocked() []*AlwaysOnInboundHandler {
	all := make([]*AlwaysOnInboundHandler, 0, len(m.taggedHandlers)+len(m.untaggedHandlers))
	for _, tag := range m.taggedOrder {
		if h, ok := m.taggedHandlers[tag]; ok {
			all = append(all, h)
		}
	}
	all = append(all, m.untaggedHandlers...)
	return all
}

// Start implements common.Runnable.
func (m *Manager) Start() error {
	m.access.Lock()
	defer m.access.Unlock()

	m.running = true

	// Start priority inbounds (such as TUN, which registers the outbound dialer
	// controller and OS routes) strictly before listener inbounds (such as socks/mixed)
	// so early local proxy traffic can never open unbound sockets before TUN is ready.
	ordered := m.orderedHandlersLocked()
	for _, priority := range []bool{true, false} {
		for _, handler := range ordered {
			if startsBeforeOtherInbounds(handler) != priority {
				continue
			}
			if err := handler.Start(); err != nil {
				return err
			}
		}
	}
	return nil
}

// Close implements common.Closable.
func (m *Manager) Close() error {
	m.access.Lock()
	defer m.access.Unlock()

	m.running = false

	var errs []interface{}
	// Close regular listener inbounds first so no new traffic dials out while TUN tears down.
	ordered := m.orderedHandlersLocked()
	for _, priority := range []bool{false, true} {
		for _, handler := range ordered {
			if startsBeforeOtherInbounds(handler) != priority {
				continue
			}
			if err := handler.Close(); err != nil {
				errs = append(errs, err)
			}
		}
	}

	if len(errs) > 0 {
		return errors.New("failed to close all handlers").Base(errors.New(serial.Concat(errs...)))
	}

	return nil
}

// NewHandler creates a new *AlwaysOnInboundHandler based on the given config.
func NewHandler(ctx context.Context, config *configpb.InboundHandlerConfig, pm *policy.Instance, sm *stats.Instance, dispatcher routing.Dispatcher, create CreateProxy) (*AlwaysOnInboundHandler, error) {
	rawReceiverSettings, err := config.ReceiverSettings.GetInstance()
	if err != nil {
		return nil, err
	}
	tag := config.Tag

	receiverSettings, ok := rawReceiverSettings.(*proxyman.ReceiverConfig)
	if !ok {
		return nil, errors.New("not a ReceiverConfig")
	}

	return NewAlwaysOnInboundHandler(ctx, tag, receiverSettings, config.ProxySettings, pm, sm, dispatcher, create)
}
