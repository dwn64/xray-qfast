package qfast

import (
	"context"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/internal/quicpsk"
	"google.golang.org/protobuf/proto"
)

// AsAccount validates and converts a protobuf Account into a runtime MemoryAccount.
func (a *Account) AsAccount() (protocol.Account, error) {
	if a == nil || a.Psk == "" {
		return nil, errors.New("qfast: user psk is required")
	}
	return &MemoryAccount{PSK: a.Psk}, nil
}

// MemoryAccount is the runtime representation of a qfast multi-user account.
type MemoryAccount struct {
	PSK    string
	Ctx    context.Context
	Cancel context.CancelFunc
}

func (a *MemoryAccount) Equals(other protocol.Account) bool {
	if b, ok := other.(*MemoryAccount); ok {
		return a.PSK == b.PSK
	}
	return false
}

func (a *MemoryAccount) ToProto() proto.Message {
	return &Account{Psk: a.PSK}
}

type validatorEntry struct {
	id     string
	psk    string
	email  string
	user   *protocol.MemoryUser
	ctx    context.Context
	cancel context.CancelFunc
}

// Validator maintains active multi-user qfast PSK identities and provides lock-free keyring snapshots.
type Validator struct {
	ctx     context.Context
	mu      sync.RWMutex
	byID    map[string]*validatorEntry
	byEmail map[string]*validatorEntry
	byPSK   map[string]*validatorEntry
	order   []string
	nextID  atomic.Uint64
	ring    atomic.Pointer[[]quic.PSKIdentity]
}

// NewValidator constructs an empty multi-user qfast validator bound to ctx.
func NewValidator(ctx context.Context) *Validator {
	v := &Validator{
		ctx:     ctx,
		byID:    make(map[string]*validatorEntry),
		byEmail: make(map[string]*validatorEntry),
		byPSK:   make(map[string]*validatorEntry),
	}
	empty := []quic.PSKIdentity{}
	v.ring.Store(&empty)
	return v
}

func (v *Validator) rebuildRingLocked() {
	snap := make([]quic.PSKIdentity, 0, len(v.order))
	for _, id := range v.order {
		if e := v.byID[id]; e != nil {
			snap = append(snap, quic.PSKIdentity{
				ID:  e.id,
				Key: []byte(e.psk),
			})
		}
	}
	v.ring.Store(&snap)
}

// Add registers a qfast user. Both non-empty email (case-insensitive) and PSK must be unique.
func (v *Validator) Add(u *protocol.MemoryUser) error {
	if u == nil || u.Account == nil {
		return errors.New("qfast: invalid user account")
	}
	a, ok := u.Account.(*MemoryAccount)
	if !ok || a.PSK == "" {
		return errors.New("qfast: user account must have a non-empty psk")
	}
	normEmail := strings.ToLower(u.Email)

	v.mu.Lock()
	defer v.mu.Unlock()

	if normEmail != "" {
		if _, exists := v.byEmail[normEmail]; exists {
			return errors.New("User ", u.Email, " already exists.")
		}
	}
	if _, exists := v.byPSK[a.PSK]; exists {
		return errors.New("qfast: duplicate psk for user ", u.Email)
	}

	userCtx, cancel := context.WithCancel(v.ctx)
	a.Ctx = userCtx
	a.Cancel = cancel

	id := strconv.FormatUint(v.nextID.Add(1), 10)
	entry := &validatorEntry{
		id:     id,
		psk:    a.PSK,
		email:  normEmail,
		user:   u,
		ctx:    userCtx,
		cancel: cancel,
	}
	v.byID[id] = entry
	v.byPSK[a.PSK] = entry
	if normEmail != "" {
		v.byEmail[normEmail] = entry
	}
	v.order = append(v.order, id)
	v.rebuildRingLocked()
	return nil
}

// DelByEmail removes a user by email (case-insensitive) and immediately revokes its active connections.
func (v *Validator) DelByEmail(email string) error {
	if email == "" {
		return errors.New("Email must not be empty.")
	}
	normEmail := strings.ToLower(email)

	v.mu.Lock()
	entry := v.byEmail[normEmail]
	if entry == nil {
		v.mu.Unlock()
		return errors.New("User ", email, " not found.")
	}
	delete(v.byEmail, normEmail)
	delete(v.byID, entry.id)
	delete(v.byPSK, entry.psk)
	for i, id := range v.order {
		if id == entry.id {
			v.order = append(v.order[:i], v.order[i+1:]...)
			break
		}
	}
	v.rebuildRingLocked()
	cancel := entry.cancel
	v.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	return nil
}

// GetByEmail returns the user with matching email (case-insensitive), or nil.
func (v *Validator) GetByEmail(email string) *protocol.MemoryUser {
	if email == "" {
		return nil
	}
	v.mu.RLock()
	entry := v.byEmail[strings.ToLower(email)]
	v.mu.RUnlock()
	if entry == nil {
		return nil
	}
	return entry.user
}

// GetAll returns all registered users in insertion order.
func (v *Validator) GetAll() []*protocol.MemoryUser {
	v.mu.RLock()
	defer v.mu.RUnlock()
	users := make([]*protocol.MemoryUser, 0, len(v.order))
	for _, id := range v.order {
		if e := v.byID[id]; e != nil {
			users = append(users, e.user)
		}
	}
	return users
}

// GetCount returns the number of registered users.
func (v *Validator) GetCount() int64 {
	v.mu.RLock()
	n := int64(len(v.byID))
	v.mu.RUnlock()
	return n
}

// KeyRing returns the current immutable snapshot of active PSK identities (lock-free).
func (v *Validator) KeyRing() []quic.PSKIdentity {
	if p := v.ring.Load(); p != nil {
		return *p
	}
	return nil
}

// LookupUser resolves a matched PSKIdentity.ID to its MemoryUser and revocation context.
func (v *Validator) LookupUser(id string) (*protocol.MemoryUser, context.Context) {
	v.mu.RLock()
	entry := v.byID[id]
	v.mu.RUnlock()
	if entry == nil {
		return nil, nil
	}
	return entry.user, entry.ctx
}
