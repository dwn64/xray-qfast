//go:build linux && (amd64 || arm64 || riscv64 || ppc64le || s390x || loong64)

package fec

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	rxBatchSize, txMaxGSOSegs, txMaxGSOBytes = 32, 48, 62000
	txMaxBatchMsgs, rxAddrCacheLen           = 96, 64
)

type txPacketIov struct {
	hdr     [HeaderSize]byte
	payload []byte
}

type linuxMMsgHdr struct {
	Hdr unix.Msghdr
	Len uint32
	_   [4]byte
}

type rawSockKey struct {
	family uint16
	portBE [2]byte
	addr   [16]byte
	scope  uint32
}

type rxAddrCacheEntry struct {
	key  rawSockKey
	addr *net.UDPAddr
}

type txBatchState struct {
	msgs                  [txMaxBatchMsgs]linuxMMsgHdr
	iovs                  [txMaxBatchMsgs][2]unix.Iovec
	hdrs                  [2][HeaderSize]byte
	sa4                   unix.RawSockaddrInet4
	sa6                   unix.RawSockaddrInet6
	oob                   [32]byte
	sendCnt, sendSent     int
	sendSysErr            error
	sendMMsgFn, sendMsgFn func(uintptr) bool
}

func sysLoop(op string, trap, fd, a2, a3 uintptr, outN *int, outErr *error) bool {
	for {
		var r1 uintptr
		var errno unix.Errno
		if trap == unix.SYS_SENDMSG {
			r1, _, errno = unix.Syscall(trap, fd, a2, unix.MSG_DONTWAIT)
		} else {
			r1, _, errno = unix.Syscall6(trap, fd, a2, a3, unix.MSG_DONTWAIT, 0, 0)
		}
		switch errno {
		case unix.EINTR:
		case unix.EAGAIN:
			return false
		case 0:
			if outN != nil {
				*outN = int(r1)
			}
			return true
		default:
			*outErr = os.NewSyscallError(op, errno)
			return true
		}
	}
}

var txBatchPool = sync.Pool{New: func() any {
	st := &txBatchState{}
	st.sendMMsgFn = func(fd uintptr) bool {
		return sysLoop("sendmmsg", unix.SYS_SENDMMSG, fd, uintptr(unsafe.Pointer(&st.msgs[0])),
			uintptr(st.sendCnt), &st.sendSent, &st.sendSysErr)
	}
	st.sendMsgFn = func(fd uintptr) bool {
		return sysLoop("sendmsg", unix.SYS_SENDMSG, fd, uintptr(unsafe.Pointer(&st.msgs[0].Hdr)),
			0, nil, &st.sendSysErr)
	}
	return st
}}

// platformBatchIO accelerates Linux UDP I/O with recvmmsg, sendmmsg, UDP_SEGMENT GSO, and sockaddr caching.
type platformBatchIO struct {
	udp                             *net.UDPConn
	rawConn                         syscall.RawConn
	connected, isIPv6Sock           bool
	remoteAddr                      net.Addr
	gsoEnabled                      atomic.Bool
	rxMsgs                          [rxBatchSize]linuxMMsgHdr
	rxIovs                          [rxBatchSize]unix.Iovec
	rxSAs                           [rxBatchSize]unix.RawSockaddrAny
	rxBacking                       []byte
	rxSlotSize, rxPos, rxCount, rxN int
	rxBatchTime                     time.Time
	rxAddrCache                     [rxAddrCacheLen]rxAddrCacheEntry
	rxSysErr                        error
	rxReadFn                        func(uintptr) bool
}

func newPlatformBatchIO(raw net.PacketConn) *platformBatchIO {
	uc, ok := raw.(*net.UDPConn)
	if !ok {
		return nil
	}
	rc, err := uc.SyscallConn()
	if err != nil {
		return nil
	}
	slotSize, rem := HeaderSize+MaxShardBufSize+64, uc.RemoteAddr()
	b := &platformBatchIO{
		udp: uc, rawConn: rc, connected: rem != nil, remoteAddr: rem,
		rxBacking: make([]byte, rxBatchSize*slotSize), rxSlotSize: slotSize,
	}
	for i := range rxBatchSize {
		b.rxIovs[i].Base = &b.rxBacking[i*slotSize]
		b.rxIovs[i].SetLen(slotSize)
		if !b.connected {
			b.rxMsgs[i].Hdr.Name = (*byte)(unsafe.Pointer(&b.rxSAs[i]))
			b.rxMsgs[i].Hdr.Namelen = unix.SizeofSockaddrAny
		}
		b.rxMsgs[i].Hdr.Iov = &b.rxIovs[i]
		b.rxMsgs[i].Hdr.SetIovlen(1)
	}
	b.rxReadFn = func(fd uintptr) bool {
		return sysLoop("recvmmsg", unix.SYS_RECVMMSG, fd, uintptr(unsafe.Pointer(&b.rxMsgs[0])),
			rxBatchSize, &b.rxN, &b.rxSysErr)
	}
	_ = rc.Control(func(fd uintptr) {
		if dom, derr := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_DOMAIN); derr == nil {
			b.isIPv6Sock = dom == unix.AF_INET6
		}
		if _, serr := unix.GetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_SEGMENT); serr == nil {
			b.gsoEnabled.Store(true)
		}
	})
	return b
}

func (b *platformBatchIO) supportsBatchWrite() bool { return b != nil && b.rawConn != nil }

func (b *platformBatchIO) writeSingle(pkt []byte, addr net.Addr) (int, error) {
	if b.connected {
		return b.udp.Write(pkt)
	}
	return b.udp.WriteTo(pkt, addr)
}

func (b *platformBatchIO) decodeCachedAddr(sa *unix.RawSockaddrAny, saLen uint32) net.Addr {
	if saLen == 0 {
		return b.remoteAddr
	}
	key := rawSockKey{family: sa.Addr.Family}
	switch sa.Addr.Family {
	case unix.AF_INET:
		if saLen < unix.SizeofSockaddrInet4 {
			return nil
		}
		sa4 := (*unix.RawSockaddrInet4)(unsafe.Pointer(sa))
		key.portBE = *(*[2]byte)(unsafe.Pointer(&sa4.Port))
		copy(key.addr[:4], sa4.Addr[:])
	case unix.AF_INET6:
		if saLen < unix.SizeofSockaddrInet6 {
			return nil
		}
		sa6 := (*unix.RawSockaddrInet6)(unsafe.Pointer(sa))
		key.portBE = *(*[2]byte)(unsafe.Pointer(&sa6.Port))
		key.addr, key.scope = sa6.Addr, sa6.Scope_id
	default:
		return nil
	}
	h := uint32(key.family) ^ (uint32(key.portBE[0])<<8|uint32(key.portBE[1]))*2654435761 ^ key.scope ^
		binary.LittleEndian.Uint32(key.addr[0:4])*2246822519 ^
		binary.LittleEndian.Uint32(key.addr[12:16])*3266489917
	slot := &b.rxAddrCache[h&(rxAddrCacheLen-1)]
	if slot.addr != nil && slot.key == key {
		return slot.addr
	}
	var ip netip.Addr
	if key.family == unix.AF_INET {
		ip = netip.AddrFrom4([4]byte(key.addr[:4]))
	} else {
		ip = netip.AddrFrom16(key.addr).Unmap()
		if key.scope != 0 && !ip.Is4() {
			if iface, err := net.InterfaceByIndex(int(key.scope)); err == nil {
				ip = ip.WithZone(iface.Name)
			}
		}
	}
	ua := net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, binary.BigEndian.Uint16(key.portBE[:])))
	*slot = rxAddrCacheEntry{key: key, addr: ua}
	return ua
}

func (b *platformBatchIO) readNext() ([]byte, net.Addr, time.Time, error) {
	for b.rxPos >= b.rxCount {
		for i := range b.rxCount {
			if !b.connected {
				b.rxMsgs[i].Hdr.Namelen = unix.SizeofSockaddrAny
			}
			b.rxMsgs[i].Len = 0
		}
		b.rxN, b.rxSysErr = 0, nil
		cerr := b.rawConn.Read(b.rxReadFn)
		runtime.KeepAlive(b)
		if b.rxN > 0 {
			b.rxPos, b.rxCount, b.rxBatchTime = 0, b.rxN, time.Now()
			break
		}
		if cerr != nil {
			return nil, nil, time.Time{}, cerr
		}
		if b.rxSysErr != nil {
			return nil, nil, time.Time{}, b.rxSysErr
		}
	}
	idx := b.rxPos
	b.rxPos++
	m, start, addr := &b.rxMsgs[idx], idx*b.rxSlotSize, b.remoteAddr
	if !b.connected {
		addr = b.decodeCachedAddr(&b.rxSAs[idx], m.Hdr.Namelen)
	}
	return b.rxBacking[start : start+min(int(m.Len), b.rxSlotSize)], addr, b.rxBatchTime, nil
}

func (b *platformBatchIO) fillDestSockaddr(st *txBatchState, addr net.Addr) (*byte, uint32, bool) {
	if b.connected {
		return nil, 0, true
	}
	ua, ok := addr.(*net.UDPAddr)
	if !ok || ua == nil {
		return nil, 0, false
	}
	ap := ua.AddrPort()
	if !ap.IsValid() {
		return nil, 0, false
	}
	ip := ap.Addr().Unmap()
	if b.isIPv6Sock {
		st.sa6 = unix.RawSockaddrInet6{Family: unix.AF_INET6, Addr: ip.As16()}
		binary.BigEndian.PutUint16((*(*[2]byte)(unsafe.Pointer(&st.sa6.Port)))[:], ap.Port())
		if !ip.Is4() && ua.Zone != "" {
			if iface, err := net.InterfaceByName(ua.Zone); err == nil {
				st.sa6.Scope_id = uint32(iface.Index)
			}
		}
		return (*byte)(unsafe.Pointer(&st.sa6)), unix.SizeofSockaddrInet6, true
	}
	if !ip.Is4() {
		return nil, 0, false
	}
	st.sa4 = unix.RawSockaddrInet4{Family: unix.AF_INET, Addr: ip.As4()}
	binary.BigEndian.PutUint16((*(*[2]byte)(unsafe.Pointer(&st.sa4.Port)))[:], ap.Port())
	return (*byte)(unsafe.Pointer(&st.sa4)), unix.SizeofSockaddrInet4, true
}

func initMsgHdr(st *txBatchState, i int, namePtr *byte, nameLen uint32, iovLen int) {
	h := &st.msgs[i].Hdr
	h.Name, h.Namelen, h.Iov = namePtr, nameLen, &st.iovs[i][0]
	h.Control, h.Flags, st.msgs[i].Len = nil, 0, 0
	h.SetIovlen(iovLen)
	h.SetControllen(0)
}

func putBatchState(st *txBatchState, maxUsed int) {
	for i := range maxUsed {
		st.iovs[i][0].Base, st.iovs[i][1].Base = nil, nil
		st.msgs[i].Hdr.Name, st.msgs[i].Hdr.Iov, st.msgs[i].Hdr.Control = nil, nil, nil
	}
	st.sendSysErr = nil
	txBatchPool.Put(st)
}

func (b *platformBatchIO) sendMMsg(st *txBatchState, cnt int) (int, error) {
	st.sendCnt, st.sendSent, st.sendSysErr = cnt, 0, nil
	if cerr := b.rawConn.Write(st.sendMMsgFn); cerr != nil {
		return st.sendSent, cerr
	}
	return st.sendSent, st.sendSysErr
}

func (b *platformBatchIO) writeSingleOrDup(hdr [HeaderSize]byte, payload []byte, addr net.Addr, dup bool) (bool, error) {
	st := txBatchPool.Get().(*txBatchState)
	namePtr, nameLen, ok := b.fillDestSockaddr(st, addr)
	if !ok {
		putBatchState(st, 0)
		if err := b.writeIovLoop([]txPacketIov{{hdr: hdr, payload: payload}}, addr); err != nil {
			return false, err
		}
		if !dup {
			return false, nil
		}
		dupHdr := hdr
		dupHdr[0] |= flagDup
		dupErr := b.writeIovLoop([]txPacketIov{{hdr: dupHdr, payload: payload}}, addr)
		return dupErr == nil, nil
	}
	st.hdrs[0] = hdr
	iovLen := 1
	st.iovs[0][0].Base = &st.hdrs[0][0]
	st.iovs[0][0].SetLen(HeaderSize)
	if len(payload) > 0 {
		st.iovs[0][1].Base = unsafe.SliceData(payload)
		st.iovs[0][1].SetLen(len(payload))
		iovLen = 2
	}
	initMsgHdr(st, 0, namePtr, nameLen, iovLen)
	if !dup {
		st.sendSysErr = nil
		err := b.rawConn.Write(st.sendMsgFn)
		if err == nil {
			err = st.sendSysErr
		}
		runtime.KeepAlive(payload)
		runtime.KeepAlive(st)
		putBatchState(st, 1)
		if err != nil {
			return false, b.writeIovLoop([]txPacketIov{{hdr: hdr, payload: payload}}, addr)
		}
		return false, nil
	}
	st.hdrs[1] = hdr
	st.hdrs[1][0] |= flagDup
	st.iovs[1][0].Base = &st.hdrs[1][0]
	st.iovs[1][0].SetLen(HeaderSize)
	if len(payload) > 0 {
		st.iovs[1][1].Base = unsafe.SliceData(payload)
		st.iovs[1][1].SetLen(len(payload))
	}
	initMsgHdr(st, 1, namePtr, nameLen, iovLen)
	sent, err := b.sendMMsg(st, 2)
	runtime.KeepAlive(payload)
	runtime.KeepAlive(st)
	putBatchState(st, 2)
	if sent >= 2 && err == nil {
		return true, nil
	}
	if sent <= 0 {
		if perr := b.writeIovLoop([]txPacketIov{{hdr: hdr, payload: payload}}, addr); perr != nil {
			return false, perr
		}
	}
	dupHdr := hdr
	dupHdr[0] |= flagDup
	dupErr := b.writeIovLoop([]txPacketIov{{hdr: dupHdr, payload: payload}}, addr)
	return dupErr == nil, nil
}

func (b *platformBatchIO) writeIovBatch(pkts []txPacketIov, addr net.Addr) error {
	_, err := b.writeIovBatchCount(pkts, addr)
	return err
}

func (b *platformBatchIO) writeIovBatchCount(pkts []txPacketIov, addr net.Addr) (int, error) {
	if len(pkts) == 0 {
		return 0, nil
	}
	st, maxUsed := txBatchPool.Get().(*txBatchState), 0
	namePtr, nameLen, ok := b.fillDestSockaddr(st, addr)
	if !ok {
		putBatchState(st, 0)
		return b.writeIovLoopCount(pkts, addr)
	}
	if len(pkts) == 1 {
		p, iovLen := &pkts[0], 1
		st.iovs[0][0].Base = &p.hdr[0]
		st.iovs[0][0].SetLen(HeaderSize)
		if len(p.payload) > 0 {
			st.iovs[0][1].Base = &p.payload[0]
			st.iovs[0][1].SetLen(len(p.payload))
			iovLen = 2
		}
		initMsgHdr(st, 0, namePtr, nameLen, iovLen)
		st.sendSysErr = nil
		err := b.rawConn.Write(st.sendMsgFn)
		if err == nil {
			err = st.sendSysErr
		}
		runtime.KeepAlive(pkts)
		runtime.KeepAlive(st)
		putBatchState(st, 1)
		if err != nil {
			return b.writeIovLoopCount(pkts, addr)
		}
		return 1, nil
	}
	for off := 0; off < len(pkts); {
		cnt := min(len(pkts)-off, txMaxBatchMsgs)
		maxUsed = max(maxUsed, cnt)
		for i := range cnt {
			p, iovLen := &pkts[off+i], 1
			st.iovs[i][0].Base = &p.hdr[0]
			st.iovs[i][0].SetLen(HeaderSize)
			if len(p.payload) > 0 {
				st.iovs[i][1].Base = &p.payload[0]
				st.iovs[i][1].SetLen(len(p.payload))
				iovLen = 2
			}
			initMsgHdr(st, i, namePtr, nameLen, iovLen)
		}
		sent, err := b.sendMMsg(st, cnt)
		runtime.KeepAlive(pkts)
		runtime.KeepAlive(st)
		if err != nil || sent <= 0 {
			putBatchState(st, maxUsed)
			already := off + max(sent, 0)
			tailSent, tailErr := b.writeIovLoopCount(pkts[already:], addr)
			return already + tailSent, tailErr
		}
		off += sent
	}
	putBatchState(st, maxUsed)
	return len(pkts), nil
}

func (b *platformBatchIO) writeIovLoop(pkts []txPacketIov, addr net.Addr) error {
	_, err := b.writeIovLoopCount(pkts, addr)
	return err
}

func (b *platformBatchIO) writeIovLoopCount(pkts []txPacketIov, addr net.Addr) (int, error) {
	wb := wirePool.get(HeaderSize + MaxShardBufSize)
	defer wirePool.put(wb)
	for i := range pkts {
		need, buf := HeaderSize+len(pkts[i].payload), *wb
		if need > cap(buf) {
			buf = make([]byte, need)
		}
		buf = buf[:need]
		copy(buf[:HeaderSize], pkts[i].hdr[:])
		copy(buf[HeaderSize:], pkts[i].payload)
		if _, err := b.writeSingle(buf, addr); err != nil {
			return i, err
		}
	}
	return len(pkts), nil
}

func (b *platformBatchIO) writeSegmented(payload []byte, segSize int, addr net.Addr, allowGSO bool) error {
	if len(payload) == 0 {
		return nil
	}
	if segSize <= 0 || len(payload) <= segSize {
		_, err := b.writeSingle(payload, addr)
		return err
	}
	st, maxUsed := txBatchPool.Get().(*txBatchState), 0
	namePtr, nameLen, ok := b.fillDestSockaddr(st, addr)
	if !ok {
		putBatchState(st, 0)
		return b.writeLoop(payload, segSize, addr)
	}
	rem := payload
	if allowGSO && b.gsoEnabled.Load() {
		maxChunk := max(segSize, min(txMaxGSOSegs*segSize, (txMaxGSOBytes/segSize)*segSize))
		oobLen := unix.CmsgSpace(2)
		oob := st.oob[:oobLen]
		clear(oob)
		ch := (*unix.Cmsghdr)(unsafe.Pointer(&oob[0]))
		ch.Level, ch.Type = syscall.IPPROTO_UDP, unix.UDP_SEGMENT
		ch.SetLen(unix.CmsgLen(2))
		*(*uint16)(unsafe.Pointer(&oob[unix.CmsgSpace(0)])) = uint16(segSize)
		maxUsed = 1
		for len(rem) > 0 {
			chunk := rem[:min(len(rem), maxChunk)]
			st.iovs[0][0].Base = &chunk[0]
			st.iovs[0][0].SetLen(len(chunk))
			initMsgHdr(st, 0, namePtr, nameLen, 1)
			if len(chunk) > segSize {
				st.msgs[0].Hdr.Control = &oob[0]
				st.msgs[0].Hdr.SetControllen(oobLen)
			}
			st.sendSysErr = nil
			err := b.rawConn.Write(st.sendMsgFn)
			if err == nil {
				err = st.sendSysErr
			}
			runtime.KeepAlive(payload)
			runtime.KeepAlive(st)
			if err != nil {
				if errors.Is(err, unix.EIO) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOPROTOOPT) {
					b.gsoEnabled.Store(false)
					break
				}
				if errors.Is(err, unix.EMSGSIZE) {
					break
				}
				putBatchState(st, maxUsed)
				return err
			}
			rem = rem[len(chunk):]
		}
	}
	for len(rem) > 0 {
		cnt := 0
		for cur := rem; len(cur) > 0 && cnt < txMaxBatchMsgs; cnt++ {
			l := min(len(cur), segSize)
			st.iovs[cnt][0].Base = &cur[0]
			st.iovs[cnt][0].SetLen(l)
			initMsgHdr(st, cnt, namePtr, nameLen, 1)
			cur = cur[l:]
		}
		maxUsed = max(maxUsed, cnt)
		sent, err := b.sendMMsg(st, cnt)
		runtime.KeepAlive(payload)
		runtime.KeepAlive(st)
		if sent > 0 {
			rem = rem[min(sent*segSize, len(rem)):]
		}
		if err != nil || sent <= 0 {
			putBatchState(st, maxUsed)
			return b.writeLoop(rem, segSize, addr)
		}
	}
	putBatchState(st, maxUsed)
	return nil
}

func (b *platformBatchIO) writeLoop(payload []byte, segSize int, addr net.Addr) error {
	for len(payload) > 0 {
		l := min(len(payload), segSize)
		if _, err := b.writeSingle(payload[:l], addr); err != nil {
			return err
		}
		payload = payload[l:]
	}
	return nil
}
