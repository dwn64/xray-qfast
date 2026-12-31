//go:build linux && (amd64 || arm64 || riscv64 || ppc64le || s390x || loong64)

package quic

import (
	"encoding/binary"
	"net"
	"os"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func detectIPv6Sock(rawConn syscall.RawConn) bool {
	if rawConn == nil {
		return false
	}
	isV6 := false
	_ = rawConn.Control(func(fd uintptr) {
		if dom, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_DOMAIN); err == nil {
			isV6 = dom == unix.AF_INET6
		}
	})
	return isV6
}

const txMaxBatchSegs = 64

type linuxMMsgHdr struct {
	Hdr unix.Msghdr
	Len uint32
	_   [4]byte
}

type oobBatchState struct {
	msgs       [txMaxBatchSegs]linuxMMsgHdr
	iovs       [txMaxBatchSegs]unix.Iovec
	sa4        unix.RawSockaddrInet4
	sa6        unix.RawSockaddrInet6
	sendCnt    int
	sendSent   int
	sendSysErr error
	sendMMsgFn func(uintptr) bool
}

var oobBatchPool = sync.Pool{New: func() any {
	st := &oobBatchState{}
	st.sendMMsgFn = func(fd uintptr) bool {
		for {
			r1, _, errno := unix.Syscall6(
				unix.SYS_SENDMMSG, fd,
				uintptr(unsafe.Pointer(&st.msgs[0])),
				uintptr(st.sendCnt),
				unix.MSG_DONTWAIT, 0, 0,
			)
			switch errno {
			case unix.EINTR:
				continue
			case unix.EAGAIN:
				return false
			case 0:
				st.sendSent = int(r1)
				return true
			default:
				st.sendSysErr = os.NewSyscallError("sendmmsg", errno)
				return true
			}
		}
	}
	return st
}}

type cachedZone struct {
	name string
	id   uint32
	exp  int64
}

var lastZoneCache atomic.Pointer[cachedZone]

func resolveIPv6Zone(zone string) (uint32, bool) {
	if zone == "" {
		return 0, true
	}
	if n, err := strconv.ParseUint(zone, 10, 32); err == nil {
		return uint32(n), true
	}
	now := time.Now().UnixNano()
	if c := lastZoneCache.Load(); c != nil && c.name == zone && now < c.exp {
		return c.id, true
	}
	iface, err := net.InterfaceByName(zone)
	if err != nil {
		return 0, false
	}
	id := uint32(iface.Index)
	lastZoneCache.Store(&cachedZone{name: zone, id: id, exp: now + int64(5*time.Second)})
	return id, true
}

func (c *oobConn) fillBatchSockaddr(st *oobBatchState, addr *net.UDPAddr) (*byte, uint32, bool) {
	if addr == nil {
		return nil, 0, true
	}
	ap := addr.AddrPort()
	if !ap.IsValid() {
		return nil, 0, false
	}
	ip := ap.Addr().Unmap()
	if c.isIPv6Sock {
		st.sa6 = unix.RawSockaddrInet6{Family: unix.AF_INET6, Addr: ip.As16()}
		binary.BigEndian.PutUint16((*(*[2]byte)(unsafe.Pointer(&st.sa6.Port)))[:], ap.Port())
		if !ip.Is4() && addr.Zone != "" {
			scopeID, ok := resolveIPv6Zone(addr.Zone)
			if !ok {
				return nil, 0, false
			}
			st.sa6.Scope_id = scopeID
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

func putOOBBatchState(st *oobBatchState, used int) {
	for i := range used {
		st.iovs[i].Base = nil
		st.msgs[i].Hdr.Name = nil
		st.msgs[i].Hdr.Iov = nil
		st.msgs[i].Hdr.Control = nil
	}
	st.sendSysErr = nil
	oobBatchPool.Put(st)
}

func (c *oobConn) writeBatchSegments(b []byte, addr *net.UDPAddr, oob []byte, segSize uint16) (int, error) {
	if c.rawConn == nil {
		return c.writeBatchLoop(b, addr, oob, segSize)
	}
	st := oobBatchPool.Get().(*oobBatchState)
	namePtr, nameLen, ok := c.fillBatchSockaddr(st, addr)
	if !ok {
		putOOBBatchState(st, 0)
		return c.writeBatchLoop(b, addr, oob, segSize)
	}
	var oobPtr *byte
	oobLen := len(oob)
	if oobLen > 0 {
		oobPtr = &oob[0]
	}

	seg := int(segSize)
	rem := b
	totalWritten := 0
	maxUsed := 0
	for len(rem) > 0 {
		cnt := 0
		cur := rem
		for len(cur) > 0 && cnt < txMaxBatchSegs {
			l := min(len(cur), seg)
			st.iovs[cnt].Base = &cur[0]
			st.iovs[cnt].SetLen(l)
			h := &st.msgs[cnt].Hdr
			h.Name = namePtr
			h.Namelen = nameLen
			h.Iov = &st.iovs[cnt]
			h.SetIovlen(1)
			h.Control = oobPtr
			h.SetControllen(oobLen)
			h.Flags = 0
			st.msgs[cnt].Len = 0
			cur = cur[l:]
			cnt++
		}
		if cnt > maxUsed {
			maxUsed = cnt
		}
		st.sendCnt, st.sendSent, st.sendSysErr = cnt, 0, nil
		cerr := c.rawConn.Write(st.sendMMsgFn)
		runtime.KeepAlive(b)
		runtime.KeepAlive(oob)
		runtime.KeepAlive(st)
		if st.sendSent > 0 {
			adv := min(st.sendSent*seg, len(rem))
			totalWritten += adv
			rem = rem[adv:]
		}
		if cerr != nil || st.sendSysErr != nil || st.sendSent <= 0 {
			putOOBBatchState(st, maxUsed)
			n, err := c.writeBatchLoop(rem, addr, oob, segSize)
			return totalWritten + n, err
		}
	}
	putOOBBatchState(st, maxUsed)
	return totalWritten, nil
}
