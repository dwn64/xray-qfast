//go:build linux && (amd64 || arm64 || riscv64 || ppc64le || s390x || loong64)

package quic

import (
	"net"
	"testing"

	"golang.org/x/sys/unix"
)

func TestLinuxFillBatchSockaddrAndDualStackSendmmsg(t *testing.T) {
	c := &oobConn{isIPv6Sock: true}
	st := oobBatchPool.Get().(*oobBatchState)
	defer putOOBBatchState(st, 3)

	// 1. Numeric IPv6 zone ID must resolve directly without failing to Scope_id=0.
	_, l, ok := c.fillBatchSockaddr(st, &net.UDPAddr{IP: net.ParseIP("fe80::1"), Port: 443, Zone: "7"})
	if !ok || l != unix.SizeofSockaddrInet6 || st.sa6.Scope_id != 7 {
		t.Fatalf("numeric IPv6 zone failed: ok=%v len=%d scope=%d", ok, l, st.sa6.Scope_id)
	}

	// 2. Unresolvable zone name must return ok=false so caller falls back cleanly without wasted EINVAL sendmmsg.
	if _, _, ok := c.fillBatchSockaddr(st, &net.UDPAddr{IP: net.ParseIP("fe80::1"), Port: 443, Zone: "nonexistent_if_9999"}); ok {
		t.Fatal("expected unresolvable IPv6 zone to return ok=false")
	}

	// 3. Dual-stack IPv6 socket sending to IPv4 destination must map to ::ffff:a.b.c.d and succeed via SYS_SENDMMSG.
	rx, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Skipf("udp4 listen unavailable: %v", err)
	}
	defer rx.Close()
	txRaw, err := net.ListenPacket("udp", ":0")
	if err != nil {
		t.Skipf("dual-stack udp listen unavailable: %v", err)
	}
	defer txRaw.Close()
	rc, err := wrapConn(txRaw, false)
	if err != nil {
		t.Fatalf("wrapConn: %v", err)
	}
	oc, ok := rc.(*oobConn)
	if !ok || !oc.isIPv6Sock {
		t.Skip("socket is not dual-stack AF_INET6 oobConn")
	}

	dst := rx.LocalAddr().(*net.UDPAddr)
	namePtr, nameLen, ok := oc.fillBatchSockaddr(st, dst)
	if !ok || nameLen != unix.SizeofSockaddrInet6 {
		t.Fatalf("dual-stack v4 addr fill failed: ok=%v len=%d", ok, nameLen)
	}
	// Verify SYS_SENDMMSG itself executes with 0 errno and sends all segments without falling back.
	data := make([]byte, 300)
	for i := range 3 {
		st.iovs[i].Base = &data[i*100]
		st.iovs[i].SetLen(100)
		h := &st.msgs[i].Hdr
		h.Name = namePtr
		h.Namelen = nameLen
		h.Iov = &st.iovs[i]
		h.SetIovlen(1)
		h.Control = nil
		h.SetControllen(0)
	}
	st.sendCnt, st.sendSent, st.sendSysErr = 3, 0, nil
	if cerr := oc.rawConn.Write(st.sendMMsgFn); cerr != nil {
		t.Fatalf("rawConn.Write sendmmsg failed: %v", cerr)
	}
	if st.sendSysErr != nil || st.sendSent != 3 {
		t.Fatalf("direct SYS_SENDMMSG on dual-stack AF_INET6 -> IPv4 failed: sent=%d err=%v", st.sendSent, st.sendSysErr)
	}
}
