package qfast

import (
	"bytes"
	"context"
	"io"
	stdnet "net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/transport"
	qfasttr "github.com/xtls/xray-core/transport/internet/qfast"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/pipe"
)

type stubDatagramPipe struct {
	maxSize int
	pkts    [][]byte
}

func (s *stubDatagramPipe) Write(p []byte) (int, error) {
	if s.maxSize > 0 && len(p) > s.maxSize {
		return 0, &qfasttr.DatagramTooLargeError{MaxSize: s.maxSize}
	}
	cp := append([]byte(nil), p...)
	s.pkts = append(s.pkts, cp)
	return len(p), nil
}

func (s *stubDatagramPipe) Read(p []byte) (int, error) {
	if len(s.pkts) == 0 {
		return 0, io.EOF
	}
	pkt := s.pkts[0]
	s.pkts = s.pkts[1:]
	return copy(p, pkt), nil
}

func TestUDPWriterFragmentationAndReaderDefrag(t *testing.T) {
	wire := &stubDatagramPipe{maxSize: 200}
	var seq atomic.Uint32
	dest := net.UDPDestination(net.DomainAddress("udp.example.test"), 5353)
	w := &udpWriter{writer: wire, dest: dest, nextPktID: &seq}

	// Send payloads of 0, 50, 250 (triggers DatagramTooLargeError -> learned maxSize=200), and 1800 bytes.
	payloads := [][]byte{
		{},
		bytes.Repeat([]byte("A"), 50),
		bytes.Repeat([]byte("B"), 250),
		bytes.Repeat([]byte("C"), 1800),
	}
	for _, p := range payloads {
		b := buf.New()
		_, _ = b.Write(p)
		if err := w.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
			t.Fatalf("WriteMultiBuffer(%d): %v", len(p), err)
		}
	}
	if w.maxDatagramSize != 200 {
		t.Fatalf("expected learned maxDatagramSize=200, got %d", w.maxDatagramSize)
	}
	// Reverse fragment order of the last multi-fragment packet to exercise out-of-order defrag.
	if len(wire.pkts) >= 5 {
		last := wire.pkts[len(wire.pkts)-4:]
		last[0], last[3] = last[3], last[0]
		last[1], last[2] = last[2], last[1]
	}

	r := &udpReader{reader: wire}
	for i, want := range payloads {
		mb, err := r.ReadMultiBuffer()
		if err != nil {
			t.Fatalf("ReadMultiBuffer[%d]: %v", i, err)
		}
		if len(mb) != 1 {
			t.Fatalf("ReadMultiBuffer[%d] len=%d", i, len(mb))
		}
		if !bytes.Equal(mb[0].Bytes(), want) {
			t.Fatalf("payload[%d] mismatch: got %dB want %dB", i, mb[0].Len(), len(want))
		}
		if mb[0].UDP == nil || *mb[0].UDP != dest {
			t.Fatalf("dest[%d] mismatch: got %v want %v", i, mb[0].UDP, dest)
		}
		buf.ReleaseMulti(mb)
	}
}

type repeatingReader struct{ pkt []byte }

func (r *repeatingReader) Read(p []byte) (int, error) {
	return copy(p, r.pkt), nil
}

func BenchmarkUDPReaderUnfragmented(b *testing.B) {
	var wire [1500]byte
	msg := &UDPMessage{
		FragCount: 1,
		Dest:      net.UDPDestination(net.IPAddress([]byte{1, 1, 1, 1}), 53),
		Data:      bytes.Repeat([]byte("X"), 1200),
	}
	n, err := msg.Encode(wire[:])
	if err != nil {
		b.Fatal(err)
	}
	r := &udpReader{reader: &repeatingReader{pkt: wire[:n]}}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		mb, err := r.ReadMultiBuffer()
		if err != nil {
			b.Fatal(err)
		}
		buf.ReleaseMulti(mb)
	}
}

type stubPolicyMgr struct{ p policy.Session }

func (m stubPolicyMgr) Type() interface{}              { return policy.ManagerType() }
func (m stubPolicyMgr) Start() error                   { return nil }
func (m stubPolicyMgr) Close() error                   { return nil }
func (m stubPolicyMgr) ForLevel(uint32) policy.Session { return m.p }
func (m stubPolicyMgr) ForSystem() policy.System       { return policy.System{} }

type pipeDialer struct{ conn stat.Connection }

func (d pipeDialer) Dial(context.Context, net.Destination) (stat.Connection, error) {
	return d.conn, nil
}
func (d pipeDialer) DestIpAddress() net.IP                                 { return nil }
func (d pipeDialer) SetOutboundGateway(context.Context, *session.Outbound) {}

func TestClientProcessTimeoutOnlySurvivesParentCancel(t *testing.T) {
	c1, c2 := stdnet.Pipe()
	defer func() { _ = c1.Close() }()
	defer func() { _ = c2.Close() }()

	// Peer reads target address header + payload and echoes it back after parent ctx cancels.
	parentCtx, parentCancel := context.WithCancel(context.Background())
	parentCtx = session.ContextWithTimeoutOnly(parentCtx, true)
	parentCtx = session.ContextWithOutbounds(parentCtx, []*session.Outbound{
		{Target: net.TCPDestination(net.IPAddress([]byte{1, 2, 3, 4}), 443)},
	})

	reqR, reqW := pipe.New()
	respR, respW := pipe.New()
	pm := stubPolicyMgr{p: policy.Session{Timeouts: policy.Timeout{
		ConnectionIdle: 2 * time.Second,
		DownlinkOnly:   2 * time.Second,
		UplinkOnly:     2 * time.Second,
	}}}
	cli := &Client{
		server:        &protocol.ServerSpec{Destination: net.UDPDestination(net.IPAddress([]byte{127, 0, 0, 1}), 4433)},
		psk:           "test",
		policyManager: pm,
	}

	done := make(chan error, 1)
	go func() {
		done <- cli.Process(parentCtx, &transport.Link{Reader: reqR, Writer: respW}, pipeDialer{conn: c1})
	}()

	// Send first chunk, cancel parentCtx, then have server reply and close cleanly.
	b := buf.New()
	_, _ = b.WriteString("ping")
	if err := reqW.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
		t.Fatal(err)
	}
	dest, err := ReadAddress(c2, net.Network_TCP)
	if err != nil || dest.Port != 443 {
		t.Fatalf("server ReadAddress: dest=%v err=%v", dest, err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(c2, got); err != nil || string(got) != "ping" {
		t.Fatalf("server read: %q err=%v", got, err)
	}

	parentCancel()
	time.Sleep(30 * time.Millisecond)

	if _, err := c2.Write([]byte("pong")); err != nil {
		t.Fatalf("server write after parent cancel: %v", err)
	}
	mb, err := respR.ReadMultiBuffer()
	if err != nil {
		t.Fatalf("client resp read after parent cancel failed: %v", err)
	}
	if string(mb[0].Bytes()) != "pong" {
		t.Fatalf("resp mismatch: %q", mb[0].Bytes())
	}
	buf.ReleaseMulti(mb)

	_ = reqW.Close()
	_ = c2.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Client.Process returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Client.Process hung after clean EOF")
	}
}

func TestUDPLargeDatagramOver8KiBAndMalformedFragments(t *testing.T) {
	wire := &stubDatagramPipe{maxSize: 1150}
	var seq atomic.Uint32
	dest := net.UDPDestination(net.DomainAddress("large-udp.example.test"), 8443)
	w := &udpWriter{writer: wire, dest: dest, nextPktID: &seq}

	// Very first UDP datagram is 20 KiB (> buf.Size=8192) before maxDatagramSize is learned!
	bigPayload := make([]byte, 20*1024)
	for i := range bigPayload {
		bigPayload[i] = byte((i*37 + 13) & 0xff)
	}
	inBuf := buf.FromBytes(bigPayload)
	if err := w.WriteMultiBuffer(buf.MultiBuffer{inBuf}); err != nil {
		t.Fatalf("WriteMultiBuffer(20KiB) failed: %v", err)
	}
	if w.maxDatagramSize != 1150 {
		t.Fatalf("expected learned maxDatagramSize=1150, got %d", w.maxDatagramSize)
	}
	if len(wire.pkts) < 18 {
		t.Fatalf("expected >=18 fragments on wire, got %d", len(wire.pkts))
	}

	// Inject malformed FragCount=0 and FragID>=FragCount packets ahead of valid fragments: must be ignored.
	badZero := append([]byte(nil), wire.pkts[0]...)
	badZero[7] = 0
	badOOB := append([]byte(nil), wire.pkts[0]...)
	badOOB[6], badOOB[7] = 5, 5
	wire.pkts = append([][]byte{badZero, badOOB}, wire.pkts...)

	r := &udpReader{reader: wire}
	mb, err := r.ReadMultiBuffer()
	if err != nil {
		t.Fatalf("ReadMultiBuffer(20KiB) failed: %v", err)
	}
	defer buf.ReleaseMulti(mb)
	if len(mb) != 1 || !bytes.Equal(mb[0].Bytes(), bigPayload) {
		t.Fatalf("20KiB reassembled payload mismatch: got %dB want %dB", mb[0].Len(), len(bigPayload))
	}
	if mb[0].UDP == nil || *mb[0].UDP != dest {
		t.Fatalf("20KiB dest mismatch: got %v want %v", mb[0].UDP, dest)
	}
}

type byteByByteReader struct {
	data []byte
	pos  int
}

func (r *byteByByteReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, io.EOF
	}
	p[0] = r.data[r.pos]
	r.pos++
	return 1, nil
}

func TestReadAddressAndFirstBufferCoalescedAndSplit(t *testing.T) {
	dest := net.TCPDestination(net.DomainAddress("coalesced.example.org"), 443)
	raw, err := AppendAddress(nil, dest)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("GET / HTTP/1.1\r\nHost: coalesced.example.org\r\n\r\n")
	combined := append(append([]byte(nil), raw...), payload...)

	// 1. Coalesced single read returns both dest and initial payload buffer.
	gotDest, firstBuf, err := readAddressAndFirstBuffer(bytes.NewReader(combined), net.Network_TCP)
	if err != nil {
		t.Fatalf("readAddressAndFirstBuffer coalesced failed: %v", err)
	}
	if gotDest != dest {
		t.Fatalf("dest mismatch: got %v want %v", gotDest, dest)
	}
	if firstBuf == nil || !bytes.Equal(firstBuf.Bytes(), payload) {
		t.Fatalf("initial payload mismatch: %v", firstBuf)
	}
	firstBuf.Release()

	// 2. Byte-by-byte fragmented stream header returns dest and nil firstBuf cleanly.
	gotDest2, firstBuf2, err := readAddressAndFirstBuffer(&byteByByteReader{data: raw}, net.Network_TCP)
	if err != nil || gotDest2 != dest || firstBuf2 != nil {
		t.Fatalf("byte-by-byte header failed: dest=%v buf=%v err=%v", gotDest2, firstBuf2, err)
	}

	// 3. Truncated header returns ErrUnexpectedEOF without leaking buffer.
	if _, _, err := readAddressAndFirstBuffer(bytes.NewReader(raw[:5]), net.Network_TCP); err == nil {
		t.Fatal("expected error on truncated address header")
	}
}

type discardWriter struct{}

func (discardWriter) Write(p []byte) (int, error) { return len(p), nil }

func BenchmarkUDPReaderDomainUnfragmented(b *testing.B) {
	var wire [1500]byte
	msg := &UDPMessage{
		FragCount: 1,
		Dest:      net.UDPDestination(net.DomainAddress("quic.cloudflare.com"), 443),
		Data:      bytes.Repeat([]byte("X"), 1200),
	}
	n, err := msg.Encode(wire[:])
	if err != nil {
		b.Fatal(err)
	}
	r := &udpReader{reader: &repeatingReader{pkt: wire[:n]}}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		mb, err := r.ReadMultiBuffer()
		if err != nil {
			b.Fatal(err)
		}
		buf.ReleaseMulti(mb)
	}
}

func BenchmarkUDPWriterUnfragmented(b *testing.B) {
	var seq atomic.Uint32
	dest := net.UDPDestination(net.DomainAddress("quic.cloudflare.com"), 443)
	w := &udpWriter{writer: discardWriter{}, dest: dest, nextPktID: &seq, maxDatagramSize: 1350}
	payload := bytes.Repeat([]byte("Y"), 1200)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if err := w.writeOne(dest, payload); err != nil {
			b.Fatal(err)
		}
	}
}

func TestDefraggerCrossDestCollisionAndOutOfOrder(t *testing.T) {
	var df Defragger
	destA := net.UDPDestination(net.IPAddress([]byte{1, 1, 1, 1}), 53)
	destB := net.UDPDestination(net.IPAddress([]byte{8, 8, 8, 8}), 53)

	// Interleave colliding PacketID=42 across two FullCone UDP destinations in out-of-order sequence.
	if got := df.Feed(&UDPMessage{PacketID: 42, FragID: 1, FragCount: 2, Dest: destA, Data: []byte("-A1")}); got != nil {
		t.Fatalf("unexpected early reassembly for destA: %+v", got)
	}
	if got := df.Feed(&UDPMessage{PacketID: 42, FragID: 1, FragCount: 2, Dest: destB, Data: []byte("-B1")}); got != nil {
		t.Fatalf("cross-destination PacketID collision spliced destA and destB: %+v", got)
	}
	gotA := df.Feed(&UDPMessage{PacketID: 42, FragID: 0, FragCount: 2, Dest: destA, Data: []byte("A0")})
	if gotA == nil || gotA.Dest != destA || string(gotA.Data) != "A0-A1" {
		t.Fatalf("destA out-of-order reassembly mismatch: %+v", gotA)
	}
	gotB := df.Feed(&UDPMessage{PacketID: 42, FragID: 0, FragCount: 2, Dest: destB, Data: []byte("B0")})
	if gotB == nil || gotB.Dest != destB || string(gotB.Data) != "B0-B1" {
		t.Fatalf("destB out-of-order reassembly mismatch: %+v", gotB)
	}
}

func BenchmarkDefragger20FragmentsInOrder(b *testing.B) {
	var df Defragger
	dest := net.UDPDestination(net.DomainAddress("udp.example.org"), 443)
	chunk := bytes.Repeat([]byte("Z"), 1000)
	var pktID uint16 = 1
	b.SetBytes(20 * 1000)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		var out *UDPMessage
		for fi := uint8(0); fi < 20; fi++ {
			out = df.Feed(&UDPMessage{
				PacketID:  pktID,
				FragID:    fi,
				FragCount: 20,
				Dest:      dest,
				Data:      chunk,
			})
		}
		if out == nil || len(out.Data) != 20000 {
			b.Fatalf("expected 20000B reassembled message, got %v", out)
		}
		pktID++
		if pktID == 0 {
			pktID = 1
		}
	}
}
