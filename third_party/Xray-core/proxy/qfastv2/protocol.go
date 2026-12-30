package qfastv2

import (
	"encoding/binary"
	"io"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
)

const (
	addrTypeIPv4   byte = 0x01
	addrTypeDomain byte = 0x02
	addrTypeIPv6   byte = 0x03

	maxDomainLen         = 255
	defragSlots          = 64
	maxUDPFragments      = 64
	maxUDPAssembledBytes = 65535
	maxRetainedDefragCap = 16384
	defragTimeout        = 2 * time.Second
)

// AppendAddress encodes dest in QFast wire format (type + address + big-endian port) onto dst.
func AppendAddress(dst []byte, dest net.Destination) ([]byte, error) {
	switch dest.Address.Family() {
	case net.AddressFamilyIPv4:
		ip := dest.Address.IP().To4()
		if len(ip) != 4 {
			return nil, errors.New("qfastv2: invalid ipv4 address")
		}
		dst = append(append(dst, addrTypeIPv4), ip...)
	case net.AddressFamilyIPv6:
		ip := dest.Address.IP().To16()
		if len(ip) != 16 {
			return nil, errors.New("qfastv2: invalid ipv6 address")
		}
		dst = append(append(dst, addrTypeIPv6), ip...)
	case net.AddressFamilyDomain:
		dom := dest.Address.Domain()
		if len(dom) == 0 || len(dom) > maxDomainLen {
			return nil, errors.New("qfastv2: invalid domain length ", len(dom))
		}
		dst = append(append(dst, addrTypeDomain, byte(len(dom))), dom...)
	default:
		return nil, errors.New("qfastv2: unsupported address family")
	}
	return binary.BigEndian.AppendUint16(dst, uint16(dest.Port)), nil
}

// ReadAddress reads one wire-encoded target address from r.
func ReadAddress(r io.Reader, network net.Network) (net.Destination, error) {
	var buf [maxDomainLen + 4]byte
	if _, err := io.ReadFull(r, buf[:1]); err != nil {
		return net.Destination{}, err
	}
	off, need := 1, 0
	switch buf[0] {
	case addrTypeIPv4:
		need = 6
	case addrTypeIPv6:
		need = 18
	case addrTypeDomain:
		if _, err := io.ReadFull(r, buf[1:2]); err != nil {
			return net.Destination{}, err
		}
		if buf[1] == 0 {
			return net.Destination{}, errors.New("qfastv2: empty domain")
		}
		off, need = 2, int(buf[1])+2
	default:
		return net.Destination{}, errors.New("qfastv2: unknown address type ", buf[0])
	}
	if _, err := io.ReadFull(r, buf[off:off+need]); err != nil {
		return net.Destination{}, err
	}
	dest, _, err := ParseAddressBytes(buf[:off+need], network)
	return dest, err
}

func addrWireLen(b []byte) (int, error) {
	if len(b) == 0 {
		return 4, nil
	}
	switch b[0] {
	case addrTypeIPv4:
		return 7, nil
	case addrTypeIPv6:
		return 19, nil
	case addrTypeDomain:
		if len(b) < 2 {
			return 5, nil
		}
		if b[1] == 0 {
			return 0, errors.New("qfastv2: empty domain")
		}
		return 4 + int(b[1]), nil
	default:
		return 0, errors.New("qfastv2: unknown address type ", b[0])
	}
}

// readAddressAndFirstBuffer reads the wire-encoded target address and any coalesced initial payload
// in a single stream read when possible.
func readAddressAndFirstBuffer(r io.Reader, network net.Network) (net.Destination, *buf.Buffer, error) {
	hb := buf.New()
	for {
		need, aerr := addrWireLen(hb.Bytes())
		if aerr != nil {
			hb.Release()
			return net.Destination{}, nil, aerr
		}
		if int(hb.Len()) >= need {
			break
		}
		if _, rerr := hb.ReadFrom(r); rerr != nil {
			need, aerr = addrWireLen(hb.Bytes())
			if aerr != nil {
				hb.Release()
				return net.Destination{}, nil, aerr
			}
			if int(hb.Len()) >= need {
				break
			}
			if rerr == io.EOF && hb.Len() > 0 {
				rerr = io.ErrUnexpectedEOF
			}
			hb.Release()
			return net.Destination{}, nil, rerr
		}
	}
	dest, consumed, err := ParseAddressBytes(hb.Bytes(), network)
	if err != nil {
		hb.Release()
		return net.Destination{}, nil, err
	}
	hb.Advance(int32(consumed))
	if hb.IsEmpty() {
		hb.Release()
		return dest, nil, nil
	}
	return dest, hb, nil
}

// ParseAddressBytes parses a wire-encoded address prefix from b, returning bytes consumed.
func ParseAddressBytes(b []byte, network net.Network) (net.Destination, int, error) {
	if len(b) < 4 {
		return net.Destination{}, 0, errors.New("qfastv2: short address")
	}
	var addr net.Address
	var off int
	switch b[0] {
	case addrTypeIPv4:
		if len(b) < 7 {
			return net.Destination{}, 0, errors.New("qfastv2: truncated ipv4")
		}
		addr, off = net.IPAddress(b[1:5]), 5
	case addrTypeIPv6:
		if len(b) < 19 {
			return net.Destination{}, 0, errors.New("qfastv2: truncated ipv6")
		}
		addr, off = net.IPAddress(b[1:17]), 17
	case addrTypeDomain:
		dlen := int(b[1])
		if dlen == 0 || len(b) < 4+dlen {
			return net.Destination{}, 0, errors.New("qfastv2: truncated domain")
		}
		addr, off = net.DomainAddress(string(b[2:2+dlen])), 2+dlen
	default:
		return net.Destination{}, 0, errors.New("qfastv2: unknown address type")
	}
	port := net.Port(binary.BigEndian.Uint16(b[off : off+2]))
	return net.Destination{Network: network, Address: addr, Port: port}, off + 2, nil
}

// UDPMessage represents a single (possibly fragmented) QUIC datagram payload.
type UDPMessage struct {
	SessionID         uint32
	PacketID          uint16
	FragID, FragCount uint8
	Dest              net.Destination
	Data              []byte
}

// Encode serializes m into buf and returns the encoded length.
func (m *UDPMessage) Encode(buf []byte) (int, error) {
	if len(buf) < 8 {
		return 0, errors.New("qfastv2: buffer too small")
	}
	binary.BigEndian.PutUint32(buf[0:4], m.SessionID)
	binary.BigEndian.PutUint16(buf[4:6], m.PacketID)
	buf[6], buf[7] = m.FragID, m.FragCount
	addrSlice, err := AppendAddress(buf[8:8:len(buf)], m.Dest)
	if err != nil {
		return 0, err
	}
	hdrLen := 8 + len(addrSlice)
	if hdrLen+len(m.Data) > len(buf) {
		return 0, errors.New("qfastv2: udp message exceeds buffer")
	}
	return hdrLen + copy(buf[hdrLen:], m.Data), nil
}

func parseUDPMessage(pkt []byte) (UDPMessage, error) {
	if len(pkt) < 12 {
		return UDPMessage{}, errors.New("qfastv2: udp message too short")
	}
	dest, consumed, err := ParseAddressBytes(pkt[8:], net.Network_UDP)
	if err != nil {
		return UDPMessage{}, err
	}
	return UDPMessage{
		SessionID: binary.BigEndian.Uint32(pkt[0:4]), PacketID: binary.BigEndian.Uint16(pkt[4:6]),
		FragID: pkt[6], FragCount: pkt[7], Dest: dest, Data: pkt[8+consumed:],
	}, nil
}

// ParseUDPMessage decodes a wire datagram into a heap-allocated UDPMessage.
func ParseUDPMessage(pkt []byte) (*UDPMessage, error) {
	m, err := parseUDPMessage(pkt)
	if err != nil {
		return nil, err
	}
	return &m, nil
}

type defragSpan struct {
	off, end uint16
}

type defragEntry struct {
	used, inOrder  bool
	pktID          uint16
	fragCount, cnt uint8
	seenMask       uint64
	createdAt      time.Time
	dest           net.Destination
	data           []byte
	spans          [maxUDPFragments]defragSpan
}

func (s *defragEntry) resetKeepData() {
	var dataBuf []byte
	if cap(s.data) <= maxRetainedDefragCap {
		dataBuf = s.data[:0]
	}
	*s = defragEntry{data: dataBuf}
}

// Defragger reassembles multi-fragment UDPMessage datagrams in a bounded fixed slot table.
type Defragger struct {
	slots [defragSlots]defragEntry
}

func (d *Defragger) insertFragment(m *UDPMessage) *defragEntry {
	now, slotIdx, freeIdx, oldestIdx := time.Now(), -1, -1, 0
	for i := range d.slots {
		s := &d.slots[i]
		if s.used && now.Sub(s.createdAt) > defragTimeout {
			s.resetKeepData()
		}
		if s.used && s.pktID == m.PacketID && s.fragCount == m.FragCount && s.dest == m.Dest {
			slotIdx = i
			break
		}
		if !s.used && freeIdx < 0 {
			freeIdx = i
		}
		if s.used && (!d.slots[oldestIdx].used || s.createdAt.Before(d.slots[oldestIdx].createdAt)) {
			oldestIdx = i
		}
	}
	if slotIdx < 0 {
		slotIdx = oldestIdx
		if freeIdx >= 0 {
			slotIdx = freeIdx
		}
		s := &d.slots[slotIdx]
		initCap := min(maxUDPAssembledBytes, int(m.FragCount)*max(len(m.Data), 64))
		var dataBuf []byte
		if cap(s.data) >= initCap {
			dataBuf = s.data[:0]
		} else {
			dataBuf = make([]byte, 0, initCap)
		}
		*s = defragEntry{
			used: true, inOrder: true, pktID: m.PacketID, fragCount: m.FragCount,
			createdAt: now, dest: m.Dest, data: dataBuf,
		}
	}
	s := &d.slots[slotIdx]
	bit := uint64(1) << m.FragID
	if s.seenMask&bit != 0 {
		return nil
	}
	if len(s.data)+len(m.Data) > maxUDPAssembledBytes {
		s.resetKeepData()
		return nil
	}
	if m.FragID != s.cnt {
		s.inOrder = false
	}
	off := len(s.data)
	s.data = append(s.data, m.Data...)
	s.spans[m.FragID] = defragSpan{off: uint16(off), end: uint16(len(s.data))}
	s.seenMask |= bit
	s.cnt++
	if s.cnt < s.fragCount {
		return nil
	}
	return s
}

// Feed inserts a fragment and returns an exclusively owned reassembled UDPMessage once complete.
func (d *Defragger) Feed(m *UDPMessage) *UDPMessage {
	if m.FragCount == 0 || m.FragID >= m.FragCount || m.FragCount > maxUDPFragments {
		return nil
	}
	if m.FragCount == 1 {
		cp := *m
		return &cp
	}
	s := d.insertFragment(m)
	if s == nil {
		return nil
	}
	var assembled []byte
	if s.inOrder {
		assembled = s.data
		s.data = nil
	} else {
		// Retain s.data inside the slot for the next fragmented packet so steady-state
		// out-of-order reassembly allocates only 1 output slice instead of 2.
		assembled = make([]byte, len(s.data))
		pos := 0
		for i := uint8(0); i < s.fragCount; i++ {
			sp := s.spans[i]
			pos += copy(assembled[pos:], s.data[sp.off:sp.end])
		}
	}
	dest := s.dest
	s.resetKeepData()
	return &UDPMessage{
		SessionID: m.SessionID, PacketID: m.PacketID, FragCount: 1, Dest: dest, Data: assembled,
	}
}

// FeedIntoBuffer inserts a fragment and, once complete, writes the ordered payload directly into
// a pooled buf.Buffer while retaining the slot's staging slice for zero steady-state heap allocations.
func (d *Defragger) FeedIntoBuffer(m *UDPMessage) *buf.Buffer {
	if m.FragCount == 0 || m.FragID >= m.FragCount || m.FragCount > maxUDPFragments {
		return nil
	}
	if m.FragCount == 1 {
		var b *buf.Buffer
		if len(m.Data) <= buf.Size {
			b = buf.New()
		} else {
			b = buf.NewWithSize(int32(len(m.Data)))
		}
		_, _ = b.Write(m.Data)
		dest := m.Dest
		b.UDP = &dest
		return b
	}
	s := d.insertFragment(m)
	if s == nil {
		return nil
	}
	var b *buf.Buffer
	if len(s.data) <= buf.Size {
		b = buf.New()
	} else {
		b = buf.NewWithSize(int32(len(s.data)))
	}
	if s.inOrder {
		_, _ = b.Write(s.data)
	} else {
		for i := uint8(0); i < s.fragCount; i++ {
			sp := s.spans[i]
			_, _ = b.Write(s.data[sp.off:sp.end])
		}
	}
	dest := s.dest
	b.UDP = &dest
	s.resetKeepData()
	return b
}
