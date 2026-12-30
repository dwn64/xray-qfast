package wire

import (
	"encoding/binary"
	"errors"
	"io"

	"github.com/xtls/xray-core/internal/quicpsk/internal/protocol"
	"github.com/xtls/xray-core/internal/quicpsk/quicvarint"
)

const (
	qfastFeedbackFlagOWD       byte = 1 << 0
	qfastFeedbackFlagStreamRec byte = 1 << 1
	qfastFeedbackFlagDgramRec  byte = 1 << 2
	qfastFeedbackFlagSafeRate  byte = 1 << 3
)

// FECSrcMetaFrame tags the protectable payload frames that follow it in a 1-RTT packet
// with their QFAST V2 FEC track (0=STREAM, 1=DATAGRAM) and monotonic symbol ID.
type FECSrcMetaFrame struct {
	Track uint8
	SymID uint64
}

func parseFECSrcMetaFrame(b []byte, _ protocol.Version) (*FECSrcMetaFrame, int, error) {
	if len(b) < 2 {
		return nil, 0, io.EOF
	}
	track := b[0]
	if track > 1 {
		return nil, 0, errors.New("invalid FEC track")
	}
	symID, l, err := quicvarint.Parse(b[1:])
	if err != nil {
		return nil, 0, replaceUnexpectedEOF(err)
	}
	return &FECSrcMetaFrame{Track: track, SymID: symID}, 1 + l, nil
}

func (f *FECSrcMetaFrame) Append(b []byte, _ protocol.Version) ([]byte, error) {
	b = append(b, byte(FrameTypeFECSrcMeta), f.Track)
	b = quicvarint.Append(b, f.SymID)
	return b, nil
}

func (f *FECSrcMetaFrame) Length(_ protocol.Version) protocol.ByteCount {
	return 2 + protocol.ByteCount(quicvarint.Len(f.SymID))
}

// FECRepairFrame carries a sliding-window GF(2^8) repair symbol covering
// [FirstSym, FirstSym+Count) on Track using Extended-Cauchy seed Seed.
type FECRepairFrame struct {
	Track    uint8
	FirstSym uint64
	Count    uint8
	Seed     uint16
	Data     []byte
}

func parseFECRepairFrame(b []byte, _ protocol.Version) (*FECRepairFrame, int, error) {
	origLen := len(b)
	if len(b) < 6 {
		return nil, 0, io.EOF
	}
	track := b[0]
	if track > 1 {
		return nil, 0, errors.New("invalid FEC repair track")
	}
	b = b[1:]
	firstSym, l, err := quicvarint.Parse(b)
	if err != nil {
		return nil, 0, replaceUnexpectedEOF(err)
	}
	b = b[l:]
	if len(b) < 4 {
		return nil, 0, io.EOF
	}
	count := b[0]
	if count == 0 || count > 32 {
		return nil, 0, errors.New("invalid FEC repair count")
	}
	seed := binary.BigEndian.Uint16(b[1:3])
	b = b[3:]
	dataLen, l, err := quicvarint.Parse(b)
	if err != nil {
		return nil, 0, replaceUnexpectedEOF(err)
	}
	b = b[l:]
	if dataLen > uint64(len(b)) || dataLen > 1600 {
		return nil, 0, io.EOF
	}
	data := make([]byte, dataLen)
	copy(data, b[:dataLen])
	b = b[dataLen:]
	return &FECRepairFrame{
		Track:    track,
		FirstSym: firstSym,
		Count:    count,
		Seed:     seed,
		Data:     data,
	}, origLen - len(b), nil
}

func (f *FECRepairFrame) Append(b []byte, _ protocol.Version) ([]byte, error) {
	b = append(b, byte(FrameTypeFECRepair), f.Track)
	b = quicvarint.Append(b, f.FirstSym)
	b = append(b, f.Count, byte(f.Seed>>8), byte(f.Seed))
	b = quicvarint.Append(b, uint64(len(f.Data)))
	b = append(b, f.Data...)
	return b, nil
}

func (f *FECRepairFrame) Length(_ protocol.Version) protocol.ByteCount {
	return 2 + protocol.ByteCount(quicvarint.Len(f.FirstSym)) + 3 +
		protocol.ByteCount(quicvarint.Len(uint64(len(f.Data)))) + protocol.ByteCount(len(f.Data))
}

// QFastFeedbackFrame piggybacks receiver OWD telemetry and FEC-recovered symbol bitmaps
// inside encrypted 1-RTT packets (typically alongside ACK frames).
type QFastFeedbackFrame struct {
	HasOWD         bool
	OWDDeltaMs     uint32
	StreamRecValid bool
	StreamRecBase  uint64
	StreamRecMask  uint64
	DgramRecValid  bool
	DgramRecBase   uint64
	DgramRecMask   uint64
	HasSafeRate    bool
	SafeRateBps    uint64
}

func parseQFastFeedbackFrame(b []byte, _ protocol.Version) (*QFastFeedbackFrame, int, error) {
	origLen := len(b)
	if len(b) < 1 {
		return nil, 0, io.EOF
	}
	flags := b[0]
	b = b[1:]
	f := &QFastFeedbackFrame{
		HasOWD:         flags&qfastFeedbackFlagOWD != 0,
		StreamRecValid: flags&qfastFeedbackFlagStreamRec != 0,
		DgramRecValid:  flags&qfastFeedbackFlagDgramRec != 0,
		HasSafeRate:    flags&qfastFeedbackFlagSafeRate != 0,
	}
	if f.HasOWD {
		v, l, err := quicvarint.Parse(b)
		if err != nil {
			return nil, 0, replaceUnexpectedEOF(err)
		}
		f.OWDDeltaMs = uint32(min(v, 60000))
		b = b[l:]
	}
	if f.StreamRecValid {
		base, l, err := quicvarint.Parse(b)
		if err != nil {
			return nil, 0, replaceUnexpectedEOF(err)
		}
		b = b[l:]
		if len(b) < 8 {
			return nil, 0, io.EOF
		}
		f.StreamRecBase = base
		f.StreamRecMask = binary.BigEndian.Uint64(b[:8])
		b = b[8:]
	}
	if f.DgramRecValid {
		base, l, err := quicvarint.Parse(b)
		if err != nil {
			return nil, 0, replaceUnexpectedEOF(err)
		}
		b = b[l:]
		if len(b) < 8 {
			return nil, 0, io.EOF
		}
		f.DgramRecBase = base
		f.DgramRecMask = binary.BigEndian.Uint64(b[:8])
		b = b[8:]
	}
	if f.HasSafeRate {
		rate, l, err := quicvarint.Parse(b)
		if err != nil {
			return nil, 0, replaceUnexpectedEOF(err)
		}
		f.SafeRateBps = rate
		b = b[l:]
	}
	return f, origLen - len(b), nil
}

func (f *QFastFeedbackFrame) Append(b []byte, _ protocol.Version) ([]byte, error) {
	var flags byte
	if f.HasOWD {
		flags |= qfastFeedbackFlagOWD
	}
	if f.StreamRecValid {
		flags |= qfastFeedbackFlagStreamRec
	}
	if f.DgramRecValid {
		flags |= qfastFeedbackFlagDgramRec
	}
	if f.HasSafeRate {
		flags |= qfastFeedbackFlagSafeRate
	}
	b = append(b, byte(FrameTypeQFastFeedback), flags)
	if f.HasOWD {
		b = quicvarint.Append(b, uint64(f.OWDDeltaMs))
	}
	if f.StreamRecValid {
		b = quicvarint.Append(b, f.StreamRecBase)
		b = binary.BigEndian.AppendUint64(b, f.StreamRecMask)
	}
	if f.DgramRecValid {
		b = quicvarint.Append(b, f.DgramRecBase)
		b = binary.BigEndian.AppendUint64(b, f.DgramRecMask)
	}
	if f.HasSafeRate {
		b = quicvarint.Append(b, f.SafeRateBps)
	}
	return b, nil
}

func (f *QFastFeedbackFrame) Length(_ protocol.Version) protocol.ByteCount {
	n := protocol.ByteCount(2)
	if f.HasOWD {
		n += protocol.ByteCount(quicvarint.Len(uint64(f.OWDDeltaMs)))
	}
	if f.StreamRecValid {
		n += protocol.ByteCount(quicvarint.Len(f.StreamRecBase)) + 8
	}
	if f.DgramRecValid {
		n += protocol.ByteCount(quicvarint.Len(f.DgramRecBase)) + 8
	}
	if f.HasSafeRate {
		n += protocol.ByteCount(quicvarint.Len(f.SafeRateBps))
	}
	return n
}

// OWDTSFrame piggybacks a 32-bit monotonic microsecond transmit timestamp inside an
// existing 1-RTT packet for zero-probe relative one-way queuing delay tracking.
type OWDTSFrame struct {
	SendMonoUs uint32
}

func parseOWDTSFrame(b []byte, _ protocol.Version) (*OWDTSFrame, int, error) {
	if len(b) < 4 {
		return nil, 0, io.EOF
	}
	return &OWDTSFrame{SendMonoUs: binary.BigEndian.Uint32(b[:4])}, 4, nil
}

func (f *OWDTSFrame) Append(b []byte, _ protocol.Version) ([]byte, error) {
	b = append(b, byte(FrameTypeOWDTS))
	b = binary.BigEndian.AppendUint32(b, f.SendMonoUs)
	return b, nil
}

func (f *OWDTSFrame) Length(_ protocol.Version) protocol.ByteCount {
	return 5
}
