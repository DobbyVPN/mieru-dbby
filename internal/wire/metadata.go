// Package wire encodes authenticated segment metadata and records.
package wire

import (
	"encoding/binary"
	"errors"
	"github.com/DobbyVPN/mieru-dbby/internal/codec"
	"time"
)

var ErrProtocol = errors.New("invalid protocol record")
var ErrPayloadAuth = errors.New("payload authentication failed")

type Metadata struct {
	Type, Mode                       byte
	Timestamp, ID, Seq, Ack          uint32
	Window                           uint16
	Fragment, Prefix, Suffix, Status byte
	Length                           uint16
	Mask                             uint32
	Extracted                        uint16
	Rotation                         byte
}

func (m Metadata) Control() bool { return m.Type >= 2 && m.Type <= 5 }
func (m Metadata) Low() bool     { return m.Type == 10 || m.Type == 11 }
func (m Metadata) Validate() error {
	if m.Type < 2 || m.Type > 11 || m.ID == 0 {
		return ErrProtocol
	}
	if m.Control() {
		if m.Length > 1024 {
			return ErrProtocol
		}
	} else if m.Low() {
		c := codec.Capacity(int(m.Mode))
		if !codec.Valid(int(m.Mode), m.Mask, m.Rotation) || m.Extracted > 32768 || m.Length%8 != 0 {
			return ErrProtocol
		}
		if int(m.Length) != ((int(m.Extracted)+c-1)/c)*8 {
			return ErrProtocol
		}
	}
	return nil
}
func (m Metadata) Marshal() ([]byte, error) {
	if e := m.Validate(); e != nil {
		return nil, e
	}
	b := make([]byte, 32)
	b[0] = m.Type
	binary.BigEndian.PutUint32(b[2:], m.Timestamp)
	binary.BigEndian.PutUint32(b[6:], m.ID)
	binary.BigEndian.PutUint32(b[10:], m.Seq)
	if m.Control() {
		b[14] = m.Status
		binary.BigEndian.PutUint16(b[15:], m.Length)
		b[17] = m.Suffix
	} else {
		binary.BigEndian.PutUint32(b[14:], m.Ack)
		binary.BigEndian.PutUint16(b[18:], m.Window)
		b[20] = m.Fragment
		b[21] = m.Prefix
		binary.BigEndian.PutUint16(b[22:], m.Length)
		b[24] = m.Suffix
		if m.Low() {
			b[1] = m.Mode
			binary.BigEndian.PutUint32(b[25:], m.Mask)
			binary.BigEndian.PutUint16(b[29:], m.Extracted)
			b[31] = m.Rotation
		}
	}
	return b, nil
}
func Parse(b []byte) (Metadata, error) {
	var m Metadata
	if len(b) != 32 {
		return m, ErrProtocol
	}
	m.Type = b[0]
	m.Timestamp = binary.BigEndian.Uint32(b[2:])
	m.ID = binary.BigEndian.Uint32(b[6:])
	m.Seq = binary.BigEndian.Uint32(b[10:])
	if m.Control() {
		m.Status = b[14]
		m.Length = binary.BigEndian.Uint16(b[15:])
		m.Suffix = b[17]
	} else {
		m.Ack = binary.BigEndian.Uint32(b[14:])
		m.Window = binary.BigEndian.Uint16(b[18:])
		m.Fragment = b[20]
		m.Prefix = b[21]
		m.Length = binary.BigEndian.Uint16(b[22:])
		m.Suffix = b[24]
		if m.Low() {
			m.Mode = b[1]
			m.Mask = binary.BigEndian.Uint32(b[25:])
			m.Extracted = binary.BigEndian.Uint16(b[29:])
			m.Rotation = b[31]
		}
	}
	return m, m.Validate()
}
func Fresh(ts uint32, t time.Time) bool { return FreshMinute(ts, uint32(t.Unix()/60)) }
func FreshMinute(ts, minute uint32) bool {
	a, b := ts-1, ts+1
	return min(a, b) <= minute && minute <= max(a, b)
}
func ClientType(t byte) bool { return t == 2 || t == 4 || t == 5 || t == 6 || t == 8 || t == 10 }
func MaxFragment(udp bool, mtu, mode int) int {
	if !udp {
		if mode == 1 {
			return 32764
		}
		return 32768
	}
	if mode == 0 {
		return mtu - 88
	}
	return ((mtu - 88) / 8) * codec.Capacity(mode)
}
