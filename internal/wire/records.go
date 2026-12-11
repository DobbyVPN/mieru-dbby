package wire

import (
	"crypto/cipher"
	"errors"
	mc "github.com/DobbyVPN/mieru-dbby/cipher"
	"github.com/DobbyVPN/mieru-dbby/internal/codec"
	"io"
)

type Segment struct {
	Meta Metadata
	Body []byte
}

func sealBody(a cipher.AEAD, n mc.Nonce, m Metadata, b []byte, polarity byte) ([]byte, error) {
	if len(b) == 0 {
		return nil, nil
	}
	out := a.Seal(nil, n[:], b, nil)
	if m.Low() {
		enc, e := codec.Encode(out[:len(b)], int(m.Mode), m.Mask, m.Rotation, polarity)
		if e != nil {
			return nil, e
		}
		out = append(enc, out[len(b):]...)
	}
	return out, nil
}
func openBody(a cipher.AEAD, n mc.Nonce, m Metadata, b []byte) ([]byte, error) {
	if m.Length == 0 {
		return nil, nil
	}
	if m.Low() {
		v, e := codec.Decode(b[:m.Length], int(m.Extracted), int(m.Mode), m.Mask, m.Rotation)
		if e != nil {
			return nil, e
		}
		b = append(v, b[m.Length:]...)
	}
	v, e := a.Open(nil, n[:], b, nil)
	if e != nil {
		return nil, ErrPayloadAuth
	}
	return v, nil
}

// Datagram is deterministic: the caller supplies the final nonce and both pads.
func Datagram(a cipher.AEAD, n mc.Nonce, m Metadata, body, pre, post []byte, legacy bool, p byte) ([]byte, error) {
	if e := validateRecord(m, body, pre, post); e != nil {
		return nil, e
	}
	if len(pre) != int(m.Prefix) || len(post) != int(m.Suffix) {
		return nil, ErrProtocol
	}
	b, e := m.Marshal()
	if e != nil {
		return nil, e
	}
	out := append([]byte(nil), n[:]...)
	out = a.Seal(out, n[:], b, nil)
	out = append(out, pre...)
	np := n
	if !legacy {
		np = mc.Inc(n)
	}
	v, e := sealBody(a, np, m, body, p)
	if e != nil {
		return nil, e
	}
	out = append(out, v...)
	out = append(out, post...)
	return out, nil
}
func OpenDatagram(a cipher.AEAD, b []byte, legacy bool) (Segment, error) {
	var s Segment
	if len(b) < 72 || len(b) > 1500 {
		return s, ErrProtocol
	}
	var n mc.Nonce
	copy(n[:], b[:24])
	v, e := a.Open(nil, n[:], b[24:72], nil)
	if e != nil {
		return s, e
	}
	m, e := Parse(v)
	if e != nil {
		return s, e
	}
	size := 72 + int(m.Prefix) + int(m.Suffix)
	if m.Length > 0 {
		size += int(m.Length) + 16
	}
	if size != len(b) {
		return s, ErrProtocol
	}
	np := n
	if !legacy {
		np = mc.Inc(n)
	}
	body := b[72+int(m.Prefix) : len(b)-int(m.Suffix)]
	v, e = openBody(a, np, m, body)
	return Segment{m, v}, e
}

// Stream is owned by a single reader or a serialized writer, never both.
type Stream struct {
	AEAD    cipher.AEAD
	Nonce   mc.Nonce
	Started bool
}

func (s *Stream) Encode(m Metadata, body, pre, post []byte, p byte) ([]byte, error) {
	if e := validateRecord(m, body, pre, post); e != nil {
		return nil, e
	}
	b, e := m.Marshal()
	if e != nil {
		return nil, e
	}
	var out []byte
	if !s.Started {
		out = append(out, s.Nonce[:]...)
		s.Started = true
	} else {
		s.Nonce = mc.Inc(s.Nonce)
	}
	out = s.AEAD.Seal(out, s.Nonce[:], b, nil)
	out = append(out, pre...)
	if len(body) > 0 {
		s.Nonce = mc.Inc(s.Nonce)
		v, e := sealBody(s.AEAD, s.Nonce, m, body, p)
		if e != nil {
			return nil, e
		}
		out = append(out, v...)
	}
	return append(out, post...), nil
}
func (s *Stream) Read(r io.Reader, onBlock func([]byte, bool) error) (Segment, error) {
	var seg Segment
	initial := !s.Started
	var prefix []byte
	if initial {
		prefix = make([]byte, 24)
		if _, e := io.ReadFull(r, prefix); e != nil {
			return seg, e
		}
		if onBlock != nil {
			if e := onBlock(prefix, true); e != nil {
				return seg, e
			}
		}
	}
	b := make([]byte, 48)
	if _, e := io.ReadFull(r, b); e != nil {
		return seg, e
	}
	if onBlock != nil {
		if e := onBlock(b, false); e != nil {
			return seg, e
		}
	}
	v, e := mc.OpenImplicit(s.AEAD, &s.Nonce, &s.Started, append(prefix, b...))
	if e != nil {
		return seg, e
	}
	m, e := Parse(v)
	if e != nil {
		return seg, e
	}
	n := int(m.Prefix) + int(m.Suffix)
	if m.Length > 0 {
		n += int(m.Length) + 16
	}
	b = make([]byte, n)
	if _, e = io.ReadFull(r, b); e != nil {
		return seg, e
	}
	if m.Length > 0 {
		candidate := mc.Inc(s.Nonce)
		v, e = openBody(s.AEAD, candidate, m, b[int(m.Prefix):n-int(m.Suffix)])
		if e != nil {
			return seg, e
		}
		s.Nonce = candidate
		if onBlock != nil {
			body := b[int(m.Prefix) : n-int(m.Suffix)]
			if m.Low() {
				raw, er := codec.Decode(body[:m.Length], int(m.Extracted), int(m.Mode), m.Mask, m.Rotation)
				if er != nil {
					return seg, er
				}
				body = append(raw, body[m.Length:]...)
			}
			if e = onBlock(body, false); e != nil {
				return seg, e
			}
		}
	} else {
		v = nil
	}
	return Segment{m, v}, nil
}
func WriteFull(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, e := w.Write(b)
		if n < 0 || n > len(b) {
			return errors.New("invalid writer count")
		}
		b = b[n:]
		if e != nil {
			return e
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func validateRecord(m Metadata, body, pre, post []byte) error {
	if len(pre) != int(m.Prefix) || len(post) != int(m.Suffix) || m.Control() && len(pre) != 0 {
		return ErrProtocol
	}
	n := int(m.Length)
	if m.Low() {
		n = int(m.Extracted)
	}
	if len(body) != n {
		return ErrProtocol
	}
	return nil
}
