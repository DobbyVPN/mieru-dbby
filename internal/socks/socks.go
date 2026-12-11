// Package socks implements strict SOCKS5 request and packet-over-stream framing.
package socks

import (
	"encoding/binary"
	"errors"
	"github.com/DobbyVPN/mieru-dbby/model"
	"io"
	"net"
	"strconv"
)

var ErrFrame = errors.New("invalid SOCKS or packet frame")

type ReplyError byte

func (e ReplyError) Error() string { return "SOCKS request failed (code " + strconv.Itoa(int(e)) + ")" }
func ParseAddr(s string) (model.Addr, error) {
	h, p, e := net.SplitHostPort(s)
	if e != nil {
		return model.Addr{}, e
	}
	n, e := strconv.Atoi(p)
	if e != nil || n < 0 || n > 65535 || h == "" {
		return model.Addr{}, ErrFrame
	}
	return model.Addr{Host: h, Port: n, Net: "udp"}, nil
}
func AppendAddr(b []byte, a model.Addr) ([]byte, error) {
	if a.Port < 0 || a.Port > 65535 {
		return nil, ErrFrame
	}
	ip := net.ParseIP(a.Host)
	if v := ip.To4(); v != nil {
		b = append(b, 1)
		b = append(b, v...)
	} else if ip != nil {
		b = append(b, 4)
		b = append(b, ip.To16()...)
	} else {
		if len(a.Host) < 1 || len(a.Host) > 255 {
			return nil, ErrFrame
		}
		b = append(b, 3, byte(len(a.Host)))
		b = append(b, a.Host...)
	}
	b = append(b, byte(a.Port>>8), byte(a.Port))
	return b, nil
}
func ReadAddr(r io.Reader) (model.Addr, error) {
	a := model.Addr{Net: "udp"}
	var h [1]byte
	if _, e := io.ReadFull(r, h[:]); e != nil {
		return a, e
	}
	n := 0
	switch h[0] {
	case 1:
		n = 4
	case 4:
		n = 16
	case 3:
		if _, e := io.ReadFull(r, h[:]); e != nil {
			return a, e
		}
		n = int(h[0])
		if n == 0 {
			return a, ErrFrame
		}
		h[0] = 3
	default:
		return a, ReplyError(8)
	}
	b := make([]byte, n+2)
	if _, e := io.ReadFull(r, b); e != nil {
		return a, e
	}
	if h[0] == 3 {
		a.Host = string(b[:n])
	} else {
		a.Host = net.IP(b[:n]).String()
	}
	a.Port = int(binary.BigEndian.Uint16(b[n:]))
	return a, nil
}
func Request(cmd byte, a model.Addr) ([]byte, error) { return AppendAddr([]byte{5, cmd, 0}, a) }
func ReadRequest(r io.Reader) (byte, model.Addr, error) {
	var b [3]byte
	if _, e := io.ReadFull(r, b[:]); e != nil {
		return 0, model.Addr{}, e
	}
	if b[0] != 5 || b[2] != 0 {
		return 0, model.Addr{}, ErrFrame
	}
	a, e := ReadAddr(r)
	return b[1], a, e
}
func ReadReply(r io.Reader) (model.Addr, error) {
	v, a, e := ReadRequest(r)
	if e != nil {
		return a, e
	}
	if v != 0 {
		return a, ReplyError(v)
	}
	return a, nil
}
func Frame(b []byte) ([]byte, error) {
	if len(b) > 65535 {
		return nil, ErrFrame
	}
	out := make([]byte, len(b)+4)
	binary.BigEndian.PutUint16(out[1:], uint16(len(b)))
	copy(out[3:], b)
	out[len(out)-1] = 255
	return out, nil
}
func ReadFrame(r io.Reader) ([]byte, error) {
	var b [3]byte
	if _, e := io.ReadFull(r, b[:]); e != nil {
		return nil, e
	}
	if b[0] != 0 {
		return nil, ErrFrame
	}
	n := int(binary.BigEndian.Uint16(b[1:]))
	out := make([]byte, n+1)
	if _, e := io.ReadFull(r, out); e != nil {
		return nil, e
	}
	if out[n] != 255 {
		return nil, ErrFrame
	}
	return out[:n], nil
}
func UDP(a model.Addr, p []byte) ([]byte, error) {
	b, e := AppendAddr([]byte{0, 0, 0}, a)
	if e != nil {
		return nil, e
	}
	if len(b)+len(p) > 65535 {
		return nil, ErrFrame
	}
	return append(b, p...), nil
}
func ReadUDP(b []byte) (model.Addr, []byte, error) {
	if len(b) < 7 || b[0] != 0 || b[1] != 0 || b[2] != 0 {
		return model.Addr{}, nil, ErrFrame
	}
	r := &sliceReader{b: b[3:]}
	a, e := ReadAddr(r)
	if e != nil {
		return a, nil, e
	}
	return a, r.b, nil
}

type sliceReader struct{ b []byte }

func (r *sliceReader) Read(b []byte) (int, error) {
	if len(r.b) == 0 {
		return 0, io.EOF
	}
	n := copy(b, r.b)
	r.b = r.b[n:]
	return n, nil
}
