// Package codec implements the low-entropy ciphertext-body transform.
package codec

import (
	"encoding/binary"
	"errors"
	"math/bits"
)

var ErrInvalid = errors.New("invalid low-entropy body or parameters")

func Capacity(mode int) int {
	if mode < 1 || mode > 4 {
		return 0
	}
	return mode + 3
}
func ValidRotation(r byte) bool { return r <= 15 || (r >= 16 && r%16 == 0) }
func Valid(mode int, h uint32, r byte) bool {
	return Capacity(mode) > 0 && bits.OnesCount32(h) == 12+4*mode && ValidRotation(r)
}
func mask(h uint32, r byte, i int) uint64 {
	m := uint64(h)<<32 | uint64(h)
	v := int(r)
	if r < 16 {
		v = -v
	} else {
		v /= 16
	}
	return bits.RotateLeft64(m, (i%64)*v)
}
func positions(m uint64, n int) uint64 {
	var d uint64
	for j := 0; j < n; j++ {
		p := m & -m
		d |= p
		m -= p
	}
	return d
}
func Encode(src []byte, mode int, h uint32, r byte, p byte) ([]byte, error) {
	c := Capacity(mode)
	if !Valid(mode, h, r) || p > 1 || len(src) > 32768 || ((len(src)+c-1)/c)*8 > 65535 {
		return nil, ErrInvalid
	}
	out := make([]byte, ((len(src)+c-1)/c)*8)
	for i, o := 0, 0; o < len(src); i, o = i+1, o+c {
		n := min(c, len(src)-o)
		var s uint64
		for _, b := range src[o : o+n] {
			s = s<<8 | uint64(b)
		}
		m := mask(h, r, i)
		d := positions(m, n*8)
		var v uint64
		if p == 1 {
			v = ^d
		}
		for j := 0; j < n*8; j++ {
			b := m & -m
			if s&(uint64(1)<<j) != 0 {
				v |= b
			}
			m -= b
		}
		binary.BigEndian.PutUint64(out[i*8:], v)
	}
	return out, nil
}
func Decode(src []byte, length, mode int, h uint32, r byte) ([]byte, error) {
	c := Capacity(mode)
	if !Valid(mode, h, r) || length < 0 || length > 32768 || len(src)%8 != 0 || len(src) != ((length+c-1)/c)*8 {
		return nil, ErrInvalid
	}
	out := make([]byte, length)
	p := -1
	for i, o := 0, 0; o < length; i, o = i+1, o+c {
		n := min(c, length-o)
		m := mask(h, r, i)
		d := positions(m, n*8)
		v := binary.BigEndian.Uint64(src[i*8:])
		pad := v &^ d
		if pad != 0 && pad != ^d {
			return nil, ErrInvalid
		}
		q := 0
		if pad != 0 {
			q = 1
		}
		if p < 0 {
			p = q
		} else if p != q {
			return nil, ErrInvalid
		}
		var s uint64
		for j := 0; j < n*8; j++ {
			b := m & -m
			if v&b != 0 {
				s |= uint64(1) << j
			}
			m -= b
		}
		for j := n - 1; j >= 0; j-- {
			out[o+j] = byte(s)
			s >>= 8
		}
	}
	return out, nil
}
