package model

import "encoding/hex"

func ValidatePattern(p *TrafficPattern) error {
	if p == nil {
		return nil
	}
	check := func(v *int, lo, hi int) bool { return v == nil || *v >= lo && *v <= hi }
	if n := p.Nonce; n != nil {
		if !check(n.Type, 0, 3) || !check(n.MinLen, 0, 12) || !check(n.MaxLen, 0, 12) || n.MinLen != nil && n.MaxLen != nil && *n.MinLen > *n.MaxLen || len(n.CustomHexStrings) > 1024 {
			return Invalid("trafficPattern.nonce", "invalid value")
		}
		for _, s := range n.CustomHexStrings {
			b, e := hex.DecodeString(s)
			if e != nil || len(b) > 12 {
				return Invalid("trafficPattern.nonce", "invalid prefix")
			}
		}
	}
	if t := p.TCPFragment; t != nil && !check(t.MaxSleepMs, 0, 100) {
		return Invalid("trafficPattern.tcpFragment", "invalid value")
	}
	if t := p.Padding; t != nil && (!check(t.MaxMiddlePaddingLen, 0, 255) || !check(t.MaxEndPaddingLen, 0, 255)) {
		return Invalid("trafficPattern.padding", "invalid value")
	}
	if t := p.LowEntropy; t != nil {
		if !check(t.Mode, 0, 4) || !check(t.MaskRotation, 0, 240) {
			return Invalid("trafficPattern.lowEntropy", "invalid value")
		}
		if t.MaskRotation != nil {
			r := *t.MaskRotation
			if r > 15 && r%16 != 0 {
				return Invalid("trafficPattern.lowEntropy", "invalid rotation")
			}
		}
	}
	return nil
}
