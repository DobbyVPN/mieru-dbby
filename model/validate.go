package model

import (
	"encoding/hex"
	"math"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

func Credential(name, password, hash string) error {
	if len(name) < 1 || len(name) > 64 || !utf8.ValidString(name) {
		return Invalid("username", "must be 1..64 UTF-8 bytes")
	}
	if (password == "") == (hash == "") {
		return Invalid("credential", "exactly one password or hashedPassword is required")
	}
	if password != "" && (len(password) > 64 || !utf8.ValidString(password)) {
		return Invalid("password", "must be 1..64 UTF-8 bytes")
	}
	if hash != "" {
		b, e := hex.DecodeString(hash)
		if e != nil || len(b) != 32 {
			return Invalid("hashedPassword", "must encode 32 bytes")
		}
	}
	return nil
}
func ExpandPorts(ps []PortSpec) ([]PortSpec, error) {
	if len(ps) == 0 {
		return nil, Invalid("ports", "required")
	}
	var out []PortSpec
	for _, p := range ps {
		if p.Network != "tcp" && p.Network != "udp" {
			return nil, Invalid("network", "must be tcp or udp")
		}
		a, b := p.Port, p.Port
		if (p.Port == 0) == (p.Range == "") {
			return nil, Invalid("port", "exactly one port or range required")
		}
		if p.Range != "" {
			s := strings.Split(p.Range, "-")
			if len(s) != 2 {
				return nil, Invalid("range", "expected a-b")
			}
			var e error
			a, e = strconv.Atoi(s[0])
			if e != nil {
				return nil, Invalid("range", "invalid lower bound")
			}
			b, e = strconv.Atoi(s[1])
			if e != nil {
				return nil, Invalid("range", "invalid upper bound")
			}
		}
		if a < 1 || b > 65535 || a > b {
			return nil, Invalid("ports", "outside 1..65535")
		}
		if len(out)+b-a+1 > 1024 {
			return nil, Invalid("ports", "more than 1024 bindings")
		}
		for i := a; i <= b; i++ {
			out = append(out, PortSpec{Port: i, Network: p.Network})
		}
	}
	return out, nil
}
func ValidateUsers(us []User) error {
	if len(us) == 0 || len(us) > 4096 {
		return Invalid("users", "must contain 1..4096 users")
	}
	seen := map[string]bool{}
	for _, u := range us {
		if e := Credential(u.Name, u.Password, u.HashedPassword); e != nil {
			return e
		}
		if seen[u.Name] {
			return Invalid("users", "duplicate name")
		}
		seen[u.Name] = true
		if len(u.Quotas) > 64 {
			return Invalid("quotas", "more than 64")
		}
		shortest, longest := int64(math.MaxInt64), int64(0)
		for _, q := range u.Quotas {
			if q.Days < 1 || q.Days > 3660 || q.Megabytes < 1 || q.Megabytes > 1<<40 {
				return Invalid("quota", "days must be 1..3660 and megabytes 1..2^40")
			}
			seconds := int64(q.Days) * 86400
			shortest, longest = min(shortest, seconds), max(longest, seconds)
		}
		// 128 fixed buckets; the boundary approximation must stay within 5%
		// of every configured interval, including mixed short/long windows.
		if (longest+126)/127 > shortest/20 {
			return Invalid("quotas", "longest window requires bucket width above 5% of shortest window")
		}
	}
	return nil
}
func limits(l *Limits, server bool) error {
	for _, x := range []struct {
		n    string
		p    *int
		d, m int
	}{{"maxUnderlays", &l.MaxUnderlays, 32, 512}, {"maxSessions", &l.MaxSessions, 256, 1024}, {"maxConcurrentSessions", &l.MaxConcurrentSessions, 1024, 1024}, {"acceptBacklog", &l.AcceptBacklog, 64, 64}, {"maxSessionRecvBytes", &l.MaxSessionRecvBytes, 4 << 20, 4 << 20}} {
		d := x.d
		if server && x.n == "maxUnderlays" {
			d = 512
		}
		if *x.p < 0 || *x.p > x.m {
			return Invalid("limits."+x.n, "outside finite bounds")
		}
		if *x.p == 0 {
			*x.p = d
		}
	}
	if l.MaxSessionRecvBytes < 32768 {
		return Invalid("limits.maxSessionRecvBytes", "must be at least 32768 bytes")
	}
	if l.ReplayCapacity != nil && (*l.ReplayCapacity < 0 || *l.ReplayCapacity > 4194304) {
		return Invalid("limits.replayCapacity", "outside 0..4194304")
	}
	for _, p := range []*Duration{&l.DialTimeout, &l.HandshakeTimeout} {
		if *p < 0 || time.Duration(*p) > time.Minute {
			return Invalid("limits.timeout", "outside 0..1m")
		}
		if *p == 0 {
			*p = Duration(10 * time.Second)
		}
	}
	return nil
}
func mtu(p *int) error {
	if *p == 0 {
		*p = 1400
	}
	if *p < 1280 || *p > 1500 {
		return Invalid("mtu", "outside 1280..1500")
	}
	return nil
}
func ValidateClient(c *ClientConfig) error {
	if e := Credential(c.Username, c.Password, c.HashedPassword); e != nil {
		return e
	}
	if e := mtu(&c.MTU); e != nil {
		return e
	}
	if e := limits(&c.Limits, false); e != nil {
		return e
	}
	switch c.Multiplexing {
	case "", "off", "low", "middle", "high":
	default:
		return Invalid("multiplexing", "unknown value")
	}
	if len(c.Servers) == 0 {
		return Invalid("servers", "required")
	}
	n := 0
	for _, s := range c.Servers {
		if s.Host == "" || len(s.Host) > 253 || strings.ContainsAny(s.Host, " /\x00") {
			return Invalid("host", "invalid host")
		}
		ps, e := ExpandPorts(s.Ports)
		if e != nil {
			return e
		}
		n += len(ps)
		if n > 1024 {
			return Invalid("servers", "more than 1024 bindings")
		}
	}
	return nil
}
func ValidateServer(c *ServerConfig) error {
	if e := ValidateUsers(c.Users); e != nil {
		return e
	}
	if e := mtu(&c.MTU); e != nil {
		return e
	}
	if e := limits(&c.Limits, true); e != nil {
		return e
	}
	if c.ListenAddress != "" && net.ParseIP(c.ListenAddress) == nil {
		return Invalid("listenAddress", "must be an IP literal")
	}
	if _, e := ExpandPorts(c.Ports); e != nil {
		return e
	}
	if c.TCPIdleTimeout != 0 && time.Duration(c.TCPIdleTimeout) < time.Minute {
		return Invalid("tcpIdleTimeout", "must be at least 1m")
	}
	switch c.DNS.DualStack {
	case "", "USE_FIRST_IP", "PREFER_IPv4", "PREFER_IPv6", "ONLY_IPv4", "ONLY_IPv6":
	default:
		return Invalid("dns.dualStack", "unknown value")
	}
	if len(c.DNS.Hosts) > 4096 {
		return Invalid("dns.hosts", "more than 4096 entries")
	}
	hosts := make(map[string]string, len(c.DNS.Hosts))
	for k, v := range c.DNS.Hosts {
		key := strings.TrimSuffix(strings.ToLower(k), ".")
		if _, exists := hosts[key]; exists {
			return Invalid("dns.hosts", "ambiguous normalized hostname")
		}
		hosts[key] = v
		if net.ParseIP(v) == nil {
			return Invalid("dns.hosts", "values must be IP literals")
		}
	}
	c.DNS.Hosts = hosts
	return nil
}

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
