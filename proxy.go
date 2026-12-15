package mierudbby

import (
	"context"
	"errors"
	"github.com/DobbyVPN/mieru-dbby/internal/lifecycle"
	"github.com/DobbyVPN/mieru-dbby/internal/socks"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

func (s *Server) policy(ctx context.Context, u User, a Addr, cmd byte, resolved bool) error {
	ip := net.ParseIP(strings.TrimSuffix(a.Host, "."))
	if ip != nil && (ip.IsUnspecified() && !u.AllowLoopbackIP ||
		(ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()) && !u.AllowPrivateIP) {
		return socks.ReplyError(2)
	}
	if !resolved {
		h := strings.ToLower(strings.TrimSuffix(a.Host, "."))
		if ip != nil {
			if ip.IsLoopback() && !u.AllowLoopbackIP || ip.IsPrivate() && !u.AllowPrivateIP {
				return socks.ReplyError(2)
			}
		} else {
			switch h {
			case "localhost", "localhost4", "localhost.localdomain", "localhost4.localdomain4", "localhost6", "ip6-localhost", "ip6-loopback", "localhost6.localdomain6":
				if !u.AllowLoopbackIP {
					return socks.ReplyError(2)
				}
			}
		}
	}
	if s.cfg.Policy != nil {
		if e := s.cfg.Policy(ctx, u.Name, a, cmd); e != nil {
			return socks.ReplyError(2)
		}
	}
	return nil
}
func (s *Server) destinations(ctx context.Context, a Addr) ([]Addr, error) {
	host := a.Host
	if v, ok := s.cfg.DNS.Hosts[strings.TrimSuffix(strings.ToLower(host), ".")]; ok {
		host = v
	}
	ips, e := resolve(ctx, s.cfg.Transport, host)
	if e != nil {
		return nil, socks.ReplyError(4)
	}
	var v4, v6 []Addr
	for _, ip := range ips {
		b := a
		b.Host = ip.String()
		if ip.To4() != nil {
			v4 = append(v4, b)
		} else if ip.To16() != nil {
			v6 = append(v6, b)
		}
	}
	switch s.cfg.DNS.DualStack {
	case "PREFER_IPv4":
		return append(v4, v6...), nil
	case "PREFER_IPv6":
		return append(v6, v4...), nil
	case "ONLY_IPv4":
		return v4, nil
	case "ONLY_IPv6":
		return v6, nil
	}
	out := make([]Addr, 0, len(ips))
	for _, ip := range ips {
		if ip.To16() != nil {
			b := a
			b.Host = ip.String()
			out = append(out, b)
		}
	}
	return out, nil
}
func replyCode(e error) byte {
	var rep socks.ReplyError
	if errors.As(e, &rep) {
		return byte(rep)
	}
	if errors.Is(e, syscall.ECONNREFUSED) {
		return 5
	}
	if errors.Is(e, syscall.ENETUNREACH) {
		return 3
	}
	return 4
}
func (s *Server) reply(c net.Conn, code byte, a Addr) error {
	b, e := socks.Request(code, a)
	if e != nil {
		return e
	}
	_, e = c.Write(b)
	return e
}
func (s *Server) proxy(c *session) {
	defer c.proxyDone()
	defer c.discard()
	defer c.Close()
	ctx, cancel := context.WithCancel(c.ctx)
	defer cancel()
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	cmd, dst, e := socks.ReadRequest(c)
	if e != nil {
		_ = s.reply(c, replyCode(e), Addr{Host: "0.0.0.0"})
		return
	}
	c.SetReadDeadline(time.Time{})
	ready := c.finishAdmission
	if !c.u.udp {
		select {
		case c.u.admission <- struct{}{}:
		case <-ctx.Done():
			return
		}
		var once sync.Once
		ready = func() { once.Do(func() { <-c.u.admission }) }
		defer ready()
	}
	// A request parsed during shutdown must not initiate new egress work.
	s.mu.Lock()
	draining := s.draining || s.closed
	s.mu.Unlock()
	if draining {
		return
	}
	if e = s.policy(ctx, c.user, dst, cmd, false); e != nil {
		_ = s.reply(c, 2, Addr{Host: "0.0.0.0"})
		return
	}
	switch cmd {
	case 1:
		s.connectProxy(ctx, c, dst, ready)
	case 3:
		s.udpProxy(ctx, c, ready)
	default:
		_ = s.reply(c, 7, Addr{Host: "0.0.0.0"})
	}
}
func (s *Server) connectProxy(ctx context.Context, c *session, dst Addr, ready func()) {
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	addrs, e := s.destinations(dctx, dst)
	if e == nil && len(addrs) == 0 {
		e = socks.ReplyError(3)
	}
	var out net.Conn
	for _, a := range addrs {
		if e = s.policy(dctx, c.user, a, 1, true); e != nil {
			continue
		}
		out, e = dial(dctx, s.cfg.Transport, "tcp", a.String(), true)
		if e == nil {
			break
		}
	}
	if e != nil || out == nil {
		_ = s.reply(c, replyCode(e), Addr{Host: "0.0.0.0"})
		return
	}
	defer out.Close()
	stopUnderlay := lifecycle.AfterFunc(c.u.ctx, func() { out.Close() })
	defer stopUnderlay()
	stop := lifecycle.AfterFunc(ctx, func() {
		c.mu.Lock()
		drain := c.closed && c.err == nil && !c.closing
		c.mu.Unlock()
		if drain {
			// Stop reverse intake immediately, but allow the readable tail to
			// reach egress. A blocked destination still has a finite drain budget.
			out.SetReadDeadline(time.Now())
			out.SetWriteDeadline(time.Now().Add(10 * time.Second))
		} else {
			out.Close()
		}
	})
	defer stop()
	a, e := socks.ParseAddr(out.LocalAddr().String())
	if e != nil {
		a = Addr{Host: "0.0.0.0"}
	}
	if s.reply(c, 0, a) != nil {
		return
	}
	ready()
	done := make(chan struct{})
	go func() { defer close(done); _, _ = io.Copy(out, c); out.Close() }()
	_, _ = io.Copy(c, out)
	c.mu.Lock()
	drain := c.closed && c.err == nil && !c.closing
	c.mu.Unlock()
	if !drain {
		out.Close()
		c.Close()
	}
	<-done
}
func (s *Server) udpProxy(ctx context.Context, c *session, ready func()) {
	pc, e := packetListen(ctx, s.cfg.Transport, "udp", ":0", true)
	if e != nil {
		_ = s.reply(c, 4, Addr{Host: "0.0.0.0"})
		return
	}
	defer pc.Close()
	stop := lifecycle.AfterFunc(ctx, func() { pc.Close() })
	defer stop()
	_, port, _ := net.SplitHostPort(pc.LocalAddr().String())
	n, _ := strconv.Atoi(port)
	if s.reply(c, 0, Addr{Host: "0.0.0.0", Port: n}) != nil {
		return
	}
	ready()
	var mu sync.Mutex
	headers := map[string][]byte{}
	order := []string{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer pc.Close()
		for {
			v, e := socks.ReadFrame(c)
			if e != nil {
				return
			}
			a, p, e := socks.ReadUDP(v)
			if e != nil {
				return
			}
			if s.cfg.Policy != nil && s.cfg.Policy(ctx, c.user.Name, a, 3) != nil {
				continue
			}
			addrs, e := s.destinations(ctx, a)
			if e != nil || len(addrs) == 0 {
				continue
			}
			dst := addrs[0]
			if e = s.policy(ctx, c.user, dst, 3, true); e != nil {
				continue
			}
			addr := &net.UDPAddr{IP: net.ParseIP(dst.Host), Port: dst.Port}
			header := append([]byte(nil), v[:len(v)-len(p)]...)
			key := addr.String()
			mu.Lock()
			if _, ok := headers[key]; !ok {
				if len(order) >= 1024 {
					delete(headers, order[0])
					order = order[1:]
				}
				order = append(order, key)
			}
			headers[key] = header
			mu.Unlock()
			if _, e = pc.WriteTo(p, addr); e != nil {
				return
			}
		}
	}()
	buf := make([]byte, 65535)
	for {
		n, src, e := pc.ReadFrom(buf)
		if e != nil {
			break
		}
		mu.Lock()
		head := append([]byte(nil), headers[src.String()]...)
		mu.Unlock()
		if len(head) == 0 {
			a, e := socks.ParseAddr(src.String())
			if e != nil {
				continue
			}
			head, e = socks.UDP(a, nil)
			if e != nil {
				continue
			}
		}
		if len(head)+n > 65535 {
			continue
		}
		v := append(head, buf[:n]...)
		v, e = socks.Frame(v)
		if e != nil {
			break
		}
		if _, e = c.Write(v); e != nil {
			break
		}
	}
	c.Close()
	pc.Close()
	<-done
}
