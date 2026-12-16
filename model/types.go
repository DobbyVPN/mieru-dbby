// Package model defines configuration and transport contracts without dependencies.
package model

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"time"
)

type Duration = time.Duration

type Addr struct {
	Host string
	Port int
	Net  string
}

func (a Addr) Network() string {
	if a.Net == "" {
		return "udp"
	}
	return a.Net
}
func (a Addr) String() string { return net.JoinHostPort(a.Host, fmt.Sprint(a.Port)) }

type DialFunc func(context.Context, string, string) (net.Conn, error)
type PacketDialFunc func(context.Context, string, string) (net.PacketConn, error)
type ListenFunc func(context.Context, string, string) (net.Listener, error)
type PacketListenFunc func(context.Context, string, string) (net.PacketConn, error)
type ResolveFunc func(context.Context, string) ([]net.IP, error)
type Transport struct {
	Dialer             DialFunc         `json:"-"`
	PacketDialer       PacketDialFunc   `json:"-"`
	Resolver           ResolveFunc      `json:"-"`
	StreamListen       ListenFunc       `json:"-"`
	PacketListen       PacketListenFunc `json:"-"`
	EgressDialer       DialFunc         `json:"-"`
	EgressPacketListen PacketListenFunc `json:"-"`
}
type PortSpec struct {
	Port    int    `json:"port,omitempty"`
	Range   string `json:"range,omitempty"`
	Network string `json:"network"`
}
type Endpoint struct {
	Host  string     `json:"host"`
	Ports []PortSpec `json:"ports"`
}
type Limits struct {
	MaxUnderlays          int      `json:"maxUnderlays,omitempty"`
	MaxSessions           int      `json:"maxSessions,omitempty"`
	MaxSessionRecvBytes   int      `json:"maxSessionRecvBytes,omitempty"`
	ReplayCapacity        *int     `json:"replayCapacity,omitempty"`
	DialTimeout           Duration `json:"dialTimeout,omitempty"`
	HandshakeTimeout      Duration `json:"handshakeTimeout,omitempty"`
	MaxConcurrentSessions int      `json:"maxConcurrentSessions,omitempty"`
	AcceptBacklog         int      `json:"acceptBacklog,omitempty"`
}
type ClientConfig struct {
	Username        string          `json:"username"`
	Password        string          `json:"password,omitempty"`
	HashedPassword  string          `json:"hashedPassword,omitempty"`
	Servers         []Endpoint      `json:"servers"`
	MTU             int             `json:"mtu,omitempty"`
	Multiplexing    string          `json:"multiplexing,omitempty"`
	HandshakeNoWait bool            `json:"handshakeNoWait,omitempty"`
	TrafficPattern  *TrafficPattern `json:"trafficPattern,omitempty"`
	UnsafeLegacyUDP bool            `json:"unsafeLegacyUDP,omitempty"`
	Limits          Limits          `json:"limits,omitempty"`
	Transport       Transport       `json:"-"`
}
type Quota struct {
	Days      int   `json:"days"`
	Megabytes int64 `json:"megabytes"`
}
type User struct {
	Name            string  `json:"name"`
	Password        string  `json:"password,omitempty"`
	HashedPassword  string  `json:"hashedPassword,omitempty"`
	Quotas          []Quota `json:"quotas,omitempty"`
	AllowPrivateIP  bool    `json:"allowPrivateIP,omitempty"`
	AllowLoopbackIP bool    `json:"allowLoopbackIP,omitempty"`
}
type DNS struct {
	DualStack string            `json:"dualStack,omitempty"`
	Hosts     map[string]string `json:"hosts,omitempty"`
}
type ServerConfig struct {
	ListenAddress     string                                          `json:"listenAddress,omitempty"`
	Ports             []PortSpec                                      `json:"ports"`
	Users             []User                                          `json:"users"`
	MTU               int                                             `json:"mtu,omitempty"`
	UserHintMandatory bool                                            `json:"userHintMandatory,omitempty"`
	TCPIdleTimeout    Duration                                        `json:"tcpIdleTimeout,omitempty"`
	DNS               DNS                                             `json:"dns,omitempty"`
	TrafficPattern    *TrafficPattern                                 `json:"trafficPattern,omitempty"`
	UnsafeLegacyUDP   bool                                            `json:"unsafeLegacyUDP,omitempty"`
	Limits            Limits                                          `json:"limits,omitempty"`
	Transport         Transport                                       `json:"-"`
	Policy            func(context.Context, string, Addr, byte) error `json:"-"`
}
type TrafficPattern struct {
	Seed        *int32        `json:"seed,omitempty"`
	UnlockAll   *bool         `json:"unlockAll,omitempty"`
	TCPFragment *TCPFragment  `json:"tcpFragment,omitempty"`
	Nonce       *NoncePattern `json:"nonce,omitempty"`
	Padding     *Padding      `json:"padding,omitempty"`
	LowEntropy  *LowEntropy   `json:"lowEntropy,omitempty"`
}
type TCPFragment struct {
	Enable     *bool `json:"enable,omitempty"`
	MaxSleepMs *int  `json:"maxSleepMs,omitempty"`
}
type NoncePattern struct {
	Type                *int     `json:"type,omitempty"`
	ApplyToAllUDPPacket *bool    `json:"applyToAllUDPPacket,omitempty"`
	MinLen              *int     `json:"minLen,omitempty"`
	MaxLen              *int     `json:"maxLen,omitempty"`
	CustomHexStrings    []string `json:"customHexStrings,omitempty"`
}
type Padding struct {
	MaxMiddlePaddingLen *int `json:"maxMiddlePaddingLen,omitempty"`
	MaxEndPaddingLen    *int `json:"maxEndPaddingLen,omitempty"`
}
type LowEntropy struct {
	Mode         *int `json:"mode,omitempty"`
	MaskRotation *int `json:"maskRotation,omitempty"`
}

type ValidationError struct {
	Field  string
	Reason string
}

func (e *ValidationError) Error() string { return "invalid " + e.Field + ": " + e.Reason }
func Invalid(f, r string) error          { return &ValidationError{f, r} }

func (l *Limits) UnmarshalJSON(data []byte) error {
	type alias Limits
	aux := struct {
		*alias
		DialTimeout      *string `json:"dialTimeout"`
		HandshakeTimeout *string `json:"handshakeTimeout"`
	}{alias: (*alias)(l)}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&aux); err != nil {
		return err
	}
	if aux.DialTimeout != nil {
		v, err := time.ParseDuration(*aux.DialTimeout)
		if err != nil {
			return Invalid("limits.dialTimeout", "invalid duration")
		}
		l.DialTimeout = v
	}
	if aux.HandshakeTimeout != nil {
		v, err := time.ParseDuration(*aux.HandshakeTimeout)
		if err != nil {
			return Invalid("limits.handshakeTimeout", "invalid duration")
		}
		l.HandshakeTimeout = v
	}
	return nil
}

func (s *ServerConfig) UnmarshalJSON(data []byte) error {
	type alias ServerConfig
	aux := struct {
		*alias
		TCPIdleTimeout *string `json:"tcpIdleTimeout"`
	}{alias: (*alias)(s)}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&aux); err != nil {
		return err
	}
	if aux.TCPIdleTimeout != nil {
		v, err := time.ParseDuration(*aux.TCPIdleTimeout)
		if err != nil {
			return Invalid("tcpIdleTimeout", "invalid duration")
		}
		s.TCPIdleTimeout = v
	}
	return nil
}
