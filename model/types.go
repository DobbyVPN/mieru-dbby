// Package model defines configuration and transport contracts without dependencies.
package model

import (
	"context"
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
	Dialer             DialFunc         `json:"-" toml:"-"`
	PacketDialer       PacketDialFunc   `json:"-" toml:"-"`
	Resolver           ResolveFunc      `json:"-" toml:"-"`
	StreamListen       ListenFunc       `json:"-" toml:"-"`
	PacketListen       PacketListenFunc `json:"-" toml:"-"`
	EgressDialer       DialFunc         `json:"-" toml:"-"`
	EgressPacketListen PacketListenFunc `json:"-" toml:"-"`
}
type PortSpec struct {
	Port    int    `json:"port,omitempty" toml:"port"`
	Range   string `json:"range,omitempty" toml:"range"`
	Network string `json:"network" toml:"network"`
}
type Endpoint struct {
	Host  string     `json:"host" toml:"host"`
	Ports []PortSpec `json:"ports" toml:"ports"`
}
type Limits struct {
	MaxUnderlays          int      `json:"maxUnderlays,omitempty" toml:"maxUnderlays"`
	MaxSessions           int      `json:"maxSessions,omitempty" toml:"maxSessions"`
	MaxSessionRecvBytes   int      `json:"maxSessionRecvBytes,omitempty" toml:"maxSessionRecvBytes"`
	ReplayCapacity        *int     `json:"replayCapacity,omitempty" toml:"replayCapacity"`
	DialTimeout           Duration `json:"dialTimeout,omitempty" toml:"dialTimeout"`
	HandshakeTimeout      Duration `json:"handshakeTimeout,omitempty" toml:"handshakeTimeout"`
	MaxConcurrentSessions int      `json:"maxConcurrentSessions,omitempty" toml:"maxConcurrentSessions"`
	AcceptBacklog         int      `json:"acceptBacklog,omitempty" toml:"acceptBacklog"`
}
type ClientConfig struct {
	Username        string          `json:"username" toml:"username"`
	Password        string          `json:"password,omitempty" toml:"password"`
	HashedPassword  string          `json:"hashedPassword,omitempty" toml:"hashedPassword"`
	Servers         []Endpoint      `json:"servers" toml:"servers"`
	MTU             int             `json:"mtu,omitempty" toml:"mtu"`
	Multiplexing    string          `json:"multiplexing,omitempty" toml:"multiplexing"`
	HandshakeNoWait bool            `json:"handshakeNoWait,omitempty" toml:"handshakeNoWait"`
	TrafficPattern  *TrafficPattern `json:"trafficPattern,omitempty" toml:"trafficPattern"`
	UnsafeLegacyUDP bool            `json:"unsafeLegacyUDP,omitempty" toml:"unsafeLegacyUDP"`
	Limits          Limits          `json:"limits,omitempty" toml:"limits"`
	Transport       Transport       `json:"-" toml:"-"`
}
type Quota struct {
	Days      int   `json:"days" toml:"days"`
	Megabytes int64 `json:"megabytes" toml:"megabytes"`
}
type User struct {
	Name            string  `json:"name" toml:"name"`
	Password        string  `json:"password,omitempty" toml:"password"`
	HashedPassword  string  `json:"hashedPassword,omitempty" toml:"hashedPassword"`
	Quotas          []Quota `json:"quotas,omitempty" toml:"quotas"`
	AllowPrivateIP  bool    `json:"allowPrivateIP,omitempty" toml:"allowPrivateIP"`
	AllowLoopbackIP bool    `json:"allowLoopbackIP,omitempty" toml:"allowLoopbackIP"`
}
type DNS struct {
	DualStack string            `json:"dualStack,omitempty" toml:"dualStack"`
	Hosts     map[string]string `json:"hosts,omitempty" toml:"hosts"`
}
type ServerConfig struct {
	ListenAddress     string                                          `json:"listenAddress,omitempty" toml:"listenAddress"`
	Ports             []PortSpec                                      `json:"ports" toml:"ports"`
	Users             []User                                          `json:"users" toml:"users"`
	MTU               int                                             `json:"mtu,omitempty" toml:"mtu"`
	UserHintMandatory bool                                            `json:"userHintMandatory,omitempty" toml:"userHintMandatory"`
	TCPIdleTimeout    Duration                                        `json:"tcpIdleTimeout,omitempty" toml:"tcpIdleTimeout"`
	DNS               DNS                                             `json:"dns,omitempty" toml:"dns"`
	TrafficPattern    *TrafficPattern                                 `json:"trafficPattern,omitempty" toml:"trafficPattern"`
	UnsafeLegacyUDP   bool                                            `json:"unsafeLegacyUDP,omitempty" toml:"unsafeLegacyUDP"`
	Limits            Limits                                          `json:"limits,omitempty" toml:"limits"`
	Transport         Transport                                       `json:"-" toml:"-"`
	Policy            func(context.Context, string, Addr, byte) error `json:"-" toml:"-"`
}
type TrafficPattern struct {
	Seed        *int32        `json:"seed,omitempty" toml:"seed"`
	UnlockAll   *bool         `json:"unlockAll,omitempty" toml:"unlockAll"`
	TCPFragment *TCPFragment  `json:"tcpFragment,omitempty" toml:"tcpFragment"`
	Nonce       *NoncePattern `json:"nonce,omitempty" toml:"nonce"`
	Padding     *Padding      `json:"padding,omitempty" toml:"padding"`
	LowEntropy  *LowEntropy   `json:"lowEntropy,omitempty" toml:"lowEntropy"`
}
type TCPFragment struct {
	Enable     *bool `json:"enable,omitempty" toml:"enable"`
	MaxSleepMs *int  `json:"maxSleepMs,omitempty" toml:"maxSleepMs"`
}
type NoncePattern struct {
	Type                *int     `json:"type,omitempty" toml:"type"`
	ApplyToAllUDPPacket *bool    `json:"applyToAllUDPPacket,omitempty" toml:"applyToAllUDPPacket"`
	MinLen              *int     `json:"minLen,omitempty" toml:"minLen"`
	MaxLen              *int     `json:"maxLen,omitempty" toml:"maxLen"`
	CustomHexStrings    []string `json:"customHexStrings,omitempty" toml:"customHexStrings"`
}
type Padding struct {
	MaxMiddlePaddingLen *int `json:"maxMiddlePaddingLen,omitempty" toml:"maxMiddlePaddingLen"`
	MaxEndPaddingLen    *int `json:"maxEndPaddingLen,omitempty" toml:"maxEndPaddingLen"`
}
type LowEntropy struct {
	Mode         *int `json:"mode,omitempty" toml:"mode"`
	MaskRotation *int `json:"maskRotation,omitempty" toml:"maskRotation"`
}

type ValidationError struct {
	Field  string
	Reason string
}

func (e *ValidationError) Error() string { return "invalid " + e.Field + ": " + e.Reason }
func Invalid(f, r string) error          { return &ValidationError{f, r} }
