// Package mierudbby provides an embeddable authenticated proxy client and server.
package mierudbby

import (
	"errors"
	"github.com/DobbyVPN/mieru-dbby/internal/configio"
	"github.com/DobbyVPN/mieru-dbby/model"
	"github.com/DobbyVPN/mieru-dbby/trafficpattern"
	"io"
)

type ClientConfig = model.ClientConfig
type ServerConfig = model.ServerConfig
type Endpoint = model.Endpoint
type PortSpec = model.PortSpec
type User = model.User
type Quota = model.Quota
type Limits = model.Limits
type Transport = model.Transport
type Addr = model.Addr
type DNS = model.DNS
type TrafficPattern = model.TrafficPattern
type TCPFragment = model.TCPFragment
type NoncePattern = model.NoncePattern
type Padding = model.Padding
type LowEntropy = model.LowEntropy
type ValidationError = model.ValidationError

var ErrClosed = errors.New("mieru-dbby: closed")
var ErrCapacity = errors.New("mieru-dbby: capacity exceeded")
var ErrSequence = errors.New("mieru-dbby: sequence exhausted")

func ValidateClientConfig(c ClientConfig) error {
	if e := model.ValidateClient(&c); e != nil {
		return e
	}
	_, e := trafficpattern.Generate(c.TrafficPattern)
	return e
}
func ValidateServerConfig(c ServerConfig) error {
	if e := model.ValidateServer(&c); e != nil {
		return e
	}
	_, e := trafficpattern.Generate(c.TrafficPattern)
	return e
}
func LoadClientConfig(r io.Reader, format string) (ClientConfig, error) {
	var c ClientConfig
	if e := configio.Decode(r, format, &c); e != nil {
		return c, e
	}
	if e := model.ValidateClient(&c); e != nil {
		return ClientConfig{}, e
	}
	if _, e := trafficpattern.Generate(c.TrafficPattern); e != nil {
		return ClientConfig{}, e
	}
	return c, nil
}
func LoadServerConfig(r io.Reader, format string) (ServerConfig, error) {
	var c ServerConfig
	if e := configio.Decode(r, format, &c); e != nil {
		return c, e
	}
	if e := model.ValidateServer(&c); e != nil {
		return ServerConfig{}, e
	}
	if _, e := trafficpattern.Generate(c.TrafficPattern); e != nil {
		return ServerConfig{}, e
	}
	return c, nil
}
