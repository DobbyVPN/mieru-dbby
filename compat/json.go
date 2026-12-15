// Package compat imports baseline configuration using only the standard library
// and the project's plain model. Imports perform no I/O and never enable legacy UDP.
package compat

import (
	"bytes"
	"encoding/json"
	"errors"
	"github.com/DobbyVPN/mieru-dbby/internal/configio"
	"github.com/DobbyVPN/mieru-dbby/model"
	"reflect"
	"strconv"
	"strings"
	"time"
)

const maxInput = 1 << 20

var errInput = errors.New("invalid compatibility document")

func strict(data []byte, out any) error {
	if len(data) > maxInput {
		return errInput
	}
	v, e := configio.JSON(data)
	if e != nil {
		return e
	}
	if e = exactKeys(v, reflect.TypeOf(out).Elem()); e != nil {
		return e
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if e := d.Decode(out); e != nil {
		return errors.New("invalid or unknown compatibility field")
	}
	return nil
}

// RawMessage sections are validated against their explicit schema by their
// own decoder. Map keys (such as DNS hostnames) are data, not schema fields.
func exactKeys(v any, t reflect.Type) error {
	if t == reflect.TypeOf(json.RawMessage{}) || v == nil {
		return nil
	}
	if t.Kind() == reflect.Pointer {
		return exactKeys(v, t.Elem())
	}
	switch t.Kind() {
	case reflect.Struct:
		fields := map[string]reflect.Type{}
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			key := strings.Split(f.Tag.Get("json"), ",")[0]
			if key != "" && key != "-" {
				fields[key] = f.Type
			}
		}
		if m, ok := v.(map[string]any); ok {
			for k, x := range m {
				ft, ok := fields[k]
				if !ok {
					return errors.New("unknown compatibility field: " + k)
				}
				if e := exactKeys(x, ft); e != nil {
					return e
				}
			}
		}
	case reflect.Slice:
		if a, ok := v.([]any); ok {
			for _, x := range a {
				if e := exactKeys(x, t.Elem()); e != nil {
					return e
				}
			}
		}
	case reflect.Map:
		if m, ok := v.(map[string]any); ok {
			for _, x := range m {
				if e := exactKeys(x, t.Elem()); e != nil {
					return e
				}
			}
		}
	}
	return nil
}
func enum(raw json.RawMessage, names []string) (int, error) {
	if len(raw) == 0 {
		return 0, nil
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		for i, n := range names {
			if s == n {
				return i, nil
			}
		}
		return 0, errors.New("unknown enum name")
	}
	var n int
	if json.Unmarshal(raw, &n) != nil || n < 0 || n >= len(names) {
		return 0, errors.New("unknown enum number")
	}
	return n, nil
}

var protocols = []string{"UNKNOWN_TRANSPORT_PROTOCOL", "UDP", "TCP"}
var multiplexing = []string{"MULTIPLEXING_DEFAULT", "MULTIPLEXING_OFF", "MULTIPLEXING_LOW", "MULTIPLEXING_MIDDLE", "MULTIPLEXING_HIGH"}
var handshakes = []string{"HANDSHAKE_DEFAULT", "HANDSHAKE_STANDARD", "HANDSHAKE_NO_WAIT"}
var nonceTypes = []string{"NONCE_TYPE_RANDOM", "NONCE_TYPE_PRINTABLE", "NONCE_TYPE_PRINTABLE_SUBSET", "NONCE_TYPE_FIXED"}
var modes = []string{"LOW_ENTROPY_MODE_OFF", "LOW_ENTROPY_MODE_32", "LOW_ENTROPY_MODE_40", "LOW_ENTROPY_MODE_48", "LOW_ENTROPY_MODE_56"}
var dualStacks = []string{"USE_FIRST_IP", "PREFER_IPv4", "PREFER_IPv6", "ONLY_IPv4", "ONLY_IPv6"}
var logLevels = []string{"DEFAULT", "FATAL", "ERROR", "WARN", "INFO", "DEBUG", "TRACE"}

type binding struct {
	Port      int             `json:"port"`
	PortRange string          `json:"portRange"`
	Protocol  json.RawMessage `json:"protocol"`
}

func ports(bs []binding) ([]model.PortSpec, error) {
	var ps []model.PortSpec
	for _, b := range bs {
		v, e := enum(b.Protocol, protocols)
		if e != nil || v == 0 {
			return nil, errors.New("invalid transport protocol")
		}
		n := "udp"
		if v == 2 {
			n = "tcp"
		}
		ps = append(ps, model.PortSpec{Port: b.Port, Range: b.PortRange, Network: n})
	}
	if _, e := model.ExpandPorts(ps); e != nil {
		return nil, e
	}
	return ps, nil
}

type endpoint struct {
	IPAddress    string    `json:"ipAddress"`
	DomainName   string    `json:"domainName"`
	PortBindings []binding `json:"portBindings"`
}
type profile struct {
	ProfileName  string     `json:"profileName"`
	User         model.User `json:"user"`
	Servers      []endpoint `json:"servers"`
	MTU          int        `json:"mtu"`
	Multiplexing *struct {
		Level json.RawMessage `json:"level"`
	} `json:"multiplexing"`
	HandshakeMode  json.RawMessage `json:"handshakeMode"`
	TrafficPattern json.RawMessage `json:"trafficPattern"`
	Dialer         json.RawMessage `json:"dialer"`
}
type clientDocument struct {
	Profiles             []profile `json:"profiles"`
	ActiveProfile        string    `json:"activeProfile"`
	RPCPort              *int      `json:"rpcPort"`
	Socks5Port           *int      `json:"socks5Port"`
	Socks5ListenLAN      *bool     `json:"socks5ListenLAN"`
	HTTPProxyPort        *int      `json:"httpProxyPort"`
	HTTPProxyListenLAN   *bool     `json:"httpProxyListenLAN"`
	Socks5Authentication []struct {
		User     string `json:"user"`
		Password string `json:"password"`
	} `json:"socks5Authentication"`
	AdvancedSettings *struct {
		NoCheckUpdate          *bool   `json:"noCheckUpdate"`
		MetricsLoggingInterval *string `json:"metricsLoggingInterval"`
	} `json:"advancedSettings"`
	LoggingLevel json.RawMessage `json:"loggingLevel"`
}

func FromUpstreamClientJSON(data []byte) (model.ClientConfig, error) {
	return FromUpstreamClientJSONProfile(data, "")
}
func FromUpstreamClientJSONProfile(data []byte, name string) (model.ClientConfig, error) {
	var doc clientDocument
	if e := strict(data, &doc); e != nil {
		return model.ClientConfig{}, e
	}
	if _, e := enum(doc.LoggingLevel, logLevels); e != nil {
		return model.ClientConfig{}, e
	}
	if name == "" {
		name = doc.ActiveProfile
	}
	seen := map[string]bool{}
	var selected *profile
	for i := range doc.Profiles {
		p := &doc.Profiles[i]
		if p.ProfileName == "" || seen[p.ProfileName] {
			return model.ClientConfig{}, errors.New("empty or duplicate profile name")
		}
		seen[p.ProfileName] = true
		if len(p.Dialer) > 0 {
			return model.ClientConfig{}, errors.New("dialer is unsupported; supply Transport hooks")
		}
		if _, e := patternJSON(p.TrafficPattern); e != nil {
			return model.ClientConfig{}, e
		}
		if _, e := enum(p.HandshakeMode, handshakes); e != nil {
			return model.ClientConfig{}, e
		}
		if p.Multiplexing != nil {
			if _, e := enum(p.Multiplexing.Level, multiplexing); e != nil {
				return model.ClientConfig{}, e
			}
		}
		for _, endpoint := range p.Servers {
			for _, binding := range endpoint.PortBindings {
				if _, e := enum(binding.Protocol, protocols); e != nil {
					return model.ClientConfig{}, e
				}
			}
		}
		if p.ProfileName == name {
			selected = p
		}
	}
	if selected == nil {
		return model.ClientConfig{}, errors.New("active profile does not exist")
	}
	return normalizeProfile(*selected)
}
func normalizeProfile(p profile) (model.ClientConfig, error) {
	c := model.ClientConfig{Username: p.User.Name, Password: p.User.Password, HashedPassword: p.User.HashedPassword, MTU: p.MTU}
	for _, s := range p.Servers {
		h := s.DomainName
		if h == "" {
			h = s.IPAddress
		}
		ps, e := ports(s.PortBindings)
		if e != nil {
			return model.ClientConfig{}, e
		}
		c.Servers = append(c.Servers, model.Endpoint{Host: h, Ports: ps})
	}
	if p.Multiplexing != nil {
		v, e := enum(p.Multiplexing.Level, multiplexing)
		if e != nil {
			return model.ClientConfig{}, e
		}
		c.Multiplexing = []string{"", "off", "low", "middle", "high"}[v]
	}
	v, e := enum(p.HandshakeMode, handshakes)
	if e != nil {
		return model.ClientConfig{}, e
	}
	c.HandshakeNoWait = v == 2
	c.TrafficPattern, e = patternJSON(p.TrafficPattern)
	if e != nil {
		return model.ClientConfig{}, e
	}
	if e = model.ValidateClient(&c); e != nil {
		return model.ClientConfig{}, e
	}
	return c, nil
}
func patternJSON(raw json.RawMessage) (*model.TrafficPattern, error) {
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return nil, nil
	}
	type nonce struct {
		Type                json.RawMessage `json:"type"`
		ApplyToAllUDPPacket *bool           `json:"applyToAllUDPPacket"`
		MinLen              *int            `json:"minLen"`
		MaxLen              *int            `json:"maxLen"`
		CustomHexStrings    []string        `json:"customHexStrings"`
	}
	type low struct {
		Mode         json.RawMessage `json:"mode"`
		MaskRotation json.RawMessage `json:"maskRotation"`
	}
	var p struct {
		Seed        *int32             `json:"seed"`
		UnlockAll   *bool              `json:"unlockAll"`
		TCPFragment *model.TCPFragment `json:"tcpFragment"`
		Nonce       *nonce             `json:"nonce"`
		Padding     *model.Padding     `json:"padding"`
		LowEntropy  *low               `json:"lowEntropy"`
	}
	if e := strict(raw, &p); e != nil {
		return nil, e
	}
	out := &model.TrafficPattern{Seed: p.Seed, UnlockAll: p.UnlockAll, TCPFragment: p.TCPFragment, Padding: p.Padding}
	if n := p.Nonce; n != nil {
		out.Nonce = &model.NoncePattern{ApplyToAllUDPPacket: n.ApplyToAllUDPPacket, MinLen: n.MinLen, MaxLen: n.MaxLen, CustomHexStrings: n.CustomHexStrings}
		if len(n.Type) > 0 {
			v, e := enum(n.Type, nonceTypes)
			if e != nil {
				return nil, e
			}
			out.Nonce.Type = &v
		}
	}
	if l := p.LowEntropy; l != nil {
		out.LowEntropy = &model.LowEntropy{}
		if len(l.Mode) > 0 {
			v, e := enum(l.Mode, modes)
			if e != nil {
				return nil, e
			}
			out.LowEntropy.Mode = &v
		}
		if len(l.MaskRotation) > 0 {
			var s string
			v := 0
			if json.Unmarshal(l.MaskRotation, &s) == nil {
				switch s {
				case "LOW_ENTROPY_MASK_NO_ROTATION":
				default:
					found := false
					for i := 1; i <= 15; i++ {
						if s == "LOW_ENTROPY_MASK_ROTATE_RIGHT_"+strconv.Itoa(i) {
							v = i
							found = true
						}
						if s == "LOW_ENTROPY_MASK_ROTATE_LEFT_"+strconv.Itoa(i) {
							v = i * 16
							found = true
						}
					}
					if !found {
						return nil, errors.New("unknown rotation enum")
					}
				}
			} else if json.Unmarshal(l.MaskRotation, &v) != nil {
				return nil, errInput
			}
			out.LowEntropy.MaskRotation = &v
		}
	}
	if e := model.ValidatePattern(out); e != nil {
		return nil, e
	}
	return out, nil
}
func FromUpstreamServerJSON(data []byte) (model.ServerConfig, error) {
	var d struct {
		ListenIPAddress  string       `json:"listenIPAddress"`
		PortBindings     []binding    `json:"portBindings"`
		MTU              int          `json:"mtu"`
		Users            []model.User `json:"users"`
		AdvancedSettings *struct {
			UserHintIsMandatory    bool   `json:"userHintIsMandatory"`
			TCPIdleTimeout         string `json:"tcpIdleTimeout"`
			MetricsLoggingInterval string `json:"metricsLoggingInterval"`
		} `json:"advancedSettings"`
		DNS *struct {
			DualStack json.RawMessage   `json:"dualStack"`
			Hosts     map[string]string `json:"hosts"`
		} `json:"dns"`
		TrafficPattern json.RawMessage `json:"trafficPattern"`
		Egress         json.RawMessage `json:"egress"`
		LoggingLevel   json.RawMessage `json:"loggingLevel"`
	}
	if e := strict(data, &d); e != nil {
		return model.ServerConfig{}, e
	}
	if _, e := enum(d.LoggingLevel, logLevels); e != nil {
		return model.ServerConfig{}, e
	}
	if len(d.Egress) > 0 && !bytes.Equal(bytes.TrimSpace(d.Egress), []byte("null")) {
		var m map[string]json.RawMessage
		if strict(d.Egress, &m) != nil || len(m) != 0 {
			return model.ServerConfig{}, errors.New("egress chaining is unsupported")
		}
	}
	c := model.ServerConfig{ListenAddress: d.ListenIPAddress, MTU: d.MTU, Users: d.Users}
	var e error
	c.Ports, e = ports(d.PortBindings)
	if e != nil {
		return model.ServerConfig{}, e
	}
	c.TrafficPattern, e = patternJSON(d.TrafficPattern)
	if e != nil {
		return model.ServerConfig{}, e
	}
	if d.AdvancedSettings != nil {
		c.UserHintMandatory = d.AdvancedSettings.UserHintIsMandatory
		if d.AdvancedSettings.TCPIdleTimeout != "" {
			v, e := time.ParseDuration(d.AdvancedSettings.TCPIdleTimeout)
			if e != nil {
				return model.ServerConfig{}, e
			}
			c.TCPIdleTimeout = v
		}
	}
	if d.DNS != nil {
		v, e := enum(d.DNS.DualStack, dualStacks)
		if e != nil {
			return model.ServerConfig{}, e
		}
		c.DNS = model.DNS{DualStack: dualStacks[v], Hosts: d.DNS.Hosts}
	}
	if e = model.ValidateServer(&c); e != nil {
		return model.ServerConfig{}, e
	}
	return c, nil
}
