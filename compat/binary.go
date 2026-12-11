package compat

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"github.com/DobbyVPN/mieru-dbby/model"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

func parseDuration(s string) (time.Duration, error) { return time.ParseDuration(s) }

type field struct {
	name, kind string
	repeated   bool
	message    schema
}
type schema map[uint64]field

func f(name, kind string) field { return field{name: name, kind: kind} }
func msg(name string, s schema, repeat bool) field {
	return field{name: name, kind: "msg", repeated: repeat, message: s}
}

var bindingSchema = schema{1: f("port", "int"), 2: f("protocol", "int"), 3: f("portRange", "string")}
var quotaSchema = schema{1: f("days", "int"), 2: f("megabytes", "int64")}
var userSchema = schema{1: f("name", "string"), 2: f("password", "string"), 3: f("hashedPassword", "string"), 4: msg("quotas", quotaSchema, true), 5: f("allowPrivateIP", "bool"), 6: f("allowLoopbackIP", "bool")}
var serverSchema = schema{1: f("ipAddress", "string"), 2: f("domainName", "string"), 3: msg("portBindings", bindingSchema, true)}
var nonceSchema = schema{1: f("type", "int"), 2: f("applyToAllUDPPacket", "bool"), 3: f("minLen", "int"), 4: f("maxLen", "int"), 5: {name: "customHexStrings", kind: "string", repeated: true}}
var patternSchema = schema{1: f("seed", "int32"), 2: f("unlockAll", "bool"), 3: msg("tcpFragment", schema{1: f("enable", "bool"), 2: f("maxSleepMs", "int")}, false), 4: msg("nonce", nonceSchema, false), 5: msg("padding", schema{1: f("maxMiddlePaddingLen", "int"), 2: f("maxEndPaddingLen", "int")}, false), 6: msg("lowEntropy", schema{1: f("mode", "int"), 2: f("maskRotation", "int")}, false)}
var profileSchema = schema{1: f("profileName", "string"), 2: msg("user", userSchema, false), 3: msg("servers", serverSchema, true), 4: f("mtu", "int"), 5: msg("multiplexing", schema{1: f("level", "int")}, false), 6: f("handshakeMode", "int"), 7: msg("trafficPattern", patternSchema, false), 8: msg("dialer", schema{}, false)}
var clientSchema = schema{1: msg("profiles", profileSchema, true), 2: f("activeProfile", "string"), 3: f("rpcPort", "int"), 4: f("socks5Port", "int"), 5: msg("advancedSettings", schema{1: f("noCheckUpdate", "bool"), 2: f("metricsLoggingInterval", "string")}, false), 6: f("loggingLevel", "int"), 7: f("socks5ListenLAN", "bool"), 8: f("httpProxyPort", "int"), 9: f("httpProxyListenLAN", "bool"), 10: msg("socks5Authentication", schema{1: f("user", "string"), 2: f("password", "string")}, true)}

func varint(b []byte) (uint64, int, error) {
	v, n := binary.Uvarint(b)
	if n <= 0 {
		return 0, 0, errInput
	}
	return v, n, nil
}
func parseBinary(b []byte, s schema, depth int, m map[string]any) (map[string]any, error) {
	if len(b) > maxInput || depth > 32 {
		return nil, errInput
	}
	if m == nil {
		m = map[string]any{}
	}
	for len(b) > 0 {
		tag, n, e := varint(b)
		if e != nil {
			return nil, e
		}
		b = b[n:]
		num, wt := tag>>3, tag&7
		if num == 0 || num > 536870911 {
			return nil, errInput
		}
		var raw []byte
		var v uint64
		switch wt {
		case 0:
			v, n, e = varint(b)
			if e != nil {
				return nil, e
			}
			b = b[n:]
		case 1:
			if len(b) < 8 {
				return nil, errInput
			}
			raw = b[:8]
			b = b[8:]
		case 2:
			v, n, e = varint(b)
			if e != nil {
				return nil, e
			}
			b = b[n:]
			if v > uint64(len(b)) {
				return nil, errInput
			}
			raw = b[:int(v)]
			b = b[int(v):]
		case 5:
			if len(b) < 4 {
				return nil, errInput
			}
			raw = b[:4]
			b = b[4:]
		default:
			return nil, errInput
		}
		def, known := s[num]
		if !known {
			continue
		}
		expected := uint64(0)
		if def.kind == "msg" || def.kind == "string" {
			expected = 2
		}
		if wt != expected {
			return nil, errInput
		}
		var value any
		switch def.kind {
		case "msg":
			var old map[string]any
			if !def.repeated {
				old, _ = m[def.name].(map[string]any)
			}
			value, e = parseBinary(raw, def.message, depth+1, old)
			if e != nil {
				return nil, e
			}
		case "string":
			if !utf8.Valid(raw) {
				return nil, errInput
			}
			value = string(raw)
		case "int32":
			value = int32(v)
		case "bool":
			value = v != 0
		case "int64":
			if v > 1<<63-1 {
				return nil, errInput
			}
			value = int64(v)
		default:
			if v > uint64(^uint(0)>>1) {
				return nil, errInput
			}
			value = int64(v)
		}
		if def.repeated {
			a, _ := m[def.name].([]any)
			m[def.name] = append(a, value)
		} else {
			m[def.name] = value
		}
	}
	return m, nil
}
func FromMieruURI(uri string) (model.ClientConfig, error) {
	if !strings.HasPrefix(uri, "mieru://") || len(uri) > maxInput {
		return model.ClientConfig{}, errInput
	}
	b, e := base64.StdEncoding.Strict().DecodeString(strings.TrimPrefix(uri, "mieru://"))
	if e != nil {
		return model.ClientConfig{}, errors.New("malformed mieru Base64")
	}
	m, e := parseBinary(b, clientSchema, 0, nil)
	if e != nil {
		return model.ClientConfig{}, e
	}
	data, e := json.Marshal(m)
	if e != nil {
		return model.ClientConfig{}, e
	}
	return FromUpstreamClientJSON(data)
}
func FromMierusURI(uri string) (model.ClientConfig, error) {
	if len(uri) > maxInput {
		return model.ClientConfig{}, errInput
	}
	u, e := url.Parse(uri)
	if e != nil || u.Scheme != "mierus" || u.User == nil || u.Hostname() == "" || u.Path != "" || u.Fragment != "" || u.Port() != "" {
		return model.ClientConfig{}, errInput
	}
	pass, ok := u.User.Password()
	if !ok || pass == "" || u.User.Username() == "" {
		return model.ClientConfig{}, errInput
	}
	q, e := url.ParseQuery(u.RawQuery)
	if e != nil {
		return model.ClientConfig{}, errInput
	}
	for k, v := range q {
		switch k {
		case "port", "protocol":
		case "profile", "mtu", "multiplexing", "handshake-mode", "traffic-pattern":
			if len(v) != 1 {
				return model.ClientConfig{}, errInput
			}
		default:
			return model.ClientConfig{}, errors.New("unknown mierus query key")
		}
	}
	if q.Get("profile") == "" || len(q["port"]) != len(q["protocol"]) {
		return model.ClientConfig{}, errInput
	}
	p := profile{ProfileName: q.Get("profile"), User: model.User{Name: u.User.Username(), Password: pass}}
	ep := endpoint{DomainName: u.Hostname()}
	for i, s := range q["port"] {
		b := binding{}
		if strings.Contains(s, "-") {
			b.PortRange = s
		} else {
			b.Port, e = strconv.Atoi(s)
			if e != nil {
				return model.ClientConfig{}, errInput
			}
		}
		b.Protocol, _ = json.Marshal(q["protocol"][i])
		ep.PortBindings = append(ep.PortBindings, b)
	}
	p.Servers = []endpoint{ep}
	if q.Get("mtu") != "" {
		p.MTU, e = strconv.Atoi(q.Get("mtu"))
		if e != nil {
			return model.ClientConfig{}, errInput
		}
	}
	if v := q.Get("multiplexing"); v != "" {
		p.Multiplexing = &struct {
			Level json.RawMessage `json:"level"`
		}{Level: mustJSON(v)}
	}
	if v := q.Get("handshake-mode"); v != "" {
		p.HandshakeMode = mustJSON(v)
	}
	if v := q.Get("traffic-pattern"); v != "" {
		raw, e := base64.StdEncoding.Strict().DecodeString(v)
		if e != nil {
			return model.ClientConfig{}, errInput
		}
		m, e := parseBinary(raw, patternSchema, 0, nil)
		if e != nil {
			return model.ClientConfig{}, e
		}
		p.TrafficPattern, _ = json.Marshal(m)
	}
	return normalizeProfile(p)
}
func mustJSON(s string) json.RawMessage { b, _ := json.Marshal(s); return b }
