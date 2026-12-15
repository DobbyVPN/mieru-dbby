package compat

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"github.com/DobbyVPN/mieru-dbby/model"
	"strings"
	"testing"
)

const share = "mieru://Ci0KAXASEgoFYWxpY2USCXRlc3Qtb25seRoSCgkxOTIuMC4yLjIaBQiERhACMAESAXAYhUYguAg="
const clientJSON = `{"profiles":[{"profileName":"p","user":{"name":"alice","password":"test-only"},"servers":[{"ipAddress":"192.0.2.2","portBindings":[{"port":8964,"protocol":"TCP"}]}],"handshakeMode":"HANDSHAKE_STANDARD"}],"activeProfile":"p","rpcPort":8965,"socks5Port":1080}`

func TestShareAndJSON(t *testing.T) {
	a, e := FromMieruURI(share)
	if e != nil {
		t.Fatal(e)
	}
	b, e := FromUpstreamClientJSON([]byte(clientJSON))
	if e != nil {
		t.Fatal(e)
	}
	aj, _ := json.Marshal(a)
	bj, _ := json.Marshal(b)
	if !bytes.Equal(aj, bj) {
		t.Fatalf("%s != %s", aj, bj)
	}
	if a.Username != "alice" || a.Password != "test-only" || a.Servers[0].Host != "192.0.2.2" || a.Servers[0].Ports[0].Port != 8964 || a.Servers[0].Ports[0].Network != "tcp" || a.HandshakeNoWait || a.UnsafeLegacyUDP {
		t.Fatal(a)
	}
	c, e := FromUpstreamClientJSON([]byte(strings.Replace(clientJSON, `"TCP"`, `"UDP"`, 1)))
	if e != nil || c.UnsafeLegacyUDP || c.Servers[0].Ports[0].Network != "udp" {
		t.Fatal(e)
	}
}
func TestProfilesRangesHashAndPattern(t *testing.T) {
	data := []byte(`{"activeProfile":"two","profiles":[{"profileName":"one","user":{"name":"alice","password":"test-only"},"servers":[{"ipAddress":"192.0.2.1","portBindings":[{"port":8964,"protocol":2}]}]},{"profileName":"two","user":{"name":"bob","hashedPassword":"3D13BBB840F05E50F98DDBF7A1D0E3F6B0BBCBAAF4719CAB48400C85132F6BF0"},"servers":[{"ipAddress":"192.0.2.2","domainName":"a.test","portBindings":[{"portRange":"8000-8002","protocol":"UDP"}]}],"trafficPattern":{"seed":0,"unlockAll":false,"padding":{"maxMiddlePaddingLen":0,"maxEndPaddingLen":0},"lowEntropy":{"mode":"LOW_ENTROPY_MODE_32","maskRotation":"LOW_ENTROPY_MASK_ROTATE_LEFT_15"}}}]}`)
	c, e := FromUpstreamClientJSON(data)
	if e != nil {
		t.Fatal(e)
	}
	if c.Username != "bob" || c.Servers[0].Host != "a.test" || c.TrafficPattern.Seed == nil || *c.TrafficPattern.Seed != 0 || *c.TrafficPattern.Padding.MaxEndPaddingLen != 0 || *c.TrafficPattern.LowEntropy.MaskRotation != 240 || c.UnsafeLegacyUDP {
		t.Fatal(c)
	}
	ps, e := model.ExpandPorts(c.Servers[0].Ports)
	if e != nil || len(ps) != 3 {
		t.Fatal(ps, e)
	}
	c, e = FromUpstreamClientJSONProfile(data, "one")
	if e != nil || c.Username != "alice" {
		t.Fatal(e)
	}
}
func TestStrictInvalid(t *testing.T) {
	for _, s := range []string{strings.Replace(clientJSON, `"activeProfile":"p"`, `"activeProfile":"missing"`, 1), strings.Replace(clientJSON, `"rpcPort":8965`, `"rpcPort":8965,"rpcPort":2`, 1), strings.Replace(clientJSON, `"rpcPort":8965`, `"unknown":1`, 1), strings.Replace(clientJSON, `"rpcPort":8965`, `"advancedSettings":{"unknown":true}`, 1), strings.Replace(clientJSON, `"protocol":"TCP"`, `"protocol":"BOGUS"`, 1), strings.Replace(clientJSON, `"password":"test-only"`, `"password":"test-only","hashedPassword":"00"`, 1), strings.Replace(clientJSON, `"profileName":"p"`, `"profileName":"p","dialer":{}`, 1)} {
		if _, e := FromUpstreamClientJSON([]byte(s)); e == nil {
			t.Fatal("accepted invalid document")
		}
	}
	for _, uri := range []string{"mieru://???", share[:len(share)-3], "mieru://" + base64.StdEncoding.EncodeToString([]byte{0}), "mieru://" + base64.StdEncoding.EncodeToString([]byte{0x0a, 0xff})} {
		if _, e := FromMieruURI(uri); e == nil {
			t.Fatal(uri)
		}
	}
	for _, b := range [][]byte{{0}, {0x0b}, {0x0a, 1}, {0x08, 1}, {0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 1}, {0xff, 0xff, 0xff, 0xff, 0xff, 1, 0}} {
		if _, e := parseBinary(b, clientSchema, 0, nil); e == nil {
			t.Fatalf("accepted %x", b)
		}
	}
}
func TestBinaryMergeAndPresence(t *testing.T) {
	m, e := parseBinary([]byte{0x0a, 2, 8, 1, 0x0a, 2, 16, 2}, schema{1: msg("x", schema{1: f("a", "int"), 2: f("b", "int")}, false)}, 0, nil)
	if e != nil {
		t.Fatal(e)
	}
	x := m["x"].(map[string]any)
	if x["a"] != int64(1) || x["b"] != int64(2) {
		t.Fatal(m)
	}
	m, e = parseBinary([]byte{8, 0, 16, 0, 0x18, 1}, patternSchema, 0, nil)
	if e == nil {
		t.Fatal("wrong known message type")
	}
	m, e = parseBinary([]byte{8, 0, 16, 0, 0xa0, 6, 1}, patternSchema, 0, nil)
	if e != nil || m["seed"] != int32(0) || m["unlockAll"] != false {
		t.Fatal(m, e)
	}
	b := []byte{8, 255, 255, 255, 255, 255, 255, 255, 255, 255, 1}
	m, e = parseBinary(b, patternSchema, 0, nil)
	if e != nil || m["seed"] != int32(-1) {
		t.Fatal(m, e)
	}
}
func TestMierusAndServer(t *testing.T) {
	c, e := FromMierusURI("mierus://alice:test-only@[2001:db8::1]?profile=p&port=8000-8001&protocol=UDP&traffic-pattern=CAA%3D")
	if e != nil || c.Servers[0].Host != "2001:db8::1" || c.TrafficPattern.Seed == nil || *c.TrafficPattern.Seed != 0 || c.UnsafeLegacyUDP {
		t.Fatal(c, e)
	}
	for _, s := range []string{"mierus://alice:test-only@a.test?profile=p&port=80", "mierus://alice@a.test?profile=p&port=80&protocol=TCP", "mierus://alice:p@a.test?port=80&protocol=TCP", "mierus://alice:p@a.test?profile=p&port=80&protocol=BOGUS"} {
		if _, e := FromMierusURI(s); e == nil {
			t.Fatal(s)
		}
	}
	s, e := FromUpstreamServerJSON([]byte(`{"listenIPAddress":"127.0.0.1","portBindings":[{"port":8964,"protocol":"TCP"}],"users":[{"name":"alice","password":"test-only","allowLoopbackIP":true}],"advancedSettings":{"tcpIdleTimeout":"1m","userHintIsMandatory":true},"egress":{}}`))
	if e != nil || !s.UserHintMandatory || s.UnsafeLegacyUDP {
		t.Fatal(s, e)
	}
	if _, e := FromUpstreamServerJSON([]byte(`{"egress":{"x":1}}`)); e == nil {
		t.Fatal("egress accepted")
	}
}
func FuzzBinary(f *testing.F) {
	b, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(share, "mieru://"))
	f.Add(b)
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) <= maxInput {
			_, _ = parseBinary(b, clientSchema, 0, nil)
		}
	})
}

func TestJSONExactSchemaSpelling(t *testing.T) {
	for _, text := range []string{
		`{"USERS":[{"name":"alice","password":"test-only"}],"portBindings":[{"port":8964,"protocol":"TCP"}]}`,
		`{"users":[{"Name":"alice","password":"test-only"}],"portBindings":[{"port":8964,"protocol":"TCP"}]}`,
		`{"users":[{"name":"alice","password":"test-only","AllowLoopbackIP":true}],"portBindings":[{"port":8964,"protocol":"TCP"}]}`,
		`{"users":[{"name":"alice","password":"test-only"}],"portBindings":[{"Port":8964,"protocol":"TCP"}]}`,
		`{"users":[{"name":"alice","password":"test-only"}],"portBindings":[{"port":8964,"protocol":"TCP"}],"trafficPattern":{"Nonce":{"type":0}}}`,
	} {
		if _, err := FromUpstreamServerJSON([]byte(text)); err == nil {
			t.Fatal("accepted schema alias", text)
		}
	}
}
