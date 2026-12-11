package configio

import (
	"bytes"
	"github.com/DobbyVPN/mieru-dbby/model"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestJSONTOMLEquivalence(t *testing.T) {
	j := `{"username":"alice","password":"test-only","servers":[{"host":"192.0.2.2","ports":[{"port":8964,"network":"tcp"}]}],"trafficPattern":{"seed":0,"unlockAll":false,"padding":{"maxEndPaddingLen":0}},"limits":{"dialTimeout":"3s","replayCapacity":0}}`
	toml := `username = "alice"
password = 'test-only'
[[servers]]
host = "192.0.2.2"
[[servers.ports]]
port = 8964
network = "tcp"
[trafficPattern]
seed = 0
unlockAll = false
[trafficPattern.padding]
maxEndPaddingLen = 0
[limits]
dialTimeout = "3s"
replayCapacity = 0 # deliberately disabled
`
	var a, b model.ClientConfig
	if e := Decode(strings.NewReader(j), "json", &a); e != nil {
		t.Fatal(e)
	}
	if e := Decode(strings.NewReader(toml), "toml", &b); e != nil {
		t.Fatal(e)
	}
	if !reflect.DeepEqual(a, b) || a.Limits.DialTimeout != 3*time.Second || a.TrafficPattern.Seed == nil || *a.TrafficPattern.Padding.MaxEndPaddingLen != 0 {
		t.Fatal(a, b)
	}
}
func TestRejectInvalid(t *testing.T) {
	for _, s := range []string{`{"username":"x","username":"y"}`, `{"transport":{}}`, `{"limits":{"dialTimeout":3}}`, `{"limits":{"dialTimeout":"bogus"}}`, `{"unknown":1}`, `{} {}`} {
		var c model.ClientConfig
		if e := Decode(strings.NewReader(s), "json", &c); e == nil {
			t.Fatal(s)
		}
	}
	for _, s := range []string{"a = 1\na = 2", "[limits]\n[limits]", "limits = 2\n[limits]", "a = 1.5", "a = \"unterminated", "a = [1,\n2]", "[a\n"} {
		if _, e := TOML([]byte(s)); e == nil {
			t.Fatal(s)
		}
	}
	if _, e := Read(bytes.NewReader(make([]byte, MaxInput+1)), "json"); e == nil {
		t.Fatal("oversized")
	}
	if _, e := Read(strings.NewReader("{}"), "yaml"); e == nil {
		t.Fatal("unknown format")
	}
}
