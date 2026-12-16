package configio

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/DobbyVPN/mieru-dbby/model"
)

func TestDecodeJSON(t *testing.T) {
	j := `{"username":"alice","password":"test-only","servers":[{"host":"192.0.2.2","ports":[{"port":8964,"network":"tcp"}]}],"trafficPattern":{"seed":0,"unlockAll":false,"padding":{"maxEndPaddingLen":0}},"limits":{"dialTimeout":"3s","replayCapacity":0}}`
	var a model.ClientConfig
	if e := Decode(strings.NewReader(j), "json", &a); e != nil {
		t.Fatal(e)
	}
	if a.Limits.DialTimeout != 3*time.Second || a.TrafficPattern.Seed == nil || *a.TrafficPattern.Padding.MaxEndPaddingLen != 0 {
		t.Fatal(a)
	}
}

func TestRejectInvalid(t *testing.T) {
	for _, s := range []string{`{"transport":{}}`, `{"limits":{"dialTimeout":3}}`, `{"limits":{"dialTimeout":"bogus"}}`, `{"unknown":1}`, `{} {}`} {
		var c model.ClientConfig
		if e := Decode(strings.NewReader(s), "json", &c); e == nil {
			t.Fatal(s)
		}
	}
	var c model.ClientConfig
	if e := Decode(bytes.NewReader(make([]byte, MaxInput+1)), "json", &c); e == nil {
		t.Fatal("oversized")
	}
	if e := Decode(strings.NewReader("{}"), "toml", &c); e == nil {
		t.Fatal("toml format")
	}
	if e := Decode(strings.NewReader("{}"), "yaml", &c); e == nil {
		t.Fatal("unknown format")
	}
}
