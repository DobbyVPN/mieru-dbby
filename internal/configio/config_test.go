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

func TestTOMLInlineDefinitionConflicts(t *testing.T) {
	for _, text := range []string{
		"a.b=1\n[a]\nc=2", "a.b.c=1\n[a.b]\nd=2", "a={b=1}\na.c=2", "a={b={c=1}}\n[a.b]\nd=2", "a={b=1}\n[a]\nc=2",
		"a={b=1,}", "a={,b=1}", "a={b=1,,c=2}", "a=[{b=1}]\n[[a]]\nc=2", "a=[]\n[[a]]\nc=2",
	} {
		if _, err := TOML([]byte(text)); err == nil {
			t.Fatal("accepted conflicting definition", text)
		}
	}
	for _, text := range []string{"a={}", "a={b=1,c={d=2}}", "a=[{b=1},{b=2}]", "[[a]]\nb=1\n[[a]]\nb=2"} {
		if _, err := TOML([]byte(text)); err != nil {
			t.Fatal(text, err)
		}
	}
}

func TestTOMLTableKindsAndDecimalSyntax(t *testing.T) {
	for _, text := range []string{
		"[[users]]\nname='alice'\n[users]\npassword='abc'",
		"[fruit]\napple.color='red'\n[fruit.apple.texture]\nsmooth=true\n[fruit]\napple.taste='sweet'",
		"[fruit.apple]\ncolor='red'\n[fruit]\napple.taste='sweet'",
		"port=08964", "port=+08964", "port=-01",
	} {
		if _, err := TOML([]byte(text)); err == nil {
			t.Fatal("accepted invalid TOML", text)
		}
	}
	for _, text := range []string{
		"port=0", "port=8964", "port=+8964", "port=-1",
		"[a.b]\nx=1\n[a]\ny=2",
		"[a]\nb.x=1\nb.y=2",
		"[[a]]\n[a.b]\nx=1\n[[a]]\n[a.b]\nx=2",
	} {
		if _, err := TOML([]byte(text)); err != nil {
			t.Fatal("rejected valid TOML", text, err)
		}
	}
}
