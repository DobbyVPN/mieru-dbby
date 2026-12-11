package model

import (
	"encoding/json"
	"os"
	"testing"
)

func TestProvenance(t *testing.T) {
	b, e := os.ReadFile("../UPSTREAM.json")
	if e != nil {
		t.Fatal(e)
	}
	var v map[string]any
	if e = json.Unmarshal(b, &v); e != nil {
		t.Fatal(e)
	}
	if v["schema_version"] != float64(1) || v["project"] != "enfein/mieru" || v["baseline_tag"] != "v3.40.0" || v["spec_version"] != "1.0" {
		t.Fatal("wrong artifact identity")
	}
	ds, ok := v["intentional_wire_deviations"].([]any)
	if !ok || len(ds) == 0 {
		t.Fatal("missing deviations")
	}
	d, ok := ds[0].(map[string]any)
	if !ok || d["id"] != "U2a" || d["url"] != "https://github.com/enfein/mieru/issues/338" || d["reference"] != "enfein/mieru#338" || d["transport"] != "udp" || d["default"] != true || d["automatic_fallback"] != false || d["legacy_opt_in"] != "unsafeLegacyUDP" {
		t.Fatal("invalid U2a artifact")
	}
}
func TestValidationBounds(t *testing.T) {
	for _, c := range []struct{ name, pw, hash string }{{"", "x", ""}, {"a", "", ""}, {"a", "x", "00"}, {"a", "", "00"}} {
		if Credential(c.name, c.pw, c.hash) == nil {
			t.Fatal(c.name)
		}
	}
	for _, p := range []PortSpec{{Port: 1, Range: "2-3", Network: "tcp"}, {Range: "3-2", Network: "tcp"}, {Port: 65536, Network: "udp"}, {Port: 1, Network: "sctp"}} {
		if _, e := ExpandPorts([]PortSpec{p}); e == nil {
			t.Fatal(p)
		}
	}
	if _, e := ExpandPorts([]PortSpec{{Range: "1-1024", Network: "udp"}}); e != nil {
		t.Fatal(e)
	}
}
