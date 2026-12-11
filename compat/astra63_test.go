package compat

import (
	"encoding/binary"
	"testing"
)

func TestAstraM5QuotaInt64Imports(t *testing.T) {
	const limit = int64(1) << 40
	c, err := FromUpstreamServerJSON([]byte(`{"portBindings":[{"port":8964,"protocol":"TCP"}],"users":[{"name":"alice","password":"test-only","quotas":[{"days":1,"megabytes":1099511627776}]}]}`))
	if err != nil || c.Users[0].Quotas[0].Megabytes != limit {
		t.Fatal(c, err)
	}
	message := []byte{8, 1, 16}
	message = binary.AppendUvarint(message, uint64(limit))
	parsed, err := parseBinary(message, quotaSchema, 0, nil)
	if err != nil || parsed["megabytes"] != limit {
		t.Fatal(parsed, err)
	}
	message = binary.AppendUvarint([]byte{16}, uint64(1)<<63)
	if _, err = parseBinary(message, quotaSchema, 0, nil); err == nil {
		t.Fatal("int64 overflow accepted")
	}
}
