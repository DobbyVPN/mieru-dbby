package model

import "testing"

func TestAstraM5QuotaInt64Validation(t *testing.T) {
	u := User{Name: "alice", Password: "test-only", Quotas: []Quota{{Days: 3660, Megabytes: int64(1) << 40}}}
	if err := ValidateUsers([]User{u}); err != nil {
		t.Fatal(err)
	}
	u.Quotas[0].Megabytes++
	if err := ValidateUsers([]User{u}); err == nil {
		t.Fatal("quota ceiling exceeded")
	}
}
