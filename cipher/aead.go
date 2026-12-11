package cipher

import (
	"crypto/cipher"
	"crypto/sha256"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/pbkdf2"
)

func Derive(h Key, slot int64) Key {
	s := Salt(slot)
	var k Key
	copy(k[:], pbkdf2.Key(h[:], s[:], 64, 32, sha256.New))
	return k
}
func New(key []byte) (cipher.AEAD, error) { return chacha20poly1305.NewX(key) }
