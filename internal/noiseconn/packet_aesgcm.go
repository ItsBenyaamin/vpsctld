//go:build aesgcm

package noiseconn

import (
	"crypto/aes"

	"crypto/cipher"
)

func init() {
	setAESGCMCipher(func(key []byte) (cipher.Block, error) {
		return aes.NewCipher(key)
	})
}
