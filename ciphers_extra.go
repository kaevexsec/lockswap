// Copyright (c) 2026 Kaevex (https://github.com/kaevexsec). MIT License, see LICENSE.

package lockswap

// DataAES192 is AES-192-GCM, registered next to AES-256 and AES-128.
const DataAES192 = "aes-192-gcm"

func init() {
	if err := RegisterCipher(aesCipher{DataAES192, 24}); err != nil {
		panic(err)
	}
}
