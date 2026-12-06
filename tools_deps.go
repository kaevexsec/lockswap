//go:build tools

// Copyright (c) 2026 Kaevex (https://github.com/kaevexsec). MIT License, see LICENSE.

// This file is never compiled into lockswap (the "tools" build tag is never set). It only tells
// `go mod tidy` and `go mod vendor` which golang.org/x/crypto packages to fetch, so that the
// extra ciphers and the Argon2id passphrase lock can be vendored ahead of use:
//
//	go get golang.org/x/crypto@v0.41.0
//	go mod tidy
//	go mod vendor
package lockswap

import (
	_ "golang.org/x/crypto/argon2"
	_ "golang.org/x/crypto/blake2b"
	_ "golang.org/x/crypto/chacha20poly1305"
)
