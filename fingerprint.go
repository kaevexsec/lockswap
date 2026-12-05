// Copyright (c) 2026 Kaevex (https://github.com/kaevexsec). MIT License, see LICENSE.

package lockswap

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

func (k *KeyFile) digest() [32]byte {
	return sha256.Sum256(append([]byte(k.Type+":"), k.Public...))
}

// Fingerprint is the SHA-256 of the key type and public part, in groups of four hex digits.
// Compare it out of band (phone, chat) before trusting a public key file.
func (k *KeyFile) Fingerprint() string {
	sum := k.digest()
	h := hex.EncodeToString(sum[:])
	var parts []string
	for i := 0; i+4 <= len(h); i += 4 {
		parts = append(parts, h[i:i+4])
	}
	return strings.Join(parts, " ")
}

// RandomArt draws the key fingerprint as a small picture (the "drunken bishop"
// walk used by OpenSSH), so two keys can be compared at a glance.
func (k *KeyFile) RandomArt() string {
	const w, h = 17, 9
	sum := k.digest()
	var field [h][w]int
	x, y := w/2, h/2
	sx, sy := x, y
	for _, b := range sum {
		for i := 0; i < 4; i++ {
			if b&1 == 1 {
				x++
			} else {
				x--
			}
			if b&2 == 2 {
				y++
			} else {
				y--
			}
			if x < 0 {
				x = 0
			}
			if x > w-1 {
				x = w - 1
			}
			if y < 0 {
				y = 0
			}
			if y > h-1 {
				y = h - 1
			}
			field[y][x]++
			b >>= 2
		}
	}
	const sym = " .o+=*BOX@%&#/^"
	title := "[" + k.Type + "]"
	if len(title) > w {
		title = title[:w]
	}
	var sb strings.Builder
	sb.WriteString("+" + title + strings.Repeat("-", w-len(title)) + "+\n")
	for r := 0; r < h; r++ {
		sb.WriteByte('|')
		for c := 0; c < w; c++ {
			ch := sym[min(field[r][c], len(sym)-1)]
			if r == sy && c == sx {
				ch = 'S'
			}
			if r == y && c == x {
				ch = 'E'
			}
			sb.WriteByte(ch)
		}
		sb.WriteString("|\n")
	}
	sb.WriteString("+" + strings.Repeat("-", w) + "+")
	return sb.String()
}
