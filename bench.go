// Copyright (c) 2026 Kaevex (https://github.com/kaevexsec). MIT License, see LICENSE.

package lockswap

import (
	"encoding/binary"
	"time"
)

// BenchResult is one measurement from Benchmark.
type BenchResult struct {
	Name      string  `json:"name"`
	MBPerSec  float64 `json:"mb_per_sec,omitempty"`
	OpsPerSec float64 `json:"ops_per_sec,omitempty"`
	Detail    string  `json:"detail,omitempty"`
}

// Benchmark measures every registered data cipher (megabytes of 64 KiB chunks)
// and the wrap/unwrap speed of every registered lock scheme. RSA key generation
// makes the first lock measurement slow; that is expected.
func Benchmark(megabytes int) []BenchResult {
	if megabytes <= 0 {
		megabytes = 64
	}
	var out []BenchResult
	for _, name := range Ciphers() {
		c, ok := getCipher(name)
		if !ok {
			continue
		}
		key := make([]byte, c.KeySize())
		fillRandom(key)
		a, err := c.New(key)
		if err != nil {
			out = append(out, BenchResult{Name: "cipher " + name, Detail: err.Error()})
			continue
		}
		nonce := make([]byte, a.NonceSize())
		buf := make([]byte, ChunkSize)
		dst := make([]byte, 0, ChunkSize+a.Overhead())
		n := megabytes * 1024 * 1024 / ChunkSize
		t0 := time.Now()
		for i := 0; i < n; i++ {
			binary.BigEndian.PutUint64(nonce[len(nonce)-8:], uint64(i))
			dst = a.Seal(dst[:0], nonce, buf, nil)
		}
		el := time.Since(t0).Seconds()
		if el <= 0 {
			el = 1e-9
		}
		out = append(out, BenchResult{Name: "cipher " + name, MBPerSec: float64(megabytes) / el})
	}
	for _, typ := range Locks() {
		k, err := GenerateKey(typ, 0)
		if err != nil {
			out = append(out, BenchResult{Name: "lock " + typ, Detail: err.Error()})
			continue
		}
		dek := make([]byte, 32)
		fillRandom(dek)
		const ops = 50
		var rec Recipient
		t0 := time.Now()
		for i := 0; i < ops; i++ {
			if rec, err = wrapDEK(k.PublicOnly(), dek); err != nil {
				break
			}
		}
		if err != nil {
			out = append(out, BenchResult{Name: "lock " + typ + " wrap", Detail: err.Error()})
			continue
		}
		out = append(out, BenchResult{Name: "lock " + typ + " wrap", OpsPerSec: ops / maxSeconds(time.Since(t0))})
		t0 = time.Now()
		for i := 0; i < ops; i++ {
			if _, err = unwrapDEK(rec, k); err != nil {
				break
			}
		}
		if err != nil {
			out = append(out, BenchResult{Name: "lock " + typ + " unwrap", Detail: err.Error()})
			continue
		}
		out = append(out, BenchResult{Name: "lock " + typ + " unwrap", OpsPerSec: ops / maxSeconds(time.Since(t0))})
	}
	return out
}

func maxSeconds(d time.Duration) float64 {
	s := d.Seconds()
	if s <= 0 {
		return 1e-9
	}
	return s
}
