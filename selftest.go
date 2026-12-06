// Copyright (c) 2026 Kaevex (https://github.com/kaevexsec). MIT License, see LICENSE.

package lockswap

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// SelfTestResult is one step of SelfTest.
type SelfTestResult struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Millis int64  `json:"ms"`
	Detail string `json:"detail,omitempty"`
}

// SelfTest runs an end-to-end check of the crypto and the migration machinery in a
// temporary directory: key generation, round trip, tamper and truncation detection,
// wrong-key refusal, policy audit, migration RSA -> hybrid, lock add/remove, outer layers,
// protected keys, Shamir escrow and the integrity manifest. It touches nothing else.
func SelfTest() []SelfTestResult {
	var out []SelfTestResult
	var oldK, newK *KeyFile
	var plain, enc []byte
	dir := ""
	skip := errors.New("skipped: an earlier step failed")
	step := func(name string, fn func() error) {
		t0 := time.Now()
		err := fn()
		r := SelfTestResult{Name: name, OK: err == nil, Millis: time.Since(t0).Milliseconds()}
		if err != nil {
			r.Detail = err.Error()
		}
		out = append(out, r)
	}
	oldU := func() *Unlocker { return &Unlocker{Keys: []*KeyFile{oldK}} }
	newU := func() *Unlocker { return &Unlocker{Keys: []*KeyFile{newK}} }
	bad := func(rs []Result) error {
		for _, r := range rs {
			if strings.HasPrefix(r.Status, "failed") || strings.HasPrefix(r.Status, "refused") || strings.HasPrefix(r.Status, "conflict") {
				return fmt.Errorf("%s: %s %s", r.Path, r.Status, r.Detail)
			}
		}
		return nil
	}
	path := func() string { return filepath.Join(dir, "a.lsw") }

	step("generate legacy RSA-2048 key", func() error {
		var err error
		oldK, err = GenerateKey(TypeRSA, 2048)
		return err
	})
	step("generate hybrid X25519+ML-KEM-768 key", func() error {
		var err error
		newK, err = GenerateKey(TypeHybrid, 0)
		return err
	})
	step("encrypt and decrypt round trip (multi-chunk)", func() error {
		if oldK == nil {
			return skip
		}
		plain = make([]byte, 3*ChunkSize+123)
		fillRandom(plain)
		var eb bytes.Buffer
		e := &Engine{Target: &Target{Pubs: []*KeyFile{oldK.PublicOnly()}}}
		if err := e.Encrypt(&eb, bytes.NewReader(plain)); err != nil {
			return err
		}
		enc = eb.Bytes()
		var db bytes.Buffer
		d := &Engine{Old: oldU()}
		if err := d.Decrypt(&db, bytes.NewReader(enc)); err != nil {
			return err
		}
		if !bytes.Equal(db.Bytes(), plain) {
			return errors.New("decrypted data differs from the original")
		}
		return nil
	})
	step("bit flip is detected", func() error {
		if enc == nil {
			return skip
		}
		b := append([]byte(nil), enc...)
		b[len(b)/2] ^= 0xff
		var db bytes.Buffer
		if err := (&Engine{Old: oldU()}).Decrypt(&db, bytes.NewReader(b)); err == nil {
			return errors.New("a tampered file was accepted")
		}
		return nil
	})
	step("truncation is detected", func() error {
		if enc == nil {
			return skip
		}
		var db bytes.Buffer
		if err := (&Engine{Old: oldU()}).Decrypt(&db, bytes.NewReader(enc[:len(enc)-20])); err == nil {
			return errors.New("a truncated file was accepted")
		}
		return nil
	})
	step("wrong key is refused", func() error {
		if enc == nil || newK == nil {
			return skip
		}
		var db bytes.Buffer
		if err := (&Engine{Old: newU()}).Decrypt(&db, bytes.NewReader(enc)); err == nil {
			return errors.New("a key that is not a recipient opened the file")
		}
		return nil
	})
	step("policy pqc-strict flags the RSA lock, migrate RSA to hybrid in place", func() error {
		if enc == nil || newK == nil {
			return skip
		}
		var err error
		if dir, err = os.MkdirTemp("", "lockswap-selftest-*"); err != nil {
			return err
		}
		if err = os.WriteFile(path(), enc, 0o600); err != nil {
			return err
		}
		pol, err := PolicyPreset("pqc-strict")
		if err != nil {
			return err
		}
		vs, err := Audit(dir, pol, nil)
		if err != nil {
			return err
		}
		if len(vs) == 0 {
			return errors.New("policy did not flag the RSA lock")
		}
		e := &Engine{Old: oldU(), Target: &Target{Pubs: []*KeyFile{newK.PublicOnly()}}, Verify: newU()}
		rs, err := e.Migrate(dir, "", false, false)
		if err != nil {
			return err
		}
		if err = bad(rs); err != nil {
			return err
		}
		if vs, err = Audit(dir, pol, nil); err != nil {
			return err
		}
		if len(vs) != 0 {
			return fmt.Errorf("%d violation(s) remain after migration", len(vs))
		}
		info, err := InspectFile(path())
		if err != nil {
			return err
		}
		if len(info.Locks) != 1 || info.Locks[0].Alg != TypeHybrid {
			return errors.New("file is not locked with exactly the hybrid lock")
		}
		return nil
	})
	step("migrated file opens with the new key and matches the original", func() error {
		if dir == "" {
			return skip
		}
		b, err := os.ReadFile(path())
		if err != nil {
			return err
		}
		var db bytes.Buffer
		if err := (&Engine{Old: newU()}).Decrypt(&db, bytes.NewReader(b)); err != nil {
			return err
		}
		if !bytes.Equal(db.Bytes(), plain) {
			return errors.New("data changed during migration")
		}
		return nil
	})
	step("add a second lock, then remove it", func() error {
		if dir == "" {
			return skip
		}
		e := &Engine{Old: newU(), Target: &Target{Pubs: []*KeyFile{oldK.PublicOnly()}}}
		if r := e.ChangeLocks(path(), nil, false); r.Status != "locks-changed" {
			return fmt.Errorf("add lock: %s %s", r.Status, r.Detail)
		}
		info, err := InspectFile(path())
		if err != nil || len(info.Locks) != 2 {
			return errors.New("expected two locks after add")
		}
		if r := (&Engine{Old: newU()}).ChangeLocks(path(), []string{oldK.ID}, false); r.Status != "locks-changed" {
			return fmt.Errorf("remove lock: %s %s", r.Status, r.Detail)
		}
		if info, err = InspectFile(path()); err != nil || len(info.Locks) != 1 {
			return errors.New("expected one lock after remove")
		}
		return nil
	})
	step("add an outer layer (AES-192) and remove it again", func() error {
		if dir == "" {
			return skip
		}
		outer := &Engine{Target: &Target{Pubs: []*KeyFile{oldK.PublicOnly()}}, DataAlg: DataAES192, Verify: oldU()}
		if r := outer.AddLayer(path(), false); r.Status != "layer-added" {
			return fmt.Errorf("add layer: %s %s", r.Status, r.Detail)
		}
		both := &Engine{Old: &Unlocker{Keys: []*KeyFile{oldK, newK}}}
		rep, err := both.LayerInfo(path())
		if err != nil {
			return err
		}
		if len(rep.Layers) != 2 || rep.Layers[0].DataCipher != DataAES192 {
			return errors.New("expected two layers with an AES-192 outer layer")
		}
		if r := (&Engine{Old: oldU()}).RemoveLayer(path(), false); r.Status != "layer-removed" {
			return fmt.Errorf("remove layer: %s %s", r.Status, r.Detail)
		}
		b, err := os.ReadFile(path())
		if err != nil {
			return err
		}
		var db bytes.Buffer
		if err := (&Engine{Old: newU()}).Decrypt(&db, bytes.NewReader(b)); err != nil {
			return err
		}
		if !bytes.Equal(db.Bytes(), plain) {
			return errors.New("data changed while adding and removing a layer")
		}
		return nil
	})
	step("every registered lock scheme wraps and unwraps a key", func() error {
		for _, typ := range Locks() {
			k, err := GenerateKey(typ, 0)
			if err != nil {
				return fmt.Errorf("%s: %w", typ, err)
			}
			dek := make([]byte, 32)
			fillRandom(dek)
			r, err := wrapDEK(k.PublicOnly(), dek)
			if err != nil {
				return fmt.Errorf("%s wrap: %w", typ, err)
			}
			got, err := unwrapDEK(r, k)
			if err != nil || !bytes.Equal(got, dek) {
				return fmt.Errorf("%s: unwrap did not return the same key (%v)", typ, err)
			}
		}
		return nil
	})
	step("passphrase-protected key round trip", func() error {
		if newK == nil {
			return skip
		}
		p, err := newK.Protect("selftest-passphrase")
		if err != nil {
			return err
		}
		u, err := p.Unprotect("selftest-passphrase")
		if err != nil {
			return err
		}
		if !bytes.Equal(u.Private, newK.Private) {
			return errors.New("unprotected key differs")
		}
		if _, err := p.Unprotect("wrong-passphrase"); err == nil {
			return errors.New("wrong passphrase unlocked the key")
		}
		return nil
	})
	step("Shamir escrow 3-of-5", func() error {
		secret := make([]byte, 64)
		fillRandom(secret)
		sh, err := SplitSecret(secret, 5, 3)
		if err != nil {
			return err
		}
		got, err := CombineShares([]string{sh[0], sh[2], sh[4]})
		if err != nil {
			return err
		}
		if !bytes.Equal(got, secret) {
			return errors.New("3 shares did not restore the secret")
		}
		if got, err = CombineShares([]string{sh[1], sh[3]}); err == nil && bytes.Equal(got, secret) {
			return errors.New("2 shares restored a 3-of-5 secret")
		}
		return nil
	})
	step("integrity manifest detects tampering", func() error {
		if dir == "" {
			return skip
		}
		m, err := BuildManifest(dir, nil)
		if err != nil {
			return err
		}
		if d, err := m.Verify(dir, nil); err != nil || len(d) != 0 {
			return errors.New("fresh manifest does not verify")
		}
		f, err := os.OpenFile(path(), os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			return err
		}
		_, werr := f.Write([]byte{0})
		f.Close()
		if werr != nil {
			return werr
		}
		d, err := m.Verify(dir, nil)
		if err != nil {
			return err
		}
		if len(d) != 1 || d[0].Change != "modified" {
			return errors.New("modification was not reported")
		}
		return nil
	})
	if dir != "" {
		os.RemoveAll(dir)
	}
	return out
}
