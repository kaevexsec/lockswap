// Copyright (c) 2026 Kaevex (https://github.com/kaevexsec). MIT License, see LICENSE.

package lockswap

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha512"
	"errors"
)

// Two more post-quantum hybrid locks, both pairing a classical key agreement with ML-KEM-1024
// (NIST security category 5). An attacker has to break BOTH halves to learn the file key.
//
//	x25519-mlkem1024  X25519 + ML-KEM-1024
//	p384-mlkem1024    NIST P-384 + ML-KEM-1024 (the pairing recommended for national-security
//	                  systems by CNSA 2.0, for people who must stay on NIST curves)
const (
	TypeHybrid1024 = "x25519-mlkem1024"
	TypeP384Hybrid = "p384-mlkem1024"
)

type kemHybrid struct {
	typ      string
	curve    ecdh.Curve
	privSize int // classical private key bytes
}

func (s kemHybrid) Type() string      { return s.typ }
func (s kemHybrid) QuantumSafe() bool { return true }

func (s kemHybrid) kek(ss1, ss2, eph, ct, pub []byte) ([]byte, error) {
	info := "lockswap/hybrid-1024/v1/" + s.typ + "/" + string(eph) + string(ct) + string(pub)
	return hkdf.Key(sha512.New384, append(append([]byte{}, ss1...), ss2...), nil, info, 32)
}

func (s kemHybrid) Generate(int) (*KeyFile, error) {
	xk, err := s.curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	mk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, err
	}
	return &KeyFile{
		Private: append(xk.Bytes(), mk.Bytes()...), // classical private key + 64 byte ML-KEM seed
		Public:  append(xk.PublicKey().Bytes(), mk.EncapsulationKey().Bytes()...),
	}, nil
}

func (s kemHybrid) Wrap(pub *KeyFile, dek []byte) (Recipient, error) {
	var r Recipient
	cl := len(pub.Public) - mlkem.EncapsulationKeySize1024
	if cl <= 0 {
		return r, errors.New("bad " + s.typ + " public key length")
	}
	xp, err := s.curve.NewPublicKey(pub.Public[:cl])
	if err != nil {
		return r, err
	}
	ek, err := mlkem.NewEncapsulationKey1024(pub.Public[cl:])
	if err != nil {
		return r, err
	}
	eph, err := s.curve.GenerateKey(rand.Reader)
	if err != nil {
		return r, err
	}
	ss1, err := eph.ECDH(xp)
	if err != nil {
		return r, err
	}
	ss2, ct := ek.Encapsulate()
	r.Eph, r.KEMCT = eph.PublicKey().Bytes(), ct
	kek, err := s.kek(ss1, ss2, r.Eph, ct, pub.Public)
	if err != nil {
		return r, err
	}
	r.Wrapped, err = sealWrap(kek, dek, []byte(pub.ID))
	return r, err
}

func (s kemHybrid) Unwrap(r Recipient, k *KeyFile) ([]byte, error) {
	if len(k.Private) != s.privSize+mlkem.SeedSize {
		return nil, errors.New("bad " + s.typ + " private key length")
	}
	xk, err := s.curve.NewPrivateKey(k.Private[:s.privSize])
	if err != nil {
		return nil, err
	}
	mk, err := mlkem.NewDecapsulationKey1024(k.Private[s.privSize:])
	if err != nil {
		return nil, err
	}
	ep, err := s.curve.NewPublicKey(r.Eph)
	if err != nil {
		return nil, err
	}
	ss1, err := xk.ECDH(ep)
	if err != nil {
		return nil, err
	}
	ss2, err := mk.Decapsulate(r.KEMCT)
	if err != nil {
		return nil, err
	}
	kek, err := s.kek(ss1, ss2, r.Eph, r.KEMCT, k.Public)
	if err != nil {
		return nil, err
	}
	return openWrap(kek, r.Wrapped, []byte(k.ID))
}

func init() {
	for _, s := range []LockScheme{
		kemHybrid{TypeHybrid1024, ecdh.X25519(), 32},
		kemHybrid{TypeP384Hybrid, ecdh.P384(), 48},
	} {
		if err := RegisterLock(s); err != nil {
			panic(err)
		}
	}
}
