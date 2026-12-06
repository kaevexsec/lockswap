// Copyright (c) 2026 Kaevex (https://github.com/kaevexsec). MIT License, see LICENSE.

package lockswap

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

// A Suite is a named recipe for how data is protected: which locks and which data cipher in each
// layer. It is plain JSON, so anyone can write their own without touching the code:
//
//	{
//	  "name": "my-bank",
//	  "description": "two independent layers, plus a recovery lock on the inner one",
//	  "layers": [
//	    {"locks": ["x25519-mlkem768", "p384-mlkem1024"], "data_alg": "aes-256-gcm"},
//	    {"locks": ["x25519-mlkem1024"],                   "data_alg": "aes-192-gcm"}
//	  ]
//	}
//
// Layers are listed innermost first and are ANDed: an attacker must open every layer.
// Locks inside one layer are ORed: any single one of those keys opens that layer (use a second
// lock for recovery or escrow, not for extra strength).
type Suite struct {
	Name        string       `json:"name"`
	Description string       `json:"description,omitempty"`
	Layers      []SuiteLayer `json:"layers"`
}

// SuiteLayer is one layer of a Suite.
type SuiteLayer struct {
	Locks   []string `json:"locks"`
	DataAlg string   `json:"data_alg"`
}

var builtinSuites = map[string]*Suite{
	"balanced": {Name: "balanced", Description: "One layer: X25519 + ML-KEM-768, AES-256-GCM. The default and fastest post-quantum choice.",
		Layers: []SuiteLayer{{[]string{TypeHybrid}, DataAES256}}},
	"high": {Name: "high", Description: "One layer: X25519 + ML-KEM-1024 (NIST category 5), AES-256-GCM.",
		Layers: []SuiteLayer{{[]string{TypeHybrid1024}, DataAES256}}},
	"cnsa2": {Name: "cnsa2", Description: "One layer: P-384 + ML-KEM-1024, AES-256-GCM. For teams that must stay on NIST curves (CNSA 2.0 style).",
		Layers: []SuiteLayer{{[]string{TypeP384Hybrid}, DataAES256}}},
	"layered": {Name: "layered", Description: "Two independent layers with different key exchanges and different ciphers.",
		Layers: []SuiteLayer{{[]string{TypeHybrid}, DataAES256}, {[]string{TypeP384Hybrid}, DataAES192}}},
	"paranoid": {Name: "paranoid", Description: "Three independent layers, three different hybrid locks. Slowest, for the data that must outlive everything.",
		Layers: []SuiteLayer{{[]string{TypeHybrid}, DataAES256}, {[]string{TypeP384Hybrid}, DataAES192}, {[]string{TypeHybrid1024}, DataAES256}}},
	"recovery": {Name: "recovery", Description: "One layer with two locks (X25519 + ML-KEM-768 and P-384 + ML-KEM-1024): either key opens it. For escrow and recovery.",
		Layers: []SuiteLayer{{[]string{TypeHybrid, TypeP384Hybrid}, DataAES256}}},
}

// SuiteNames lists the built-in suites.
func SuiteNames() []string {
	var n []string
	for k := range builtinSuites {
		n = append(n, k)
	}
	sort.Strings(n)
	return n
}

// GetSuite returns a built-in suite by name, or loads one from a JSON file path.
func GetSuite(nameOrPath string) (*Suite, error) {
	if s, ok := builtinSuites[nameOrPath]; ok {
		c := *s
		return &c, nil
	}
	return LoadSuite(nameOrPath)
}

// LoadSuite reads and validates a suite file.
func LoadSuite(path string) (*Suite, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%v (built-in suites: %v)", err, SuiteNames())
	}
	var s Suite
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &s, s.Validate()
}

// Validate checks that every lock and cipher named in the suite is registered.
func (s *Suite) Validate() error {
	if len(s.Layers) == 0 {
		return errors.New("suite has no layers")
	}
	for i, l := range s.Layers {
		if len(l.Locks) == 0 {
			return fmt.Errorf("layer %d has no locks", i+1)
		}
		for _, lk := range l.Locks {
			if _, ok := getLock(lk); !ok {
				return fmt.Errorf("layer %d: unknown lock %q (available: %v)", i+1, lk, Locks())
			}
		}
		if _, ok := getCipher(l.DataAlg); !ok {
			return fmt.Errorf("layer %d: unknown data cipher %q (available: %v)", i+1, l.DataAlg, Ciphers())
		}
	}
	return nil
}

// KeyBase is the file name stem of one key of the suite: PREFIX.L<layer>-<lock>
// (files PREFIX.L1-1.key.json and PREFIX.L1-1.pub.json).
func (s *Suite) KeyBase(prefix string, layer, lock int) string {
	return fmt.Sprintf("%s.L%d-%d", prefix, layer+1, lock+1)
}

// SuiteKeys holds the keys of a suite, indexed [layer][lock]. Privs is nil if only public keys were loaded.
type SuiteKeys struct {
	Pubs  [][]*KeyFile
	Privs [][]*KeyFile
}

// GenerateKeys writes one fresh key pair per lock of the suite. keyPass, if not empty,
// protects the private key files. It refuses to overwrite anything.
func (s *Suite) GenerateKeys(prefix, keyPass string) ([]string, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	var written []string
	for i, l := range s.Layers {
		for j, typ := range l.Locks {
			base := s.KeyBase(prefix, i, j)
			for _, ext := range []string{".key.json", ".pub.json"} {
				if _, err := os.Stat(base + ext); err == nil {
					return written, fmt.Errorf("%s already exists, refusing to overwrite", base+ext)
				}
			}
			k, err := GenerateKey(typ, 0)
			if err != nil {
				return written, err
			}
			priv := k
			if keyPass != "" {
				if priv, err = k.Protect(keyPass); err != nil {
					return written, err
				}
			}
			if err := os.MkdirAll(filepath.Dir(base), 0o755); err != nil {
				return written, err
			}
			if err := SaveKey(base+".key.json", priv, 0o600); err != nil {
				return written, err
			}
			if err := SaveKey(base+".pub.json", k.PublicOnly(), 0o644); err != nil {
				return written, err
			}
			written = append(written, base+".key.json", base+".pub.json")
		}
	}
	return written, nil
}

// LoadKeys loads the suite's keys. Private keys are loaded only if withPrivate is set.
func (s *Suite) LoadKeys(prefix, keyPass string, withPrivate bool) (*SuiteKeys, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	sk := &SuiteKeys{}
	for i, l := range s.Layers {
		var pubs, privs []*KeyFile
		for j := range l.Locks {
			base := s.KeyBase(prefix, i, j)
			p, err := LoadKey(base+".pub.json", "")
			if err != nil {
				return nil, err
			}
			pubs = append(pubs, p)
			if withPrivate {
				k, err := LoadKey(base+".key.json", keyPass)
				if err != nil {
					return nil, err
				}
				privs = append(privs, k)
			}
		}
		sk.Pubs = append(sk.Pubs, pubs)
		if withPrivate {
			sk.Privs = append(sk.Privs, privs)
		}
	}
	return sk, nil
}

func (s *Suite) layerEngine(i int, sk *SuiteKeys, flt *Filter, on func(Result)) *Engine {
	e := &Engine{Target: &Target{Pubs: sk.Pubs[i]}, DataAlg: s.Layers[i].DataAlg, Filter: flt, OnResult: on}
	if sk.Privs != nil {
		e.Verify = &Unlocker{Keys: sk.Privs[i]}
	}
	return e
}

// LockTree locks every plaintext file under src with the suite and writes the result under out
// (NAME.lsw). The first layer is written by EncryptTree, each further layer is added on top.
// The suite's private keys are needed: every layer is verified before it counts.
func (s *Suite) LockTree(src, out string, sk *SuiteKeys, dryRun bool, flt *Filter, on func(Result)) ([]Result, error) {
	if sk == nil || sk.Privs == nil {
		return nil, errors.New("LockTree needs the suite's private keys for verification")
	}
	rs, err := s.layerEngine(0, sk, flt, on).EncryptTree(src, out, dryRun)
	if err != nil || dryRun {
		return rs, err
	}
	for i := 1; i < len(s.Layers); i++ {
		more, err := s.layerEngine(i, sk, nil, on).AddLayerTree(out, false)
		rs = append(rs, more...)
		if err != nil {
			return rs, err
		}
	}
	return rs, nil
}

// ApplyTree brings files that are ALREADY locked (for example with RSA) up to the suite, in place:
// the old lock is swapped for the first layer (re-encrypting with that layer's cipher), then the
// remaining layers are added on top. old must open the files as they are now. Every step is
// verified before the old bytes are replaced. Run it on a copy first.
func (s *Suite) ApplyTree(root string, old *Unlocker, sk *SuiteKeys, dryRun bool, flt *Filter, on func(Result)) ([]Result, error) {
	if sk == nil || sk.Privs == nil {
		return nil, errors.New("ApplyTree needs the suite's private keys for verification")
	}
	base := s.layerEngine(0, sk, flt, on)
	base.Old = old
	rs, err := base.Migrate(root, "", dryRun, false)
	if err != nil || dryRun {
		return rs, err
	}
	for i := 1; i < len(s.Layers); i++ {
		more, err := s.layerEngine(i, sk, flt, on).AddLayerTree(root, false)
		rs = append(rs, more...)
		if err != nil {
			return rs, err
		}
	}
	return rs, nil
}
