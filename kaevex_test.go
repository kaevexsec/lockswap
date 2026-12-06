// Copyright (c) 2026 Kaevex (https://github.com/kaevexsec). MIT License, see LICENSE.

package lockswap

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSelfTestPasses(t *testing.T) {
	for _, r := range SelfTest() {
		if !r.OK {
			t.Errorf("self test step %q failed: %s", r.Name, r.Detail)
		}
	}
}

func TestPolicyPresets(t *testing.T) {
	for _, n := range PolicyPresets() {
		if p, err := PolicyPreset(n); err != nil || p == nil {
			t.Fatalf("preset %s: %v", n, err)
		}
		if PresetDescription(n) == "" {
			t.Fatalf("preset %s has no description", n)
		}
	}
	if _, err := PolicyPreset("nope"); err == nil {
		t.Fatal("unknown preset accepted")
	}
}

func TestFingerprintAndArt(t *testing.T) {
	k, err := GenerateKey(TypeHybrid, 0)
	if err != nil {
		t.Fatal(err)
	}
	if k.Fingerprint() != k.PublicOnly().Fingerprint() {
		t.Fatal("fingerprint depends on the private part")
	}
	art := k.RandomArt()
	if !strings.Contains(art, "E") || strings.Count(art, "\n") != 10 {
		t.Fatalf("unexpected randomart:\n%s", art)
	}
	k2, _ := GenerateKey(TypeHybrid, 0)
	if k.Fingerprint() == k2.Fingerprint() {
		t.Fatal("two keys share a fingerprint")
	}
}

func TestAES192Registered(t *testing.T) {
	k, err := GenerateKey(TypeHybrid, 0)
	if err != nil {
		t.Fatal(err)
	}
	plain := bytes.Repeat([]byte("kaevex"), 50000)
	e := &Engine{Target: &Target{Pubs: []*KeyFile{k.PublicOnly()}}, DataAlg: DataAES192}
	var enc, dec bytes.Buffer
	if err := e.Encrypt(&enc, bytes.NewReader(plain)); err != nil {
		t.Fatal(err)
	}
	if err := (&Engine{Old: &Unlocker{Keys: []*KeyFile{k}}}).Decrypt(&dec, &enc); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(dec.Bytes(), plain) {
		t.Fatal("aes-192-gcm round trip differs")
	}
}

func TestTreeEncryptDecrypt(t *testing.T) {
	k, err := GenerateKey(TypeHybrid, 0)
	if err != nil {
		t.Fatal(err)
	}
	src, enc, dec := t.TempDir(), t.TempDir(), t.TempDir()
	files := map[string]string{"a.txt": "alpha", "sub/b.txt": strings.Repeat("beta", 40000)}
	for rel, body := range files {
		p := filepath.Join(src, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	e := &Engine{Target: &Target{Pubs: []*KeyFile{k.PublicOnly()}}, Verify: &Unlocker{Keys: []*KeyFile{k}}}
	rs, err := e.EncryptTree(src, enc, false)
	if err != nil || len(rs) != 2 {
		t.Fatalf("encrypt tree: %v %v", rs, err)
	}
	for _, r := range rs {
		if r.Status != "encrypted" {
			t.Fatalf("%s: %s %s", r.Path, r.Status, r.Detail)
		}
	}
	if _, err := os.Stat(filepath.Join(enc, "sub", "b.txt"+TreeExt)); err != nil {
		t.Fatal(err)
	}
	// running again on the encrypted tree must skip everything
	rs, _ = e.EncryptTree(enc, t.TempDir(), false)
	for _, r := range rs {
		if r.Status != "skipped-already-locked" {
			t.Fatalf("expected skip, got %s", r.Status)
		}
	}
	d := &Engine{Old: &Unlocker{Keys: []*KeyFile{k}}}
	if rs, err = d.DecryptTree(enc, dec, false); err != nil {
		t.Fatal(err)
	}
	for _, r := range rs {
		if r.Status != "decrypted" {
			t.Fatalf("%s: %s %s", r.Path, r.Status, r.Detail)
		}
	}
	for rel, body := range files {
		got, err := os.ReadFile(filepath.Join(dec, rel))
		if err != nil || string(got) != body {
			t.Fatalf("%s differs after round trip (%v)", rel, err)
		}
	}
}

func TestManifest(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "x"), []byte("1"), 0o644)
	os.WriteFile(filepath.Join(dir, "y"), []byte("2"), 0o644)
	m, err := BuildManifest(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	mp := filepath.Join(t.TempDir(), "m.json")
	if err := m.Save(mp); err != nil {
		t.Fatal(err)
	}
	m, err = LoadManifest(mp)
	if err != nil {
		t.Fatal(err)
	}
	if d, _ := m.Verify(dir, nil); len(d) != 0 {
		t.Fatalf("unexpected diff %v", d)
	}
	os.WriteFile(filepath.Join(dir, "x"), []byte("changed"), 0o644)
	os.Remove(filepath.Join(dir, "y"))
	os.WriteFile(filepath.Join(dir, "z"), []byte("new"), 0o644)
	d, _ := m.Verify(dir, nil)
	got := map[string]string{}
	for _, x := range d {
		got[x.Path] = x.Change
	}
	if got["x"] != "modified" || got["y"] != "removed" || got["z"] != "added" || len(got) != 3 {
		t.Fatalf("diff = %v", got)
	}
}

func TestWatchReportsAndStops(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "plain.txt"), []byte("not encrypted"), 0o644)
	pol, _ := PolicyPreset("find-plaintext")
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	var events []WatchEvent
	if err := Watch(ctx, dir, pol, nil, 50*time.Millisecond, func(ev WatchEvent) { events = append(events, ev) }); err != nil {
		t.Fatal(err)
	}
	if len(events) < 2 || len(events[0].New) != 1 || len(events[1].New) != 0 || events[1].Total != 1 {
		t.Fatalf("unexpected events: %+v", events)
	}
}

func TestHTMLReport(t *testing.T) {
	dir := t.TempDir()
	k, _ := GenerateKey(TypeRSA, 2048)
	e := &Engine{Target: &Target{Pubs: []*KeyFile{k.PublicOnly()}}}
	var b bytes.Buffer
	if err := e.Encrypt(&b, strings.NewReader("<script>alert(1)</script>")); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "a&b.lsw"), b.Bytes(), 0o600)
	rp, err := BuildReport(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := rp.Write(&out, "html"); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	if strings.Contains(s, "a&b.lsw") || !strings.Contains(s, "a&amp;b.lsw") {
		t.Fatal("file name was not escaped")
	}
	if !strings.Contains(s, "Kaevex") || !strings.Contains(s, "quantum-vulnerable-lock") {
		t.Fatal("report is missing branding or findings")
	}
	if ReadinessGrade(100) != "A+" || ReadinessGrade(0) != "F" {
		t.Fatal("grades")
	}
}

func TestLayers(t *testing.T) {
	a, _ := GenerateKey(TypeHybrid, 0)
	b, _ := GenerateKey(TypeHybrid, 0)
	p := filepath.Join(t.TempDir(), "f.lsw")
	plain := bytes.Repeat([]byte("layer"), 30000)
	var buf bytes.Buffer
	if err := (&Engine{Target: &Target{Pubs: []*KeyFile{a.PublicOnly()}}}).Encrypt(&buf, bytes.NewReader(plain)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	onlyA := &Engine{Old: &Unlocker{Keys: []*KeyFile{a}}}
	if r := (&Engine{Target: &Target{Pubs: []*KeyFile{b.PublicOnly()}}}).AddLayer(p, false); r.Status != "refused" {
		t.Fatalf("AddLayer without Verify must be refused, got %s", r.Status)
	}
	add := &Engine{Target: &Target{Pubs: []*KeyFile{b.PublicOnly()}}, DataAlg: DataAES128, Verify: &Unlocker{Keys: []*KeyFile{b}}}
	if r := add.AddLayer(p, false); r.Status != "layer-added" {
		t.Fatalf("add layer: %s %s", r.Status, r.Detail)
	}
	if _, err := onlyA.VerifyFile(p); err == nil {
		t.Fatal("the inner key alone opened the outer layer")
	}
	rep, err := (&Engine{Old: &Unlocker{Keys: []*KeyFile{a, b}}}).LayerInfo(p)
	if err != nil || len(rep.Layers) != 2 || rep.Layers[0].DataCipher != DataAES128 || rep.Opened != 2 {
		t.Fatalf("layer info: %+v %v", rep, err)
	}
	if r := onlyA.RemoveLayer(p, false); r.Status != "failed-unlock" {
		t.Fatalf("wrong key must not remove a layer, got %s", r.Status)
	}
	if r := (&Engine{Old: &Unlocker{Keys: []*KeyFile{b}}}).RemoveLayer(p, false); r.Status != "layer-removed" {
		t.Fatalf("remove layer: %s %s", r.Status, r.Detail)
	}
	if r := onlyA.RemoveLayer(p, false); r.Status != "refused" {
		t.Fatalf("removing the only layer must be refused, got %s", r.Status)
	}
	var dec bytes.Buffer
	in, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := onlyA.Decrypt(&dec, bytes.NewReader(in)); err != nil || !bytes.Equal(dec.Bytes(), plain) {
		t.Fatalf("file damaged by the layer round trip: %v", err)
	}
}

func TestEveryLockSchemeRoundTrips(t *testing.T) {
	for _, typ := range Locks() {
		k, err := GenerateKey(typ, 0)
		if err != nil {
			t.Fatalf("%s: %v", typ, err)
		}
		other, _ := GenerateKey(typ, 0)
		plain := bytes.Repeat([]byte(typ), 5000)
		var enc, dec bytes.Buffer
		if err := (&Engine{Target: &Target{Pubs: []*KeyFile{k.PublicOnly()}}}).Encrypt(&enc, bytes.NewReader(plain)); err != nil {
			t.Fatalf("%s encrypt: %v", typ, err)
		}
		raw := enc.Bytes()
		if err := (&Engine{Old: &Unlocker{Keys: []*KeyFile{other}}}).Decrypt(&bytes.Buffer{}, bytes.NewReader(raw)); err == nil {
			t.Fatalf("%s: a different key opened the file", typ)
		}
		if err := (&Engine{Old: &Unlocker{Keys: []*KeyFile{k}}}).Decrypt(&dec, bytes.NewReader(raw)); err != nil || !bytes.Equal(dec.Bytes(), plain) {
			t.Fatalf("%s decrypt: %v", typ, err)
		}
		safe, known := LockQuantumSafe(typ)
		switch typ {
		case TypeHybrid, TypeHybrid1024, TypeP384Hybrid:
			if !known || !safe {
				t.Fatalf("%s must be flagged quantum-safe", typ)
			}
		case TypeRSA:
			if !known || safe {
				t.Fatalf("%s must be flagged quantum-vulnerable", typ)
			}
		}
	}
	for _, want := range []string{TypeHybrid1024, TypeP384Hybrid} {
		if _, ok := getLock(want); !ok {
			t.Fatalf("lock %s is not registered", want)
		}
	}
}

func TestSuitesLockAndApply(t *testing.T) {
	for _, name := range SuiteNames() {
		s, err := GetSuite(name)
		if err != nil || s.Validate() != nil {
			t.Fatalf("built-in suite %s invalid: %v", name, err)
		}
	}
	s, _ := GetSuite("layered")
	prefix := filepath.Join(t.TempDir(), "keys")
	if _, err := s.GenerateKeys(prefix, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GenerateKeys(prefix, ""); err == nil {
		t.Fatal("GenerateKeys overwrote existing keys")
	}
	sk, err := s.LoadKeys(prefix, "", true)
	if err != nil {
		t.Fatal(err)
	}

	// 1) plaintext -> suite
	src, out := t.TempDir(), t.TempDir()
	body := strings.Repeat("kaevex", 30000)
	os.WriteFile(filepath.Join(src, "a.txt"), []byte(body), 0o644)
	rs, err := s.LockTree(src, out, sk, false, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rs {
		if strings.HasPrefix(r.Status, "failed") || strings.HasPrefix(r.Status, "refused") {
			t.Fatalf("%s: %s %s", r.Path, r.Status, r.Detail)
		}
	}
	locked := filepath.Join(out, "a.txt"+TreeExt)
	all := &Unlocker{}
	for _, layer := range sk.Privs {
		all.Keys = append(all.Keys, layer...)
	}
	rep, err := (&Engine{Old: all}).LayerInfo(locked)
	if err != nil || len(rep.Layers) != 2 || rep.Layers[0].DataCipher != DataAES192 || rep.Layers[1].DataCipher != DataAES256 {
		t.Fatalf("layers: %+v %v", rep, err)
	}
	// the inner key alone must not open it, peeling in order must
	if _, err := (&Engine{Old: &Unlocker{Keys: sk.Privs[0]}}).VerifyFile(locked); err == nil {
		t.Fatal("inner key opened a two-layer file")
	}
	if r := (&Engine{Old: &Unlocker{Keys: sk.Privs[1]}}).RemoveLayer(locked, false); r.Status != "layer-removed" {
		t.Fatalf("peel: %s %s", r.Status, r.Detail)
	}
	var dec bytes.Buffer
	raw, _ := os.ReadFile(locked)
	if err := (&Engine{Old: &Unlocker{Keys: sk.Privs[0]}}).Decrypt(&dec, bytes.NewReader(raw)); err != nil || dec.String() != body {
		t.Fatalf("final decrypt: %v", err)
	}

	// 2) RSA-locked tree -> suite (the lock swap)
	rsaK, _ := GenerateKey(TypeRSA, 2048)
	tree := t.TempDir()
	var eb bytes.Buffer
	(&Engine{Target: &Target{Pubs: []*KeyFile{rsaK.PublicOnly()}}}).Encrypt(&eb, strings.NewReader(body))
	os.WriteFile(filepath.Join(tree, "old.lsw"), eb.Bytes(), 0o600)
	rs, err = s.ApplyTree(tree, &Unlocker{Keys: []*KeyFile{rsaK}}, sk, false, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rs {
		if strings.HasPrefix(r.Status, "failed") || strings.HasPrefix(r.Status, "refused") {
			t.Fatalf("apply %s: %s %s", r.Path, r.Status, r.Detail)
		}
	}
	rep, err = (&Engine{Old: all}).LayerInfo(filepath.Join(tree, "old.lsw"))
	if err != nil || len(rep.Layers) != 2 {
		t.Fatalf("apply layers: %+v %v", rep, err)
	}
	if _, err := (&Engine{Old: &Unlocker{Keys: []*KeyFile{rsaK}}}).VerifyFile(filepath.Join(tree, "old.lsw")); err == nil {
		t.Fatal("the old RSA key still opens a migrated file")
	}
}

func TestSuiteFileValidation(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.json")
	os.WriteFile(p, []byte(`{"name":"x","layers":[{"locks":["nope"],"data_alg":"aes-256-gcm"}]}`), 0o644)
	if _, err := LoadSuite(p); err == nil {
		t.Fatal("unknown lock accepted")
	}
	os.WriteFile(p, []byte(`{"name":"x","layers":[{"locks":["x25519-mlkem768"],"data_alg":"rot13"}]}`), 0o644)
	if _, err := LoadSuite(p); err == nil {
		t.Fatal("unknown cipher accepted")
	}
}
