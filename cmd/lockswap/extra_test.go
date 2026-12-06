package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExtraCommands(t *testing.T) {
	e := &env{t: t, dir: t.TempDir()}
	if o := e.ok("about"); !strings.Contains(o, "Kaevex") || !strings.Contains(o, "MIT") {
		t.Fatal("about:", o)
	}
	if o := e.ok("policy", "list"); !strings.Contains(o, "pqc-strict") {
		t.Fatal("policy list:", o)
	}
	for _, sh := range []string{"bash", "zsh", "fish", "powershell"} {
		if o := e.ok("completion", sh); !strings.Contains(o, "lockswap") {
			t.Fatal("completion", sh)
		}
	}
	if _, _, c := e.run("completion", "tcsh"); c != 2 {
		t.Fatal("unknown shell should be a usage error, got", c)
	}
	e.ok("keygen", "--type", "x25519-mlkem768", "--out", "k")
	if o := e.ok("key", "fingerprint", "--key", "k.pub.json"); !strings.Contains(o, "+---") {
		t.Fatal("fingerprint:", o)
	}
}

func TestTreeAndManifestCLI(t *testing.T) {
	e := &env{t: t, dir: t.TempDir()}
	e.ok("keygen", "--type", "x25519-mlkem768", "--out", "k")
	src := filepath.Join(e.dir, "src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "a.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	e.ok("encrypt", "--in", "src", "--out", "enc", "--to", "k.pub.json", "--verify-key", "k.key.json")
	e.ok("decrypt", "--in", "enc", "--out", "dec", "--key", "k.key.json")
	got, err := os.ReadFile(filepath.Join(e.dir, "dec", "a.txt"))
	if err != nil || string(got) != "hello" {
		t.Fatalf("directory round trip failed: %q %v", got, err)
	}
	e.ok("audit", "--preset", "pqc-strict", "--src", "enc")
	e.ok("manifest", "create", "--src", "enc", "--out", "m.json")
	e.ok("manifest", "verify", "--src", "enc", "--file", "m.json")
	f, err := os.OpenFile(filepath.Join(e.dir, "enc", "a.txt.lsw"), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.Write([]byte{0})
	f.Close()
	if _, _, c := e.run("manifest", "verify", "--src", "enc", "--file", "m.json"); c != 3 {
		t.Fatal("tampered tree must exit 3, got", c)
	}
	e.ok("policy", "init", "--preset", "pqc-strict", "--out", "p.json")
	if _, _, c := e.run("policy", "init", "--preset", "pqc-strict", "--out", "p.json"); c == 0 {
		t.Fatal("policy init must not overwrite an existing file")
	}
	e.ok("report", "--src", "enc", "--format", "html", "--out", "r.html")
	if b, _ := os.ReadFile(filepath.Join(e.dir, "r.html")); !strings.Contains(string(b), "Kaevex") {
		t.Fatal("html report missing")
	}
}

func TestSuiteCLI(t *testing.T) {
	e := &env{t: t, dir: t.TempDir()}
	if o := e.ok("suite", "list"); !strings.Contains(o, "paranoid") || !strings.Contains(o, "p384-mlkem1024") {
		t.Fatal("suite list:", o)
	}
	e.ok("suite", "validate", "--suite", "layered")
	e.ok("suite", "keygen", "--suite", "layered", "--prefix", "k")
	if _, _, c := e.run("suite", "keygen", "--suite", "layered", "--prefix", "k"); c == 0 {
		t.Fatal("keygen must not overwrite keys")
	}
	if err := os.MkdirAll(filepath.Join(e.dir, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.dir, "src", "a.txt"), []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	e.ok("suite", "lock", "--suite", "layered", "--prefix", "k", "--in", "src", "--out", "locked")
	if o := e.ok("layer", "info", "--src", "locked", "--key", "k.L1-1.key.json", "--key", "k.L2-1.key.json"); !strings.Contains(o, "aes-192-gcm") || !strings.Contains(o, "p384-mlkem1024") {
		t.Fatal("layer info:", o)
	}
	e.ok("layer", "remove", "--src", "locked", "--key", "k.L2-1.key.json")
	e.ok("decrypt", "--in", "locked", "--out", "plain", "--key", "k.L1-1.key.json")
	if b, err := os.ReadFile(filepath.Join(e.dir, "plain", "a.txt")); err != nil || string(b) != "secret" {
		t.Fatalf("round trip failed: %q %v", b, err)
	}
}
