// Copyright (c) 2026 Kaevex (https://github.com/kaevexsec). MIT License, see LICENSE.

package lockswap

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// TreeExt is appended to file names by EncryptTree and removed by DecryptTree.
const TreeExt = ".lsw"

// writeAtomic writes through a temp file in the destination directory, then renames.
// A failed or interrupted write never leaves a half-written destination.
func writeAtomic(dst string, mode os.FileMode, fill func(io.Writer) error) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".lockswap-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	err = fill(tmp)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), mode); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), dst)
}

func looksLocked(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	_, err = readHeader(f)
	return err == nil
}

// EncryptTree locks every file under src to e.Target and writes NAME.lsw files under out.
// Files that are already lockswap files are skipped. If e.Verify is set, each output is
// decrypted again and compared with the source before it counts as done.
func (e *Engine) EncryptTree(src, out string, dryRun bool) ([]Result, error) {
	if e.Target == nil {
		return nil, errors.New("EncryptTree needs a Target")
	}
	if out == "" {
		return nil, errors.New("EncryptTree needs an output directory")
	}
	rels, err := listFiles(src, e.Filter)
	if err != nil {
		return nil, err
	}
	var results []Result
	for _, rel := range rels {
		in := filepath.Join(src, rel)
		dst := filepath.Join(out, rel+TreeExt)
		r := Result{Path: in, To: dst}
		switch {
		case looksLocked(in):
			r.Status = "skipped-already-locked"
		case dryRun:
			r.Status = "would-encrypt"
		default:
			if err := e.encryptOne(in, dst); err != nil {
				r.Status, r.Detail = "failed", err.Error()
			} else {
				r.Status = "encrypted"
			}
		}
		emit(e.OnResult, r)
		results = append(results, r)
	}
	return results, nil
}

func (e *Engine) encryptOne(in, dst string) error {
	fi, err := os.Open(in)
	if err != nil {
		return err
	}
	defer fi.Close()
	if err := writeAtomic(dst, 0o600, func(w io.Writer) error { return e.Encrypt(w, fi) }); err != nil {
		return err
	}
	if e.Verify == nil {
		return nil
	}
	want, err := sha256File(in)
	if err == nil {
		var got string
		if got, err = hashPlain(dst, e.Verify); err == nil && got != want {
			err = errors.New("verification mismatch: decrypted copy differs from the source")
		}
	}
	if err != nil {
		os.Remove(dst)
		return fmt.Errorf("verify: %w", err)
	}
	return nil
}

// DecryptTree opens every lockswap file under src with e.Old and writes the plaintext under out.
// A trailing .lsw is removed from the name; other names get .dec appended. Only fully
// authenticated output is renamed into place.
func (e *Engine) DecryptTree(src, out string, dryRun bool) ([]Result, error) {
	if e.Old == nil {
		return nil, errors.New("DecryptTree needs Old keys")
	}
	if out == "" {
		return nil, errors.New("DecryptTree needs an output directory")
	}
	rels, err := listFiles(src, e.Filter)
	if err != nil {
		return nil, err
	}
	var results []Result
	for _, rel := range rels {
		in := filepath.Join(src, rel)
		name := strings.TrimSuffix(rel, TreeExt)
		if name == rel {
			name = rel + ".dec"
		}
		dst := filepath.Join(out, name)
		r := Result{Path: in, To: dst}
		switch {
		case !looksLocked(in):
			r.Status = "skipped-not-lockswap"
		case dryRun:
			r.Status = "would-decrypt"
		default:
			if err := e.decryptOne(in, dst); err != nil {
				r.Status, r.Detail = "failed", err.Error()
			} else {
				r.Status = "decrypted"
			}
		}
		emit(e.OnResult, r)
		results = append(results, r)
	}
	return results, nil
}

func (e *Engine) decryptOne(in, dst string) error {
	fi, err := os.Open(in)
	if err != nil {
		return err
	}
	defer fi.Close()
	return writeAtomic(dst, 0o600, func(w io.Writer) error { return e.Decrypt(w, fi) })
}
