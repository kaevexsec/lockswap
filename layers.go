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

// Layers are lockswap files wrapped inside lockswap files. AddLayer takes a file that is
// already locked and encrypts the whole thing again with a NEW data key, a NEW cipher (if you
// choose one) and NEW recipients. RemoveLayer peels the outer layer off. Together with
// `migrate --data-alg` (which swaps the data cipher in place) this lets you move a file between
// protection levels: add a layer when a key or algorithm is in doubt, remove it when the
// doubt is gone, and the layers never share a key.
//
// Honest limits: a layer is only as strong as its keys, and stacking the same cipher twice adds
// little by itself. The value is key independence: an attacker now needs the keys of EVERY layer.
// Each layer is a full extra read, encrypt and write of the file.

func targetDescription(t *Target, alg string) string {
	var parts []string
	for _, p := range t.Pubs {
		parts = append(parts, p.Type)
	}
	if t.Pass != "" {
		parts = append(parts, TypePass)
	}
	if alg == "" {
		alg = DataAES256
	}
	return strings.Join(parts, "+") + "/" + alg
}

func readHeaderOf(path string) (*Header, os.FileInfo, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	h, err := readHeader(f)
	return h, st, err
}

// AddLayer wraps the lockswap file at path in an outer layer locked to e.Target with e.DataAlg.
// e.Verify is required: the new layer is opened again and compared byte for byte with the old
// file before it replaces it. Files that are not lockswap files are skipped (use encrypt for those).
func (e *Engine) AddLayer(path string, dryRun bool) Result {
	res := Result{Path: path}
	fail := func(st string, err error) Result { res.Status, res.Detail = st, err.Error(); return res }
	if e.Target == nil {
		return fail("failed", errors.New("AddLayer needs a Target"))
	}
	if e.Verify == nil {
		return fail("refused", errors.New("AddLayer needs Verify keys: the new layer is checked before it replaces the file"))
	}
	h, st, err := readHeaderOf(path)
	if errors.Is(err, ErrNotLockswap) {
		res.Status = "skipped-not-lockswap"
		return res
	}
	if err != nil {
		return fail("failed", err)
	}
	res.From = describe(h)
	res.To = targetDescription(e.Target, e.DataAlg) + " over " + res.From
	if dryRun {
		res.Status = "would-add-layer"
		return res
	}
	tmp := path + ".lockswap-new"
	defer os.Remove(tmp)
	err = writeAtomic(tmp, st.Mode().Perm(), func(w io.Writer) error {
		in, err := os.Open(path)
		if err != nil {
			return err
		}
		defer in.Close()
		return e.Encrypt(w, in)
	})
	if err != nil {
		return fail("failed", err)
	}
	want, err := sha256File(path)
	if err != nil {
		return fail("failed", err)
	}
	got, err := hashPlain(tmp, e.Verify)
	if err != nil || got != want {
		return fail("failed-verify", fmt.Errorf("new layer does not open back to the old file (err=%v match=%v)", err, got == want))
	}
	if err := os.Rename(tmp, path); err != nil {
		return fail("failed", err)
	}
	res.Status = "layer-added"
	return res
}

// RemoveLayer opens the outer layer of path with e.Old and replaces the file with what was inside.
// It refuses if the inside is not itself a lockswap file (that would be a plain decrypt, which
// is what the decrypt command is for) and leaves the file untouched.
func (e *Engine) RemoveLayer(path string, dryRun bool) Result {
	res := Result{Path: path}
	fail := func(st string, err error) Result { res.Status, res.Detail = st, err.Error(); return res }
	if e.Old == nil {
		return fail("failed", errors.New("RemoveLayer needs Old keys"))
	}
	h, st, err := readHeaderOf(path)
	if errors.Is(err, ErrNotLockswap) {
		res.Status = "skipped-not-lockswap"
		return res
	}
	if err != nil {
		return fail("failed", err)
	}
	res.From = describe(h)
	if _, err := e.Old.unlock(h.Recips); err != nil {
		return fail("failed-unlock", err)
	}
	if dryRun {
		res.Status = "would-remove-layer"
		return res
	}
	tmp := path + ".lockswap-new"
	defer os.Remove(tmp)
	err = writeAtomic(tmp, st.Mode().Perm(), func(w io.Writer) error {
		in, err := os.Open(path)
		if err != nil {
			return err
		}
		defer in.Close()
		return e.Decrypt(w, in)
	})
	if err != nil {
		return fail("failed", err)
	}
	inner, _, err := readHeaderOf(tmp)
	if err != nil {
		return fail("refused", errors.New("this is the only layer: what is inside is your data, not another lockswap file. Use decrypt to open it"))
	}
	res.To = describe(inner)
	if err := os.Rename(tmp, path); err != nil {
		return fail("failed", err)
	}
	res.Status = "layer-removed"
	return res
}

// AddLayerTree applies AddLayer to every file under root.
func (e *Engine) AddLayerTree(root string, dryRun bool) ([]Result, error) {
	return e.layerTree(root, dryRun, e.AddLayer)
}

// RemoveLayerTree applies RemoveLayer to every file under root.
func (e *Engine) RemoveLayerTree(root string, dryRun bool) ([]Result, error) {
	return e.layerTree(root, dryRun, e.RemoveLayer)
}

func (e *Engine) layerTree(root string, dryRun bool, fn func(string, bool) Result) ([]Result, error) {
	rels, err := listFiles(root, e.Filter)
	if err != nil {
		return nil, err
	}
	var out []Result
	for _, rel := range rels {
		r := fn(filepath.Join(root, rel), dryRun)
		emit(e.OnResult, r)
		out = append(out, r)
	}
	return out, nil
}

// LayerReport describes the layers of one file, outermost first.
type LayerReport struct {
	Layers []*Info `json:"layers"`
	Opened int     `json:"opened"`         // layers that e.Old could open
	Note   string  `json:"note,omitempty"` // why the walk stopped
}

// LayerInfo lists the layers of a file. Without keys it shows the outer layer only; with keys
// it opens layer after layer (in a private temp directory that is removed afterwards).
func (e *Engine) LayerInfo(path string) (*LayerReport, error) {
	tmpDir, err := os.MkdirTemp("", "lockswap-layers-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)
	rep := &LayerReport{}
	cur := path
	for depth := 0; depth < 32; depth++ {
		h, _, err := readHeaderOf(cur)
		if err != nil {
			if depth == 0 {
				return nil, err
			}
			break
		}
		rep.Layers = append(rep.Layers, infoOf(h))
		if e.Old == nil {
			rep.Note = "no keys given: only the outer layer is shown"
			break
		}
		if _, err := e.Old.unlock(h.Recips); err != nil {
			rep.Note = fmt.Sprintf("layer %d needs a key that was not given", depth+1)
			break
		}
		next := filepath.Join(tmpDir, fmt.Sprintf("layer-%d", depth+1))
		derr := writeAtomic(next, 0o600, func(w io.Writer) error {
			in, err := os.Open(cur)
			if err != nil {
				return err
			}
			defer in.Close()
			return e.Decrypt(w, in)
		})
		if derr != nil {
			rep.Note = fmt.Sprintf("layer %d could not be opened: %v", depth+1, derr)
			break
		}
		rep.Opened++
		if !looksLocked(next) {
			rep.Note = "innermost layer opened: what is inside is plain data"
			break
		}
		cur = next
	}
	return rep, nil
}
