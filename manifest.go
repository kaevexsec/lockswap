// Copyright (c) 2026 Kaevex (https://github.com/kaevexsec). MIT License, see LICENSE.

package lockswap

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// Manifest is a tamper-evidence snapshot of a directory: SHA-256 and size of every file.
// Create one right after a migration, store it somewhere else, and verify later.
// Keep the manifest file outside the tree it describes (or exclude it with a filter).
type Manifest struct {
	Tool    string                   `json:"tool"`
	Version string                   `json:"version"`
	Vendor  string                   `json:"vendor"`
	Created string                   `json:"created"`
	Files   map[string]ManifestEntry `json:"files"`
}

// ManifestEntry is one file in a Manifest.
type ManifestEntry struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// ManifestDiff is one difference between a manifest and the directory as it is now.
type ManifestDiff struct {
	Path   string `json:"path"`
	Change string `json:"change"` // added, removed, modified
}

// BuildManifest hashes every file under root that passes the filter.
func BuildManifest(root string, flt *Filter) (*Manifest, error) {
	rels, err := listFiles(root, flt)
	if err != nil {
		return nil, err
	}
	m := &Manifest{Tool: "lockswap", Version: Version, Vendor: Vendor,
		Created: time.Now().UTC().Format(time.RFC3339), Files: map[string]ManifestEntry{}}
	for _, rel := range rels {
		p := filepath.Join(root, rel)
		st, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		sum, err := sha256File(p)
		if err != nil {
			return nil, err
		}
		m.Files[filepath.ToSlash(rel)] = ManifestEntry{SHA256: sum, Size: st.Size()}
	}
	return m, nil
}

// Save writes the manifest as JSON.
func (m *Manifest) Save(path string) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

// LoadManifest reads a manifest written by Save.
func LoadManifest(path string) (*Manifest, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	if m.Files == nil {
		return nil, errors.New(path + ": not a lockswap manifest")
	}
	return &m, nil
}

// Verify compares the manifest with root as it is now. An empty result means identical.
func (m *Manifest) Verify(root string, flt *Filter) ([]ManifestDiff, error) {
	cur, err := BuildManifest(root, flt)
	if err != nil {
		return nil, err
	}
	var out []ManifestDiff
	for p, e := range m.Files {
		c, ok := cur.Files[p]
		switch {
		case !ok:
			out = append(out, ManifestDiff{Path: p, Change: "removed"})
		case c.SHA256 != e.SHA256:
			out = append(out, ManifestDiff{Path: p, Change: "modified"})
		}
	}
	for p := range cur.Files {
		if _, ok := m.Files[p]; !ok {
			out = append(out, ManifestDiff{Path: p, Change: "added"})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}
