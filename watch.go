// Copyright (c) 2026 Kaevex (https://github.com/kaevexsec). MIT License, see LICENSE.

package lockswap

import (
	"context"
	"time"
)

// WatchEvent is reported after every audit pass of Watch.
type WatchEvent struct {
	Time     string      `json:"time"`
	Total    int         `json:"total_violations"`
	New      []Violation `json:"new,omitempty"`
	Resolved int         `json:"resolved"`
}

// Watch audits root against the policy every interval until ctx is cancelled.
// It reports the first pass in full, then only what changed: new violations and
// the number that were fixed. Use it to catch a stray plaintext file or an
// RSA-locked file the moment it appears.
func Watch(ctx context.Context, root string, p *Policy, flt *Filter, every time.Duration, on func(WatchEvent)) error {
	if every <= 0 {
		every = 30 * time.Second
	}
	prev := map[string]bool{}
	pass := func() error {
		vs, err := Audit(root, p, flt)
		if err != nil {
			return err
		}
		cur := map[string]bool{}
		var added []Violation
		for _, v := range vs {
			k := v.Path + "|" + v.Rule + "|" + v.Detail
			cur[k] = true
			if !prev[k] {
				added = append(added, v)
			}
		}
		resolved := 0
		for k := range prev {
			if !cur[k] {
				resolved++
			}
		}
		prev = cur
		if on != nil {
			on(WatchEvent{Time: time.Now().UTC().Format(time.RFC3339), Total: len(vs), New: added, Resolved: resolved})
		}
		return nil
	}
	if err := pass(); err != nil {
		return err
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			if err := pass(); err != nil {
				return err
			}
		}
	}
}
