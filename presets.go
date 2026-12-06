// Copyright (c) 2026 Kaevex (https://github.com/kaevexsec). MIT License, see LICENSE.

package lockswap

import "fmt"

// PolicyPresets lists the built-in policy names.
func PolicyPresets() []string {
	return []string{"pqc-strict", "pqc-transition", "escrow", "find-plaintext"}
}

// PresetDescription explains what a preset enforces.
func PresetDescription(name string) string {
	switch name {
	case "pqc-strict":
		return "Only quantum-safe locks, 256-bit data keys, no RSA, no unencrypted files."
	case "pqc-transition":
		return "Allows RSA, hybrid and passphrase locks while a migration runs; still needs 256-bit data keys."
	case "escrow":
		return "Quantum-safe locks only, at least two locks per file (owner + escrow), 256-bit data keys."
	case "find-plaintext":
		return "Only reports files that are not lockswap files."
	}
	return ""
}

// PolicyPreset returns a ready-made policy by name.
func PolicyPreset(name string) (*Policy, error) {
	switch name {
	case "pqc-strict":
		return &Policy{RequireQuantumSafe: true, MinDataKeyBits: 256, MinLocks: 1,
			ForbidLocks: []string{TypeRSA}, ForbidPlaintext: true}, nil
	case "pqc-transition":
		return &Policy{AllowLocks: []string{TypeRSA, TypeHybrid, TypeHybrid1024, TypeP384Hybrid, TypePass}, MinDataKeyBits: 256, MinLocks: 1}, nil
	case "escrow":
		return &Policy{RequireQuantumSafe: true, MinDataKeyBits: 256, MinLocks: 2}, nil
	case "find-plaintext":
		return &Policy{ForbidPlaintext: true}, nil
	}
	return nil, fmt.Errorf("unknown policy preset %q (available: %v)", name, PolicyPresets())
}
