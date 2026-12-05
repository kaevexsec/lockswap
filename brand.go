// Copyright (c) 2026 Kaevex (https://github.com/kaevexsec). MIT License, see LICENSE.

package lockswap

import "fmt"

// Vendor identity. Kaevex maintains this edition of lockswap.
const (
	Vendor        = "Kaevex"
	VendorURL     = "https://github.com/kaevexsec"
	RepoURL       = "https://github.com/kaevexsec/lockswap"
	CopyrightYear = "2026"
)

// Copyright returns the one-line copyright notice used by the CLI and reports.
func Copyright() string {
	return fmt.Sprintf("Copyright (c) %s %s (%s)", CopyrightYear, Vendor, VendorURL)
}

// Logo is the terminal banner printed by the about command.
const Logo = `  _            _                                
 | | ___   ___| | _____      ____ _ _ __     
 | |/ _ \ / __| |/ / __\ \ /\ / / _` + "`" + ` | '_ \    
 | | (_) | (__|   <\__ \\ V  V / (_| | |_) |   
 |_|\___/ \___|_|\_\___/ \_/\_/ \__,_| .__/    
                                      |_|       `

// Banner returns a short identification string.
func Banner() string {
	return "lockswap " + Version + " by " + Vendor + " - " + VendorURL
}
