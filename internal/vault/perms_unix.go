//go:build !windows

package vault

import (
	"fmt"
	"os"
)

// checkPerms refuses group/world-readable vaults before anything else runs
// (spec §6.1: Open must fail with the exact chmod hint).
func checkPerms(path string, fi os.FileInfo) error {
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("vault permissions too open — run chmod 600 %s", path)
	}
	return nil
}
