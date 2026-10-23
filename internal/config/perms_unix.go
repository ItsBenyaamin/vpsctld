//go:build !windows

package config

import (
	"errors"
	"os"
	"syscall"
)

// CheckDataDirOwner refuses a non-root-owned data dir when running as root
// (spec §5.2). No-op when not root: a non-root install owns its own dir.
func CheckDataDirOwner(dir string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	st, err := os.Stat(dir)
	if err != nil {
		return err
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || sys.Uid != 0 {
		return errors.New("dataDir permissions too open — must be 0700 root-owned")
	}
	return nil
}
