//go:build !windows

package pki

import (
	"errors"
	"os"
	"syscall"
)

// checkOwner refuses a non-root-owned data dir when running as root (spec §5.2).
func checkOwner(dir string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	st, err := os.Stat(dir)
	if err != nil {
		return err
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || sys.Uid != 0 {
		return errors.New("data dir must be root-owned")
	}
	return nil
}
