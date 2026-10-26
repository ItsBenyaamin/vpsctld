//go:build linux

package server

import (
	"os"
	"strconv"
	"strings"
)

// readProcCwd resolves /proc/<pid>/cwd for a live process. A directory that
// was removed while the shell was in it is reported as "/path (deleted)" —
// that is refused outright rather than trimmed to a path that may now belong
// to something else.
func readProcCwd(pid int) string {
	if pid <= 0 {
		return ""
	}
	p, err := os.Readlink("/proc/" + strconv.Itoa(pid) + "/cwd")
	if err != nil || !strings.HasPrefix(p, "/") || strings.HasSuffix(p, " (deleted)") {
		return ""
	}
	return p
}
