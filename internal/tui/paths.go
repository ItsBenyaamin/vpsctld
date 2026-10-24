package tui

import (
	"os"
	"strings"
)

// expandHome resolves a leading "~" (bare or "~/") to the user's home
// directory. Local path inputs accept shell-style paths; anything else
// is returned unchanged.
func expandHome(p string) string {
	if p != "~" && !strings.HasPrefix(p, "~/") {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return p
	}
	return home + strings.TrimPrefix(p, "~")
}
