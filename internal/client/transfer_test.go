package client

import "testing"

// (i) server-supplied download filenames are confined: anything that could
// escape a download directory is rejected before it is ever joined.
func TestSanitizeDownloadName(t *testing.T) {
	for _, name := range []string{
		"",
		".",
		"..",
		"../../.ssh/authorized_keys",
		"/etc/passwd",
		"sub/dir/file",
		`sub\file`,
	} {
		if got, err := sanitizeDownloadName(name); err == nil {
			t.Errorf("sanitizeDownloadName(%q) = %q, want error", name, got)
		}
	}
	if got, err := sanitizeDownloadName("notes.txt"); err != nil || got != "notes.txt" {
		t.Errorf("sanitizeDownloadName(notes.txt) = %q, %v", got, err)
	}
}
