package client

import (
	"archive/zip"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func writeFile(t *testing.T, path, body string, perm os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), perm); err != nil {
		t.Fatal(err)
	}
}

// A folder zip keeps the tree shape (including empty dirs), permission bits,
// dereferences in-tree symlinks through their resolved path, and skips links
// that point outside the folder with a notice.
func TestZipFolderPacksTree(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "a.txt"), "alpha", 0o644)
	writeFile(t, filepath.Join(root, "sub", "b.txt"), "beta", 0o644)
	writeFile(t, filepath.Join(root, "run.sh"), "#!/bin/sh\n", 0o755)
	if err := os.MkdirAll(filepath.Join(root, "empty"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "a.txt"), filepath.Join(root, "link.txt")); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "secret")
	writeFile(t, outside, "nope", 0o600)
	if err := os.Symlink(outside, filepath.Join(root, "escape.txt")); err != nil {
		t.Fatal(err)
	}
	// Special files are skipped, never packed.
	if err := syscall.Mkfifo(filepath.Join(root, "pipe"), 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}

	var notices []string
	arc, err := ZipFolder(context.Background(), root, ZipOptions{
		Notice: func(line string) { notices = append(notices, line) },
	})
	if err != nil {
		t.Fatalf("ZipFolder: %v", err)
	}
	defer func() { _ = arc.Close() }()

	if arc.Name != filepath.Base(root) {
		t.Errorf("Name = %q, want %q", arc.Name, filepath.Base(root))
	}
	if arc.Files != 4 || arc.Dirs != 2 {
		t.Errorf("Files/Dirs = %d/%d, want 4/2 (a, sub/b, run.sh, link + sub/empty)", arc.Files, arc.Dirs)
	}

	zr, err := zip.OpenReader(arc.Path)
	if err != nil {
		t.Fatalf("open zip: %v", err)
	}
	defer func() { _ = zr.Close() }()
	entries := map[string]*zip.File{}
	for _, f := range zr.File {
		entries[f.Name] = f
	}
	for _, want := range []string{"a.txt", "sub/", "sub/b.txt", "empty/", "run.sh", "link.txt"} {
		if entries[want] == nil {
			t.Errorf("missing entry %q (have %v)", want, keys(entries))
		}
	}
	if _, ok := entries["escape.txt"]; ok {
		t.Error("a symlink pointing outside the folder was packed")
	}
	if _, ok := entries["pipe"]; ok {
		t.Error("a FIFO was packed")
	}
	if f := entries["run.sh"]; f != nil && f.Mode().Perm()&0o111 == 0 {
		t.Error("executable bit lost")
	}
	if got := zipContents(t, entries["link.txt"]); got != "alpha" {
		t.Errorf("link.txt = %q, want the dereferenced content", got)
	}
	joined := strings.Join(notices, "\n")
	if !strings.Contains(joined, "escape.txt") || !strings.Contains(joined, "pipe") {
		t.Errorf("notices = %q, want both skipped entries named", joined)
	}
	if arc.Bytes != int64(len("alpha")+len("beta")+len("#!/bin/sh\n")+len("alpha")) {
		t.Errorf("Bytes = %d, want the dereferenced payload total", arc.Bytes)
	}
}

func keys(m map[string]*zip.File) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func zipContents(t *testing.T, f *zip.File) string {
	t.Helper()
	if f == nil {
		return ""
	}
	rc, err := f.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rc.Close() }()
	b, err := io.ReadAll(rc)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
