package server

import (
	"archive/zip"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vpscontroller/internal/client"
)

// makeZip writes a zip with the given entry name → body pairs to a temp file.
func makeZip(t *testing.T, entries map[string]string) string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "*.zip")
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for name, body := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return f.Name()
}

// makeSymlinkZip writes a zip whose single entry is a symlink.
func makeSymlinkZip(t *testing.T) string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "*.zip")
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	hdr := &zip.FileHeader{Name: "link"}
	hdr.SetMode(os.ModeSymlink | 0o777)
	if _, err := zw.CreateHeader(hdr); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return f.Name()
}

// zipTarget follows cp: an existing dir or a trailing slash names the parent
// (the folder's own name is appended); anything else is the folder path.
func TestZipTarget(t *testing.T) {
	dir := t.TempDir()
	if got, err := zipTarget(dir, "proj"); err != nil || got != filepath.Join(dir, "proj") {
		t.Errorf("existing dir = %q, %v", got, err)
	}
	if got, err := zipTarget(dir+"/", "proj"); err != nil || got != filepath.Join(dir, "proj") {
		t.Errorf("trailing slash = %q, %v", got, err)
	}
	fresh := filepath.Join(t.TempDir(), "newname")
	if got, err := zipTarget(fresh, "proj"); err != nil || got != fresh {
		t.Errorf("new path = %q, %v, want it used as the folder", got, err)
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	if got, err := zipTarget("~/", "proj"); err != nil || got != filepath.Join(home, "proj") {
		t.Errorf("~/ = %q, %v, want the home dir plus the folder name", got, err)
	}
}

// Extraction refuses traversal, absolute entries, symlinks and oversized
// archives, and leaves the destination untouched when it refuses.
func TestExtractZipGuards(t *testing.T) {
	parent := t.TempDir()
	dest := filepath.Join(parent, "out")
	cases := []struct {
		name    string
		archive func() string
		cap     int64
		want    string
	}{
		{"dotdot", func() string { return makeZip(t, map[string]string{"../escape.txt": "x"}) }, 1 << 20, "escapes"},
		{"absolute", func() string { return makeZip(t, map[string]string{"/etc/passwd": "x"}) }, 1 << 20, "escapes"},
		{"backslash", func() string { return makeZip(t, map[string]string{`..\..\escape.txt`: "x"}) }, 1 << 20, "invalid entry"},
		{"drive", func() string { return makeZip(t, map[string]string{"C:/Windows/evil": "x"}) }, 1 << 20, "invalid entry"},
		{"symlink", func() string { return makeSymlinkZip(t) }, 1 << 20, "symlink"},
		{"zip-bomb", func() string { return makeZip(t, map[string]string{"big.txt": strings.Repeat("x", 4096)}) }, 1024, "too large"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := extractZip(context.Background(), tc.archive(), dest, "", tc.cap)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to mention %q", err, tc.want)
			}
			if _, serr := os.Stat(dest); !os.IsNotExist(serr) {
				t.Fatalf("destination %s exists after a refused extraction", dest)
			}
			// The hidden staging dir must be gone too.
			entries, _ := os.ReadDir(parent)
			if len(entries) != 0 {
				t.Fatalf("parent has leftovers after a refused extraction: %v", entries)
			}
		})
	}
}

// extractZip honors the conflict modes against an existing folder.
func TestExtractZipConflictModes(t *testing.T) {
	archive := makeZip(t, map[string]string{"a.txt": "new", "sub/s.txt": "s"})
	seed := func(t *testing.T) string {
		dest := filepath.Join(t.TempDir(), "out")
		if err := os.MkdirAll(dest, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dest, "a.txt"), []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dest, "keep.txt"), []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		return dest
	}
	read := func(t *testing.T, path string) string {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	t.Run("refuse", func(t *testing.T) {
		dest := seed(t)
		if _, err := extractZip(context.Background(), archive, dest, "", 1<<20); err == nil || err.Error() != msgDestExists {
			t.Fatalf("err = %v, want %q", err, msgDestExists)
		}
		if got := read(t, filepath.Join(dest, "a.txt")); got != "old" {
			t.Fatalf("a.txt = %q, refused extraction must not touch it", got)
		}
	})

	t.Run("merge", func(t *testing.T) {
		dest := seed(t)
		if _, err := extractZip(context.Background(), archive, dest, "merge", 1<<20); err != nil {
			t.Fatalf("merge: %v", err)
		}
		if got := read(t, filepath.Join(dest, "a.txt")); got != "new" {
			t.Errorf("a.txt = %q, want the archive's file", got)
		}
		if got := read(t, filepath.Join(dest, "keep.txt")); got != "keep" {
			t.Errorf("keep.txt = %q, want the existing extra kept", got)
		}
		if got := read(t, filepath.Join(dest, "sub", "s.txt")); got != "s" {
			t.Errorf("sub/s.txt = %q, want it added", got)
		}
	})

	t.Run("replace", func(t *testing.T) {
		dest := seed(t)
		if _, err := extractZip(context.Background(), archive, dest, "replace", 1<<20); err != nil {
			t.Fatalf("replace: %v", err)
		}
		if got := read(t, filepath.Join(dest, "a.txt")); got != "new" {
			t.Errorf("a.txt = %q, want the archive's file", got)
		}
		if _, err := os.Stat(filepath.Join(dest, "keep.txt")); !os.IsNotExist(err) {
			t.Errorf("keep.txt survived a replace")
		}
	})
}

// N9: a stale deterministic backup (dest.vpsctl-old) left by a crashed
// earlier replace must be cleared at entry so this replace succeeds —
// and must be gone afterwards (the fresh tree replaced dest, the backup
// was removed after the swap).
func TestExtractZipReplaceClearsStaleOld(t *testing.T) {
	archive := makeZip(t, map[string]string{"a.txt": "new"})
	parent := t.TempDir()
	dest := filepath.Join(parent, "out")
	if err := os.MkdirAll(dest, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dest, "keep.txt"), []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Crash leftover: garbage tree at the deterministic backup path.
	stale := dest + ".vpsctl-old"
	if err := os.MkdirAll(filepath.Join(stale, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stale, "sub", "garbage.txt"), []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := extractZip(context.Background(), archive, dest, "replace", 1<<20); err != nil {
		t.Fatalf("replace with stale .vpsctl-old: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(dest, "a.txt")); err != nil || string(b) != "new" {
		t.Fatalf("a.txt = %q, %v, want the archive's file", b, err)
	}
	if _, err := os.Stat(filepath.Join(dest, "keep.txt")); !os.IsNotExist(err) {
		t.Fatal("keep.txt survived a replace")
	}
	if _, err := os.Lstat(stale); !os.IsNotExist(err) {
		t.Fatalf("stale backup %s left behind (err=%v)", stale, err)
	}
	entries, err := os.ReadDir(parent)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() != "out" {
			t.Fatalf("sibling leftover %q after replace", e.Name())
		}
	}
}

// A folder upload end-to-end: zip, send, extract into a fresh folder, with
// no archive or .part left behind. Then the same folder into an existing
// directory lands under its own name.
func TestTransferPutFolder(t *testing.T) {
	f := startMux(t)
	p := f.enroll("laptop")

	src := filepath.Join(t.TempDir(), "myproj")
	if err := os.MkdirAll(filepath.Join(src, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(src, "empty"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "a.txt"), []byte("alpha"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "sub", "run.sh"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	arc, err := client.ZipFolder(testCtx(t), src, client.ZipOptions{})
	if err != nil {
		t.Fatalf("zip: %v", err)
	}
	defer func() { _ = arc.Close() }()

	// Fresh path: the typed destination is the folder. A real file named
	// <dest>.zip must survive — the staging archive uses a reserved name.
	dest := filepath.Join(t.TempDir(), "restored")
	userZip := dest + ".zip"
	if err := os.WriteFile(userZip, []byte("user zip"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := client.PutArchive(testCtx(t), p, f.verifier, arc, dest, client.ArchiveOptions{}); err != nil {
		t.Fatalf("put archive: %v", err)
	}
	if b, err := os.ReadFile(userZip); err != nil || string(b) != "user zip" {
		t.Fatalf("an unrelated %s was touched: %q, %v", userZip, b, err)
	}
	if b, err := os.ReadFile(filepath.Join(dest, "a.txt")); err != nil || string(b) != "alpha" {
		t.Fatalf("a.txt = %q, %v", b, err)
	}
	if b, err := os.ReadFile(filepath.Join(dest, "sub", "run.sh")); err != nil || string(b) != "#!/bin/sh\n" {
		t.Fatalf("sub/run.sh = %q, %v", b, err)
	}
	if fi, err := os.Stat(filepath.Join(dest, "sub", "run.sh")); err != nil || fi.Mode().Perm()&0o111 == 0 {
		t.Errorf("executable bit not restored: %v, %v", fi, err)
	}
	if fi, err := os.Stat(filepath.Join(dest, "empty")); err != nil || !fi.IsDir() {
		t.Errorf("empty dir not restored: %v, %v", fi, err)
	}
	// No staging archive is left behind (the pre-existing <dest>.zip is the
	// user's own file, checked above).
	for _, leftover := range []string{
		dest + ".vpsctl-archive",
		dest + ".vpsctl-archive.part",
	} {
		if _, err := os.Stat(leftover); !os.IsNotExist(err) {
			t.Errorf("%s left behind after extraction", leftover)
		}
	}

	// Existing directory destination: cp semantics append the folder name.
	parent := t.TempDir()
	if err := client.PutArchive(testCtx(t), p, f.verifier, arc, parent, client.ArchiveOptions{}); err != nil {
		t.Fatalf("put into existing dir: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(parent, "myproj", "a.txt")); err != nil || string(b) != "alpha" {
		t.Fatalf("existing dir: a.txt = %q, %v", b, err)
	}
}

// The conflict modes work over the wire: refuse maps to ErrDestExists (so the
// TUI can prompt), merge keeps extras, replace drops them.
func TestTransferPutFolderConflict(t *testing.T) {
	f := startMux(t)
	p := f.enroll("laptop")

	src := filepath.Join(t.TempDir(), "proj")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "a.txt"), []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	arc, err := client.ZipFolder(testCtx(t), src, client.ZipOptions{})
	if err != nil {
		t.Fatalf("zip: %v", err)
	}
	defer func() { _ = arc.Close() }()

	// The destination is the existing parent: the folder name resolves to
	// parent/proj, which is already there — that is the conflict.
	parent := t.TempDir()
	dest := filepath.Join(parent, "proj")
	if err := os.MkdirAll(dest, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dest, "a.txt"), []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dest, "keep.txt"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}

	err = client.PutArchive(testCtx(t), p, f.verifier, arc, parent, client.ArchiveOptions{})
	if !errors.Is(err, client.ErrDestExists) {
		t.Fatalf("err = %v, want ErrDestExists", err)
	}
	if b, _ := os.ReadFile(filepath.Join(dest, "a.txt")); string(b) != "old" {
		t.Fatalf("a.txt = %q after a refused upload", b)
	}

	err = client.PutArchive(testCtx(t), p, f.verifier, arc, parent,
		client.ArchiveOptions{Mode: client.ConflictMerge})
	if err != nil {
		t.Fatalf("merge: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(dest, "a.txt")); string(b) != "new" {
		t.Errorf("a.txt = %q after merge", b)
	}
	if b, _ := os.ReadFile(filepath.Join(dest, "keep.txt")); string(b) != "keep" {
		t.Errorf("keep.txt = %q after merge, want the extra kept", b)
	}

	err = client.PutArchive(testCtx(t), p, f.verifier, arc, parent,
		client.ArchiveOptions{Mode: client.ConflictReplace})
	if err != nil {
		t.Fatalf("replace: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dest, "keep.txt")); !os.IsNotExist(err) {
		t.Errorf("keep.txt survived replace")
	}
}
