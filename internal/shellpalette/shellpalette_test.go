package shellpalette

import (
	"bytes"
	"io"
	"testing"
	"time"
)

type fakeKeys struct{ data []byte }

func (k *fakeKeys) Next() (byte, error) {
	if len(k.data) == 0 {
		return 0, io.EOF
	}
	b := k.data[0]
	k.data = k.data[1:]
	return b, nil
}

func (k *fakeKeys) NextTimeout(time.Duration) (byte, bool) {
	if len(k.data) == 0 {
		return 0, false
	}
	b := k.data[0]
	k.data = k.data[1:]
	return b, true
}

func keys(s string) *fakeKeys { return &fakeKeys{data: []byte(s)} }

func TestPickWithArgument(t *testing.T) {
	cfg := &Config{Items: []Item{{Name: "restart", Cmd: "systemctl restart {svc}"}}}
	var out bytes.Buffer
	line, ok := Run(cfg, keys("\rnginx it's\r"), &out)
	if !ok {
		t.Fatal("expected selection")
	}
	want := `systemctl restart 'nginx it'\''s'`
	if line != want {
		t.Fatalf("line = %q, want %q", line, want)
	}
	if !bytes.Contains(out.Bytes(), []byte("\x1b[?1049h")) || !bytes.Contains(out.Bytes(), []byte("\x1b[?1049l")) {
		t.Fatal("palette must enter and leave the alternate screen")
	}
}

func TestPickTwoArgumentsInParseOrder(t *testing.T) {
	cfg := &Config{Items: []Item{{Name: "copy", Cmd: "cp {src} {dst}"}}}
	line, ok := Run(cfg, keys("\ra/b\r/tmp/c\r"), io.Discard)
	if !ok {
		t.Fatal("expected selection")
	}
	if line != `cp 'a/b' '/tmp/c'` {
		t.Fatalf("line = %q", line)
	}
}

func TestArrowSelectionAndBackspace(t *testing.T) {
	cfg := &Config{Items: []Item{
		{Name: "first", Cmd: "echo first", Global: true},
		{Name: "second", Cmd: "echo {x}"},
	}}
	// Down arrow (ESC [ B), select, type q, backspace, empty arg allowed.
	line, ok := Run(cfg, keys("\x1b[B\rq\x7f\r"), io.Discard)
	if !ok {
		t.Fatal("expected selection")
	}
	if line != "echo ''" {
		t.Fatalf("line = %q", line)
	}
}

func TestCancel(t *testing.T) {
	cfg := &Config{Items: []Item{{Name: "x", Cmd: "echo {a}"}}}
	if _, ok := Run(cfg, keys("hi\x1b"), io.Discard); ok {
		t.Fatal("Esc should cancel")
	}
	if _, ok := Run(cfg, keys("\x03"), io.Discard); ok {
		t.Fatal("Ctrl+C should cancel")
	}
}

func TestEmptyList(t *testing.T) {
	var out bytes.Buffer
	if _, ok := Run(&Config{}, keys("\r"), &out); ok {
		t.Fatal("empty list should close without a command")
	}
	if !bytes.Contains(out.Bytes(), []byte("no saved commands")) {
		t.Fatal("empty state not rendered")
	}
}

func TestNilConfigDoesNothing(t *testing.T) {
	if _, ok := Run(nil, keys("\r"), io.Discard); ok {
		t.Fatal("nil config must not select")
	}
}
