package cmdtmpl

import (
	"strings"
	"testing"
)

func TestParseOrderAndDuplicates(t *testing.T) {
	names, err := Parse(`systemctl restart {svc} && echo {target} {svc}`)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"svc", "target"}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Fatalf("names = %v, want %v", names, want)
	}
}

func TestParseEscapes(t *testing.T) {
	names, err := Parse(`echo {{literal}} {arg}`)
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 1 || names[0] != "arg" {
		t.Fatalf("names = %v", names)
	}
}

func TestParseErrors(t *testing.T) {
	for _, s := range []string{`{`, `}`, `{}`, `{a b}`, `{a} }`, `{a{b}`} {
		if _, err := Parse(s); err == nil {
			t.Fatalf("Parse(%q) succeeded, want error", s)
		}
	}
	name := strings.Repeat("a", 65)
	if _, err := Parse("{" + name + "}"); err == nil {
		t.Fatal("over-long placeholder name should fail")
	}
}

func TestExpandQuotes(t *testing.T) {
	got, err := Expand(`rm -- {path} && echo {msg}`, map[string]string{
		"path": `/tmp/a b$()';`,
		"msg":  "",
	})
	if err != nil {
		t.Fatal(err)
	}
	want := `rm -- '/tmp/a b$()'\'';' && echo ''`
	if got != want {
		t.Fatalf("Expand = %q, want %q", got, want)
	}
}

func TestExpandMissingAndEscapes(t *testing.T) {
	if _, err := Expand(`{a}`, nil); err == nil {
		t.Fatal("missing value should fail")
	}
	got, err := Expand(`echo {{x}} {a}`, map[string]string{"a": "v"})
	if err != nil {
		t.Fatal(err)
	}
	if got != `echo {x} 'v'` {
		t.Fatalf("Expand = %q", got)
	}
}

func TestQuote(t *testing.T) {
	cases := map[string]string{
		"":      "''",
		"abc":   "'abc'",
		"a b":   "'a b'",
		"it's":  `'it'\''s'`,
		"$HOME": "'$HOME'",
		"*?[a]": "'*?[a]'",
	}
	for in, want := range cases {
		if got := Quote(in); got != want {
			t.Fatalf("Quote(%q) = %q, want %q", in, got, want)
		}
	}
}
