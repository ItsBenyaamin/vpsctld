// Package cmdtmpl parses and expands saved command templates. A template
// uses named {name} placeholders; {{ and }} are literal braces. Values are
// shell-single-quoted so substitution never changes shell structure.
package cmdtmpl

import (
	"fmt"
	"strings"
)

const maxNameLen = 64

// Parse returns the unique argument names in first-appearance order.
func Parse(s string) ([]string, error) {
	names := []string{}
	seen := map[string]bool{}
	for i := 0; i < len(s); {
		switch s[i] {
		case '{':
			if i+1 < len(s) && s[i+1] == '{' {
				i += 2
				continue
			}
			name, next, err := placeholder(s, i)
			if err != nil {
				return nil, err
			}
			if !seen[name] {
				seen[name] = true
				names = append(names, name)
			}
			i = next
		case '}':
			if i+1 < len(s) && s[i+1] == '}' {
				i += 2
				continue
			}
			return nil, fmt.Errorf("unmatched } at byte %d", i)
		default:
			i++
		}
	}
	return names, nil
}

// Expand substitutes values into s. Every parsed name must have a value.
func Expand(s string, values map[string]string) (string, error) {
	var b strings.Builder
	for i := 0; i < len(s); {
		switch s[i] {
		case '{':
			if i+1 < len(s) && s[i+1] == '{' {
				b.WriteByte('{')
				i += 2
				continue
			}
			name, next, err := placeholder(s, i)
			if err != nil {
				return "", err
			}
			v, ok := values[name]
			if !ok {
				return "", fmt.Errorf("missing value for {%s}", name)
			}
			b.WriteString(Quote(v))
			i = next
		case '}':
			if i+1 < len(s) && s[i+1] == '}' {
				b.WriteByte('}')
				i += 2
				continue
			}
			return "", fmt.Errorf("unmatched } at byte %d", i)
		default:
			b.WriteByte(s[i])
			i++
		}
	}
	return b.String(), nil
}

// Quote wraps s in single quotes for a POSIX shell; embedded quotes are
// emitted as '\”. The result is always exactly one literal word.
func Quote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// placeholder reads {name} starting at s[start] and returns the name and
// the index just past the closing brace.
func placeholder(s string, start int) (string, int, error) {
	end := strings.IndexByte(s[start+1:], '}')
	if end < 0 {
		return "", 0, fmt.Errorf("unclosed placeholder at byte %d", start)
	}
	name := s[start+1 : start+1+end]
	if !validName(name) {
		return "", 0, fmt.Errorf("invalid placeholder {%s}", name)
	}
	return name, start + 1 + end + 1, nil
}

func validName(name string) bool {
	if name == "" || len(name) > maxNameLen {
		return false
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z',
			r >= '0' && r <= '9', r == '_', r == '.', r == '-':
		default:
			return false
		}
	}
	return true
}
