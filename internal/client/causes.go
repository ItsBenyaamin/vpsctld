package client

import "strings"

// cause is one dial attempt for reporting: the label names what was tried
// (protocol@address, or an address), and err is why it failed. An empty
// label means the error already names its own carriage ("wsn dial
// ws://host:80: …") and needs no prefix.
type cause struct {
	label string
	err   error
}

// causesError reports EVERY attempt of a dial step instead of only the last
// one — "502 from :80; 404 on :443; reset on :8443" is the difference
// between an obvious failure and an unguessable one.
//
// It is display-only. errors.Is/As unwrap only the anchor — the final
// attempt, exactly the value this replaces — so identity, busy, cancelled
// and deadline classification is unchanged: a 403 or identity failure from
// an earlier carriage can never re-classify the failure the walk decides on.
type causesError struct {
	anchor error
	text   string
}

func (e *causesError) Error() string { return e.text }

func (e *causesError) Unwrap() error { return e.anchor }

// collapse joins a step's causes onto one line, last one first-class: the
// result unwraps to the LAST cause, and a single cause is returned unwrapped
// so the message stays byte-identical to the single-cause behaviour.
func collapse(attempts []cause) error {
	kept := make([]cause, 0, len(attempts))
	for _, a := range attempts {
		if a.err != nil {
			kept = append(kept, a)
		}
	}
	switch len(kept) {
	case 0:
		return nil
	case 1:
		return kept[0].err
	}
	var b strings.Builder
	for i, a := range kept {
		if i > 0 {
			b.WriteString("; ")
		}
		if a.label != "" {
			b.WriteString(a.label)
			b.WriteString(": ")
		}
		b.WriteString(a.err.Error())
	}
	return &causesError{anchor: kept[len(kept)-1].err, text: b.String()}
}
