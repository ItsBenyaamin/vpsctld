package client

import (
	"testing"
	"time"
)

// Plan T16 contract: backoff(0..6) = 1s, 2s, 4s, 8s, 16s, 30s, 30s.
func TestBackoff(t *testing.T) {
	want := []time.Duration{
		1 * time.Second,
		2 * time.Second,
		4 * time.Second,
		8 * time.Second,
		16 * time.Second,
		30 * time.Second,
		30 * time.Second,
	}
	for attempt, w := range want {
		if got := backoff(attempt); got != w {
			t.Errorf("backoff(%d) = %v, want %v", attempt, got, w)
		}
	}
}
