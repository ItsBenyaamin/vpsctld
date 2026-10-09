package client

import "time"

// Backoff returns the reconnect delay before attempt n (0-based): 1s, 2s, 4s,
// 8s, 16s, then capped at 30s forever (spec §6.3, plan T16). Jitter and the
// multi-protocol retry ladder are layered on in Task 16.
func Backoff(attempt int) time.Duration {
	if attempt < 0 {
		attempt = 0
	}
	if attempt >= 5 { // 1<<5 = 32s already exceeds the cap
		return 30 * time.Second
	}
	return time.Duration(1<<attempt) * time.Second
}
