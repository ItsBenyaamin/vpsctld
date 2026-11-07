package client

import "testing"

func TestPolicyDefaultsAreSafe(t *testing.T) {
	t.Cleanup(func() { SetPolicy(Policy{}) })

	p := CurrentPolicy()
	if p.TLS != TLSProfileAuto {
		t.Fatalf("default TLS profile = %v, want auto", p.TLS)
	}
	if p.ECH != ECHAuto {
		t.Fatalf("default ECH mode = %v, want auto", p.ECH)
	}
	if p.AllowCleartext {
		t.Fatal("default AllowCleartext = true, want false")
	}
}

func TestPolicyRoundTrip(t *testing.T) {
	t.Cleanup(func() { SetPolicy(Policy{}) })

	want := Policy{TLS: TLSProfileNative, ECH: ECHOff, AllowCleartext: true}
	SetPolicy(want)
	if got := CurrentPolicy(); got != want {
		t.Fatalf("CurrentPolicy() = %+v, want %+v", got, want)
	}
}

func TestPolicyConcurrentReads(t *testing.T) {
	t.Cleanup(func() { SetPolicy(Policy{}) })

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 1000; i++ {
			_ = CurrentPolicy()
		}
	}()
	for i := 0; i < 1000; i++ {
		SetPolicy(Policy{TLS: TLSProfileBrowser, ECH: ECHOn, AllowCleartext: i%2 == 0})
	}
	<-done
}
