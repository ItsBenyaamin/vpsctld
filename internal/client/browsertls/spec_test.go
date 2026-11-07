package browsertls

import (
	"reflect"
	"testing"

	utls "github.com/refraction-networking/utls"
)

func TestChromeSpecOffersHTTP11Only(t *testing.T) {
	spec, err := chromeSpec()
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	hasTLS13 := false
	for _, ext := range spec.Extensions {
		switch e := ext.(type) {
		case *utls.ALPNExtension:
			got = e.AlpnProtocols
		case *utls.SupportedVersionsExtension:
			for _, v := range e.Versions {
				if v == utls.VersionTLS13 {
					hasTLS13 = true
				}
			}
		}
	}
	if !hasTLS13 {
		t.Fatal("chrome spec does not offer TLS 1.3")
	}
	if !reflect.DeepEqual(got, []string{"http/1.1"}) {
		t.Fatalf("ALPN = %v, want [http/1.1]", got)
	}
}

func TestChromeSpecIsFreshPerCall(t *testing.T) {
	a, err := chromeSpec()
	if err != nil {
		t.Fatal(err)
	}
	b, err := chromeSpec()
	if err != nil {
		t.Fatal(err)
	}
	for _, ext := range a.Extensions {
		if alpn, ok := ext.(*utls.ALPNExtension); ok {
			alpn.AlpnProtocols = []string{"h2"}
		}
	}
	var got []string
	for _, ext := range b.Extensions {
		if alpn, ok := ext.(*utls.ALPNExtension); ok {
			got = alpn.AlpnProtocols
		}
	}
	if !reflect.DeepEqual(got, []string{"http/1.1"}) {
		t.Fatalf("second spec ALPN = %v after mutating the first, want [http/1.1]", got)
	}
}
