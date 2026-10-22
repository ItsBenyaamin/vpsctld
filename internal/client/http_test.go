package client

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHTTPClientDoesNotFollowRedirects(t *testing.T) {
	var hit bool
	dest := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		hit = true
	}))
	defer dest.Close()
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, dest.URL, http.StatusFound)
	}))
	defer src.Close()

	resp, err := httpClient.Post(src.URL, "application/octet-stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound || hit {
		t.Fatalf("status=%d followed=%v, want 302 not followed", resp.StatusCode, hit)
	}
}
