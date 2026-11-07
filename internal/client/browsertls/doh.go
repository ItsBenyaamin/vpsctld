package browsertls

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// DoH endpoints are tried in order. Cloudflare first (it publishes the HTTPS
// records this client consumes); Google is the one retry (design §3).
var dohEndpoints = []string{
	"https://cloudflare-dns.com/dns-query",
	"https://dns.google/dns-query",
}

// dohHTTPClient forces IPv4: the reference line resets IPv6 after the
// ClientHello, and the DoH lookup must not inherit that failure. Tests swap
// this for the httptest client.
var dohHTTPClient = &http.Client{
	Timeout:   3 * time.Second,
	Transport: &http.Transport{DialContext: dialFour},
}

// LookupHTTPSECH fetches the HTTPS RR for name and returns the ECHConfigList
// and the record TTL. A successful DNS answer without ECH returns (nil, 0,
// nil): that is a fact, not a failure. Only transport/parse failures are
// errors, so ECHOn can distinguish "unavailable" from "unreachable".
func LookupHTTPSECH(ctx context.Context, name string) ([]byte, time.Duration, error) {
	var last error
	for _, endpoint := range dohEndpoints {
		cfg, ttl, err := dohQuery(ctx, endpoint, name)
		if err == nil {
			return cfg, ttl, nil
		}
		last = err
		if ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
	}
	return nil, 0, fmt.Errorf("doh https lookup for %s: %w", name, last)
}

func dohQuery(ctx context.Context, endpoint, name string) ([]byte, time.Duration, error) {
	question, err := dnsmessage.NewName(strings.TrimSuffix(name, ".") + ".")
	if err != nil {
		return nil, 0, fmt.Errorf("dns name %q: %w", name, err)
	}
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: question, Type: dnsmessage.TypeHTTPS, Class: dnsmessage.ClassINET}},
	}
	packed, err := msg.Pack()
	if err != nil {
		return nil, 0, fmt.Errorf("pack https query: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(packed))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := dohHTTPClient.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("doh %s: HTTP %d", endpoint, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, 0, err
	}
	var answer dnsmessage.Message
	if err := answer.Unpack(body); err != nil {
		return nil, 0, fmt.Errorf("parse doh answer: %w", err)
	}
	if answer.RCode != dnsmessage.RCodeSuccess && answer.RCode != dnsmessage.RCodeNameError {
		return nil, 0, fmt.Errorf("doh %s: rcode %v", endpoint, answer.RCode)
	}
	for _, rr := range answer.Answers {
		https, ok := rr.Body.(*dnsmessage.HTTPSResource)
		if !ok || https.Priority == 0 {
			// Priority 0 is AliasMode: it points at another name, it does
			// not carry ECH itself. Following it is out of scope.
			continue
		}
		value, ok := https.GetParam(dnsmessage.SVCParamECH)
		if !ok || len(value) == 0 {
			continue
		}
		return append([]byte(nil), value...), time.Duration(rr.Header.TTL) * time.Second, nil
	}
	return nil, 0, nil
}
