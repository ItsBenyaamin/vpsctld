package netresolve

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// tests replace this with httptest's client (self-signed TLS).
var testClient httpDoer

func (c Config) newHTTPClient() httpDoer {
	if testClient != nil {
		return testClient
	}
	u, err := url.Parse(c.URL)
	if err != nil {
		u = &url.URL{Scheme: "https", Host: c.ServerName}
	}
	dialAddr := c.Bootstrap
	if dialAddr == "" {
		dialAddr = u.Host
		if _, _, err := net.SplitHostPort(dialAddr); err != nil {
			dialAddr = net.JoinHostPort(dialAddr, portFor(u.Scheme))
		}
	}
	tr := &http.Transport{
		ForceAttemptHTTP2: true,
		TLSClientConfig: &tls.Config{
			ServerName: c.ServerName,
			MinVersion: tls.VersionTLS12,
		},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			d := &net.Dialer{Timeout: c.Timeout}
			return d.DialContext(ctx, "tcp4", dialAddr)
		},
	}
	return &http.Client{Timeout: c.Timeout, Transport: tr}
}

// dohLookup queries A and HTTPS concurrently. A failure of one record type
// does not discard the other; only two transport failures are an error, so
// a resolver that answers A but refuses HTTPS still yields dialable
// addresses (without ECH).
func (r *resolver) dohLookup(ctx context.Context, name string) (Record, error) {
	type result struct {
		msg dnsmessage.Message
		err error
	}
	aCh := make(chan result, 1)
	hCh := make(chan result, 1)
	go func() {
		msg, err := r.query(ctx, name, dnsmessage.TypeA)
		aCh <- result{msg, err}
	}()
	go func() {
		msg, err := r.query(ctx, name, dnsmessage.TypeHTTPS)
		hCh <- result{msg, err}
	}()
	a, h := <-aCh, <-hCh
	if a.err != nil && h.err != nil {
		return Record{}, fmt.Errorf("doh lookup for %s: A: %v; HTTPS: %v", name, a.err, h.err)
	}

	rec := Record{Source: "doh"}
	var ttl uint32
	if h.err == nil {
		parseHTTPS(h.msg, &rec, &ttl)
	}
	if a.err == nil {
		parseA(a.msg, &rec, &ttl)
	}
	if ttl > 0 {
		rec.TTL = time.Duration(ttl) * time.Second
	}
	return rec, nil
}

func (r *resolver) query(ctx context.Context, name string, qtype dnsmessage.Type) (dnsmessage.Message, error) {
	qname, err := dnsmessage.NewName(strings.TrimSuffix(name, ".") + ".")
	if err != nil {
		return dnsmessage.Message{}, fmt.Errorf("dns name %q: %w", name, err)
	}
	question := dnsmessage.Message{
		Header:    dnsmessage.Header{RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: qname, Type: qtype, Class: dnsmessage.ClassINET}},
	}
	packed, err := question.Pack()
	if err != nil {
		return dnsmessage.Message{}, fmt.Errorf("pack %s query: %w", qtype, err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.cfg.URL, bytes.NewReader(packed))
	if err != nil {
		return dnsmessage.Message{}, err
	}
	if r.cfg.Host != "" {
		req.Host = r.cfg.Host
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	resp, err := r.http.Do(req)
	if err != nil {
		return dnsmessage.Message{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return dnsmessage.Message{}, fmt.Errorf("doh %s: HTTP %d", r.cfg.URL, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return dnsmessage.Message{}, err
	}
	var answer dnsmessage.Message
	if err := answer.Unpack(body); err != nil {
		return dnsmessage.Message{}, fmt.Errorf("parse doh answer: %w", err)
	}
	switch answer.RCode {
	case dnsmessage.RCodeSuccess, dnsmessage.RCodeNameError:
		return answer, nil
	default:
		return dnsmessage.Message{}, fmt.Errorf("doh %s: rcode %v", r.cfg.URL, answer.RCode)
	}
}

func parseA(msg dnsmessage.Message, rec *Record, ttl *uint32) {
	for _, rr := range msg.Answers {
		a, ok := rr.Body.(*dnsmessage.AResource)
		if !ok {
			continue
		}
		rec.IPv4 = append(rec.IPv4, net.IPv4(a.A[0], a.A[1], a.A[2], a.A[3]))
		lowerTTL(ttl, rr.Header.TTL)
	}
	rec.IPv4 = dedupIPs(rec.IPv4)
}

func parseHTTPS(msg dnsmessage.Message, rec *Record, ttl *uint32) {
	var hints []net.IP
	for _, rr := range msg.Answers {
		https, ok := rr.Body.(*dnsmessage.HTTPSResource)
		if !ok || https.Priority == 0 {
			// Priority 0 is AliasMode: it points at another name and
			// carries no parameters of its own.
			continue
		}
		if value, ok := https.GetParam(dnsmessage.SVCParamECH); ok && len(value) > 0 && len(rec.ECH) == 0 {
			rec.ECH = append([]byte(nil), value...)
		}
		if value, ok := https.GetParam(dnsmessage.SVCParamIPv4Hint); ok {
			for i := 0; i+3 < len(value); i += 4 {
				hints = append(hints, net.IPv4(value[i], value[i+1], value[i+2], value[i+3]))
			}
		}
		lowerTTL(ttl, rr.Header.TTL)
	}
	// Hints lead: they are published by the domain owner and survive an
	// on-path resolver that rewrites the A answer.
	rec.IPv4 = append(dedupIPs(hints), rec.IPv4...)
	rec.IPv4 = dedupIPs(rec.IPv4)
}

func lowerTTL(cur *uint32, next uint32) {
	if next == 0 {
		return
	}
	if *cur == 0 || next < *cur {
		*cur = next
	}
}
