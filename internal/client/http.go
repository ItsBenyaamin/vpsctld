package client

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/flynn/noise"

	"vpscontroller/internal/auth"
	"vpscontroller/internal/noiseconn"
	"vpscontroller/internal/protocol"
	"vpscontroller/internal/vault"
)

// The http one-shot transport (spec §5.6, plan T13): one POST per command —
// fresh IK msg1 + sealed (HMAC, Hello) payload, response frames sealed
// inside msg2. Stateless: no session, no challenge round-trip.

// maxHTTPReply bounds one one-shot reply read into memory; the server caps
// its own buffer (maxHTTPResponse in server/http_branch.go) at the same
// 64 MiB, and the bulk one-shot reply below uses the same bound.
const maxHTTPReply = 64 << 20

// httpClient skips proxy env vars (a stray http_proxy must not see or
// rewrite sealed bodies) and inherits ctx deadlines.
var httpClient = &http.Client{
	Transport: &http.Transport{DisableCompression: true},
	// A redirect would replay a sealed one-shot body to a different origin
	// (and its Host header), so surface 3xx as a wire error instead.
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// httpFirstByteTimeout bounds one attempt's wait for the first response
// byte (httptrace GotFirstResponseByte). A proxy/address that accepts the
// connection (or the request) and then stalls — trickling nothing, never
// sending headers — would otherwise park the attempt forever: the shared
// httpClient has no timeouts and the caller's ctx may have none either.
// The bound is per attempt, so expiry fails over to the next address.
// Once the first byte arrives the timer stops, so a long response body
// (a bulk reply streaming in) is not cut off by it; for the one-shot run
// shape the reply is buffered server-side, so the first byte also marks
// the end of the remote command — a command running longer than this
// bound over the http transport is abandoned (the server cancels it on
// disconnect) rather than waited on forever. A variable so tests can
// shrink it.
var httpFirstByteTimeout = 30 * time.Second

// httpAttemptClient returns a per-attempt request context, its cancel
// func, and an http.Client sharing httpClient's transport/redirect
// policy. The attempt context is cancelled when httpFirstByteTimeout
// expires without a first response byte, unless GotFirstResponseByte
// stopped the timer first. Callers must call cancel when the attempt's
// response body has been read (or on error) so the timer is released.
// A stall mid-upload of a bulk put is not covered beyond this bound:
// the upload is client-paced into kernel buffers, and the attempt still
// fails at the first-byte deadline if the peer never responds.
func httpAttemptClient(ctx context.Context) (context.Context, func(), *http.Client) {
	actx, cancel := context.WithCancel(ctx)
	timer := time.AfterFunc(httpFirstByteTimeout, cancel)
	trace := &httptrace.ClientTrace{
		GotFirstResponseByte: func() { timer.Stop() },
	}
	stop := func() {
		timer.Stop()
		cancel()
	}
	c := &http.Client{Transport: httpClient.Transport, CheckRedirect: httpClient.CheckRedirect}
	return httptrace.WithClientTrace(actx, trace), stop, c
}

// BuildHTTPBody builds one one-shot request body from a Hello. Every call
// generates a fresh ephemeral — never resend identical msg1 bytes (spec
// §5.9). finish consumes the response body and returns the sealed response
// frames.
func BuildHTTPBody(p vault.Profile, verifier []byte, h protocol.Hello) ([]byte, func([]byte) ([]byte, error), error) {
	static, err := clientNoiseStatic(p.NoiseClientPriv)
	if err != nil {
		return nil, nil, err
	}
	var serverPub [32]byte
	copy(serverPub[:], p.NoiseServerPub)
	co, err := noiseconn.NewClientOneShot(static, serverPub, verifier)
	if err != nil {
		return nil, nil, err
	}
	// payload = transcript-mac'd auth Response ‖ Hello (spec §5.6: the
	// HMAC proves the passphrase over the same binding as the TLS challenge).
	var pay bytes.Buffer
	fw := protocol.NewFrameWriter(&pay)
	if err := fw.Write(protocol.TypeResponse, auth.Response(verifier, co.Transcript())); err != nil {
		return nil, nil, err
	}
	if err := fw.JSON(protocol.TypeHello, h); err != nil {
		return nil, nil, err
	}
	body, err := co.Body(pay.Bytes())
	if err != nil {
		return nil, nil, err
	}
	return body, co.Finish, nil
}

// RunHTTP executes one command over the http one-shot transport and returns
// the remote exit code. Frame handling mirrors RunOnce's post-ack loop.
func RunHTTP(ctx context.Context, p vault.Profile, verifier []byte, cmd string, w io.Writer) (int, error) {
	op, err := freshOpID()
	if err != nil {
		return 0, err
	}
	code, _, err := runHTTPOp(ctx, p, verifier, op, cmd, w)
	return code, err
}

// runHTTPOp is RunHTTP with a caller-supplied op_id (retryRun shares one
// id across attempts and protocols, spec §5.9); acked reports whether the
// sealed response carried an Ack.
func runHTTPOp(ctx context.Context, p vault.Profile, verifier []byte, op, cmd string, w io.Writer) (code int, acked bool, err error) {
	if verr := ValidateProfileDial(p); verr != nil {
		return 0, false, verr
	}
	// The pair walk set p.Connect — pass "" so the field pin yields the
	// pair's single address (the other address is a later walk group).
	var last error
	for _, addr := range dialTargets(p, "") {
		if err := ctx.Err(); err != nil {
			return 0, false, err
		}
		// A FRESH handshake per address. msg1 carries this attempt's
		// ephemeral, and the server's seen-cache keys on exactly those
		// bytes (spec §5.9 layer 1): replaying one body would make the
		// failover retry a byte-identical replay — answered 409
		// "authentication failed", which the walk classifies as a wrong
		// passphrase and stops, for a transport the first address never
		// reached. The op_id is shared, so execution is still deduped.
		body, finish, berr := BuildHTTPBody(p, verifier, protocol.Hello{
			Session: "run", OpID: op, Ts: time.Now().Unix(), Cmd: cmd, Term: termEnv(),
		})
		if berr != nil {
			return 0, false, berr
		}
		lg := legFor(p, addr)
		u := url.URL{Scheme: "http", Host: net.JoinHostPort(v4Addr(lg.Addr), strconv.Itoa(lg.Port)), Path: "/"}
		actx, cancelAttempt, attemptClient := httpAttemptClient(ctx)
		req, err := http.NewRequestWithContext(actx, http.MethodPost, u.String(), bytes.NewReader(body))
		if err != nil {
			cancelAttempt()
			return 0, false, err
		}
		req.Header.Set("Content-Type", "application/octet-stream")
		resp, err := attemptClient.Do(req)
		if err != nil {
			cancelAttempt()
			last = err
			continue
		}
		// Bound the reply: over a proxied leg the front is unauthenticated
		// until finish() verifies msg2, so an unbounded ReadAll would let
		// it grow this process's memory without limit.
		respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPReply+1))
		resp.Body.Close()
		cancelAttempt()
		if err != nil {
			// A truncated reply is a per-address transport failure (a
			// proxy that cut the body): try the next address instead of
			// abandoning failover.
			last = err
			continue
		}
		if len(respBody) > maxHTTPReply {
			last = fmt.Errorf("http response exceeds %d bytes", maxHTTPReply)
			continue
		}
		if resp.StatusCode != http.StatusOK {
			// M1: a non-200 from one address — above all a proxy's
			// 502/503 — must not defeat per-address failover. Remember
			// the wire error and try the next address; a definitive
			// verdict (e.g. 401/409 from the real server) simply repeats
			// on the next address and the last error is returned after
			// the walk, which the caller classifies exactly as before.
			last = httpWireError(resp.StatusCode, respBody)
			continue
		}
		frames, err := finish(respBody)
		if err != nil {
			// A 200 whose body does not verify (a front substituted
			// garbage, or the wrong server answered) is the same class
			// as a non-200 from this address: remember it and walk on —
			// the next address gets a fresh handshake (above) and may
			// yet serve the real reply. Only a verified reply's frames
			// (Ack/Error verdicts inside it) are definitive.
			last = err
			continue
		}
		r := bytes.NewReader(frames)
		if err := awaitAck(r); err != nil {
			return 0, false, err
		}
		code, err = consumeRunFrames(r, w)
		return code, true, err
	}
	if last == nil {
		last = errors.New("profile has no dial address")
	}
	return 0, false, last
}

// httpWireError maps a non-200 one-shot status back through the wire-error
// vocabulary so every transport speaks the same stable strings (spec §7).
func httpWireError(code int, body []byte) error {
	msg := strings.TrimSpace(string(body))
	if msg == "" {
		msg = http.StatusText(code)
	}
	b, _ := json.Marshal(protocol.ErrorMsg{Msg: msg})
	return mapWireError(b)
}

// clientNoiseStatic converts the stored 32-byte X25519 private key into the
// flynn/noise static keypair.
func clientNoiseStatic(priv []byte) (*noise.DHKey, error) {
	k, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("noise client key: %w", err)
	}
	return &noise.DHKey{Private: k.Bytes(), Public: k.PublicKey().Bytes()}, nil
}
