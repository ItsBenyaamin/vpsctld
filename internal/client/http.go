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

// httpClient skips proxy env vars (a stray http_proxy must not see or
// rewrite sealed bodies) and inherits ctx deadlines.
var httpClient = &http.Client{
	Transport: &http.Transport{DisableCompression: true},
	// A redirect would replay a sealed one-shot body to a different origin
	// (and its Host header), so surface 3xx as a wire error instead.
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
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
	body, finish, err := BuildHTTPBody(p, verifier, protocol.Hello{
		Session: "run", OpID: op, Ts: time.Now().Unix(), Cmd: cmd, Term: termEnv(),
	})
	if err != nil {
		return 0, false, err
	}
	// The pair walk set p.Connect — pass "" so the field pin yields the
	// pair's single address (the other address is a later walk group).
	var last error
	for _, addr := range dialTargets(p, "") {
		lg := legFor(p, addr)
		u := url.URL{Scheme: "http", Host: net.JoinHostPort(v4Addr(lg.Addr), strconv.Itoa(lg.Port)), Path: "/"}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
		if err != nil {
			return 0, false, err
		}
		req.Header.Set("Content-Type", "application/octet-stream")
		resp, err := httpClient.Do(req)
		if err != nil {
			last = err
			continue
		}
		respBody, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			return 0, false, err
		}
		if resp.StatusCode != http.StatusOK {
			return 0, false, httpWireError(resp.StatusCode, respBody)
		}
		frames, err := finish(respBody)
		if err != nil {
			return 0, false, err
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
