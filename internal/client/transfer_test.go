package client

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"vpscontroller/internal/protocol"
	"vpscontroller/internal/vault"
)

// errConn is a transport that opens fine but fails on the first read — what
// a Cloudflare-fronted gRPC stream looks like: DialGRPC succeeds (the stream
// object exists) and the edge's 403 HTML arrives as a PermissionDenied
// status only when the challenge frame is read.
type errConn struct{ err error }

func (c errConn) Read([]byte) (int, error)    { return 0, c.err }
func (c errConn) Write(p []byte) (int, error) { return len(p), nil }
func (c errConn) Close() error                { return nil }

// A pinned-grpc transfer whose stream is refused by the edge must fail over
// to the wsn fallback — the failure happens during authentication, i.e.
// INSIDE the walk (the old dialFor closed the walk before the first read).
func TestTransferSessionFailsOverAfterProxyDenial(t *testing.T) {
	old := protoDials
	t.Cleanup(func() { protoDials = old })
	protoDials = map[string]dialFn{
		"grpc": func(context.Context, vault.Profile) (io.ReadWriteCloser, error) {
			return errConn{err: status.Error(codes.PermissionDenied,
				`unexpected HTTP status code received from server: 403 (Forbidden); cloudflare`)}, nil
		},
		"wsn": pipeDialer(func(srv net.Conn, _ int) {
			defer srv.Close()
			scriptHandshake(t, srv)
			if err := protocol.WriteJSON(srv, protocol.TypeAck, protocol.Ack{}); err != nil {
				t.Errorf("ack: %v", err)
				return
			}
			_, _ = io.Copy(io.Discard, srv)
		}),
	}
	p := vault.Profile{
		Host: "vps.example.com", IP: "203.0.113.7",
		ReverseProxy: true, DialProto: "grpc",
	}
	var notices []string
	opts := TransferOptions{Notice: func(proto string, cause error, next string) {
		notices = append(notices, NoticeMessage(proto, cause, next))
	}}
	rw, _, stop, err := openTransferSession(context.Background(), p, []byte("verifier"),
		protocol.Hello{Session: "put"}, opts)
	if err != nil {
		t.Fatalf("openTransferSession: %v", err)
	}
	defer rw.Close()
	defer stop()
	if len(notices) == 0 {
		t.Fatal("no failover notice for the refused grpc stream")
	}
	if !strings.Contains(notices[0], "grpc unreachable") || !strings.Contains(notices[0], "trying wsn") {
		t.Fatalf("notice = %q, want grpc → wsn failover", notices[0])
	}
}

// (i) server-supplied download filenames are confined: anything that could
// escape a download directory is rejected before it is ever joined.
func TestSanitizeDownloadName(t *testing.T) {
	for _, name := range []string{
		"",
		".",
		"..",
		"../../.ssh/authorized_keys",
		"/etc/passwd",
		"sub/dir/file",
		`sub\file`,
	} {
		if got, err := sanitizeDownloadName(name); err == nil {
			t.Errorf("sanitizeDownloadName(%q) = %q, want error", name, got)
		}
	}
	if got, err := sanitizeDownloadName("notes.txt"); err != nil || got != "notes.txt" {
		t.Errorf("sanitizeDownloadName(notes.txt) = %q, %v", got, err)
	}
}
