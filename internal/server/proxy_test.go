package server

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"net"
	"testing"
)

type fixedAddrConn struct {
	net.Conn
	remote net.Addr
}

func (c fixedAddrConn) RemoteAddr() net.Addr { return c.remote }

func proxyV2Header(src net.IP) []byte {
	b := append([]byte(nil), proxyV2Sig...)
	b = append(b, 0x21, 0x11, 0, 12)
	b = append(b, src.To4()...)
	b = append(b, 127, 0, 0, 1)
	b = binary.BigEndian.AppendUint16(b, 12345)
	b = binary.BigEndian.AppendUint16(b, 443)
	return b
}

func TestProbePROXYGatedByReverseProxy(t *testing.T) {
	loopback := fixedAddrConn{remote: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 5000}}
	hdr := proxyV2Header(net.ParseIP("203.0.113.9"))

	br := bufio.NewReader(bytes.NewReader(hdr))
	if got := probePROXY(br, loopback, false); got != "127.0.0.1" {
		t.Fatalf("without ReverseProxy = %q, want socket address", got)
	}

	br = bufio.NewReader(bytes.NewReader(hdr))
	if got := probePROXY(br, loopback, true); got != "203.0.113.9" {
		t.Fatalf("with ReverseProxy = %q, want header address", got)
	}

	remote := fixedAddrConn{remote: &net.TCPAddr{IP: net.ParseIP("198.51.100.2"), Port: 5000}}
	br = bufio.NewReader(bytes.NewReader(hdr))
	if got := probePROXY(br, remote, true); got != "198.51.100.2" {
		t.Fatalf("non-loopback = %q, want socket address", got)
	}
}
