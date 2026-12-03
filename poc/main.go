// Command tlspoc serves five TLS endpoints on 127.0.0.1 whose group
// configuration is known, so the real openshift/tls-scanner can be pointed at
// them and its verdicts checked against the truth. Driven by scan-upstream.sh.
//
// The endpoint that matters is :18445, a TLS server configured with a group its
// own crypto stack does not implement, so its effective supported-group set is
// empty and every handshake dies. That is multus-admission-controller with
// --tls-curve-preferences=4588 on a pre-1.24 Go binary. The scanner reports it
// as NO_TLS "Port open but no TLS detected" and skips it, the same verdict it
// gives :18447, which really is a plaintext port.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"strings"
	"time"
)

// IANA supported-group ids. Flags carry the decimal id, config carries the name.
const (
	x25519MLKEM768 tls.CurveID = 0x11ec // 4588

	// Unassigned. Stands in for "the id in --tls-curve-preferences is not a
	// group this binary's crypto/tls knows about", which is what 4588 is to a
	// Go <= 1.23 binary. Using an id no toolchain implements reproduces that
	// state no matter which Go you build this with.
	unimplementedGroup tls.CurveID = 0xfe01
)

type endpoint struct {
	port   int
	name   string
	groups []tls.CurveID // nil: whatever this toolchain defaults to
	plain  bool          // not a TLS port at all
	stands string
}

var endpoints = []endpoint{
	{18443, "default-groups", nil, false,
		"no curve flag rendered: serves this toolchain's default list"},
	{18444, "pqc-only", []tls.CurveID{x25519MLKEM768}, false,
		"correctly plumbed: --tls-curve-preferences=4588, Go >= 1.24"},
	{18445, "unnegotiable", []tls.CurveID{unimplementedGroup}, false,
		"multus webhook: --tls-curve-preferences=4588 on a Go <= 1.23 binary"},
	{18446, "classic-only", []tls.CurveID{tls.CurveP256, tls.CurveP384, tls.CurveP521, tls.X25519}, false,
		"pre-1.24 binary with no flag: default list has no ML-KEM"},
	{18447, "plaintext", nil, true,
		"control: genuinely not a TLS port"},
}

func main() {
	if err := serve(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func serve() error {
	cert, err := selfSigned()
	if err != nil {
		return err
	}
	for _, e := range endpoints {
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", e.port))
		if err != nil {
			return err
		}
		fmt.Printf("%-5d %-15s %-45s %s\n", e.port, e.name, groupList(e.groups, e.plain), e.stands)
		go accept(ln, e, cert)
	}
	fmt.Println("READY")
	select {}
}

func accept(ln net.Listener, e endpoint, cert tls.Certificate) {
	cfg := &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: e.groups,
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			if e.plain {
				// Answer anything, including a ClientHello, in cleartext.
				_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
				buf := make([]byte, 512)
				_, _ = c.Read(buf)
				_, _ = io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
				return
			}
			tc := tls.Server(c, cfg)
			_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
			if err := tc.Handshake(); err != nil {
				// Same line multus-admission-controller writes.
				fmt.Printf("[%s] TLS handshake error from %s: %v\n", e.name, c.RemoteAddr(), err)
				return
			}
			_, _ = io.WriteString(tc, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok\n")
		}()
	}
}

func selfSigned() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "tlspoc"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// groupList prints a group the way results/*/junit_tls_scan.xml does, so the
// banner can be read next to an "observed groups [...]" line from a real run.
func groupList(gs []tls.CurveID, plain bool) string {
	if plain {
		return "(no TLS)"
	}
	if gs == nil {
		return "(toolchain default)"
	}
	names := map[tls.CurveID]string{
		x25519MLKEM768: "X25519MLKEM768", tls.CurveP256: "prime256v1",
		tls.CurveP384: "secp384r1", tls.CurveP521: "secp521r1", tls.X25519: "X25519",
	}
	out := make([]string, 0, len(gs))
	for _, g := range gs {
		if n, ok := names[g]; ok {
			out = append(out, n)
		} else {
			out = append(out, fmt.Sprintf("unimplemented-%d", uint16(g)))
		}
	}
	return strings.Join(out, ",")
}
