// Serve TLS endpoints on 127.0.0.1 with different TLS group configs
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
	"time"
)

type endpoint struct {
	port   int
	name   string
	groups []tls.CurveID
}

var endpoints = []endpoint{
	// Whatever the current go version prefers
	{18443, "default", nil},
	// X25519MLKEM768, X25519, prime256v1, secp384r1
	{18444, "tlsref-modern", []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384}},
	// Using an MLKEM group, that can be filtered out at runtime by setting GODEBUG=tlsmlkem=0
	{18445, "pqc-only", []tls.CurveID{tls.X25519MLKEM768}},
	// Using raw id in the "reserved for private use" range
	{18446, "private", []tls.CurveID{0xfe01}},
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
		fmt.Printf("%-5d %s\n", e.port, e.name)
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
			tc := tls.Server(c, cfg)
			_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
			if err := tc.Handshake(); err != nil {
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
