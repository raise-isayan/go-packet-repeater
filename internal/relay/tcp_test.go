package relay

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"gopr/internal/config"
	"gopr/internal/logx"
)

// freeTCPPort returns a currently-unused TCP port on 127.0.0.1 by briefly
// binding to port 0 and closing again.
func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("finding a free TCP port: %v", err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// runTCPEcho starts a TCP echo server on 127.0.0.1, TLS-wrapped when
// tlsCfg is non-nil, and returns its address. Stopped when ctx is
// cancelled.
func runTCPEcho(t *testing.T, ctx context.Context, tlsCfg *tls.Config) string {
	t.Helper()
	var ln net.Listener
	var err error
	if tlsCfg != nil {
		ln, err = tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	} else {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		t.Fatalf("listening for echo server: %v", err)
	}
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				io.Copy(c, c)
			}(conn)
		}
	}()
	return ln.Addr().String()
}

// startServeTCP runs serveTCP for cfg on a fresh 127.0.0.1 port (written
// into cfg.Listen.Addr) and returns that address.
func startServeTCP(t *testing.T, ctx context.Context, cfg *config.Config) string {
	t.Helper()
	cfg.Listen.Addr = fmt.Sprintf("127.0.0.1:%d", freeTCPPort(t))
	cfg.Listen.TCP, cfg.Target.TCP = true, true
	go serveTCP(ctx, cfg, logx.New(logx.LevelDebug, false))
	return cfg.Listen.Addr
}

// dialRetry dials addr (TLS-wrapped when tlsCfg is non-nil), retrying
// briefly while the relay's listener is still coming up. Only connection
// refusals are retried; a TLS handshake failure is returned immediately.
func dialRetry(t *testing.T, addr string, tlsCfg *tls.Config) (net.Conn, error) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		raw, err := net.Dial("tcp", addr)
		if err != nil {
			if time.Now().After(deadline) {
				t.Fatalf("dialing %s: %v", addr, err)
			}
			time.Sleep(20 * time.Millisecond)
			continue
		}
		if tlsCfg == nil {
			return raw, nil
		}
		conn := tls.Client(raw, tlsCfg)
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		if err := conn.Handshake(); err != nil {
			raw.Close()
			return nil, err
		}
		return conn, nil
	}
}

// echoRoundTrip writes payload on conn and reads the echo back.
func echoRoundTrip(conn net.Conn, payload []byte) ([]byte, error) {
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(payload); err != nil {
		return nil, err
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func mustEcho(t *testing.T, conn net.Conn, payload string) {
	t.Helper()
	got, err := echoRoundTrip(conn, []byte(payload))
	if err != nil {
		t.Fatalf("echo round trip: %v", err)
	}
	if !bytes.Equal(got, []byte(payload)) {
		t.Errorf("echoed payload = %q, want %q", got, payload)
	}
}

// writeClientCert generates a self-signed certificate (with embedded
// private key) usable for TLS client authentication; it doubles as its own
// -ca= for verifying it.
func writeClientCert(t *testing.T, dir string) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "gopr test client"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("creating certificate: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshaling key: %v", err)
	}
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	data = append(data, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})...)
	p := filepath.Join(dir, "client.pem")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func loadPair(t *testing.T, certPath string) tls.Certificate {
	t.Helper()
	cert, err := tls.LoadX509KeyPair(certPath, certPath)
	if err != nil {
		t.Fatalf("loading %s: %v", certPath, err)
	}
	return cert
}

func certPool(t *testing.T, certPath string) *x509.CertPool {
	t.Helper()
	data, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		t.Fatalf("no certificates in %s", certPath)
	}
	return pool
}

// TestServeTCPPlain covers "gopr <target> 8888": plaintext TCP relay.
func TestServeTCPPlain(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfg := &config.Config{Target: config.Endpoint{Addr: runTCPEcho(t, ctx, nil)}}
	conn, err := dialRetry(t, startServeTCP(t, ctx, cfg), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	mustEcho(t, conn, "hello over tcp")
}

// TestServeTCPDecodeTLS covers "gopr -Z -cert= <target> 8888/ssl": TLS
// terminated on listen, plaintext toward target.
func TestServeTCPDecodeTLS(t *testing.T) {
	certPath := writeLeafCert(t, t.TempDir())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfg := &config.Config{
		Target:    config.Endpoint{Addr: runTCPEcho(t, ctx, nil)},
		Listen:    config.Endpoint{SSL: true},
		ServerTLS: config.ServerTLSConfig{CertPath: certPath, VerifyClient: true},
	}
	addr := startServeTCP(t, ctx, cfg)

	conn, err := dialRetry(t, addr, &tls.Config{ServerName: "127.0.0.1", RootCAs: certPool(t, certPath)})
	if err != nil {
		t.Fatalf("TLS handshake with relay: %v", err)
	}
	defer conn.Close()
	mustEcho(t, conn, "hello over tls")
}

// TestServeTCPEncodeTLS covers "gopr [-Q ...] <target>/ssl 8888": plaintext
// on listen, TLS originated toward target, with the target's certificate
// verified against -ca=, skipped under -verify=0, or rejected when neither
// makes it trusted.
func TestServeTCPEncodeTLS(t *testing.T) {
	certPath := writeLeafCert(t, t.TempDir())

	tests := []struct {
		name     string
		client   config.ClientTLSConfig
		wantEcho bool
	}{
		{"-Q -ca= trusts the target", config.ClientTLSConfig{CAPath: certPath, Verify: true}, true},
		{"-Q -verify=0 skips verification", config.ClientTLSConfig{Verify: false}, true},
		{"untrusted target is rejected", config.ClientTLSConfig{Verify: true}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			targetAddr := runTCPEcho(t, ctx, &tls.Config{Certificates: []tls.Certificate{loadPair(t, certPath)}})
			cfg := &config.Config{
				Target:    config.Endpoint{Addr: targetAddr, SSL: true},
				ClientTLS: tt.client,
			}
			conn, err := dialRetry(t, startServeTCP(t, ctx, cfg), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()

			got, err := echoRoundTrip(conn, []byte("hello to tls target"))
			if tt.wantEcho {
				if err != nil {
					t.Fatalf("echo round trip: %v", err)
				}
				if string(got) != "hello to tls target" {
					t.Errorf("echoed payload = %q", got)
				}
			} else if err == nil {
				t.Fatal("expected the relay to drop the connection (target certificate untrusted), but data was echoed")
			}
		})
	}
}

// TestServeTCPEncodeTLSClientCert covers "-Q -cert= -key=": the relay
// presents a client certificate to a target that requires one.
func TestServeTCPEncodeTLSClientCert(t *testing.T) {
	dir := t.TempDir()
	certPath := writeLeafCert(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	targetAddr := runTCPEcho(t, ctx, &tls.Config{
		Certificates: []tls.Certificate{loadPair(t, certPath)},
		ClientAuth:   tls.RequireAnyClientCert,
	})
	cfg := &config.Config{
		Target:    config.Endpoint{Addr: targetAddr, SSL: true},
		ClientTLS: config.ClientTLSConfig{CertPath: certPath, KeyPath: certPath, Verify: false},
	}
	conn, err := dialRetry(t, startServeTCP(t, ctx, cfg), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	mustEcho(t, conn, "hello with client cert")
}

// TestServeTCPDoubleTLS covers "gopr -Q ... -Z ... <target>/ssl 8888/ssl":
// TLS terminated on listen and a separate TLS session originated toward
// target.
func TestServeTCPDoubleTLS(t *testing.T) {
	certPath := writeLeafCert(t, t.TempDir())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	targetAddr := runTCPEcho(t, ctx, &tls.Config{Certificates: []tls.Certificate{loadPair(t, certPath)}})
	cfg := &config.Config{
		Target:    config.Endpoint{Addr: targetAddr, SSL: true},
		Listen:    config.Endpoint{SSL: true},
		ClientTLS: config.ClientTLSConfig{CAPath: certPath, Verify: true},
		ServerTLS: config.ServerTLSConfig{CertPath: certPath, VerifyClient: true},
	}
	conn, err := dialRetry(t, startServeTCP(t, ctx, cfg), &tls.Config{ServerName: "127.0.0.1", RootCAs: certPool(t, certPath)})
	if err != nil {
		t.Fatalf("TLS handshake with relay: %v", err)
	}
	defer conn.Close()
	mustEcho(t, conn, "hello over double tls")
}

// TestServeTCPMutualTLS covers "-Z -ca=" (require and verify a client
// certificate) and "-Z -ca= -verify=0" (require one, but don't verify it).
func TestServeTCPMutualTLS(t *testing.T) {
	dir := t.TempDir()
	serverCert := writeLeafCert(t, dir)
	clientCert := writeClientCert(t, t.TempDir())
	// A CA the client certificate is *not* signed by, to tell "verified"
	// apart from "merely required".
	unrelatedCA := writeSignCA(t, t.TempDir())

	tests := []struct {
		name         string
		caPath       string
		verifyClient bool
		clientCert   bool
		wantOK       bool
	}{
		{"trusted client cert accepted", clientCert, true, true, true},
		{"missing client cert rejected", clientCert, true, false, false},
		{"untrusted client cert rejected", unrelatedCA, true, true, false},
		{"-verify=0 accepts untrusted client cert", unrelatedCA, false, true, true},
		{"-verify=0 still requires a client cert", unrelatedCA, false, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			cfg := &config.Config{
				Target: config.Endpoint{Addr: runTCPEcho(t, ctx, nil)},
				Listen: config.Endpoint{SSL: true},
				ServerTLS: config.ServerTLSConfig{
					CertPath:     serverCert,
					CAPath:       tt.caPath,
					VerifyClient: tt.verifyClient,
				},
			}
			addr := startServeTCP(t, ctx, cfg)

			clientCfg := &tls.Config{ServerName: "127.0.0.1", RootCAs: certPool(t, serverCert)}
			if tt.clientCert {
				// Always present the certificate, even when it isn't issued by
				// one of the CAs the server advertises (Go's default selection
				// would otherwise silently send none).
				cert := loadPair(t, clientCert)
				clientCfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
					return &cert, nil
				}
			}
			// With TLS 1.3 the server's verdict on the client certificate
			// arrives after the client-side handshake completes, so judge by
			// whether data actually makes it through.
			conn, err := dialRetry(t, addr, clientCfg)
			if err == nil {
				defer conn.Close()
				_, err = echoRoundTrip(conn, []byte("mtls"))
			}
			if tt.wantOK && err != nil {
				t.Fatalf("expected success, got %v", err)
			}
			if !tt.wantOK && err == nil {
				t.Fatal("expected the connection to be rejected")
			}
		})
	}
}

// TestServeTCPMITM covers "gopr -M -signca= [-servername=] <target>
// 8888/ssl": a leaf certificate minted per hostname, taken from
// -servername= when given and from the client's SNI otherwise, with a
// connection carrying neither rejected.
func TestServeTCPMITM(t *testing.T) {
	signCAPath := writeSignCA(t, t.TempDir())

	tests := []struct {
		name       string
		serverName string // -servername=
		sni        string // client's SNI
		wantCN     string // "" means the handshake must fail
	}{
		{"hostname from SNI", "", "sni.example.com", "sni.example.com"},
		{"-servername= overrides SNI", "fixed.example.com", "sni.example.com", "fixed.example.com"},
		{"-servername= without SNI", "fixed.example.com", "", "fixed.example.com"},
		{"neither SNI nor -servername= is rejected", "", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			cfg := &config.Config{
				Target: config.Endpoint{Addr: runTCPEcho(t, ctx, nil)},
				Listen: config.Endpoint{SSL: true},
				MITM:   config.MITMConfig{SignCAPath: signCAPath, ServerName: tt.serverName, VerifyClient: true},
			}
			addr := startServeTCP(t, ctx, cfg)

			conn, err := dialRetry(t, addr, &tls.Config{ServerName: tt.sni, InsecureSkipVerify: true})
			if tt.wantCN == "" {
				if err == nil {
					conn.Close()
					t.Fatal("expected the handshake to fail")
				}
				return
			}
			if err != nil {
				t.Fatalf("TLS handshake with relay: %v", err)
			}
			defer conn.Close()

			state := conn.(*tls.Conn).ConnectionState()
			leaf := state.PeerCertificates[0]
			if leaf.Subject.CommonName != tt.wantCN {
				t.Errorf("leaf CommonName = %q, want %q", leaf.Subject.CommonName, tt.wantCN)
			}
			if err := leaf.VerifyHostname(tt.wantCN); err != nil {
				t.Errorf("leaf not valid for %q: %v", tt.wantCN, err)
			}
			opts := x509.VerifyOptions{DNSName: tt.wantCN, Roots: certPool(t, signCAPath)}
			if _, err := leaf.Verify(opts); err != nil {
				t.Errorf("leaf does not chain to -signca= CA: %v", err)
			}
			mustEcho(t, conn, "hello over mitm tls")
		})
	}
}
