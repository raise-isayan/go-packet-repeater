package proxy

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"

	"gopr/internal/config"
)

// freeTCPAddr returns a currently-unused 127.0.0.1 TCP address.
func freeTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

// dialWithRetry dials addr, retrying while the proxy's listener is still
// coming up.
func dialWithRetry(t *testing.T, addr string) net.Conn {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		conn, err := net.Dial("tcp", addr)
		if err == nil {
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			return conn
		}
		if time.Now().After(deadline) {
			t.Fatalf("dialing %s: %v", addr, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// startUntilEOFServer starts a TCP server that reads its client's entire
// request up to EOF (i.e. until the client half-closes) and only then
// replies with "got:<request>" and closes. A relay that fails to propagate
// the client's half-close leaves this server waiting forever.
func startUntilEOFServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				req, err := io.ReadAll(c)
				if err != nil {
					return
				}
				c.Write(append([]byte("got:"), req...))
			}(conn)
		}
	}()
	return ln.Addr().String()
}

// halfCloseRoundTrip sends payload over an established tunnel, half-closes
// the write side, and returns everything the far end sends back.
func halfCloseRoundTrip(t *testing.T, conn net.Conn, r io.Reader, payload string) string {
	t.Helper()
	if _, err := conn.Write([]byte(payload)); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("reading tunneled reply: %v", err)
	}
	return string(got)
}

func startRunHTTP(t *testing.T, cfg *config.Config) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	cfg.Listen.Addr = freeTCPAddr(t)
	go RunHTTP(ctx, cfg)
	return cfg.Listen.Addr
}

func startRunSOCKS(t *testing.T, cfg *config.Config) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	cfg.Listen.Addr = freeTCPAddr(t)
	go RunSOCKS(ctx, cfg)
	return cfg.Listen.Addr
}

// TestRunHTTPDirectForward covers "gopr proxy 8888" for a plain
// (non-CONNECT) HTTP request: forwarded to the origin with hop-by-hop
// headers stripped.
func TestRunHTTPDirectForward(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" {
			t.Errorf("Proxy-Authorization leaked to origin")
		}
		fmt.Fprintf(w, "origin saw %s %s", r.Method, r.URL.Path)
	}))
	defer origin.Close()

	proxyAddr := startRunHTTP(t, &config.Config{Mode: config.ModeHTTPProxy, UpstreamKind: config.ModeHTTPProxy})
	dialWithRetry(t, proxyAddr).Close()

	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: proxyAddr})}}
	req, _ := http.NewRequest(http.MethodGet, origin.URL+"/hello", nil)
	req.Header.Set("Proxy-Authorization", "Basic Zm9vOmJhcg==")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET via proxy: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != "origin saw GET /hello" {
		t.Errorf("got %s %q, want 200 %q", resp.Status, body, "origin saw GET /hello")
	}
}

// TestRunHTTPDirectForwardRejectsRelativeURI checks that a request that
// isn't proxy-form (absolute URI) is refused rather than looped back.
func TestRunHTTPDirectForwardRejectsRelativeURI(t *testing.T) {
	proxyAddr := startRunHTTP(t, &config.Config{Mode: config.ModeHTTPProxy, UpstreamKind: config.ModeHTTPProxy})
	conn := dialWithRetry(t, proxyAddr)
	defer conn.Close()

	fmt.Fprintf(conn, "GET /relative HTTP/1.1\r\nHost: example.com\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("reading response: %v", err)
	}
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %s, want 400", resp.Status)
	}
}

// TestRunHTTPDirectConnect covers an HTTP CONNECT tunnel on "gopr proxy
// 8888", including propagation of the client's half-close to the
// destination.
func TestRunHTTPDirectConnect(t *testing.T) {
	target := startUntilEOFServer(t)
	proxyAddr := startRunHTTP(t, &config.Config{Mode: config.ModeHTTPProxy, UpstreamKind: config.ModeHTTPProxy})
	conn := dialWithRetry(t, proxyAddr)
	defer conn.Close()

	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("reading CONNECT response: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %s, want 200", resp.Status)
	}
	if got := halfCloseRoundTrip(t, conn, br, "ping"); got != "got:ping" {
		t.Errorf("tunneled reply = %q, want %q", got, "got:ping")
	}
}

// TestRunHTTPDirectConnectUnreachable checks that a CONNECT to a
// destination that can't be dialed is answered with 502.
func TestRunHTTPDirectConnectUnreachable(t *testing.T) {
	dead := freeTCPAddr(t) // nothing listens here any more
	proxyAddr := startRunHTTP(t, &config.Config{Mode: config.ModeHTTPProxy, UpstreamKind: config.ModeHTTPProxy})
	conn := dialWithRetry(t, proxyAddr)
	defer conn.Close()

	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", dead, dead)
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("reading CONNECT response: %v", err)
	}
	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("status = %s, want 502", resp.Status)
	}
}

// socks5Connect performs a "no auth" SOCKS5 greeting and a CONNECT for
// (atyp, addr, port) on conn and returns the reply code.
func socks5Connect(t *testing.T, conn net.Conn, atyp byte, addr []byte, port uint16) byte {
	t.Helper()
	if _, err := conn.Write([]byte{socksVersion5, 1, socksAuthNone}); err != nil {
		t.Fatal(err)
	}
	sel := make([]byte, 2)
	if _, err := io.ReadFull(conn, sel); err != nil {
		t.Fatalf("reading method selection: %v", err)
	}
	if sel[0] != socksVersion5 || sel[1] != socksAuthNone {
		t.Fatalf("method selection = %v, want [5 0]", sel)
	}
	req := []byte{socksVersion5, socksCmdConnect, 0, atyp}
	if atyp == socksAtypDomain {
		req = append(req, byte(len(addr)))
	}
	req = append(req, addr...)
	req = binary.BigEndian.AppendUint16(req, port)
	if _, err := conn.Write(req); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("reading CONNECT reply: %v", err)
	}
	return reply[1]
}

// TestRunSOCKS5Direct covers "gopr socks 8888" with IPv4, IPv6, and
// domain-name destinations, including half-close propagation.
func TestRunSOCKS5Direct(t *testing.T) {
	target := startUntilEOFServer(t)
	_, portStr, _ := net.SplitHostPort(target)
	port, _ := strconv.Atoi(portStr)

	tests := []struct {
		name string
		atyp byte
		addr []byte
	}{
		{"IPv4", socksAtypIPv4, net.ParseIP("127.0.0.1").To4()},
		{"domain", socksAtypDomain, []byte("localhost")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			proxyAddr := startRunSOCKS(t, &config.Config{Mode: config.ModeSOCKSProxy, UpstreamKind: config.ModeSOCKSProxy})
			conn := dialWithRetry(t, proxyAddr)
			defer conn.Close()

			if rep := socks5Connect(t, conn, tt.atyp, tt.addr, uint16(port)); rep != socksReplySucceeded {
				t.Fatalf("CONNECT reply = %d, want succeeded", rep)
			}
			if got := halfCloseRoundTrip(t, conn, conn, "ping"); got != "got:ping" {
				t.Errorf("tunneled reply = %q, want %q", got, "got:ping")
			}
		})
	}
}

// TestRunSOCKS5DirectIPv6 covers an IPv6 (ATYP 4) destination, skipped
// when the host has no IPv6 loopback.
func TestRunSOCKS5DirectIPv6(t *testing.T) {
	ln, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			c.Write([]byte("v6"))
			c.Close()
		}
	}()

	proxyAddr := startRunSOCKS(t, &config.Config{Mode: config.ModeSOCKSProxy, UpstreamKind: config.ModeSOCKSProxy})
	conn := dialWithRetry(t, proxyAddr)
	defer conn.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	if rep := socks5Connect(t, conn, socksAtypIPv6, net.ParseIP("::1").To16(), uint16(port)); rep != socksReplySucceeded {
		t.Fatalf("CONNECT reply = %d, want succeeded", rep)
	}
	got, _ := io.ReadAll(conn)
	if string(got) != "v6" {
		t.Errorf("tunneled reply = %q, want %q", got, "v6")
	}
}

// TestRunSOCKS5RejectsNonConnect checks the README's "only CONNECT (no
// BIND, no UDP ASSOCIATE)" limit: a BIND request gets "command not
// supported".
func TestRunSOCKS5RejectsNonConnect(t *testing.T) {
	proxyAddr := startRunSOCKS(t, &config.Config{Mode: config.ModeSOCKSProxy, UpstreamKind: config.ModeSOCKSProxy})
	conn := dialWithRetry(t, proxyAddr)
	defer conn.Close()

	conn.Write([]byte{socksVersion5, 1, socksAuthNone})
	io.ReadFull(conn, make([]byte, 2))
	const cmdBind = 0x02
	conn.Write([]byte{socksVersion5, cmdBind, 0, socksAtypIPv4, 127, 0, 0, 1, 0, 80})
	reply := make([]byte, 10)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("reading reply: %v", err)
	}
	if reply[1] != socksReplyCmdNotSupport {
		t.Errorf("reply code = %d, want %d (command not supported)", reply[1], socksReplyCmdNotSupport)
	}
}

// TestRunSOCKS5RejectsAuthOnlyClient checks that gopr's SOCKS5 frontend,
// which offers only "no authentication", refuses a client that offers only
// username/password.
func TestRunSOCKS5RejectsAuthOnlyClient(t *testing.T) {
	proxyAddr := startRunSOCKS(t, &config.Config{Mode: config.ModeSOCKSProxy, UpstreamKind: config.ModeSOCKSProxy})
	conn := dialWithRetry(t, proxyAddr)
	defer conn.Close()

	conn.Write([]byte{socksVersion5, 1, socksAuthUserPass})
	sel := make([]byte, 2)
	if _, err := io.ReadFull(conn, sel); err != nil {
		t.Fatalf("reading method selection: %v", err)
	}
	if sel[1] != socksAuthNoAcceptable {
		t.Errorf("method = %#x, want %#x (no acceptable methods)", sel[1], socksAuthNoAcceptable)
	}
}

// TestRunSOCKS5DirectUnreachable checks that a CONNECT to a destination
// that can't be dialed gets a general-failure reply.
func TestRunSOCKS5DirectUnreachable(t *testing.T) {
	dead := freeTCPAddr(t)
	_, portStr, _ := net.SplitHostPort(dead)
	port, _ := strconv.Atoi(portStr)

	proxyAddr := startRunSOCKS(t, &config.Config{Mode: config.ModeSOCKSProxy, UpstreamKind: config.ModeSOCKSProxy})
	conn := dialWithRetry(t, proxyAddr)
	defer conn.Close()
	if rep := socks5Connect(t, conn, socksAtypIPv4, net.ParseIP("127.0.0.1").To4(), uint16(port)); rep != socksReplyGeneralFail {
		t.Errorf("CONNECT reply = %d, want %d (general failure)", rep, socksReplyGeneralFail)
	}
}

// TestRunSOCKS4ADirectDomain covers "gopr socks4 8888" with a SOCKS4A
// hostname destination, via the real listener.
func TestRunSOCKS4ADirectDomain(t *testing.T) {
	target := startUntilEOFServer(t)
	_, portStr, _ := net.SplitHostPort(target)
	port, _ := strconv.Atoi(portStr)

	proxyAddr := startRunSOCKS(t, &config.Config{Mode: config.ModeSOCKS4Proxy, UpstreamKind: config.ModeSOCKS4Proxy})
	conn := dialWithRetry(t, proxyAddr)
	defer conn.Close()

	if _, err := conn.Write(socks4Request("localhost", uint16(port))); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 8)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("reading reply: %v", err)
	}
	if reply[1] != socks4ReplyGranted {
		t.Fatalf("reply code = %d, want %d (granted)", reply[1], socks4ReplyGranted)
	}
	if got := halfCloseRoundTrip(t, conn, conn, "ping"); got != "got:ping" {
		t.Errorf("tunneled reply = %q, want %q", got, "got:ping")
	}
}

// TestNewForwardTransportDirectIgnoresEnvProxy checks that "gopr proxy
// 8888" dials plain requests directly even when HTTP_PROXY/HTTPS_PROXY are
// set in gopr's environment.
func TestNewForwardTransportDirectIgnoresEnvProxy(t *testing.T) {
	tr, ok := newForwardTransport("", config.ModeHTTPProxy, config.ForwardAuthConfig{}).(*http.Transport)
	if !ok {
		t.Fatalf("direct transport is %T, want *http.Transport", tr)
	}
	if tr.Proxy != nil {
		t.Error("direct transport has a Proxy func; it would honor HTTP_PROXY/HTTPS_PROXY")
	}
}

// startHalfClosingHTTPConnectUpstream starts a minimal upstream HTTP proxy
// that answers CONNECT by dialing the requested host and relaying in both
// directions, propagating half-closes.
func startHalfClosingHTTPConnectUpstream(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					return
				}
				dst, err := net.Dial("tcp", req.Host)
				if err != nil {
					fmt.Fprint(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
					return
				}
				defer dst.Close()
				fmt.Fprint(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
				done := make(chan struct{})
				go func() {
					io.Copy(dst, br)
					dst.(*net.TCPConn).CloseWrite()
					close(done)
				}()
				io.Copy(c, dst)
				c.(*net.TCPConn).CloseWrite()
				<-done
			}(conn)
		}
	}()
	return ln.Addr().String()
}

// TestHalfCloseThroughUpstreamHTTPProxy covers half-close propagation when
// the tunnel itself runs through an upstream HTTP proxy, for both an HTTP
// frontend ("gopr host:port/proxy 8888") and a SOCKS5 frontend converted to
// it ("gopr host:port/proxy 8888/socks").
func TestHalfCloseThroughUpstreamHTTPProxy(t *testing.T) {
	target := startUntilEOFServer(t)
	upstream := startHalfClosingHTTPConnectUpstream(t)

	t.Run("HTTP frontend", func(t *testing.T) {
		proxyAddr := startRunHTTP(t, &config.Config{Mode: config.ModeHTTPProxy, UpstreamKind: config.ModeHTTPProxy, UpstreamAddr: upstream})
		conn := dialWithRetry(t, proxyAddr)
		defer conn.Close()

		fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("CONNECT: %v %v", resp, err)
		}
		if got := halfCloseRoundTrip(t, conn, br, "ping"); got != "got:ping" {
			t.Errorf("tunneled reply = %q, want %q", got, "got:ping")
		}
	})

	t.Run("SOCKS5 frontend", func(t *testing.T) {
		_, portStr, _ := net.SplitHostPort(target)
		port, _ := strconv.Atoi(portStr)
		proxyAddr := startRunSOCKS(t, &config.Config{Mode: config.ModeSOCKSProxy, UpstreamKind: config.ModeHTTPProxy, UpstreamAddr: upstream})
		conn := dialWithRetry(t, proxyAddr)
		defer conn.Close()

		if rep := socks5Connect(t, conn, socksAtypIPv4, net.ParseIP("127.0.0.1").To4(), uint16(port)); rep != socksReplySucceeded {
			t.Fatalf("CONNECT reply = %d, want succeeded", rep)
		}
		if got := halfCloseRoundTrip(t, conn, conn, "ping"); got != "got:ping" {
			t.Errorf("tunneled reply = %q, want %q", got, "got:ping")
		}
	})
}
