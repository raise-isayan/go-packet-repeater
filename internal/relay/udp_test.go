package relay

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"gopr/internal/config"
	"gopr/internal/logx"
)

// udpRoundTrip sends payload to addr over plain UDP and returns the first
// reply, retrying the send to absorb the race between the relay goroutine
// starting and its listener binding (an unanswered datagram is just lost).
func udpRoundTrip(t *testing.T, addr string, payload []byte) []byte {
	t.Helper()
	conn, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer conn.Close()

	buf := make([]byte, 1024)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := conn.Write(payload); err != nil {
			t.Fatalf("Write: %v", err)
		}
		conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, err := conn.Read(buf)
		if err == nil {
			return buf[:n]
		}
	}
	t.Fatalf("no UDP reply from %s", addr)
	return nil
}

// TestServeUDPPlain covers "gopr <target> 8888/udp": plaintext UDP in,
// plaintext UDP out.
func TestServeUDPPlain(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	targetAddr := fmt.Sprintf("127.0.0.1:%d", freeUDPPort(t))
	runPlaintextUDPEcho(t, ctx, targetAddr)

	listenAddr := fmt.Sprintf("127.0.0.1:%d", freeUDPPort(t))
	cfg := &config.Config{
		Listen: config.Endpoint{Addr: listenAddr, UDP: true},
		Target: config.Endpoint{Addr: targetAddr, UDP: true},
	}
	go serveUDP(ctx, cfg, logx.New(logx.LevelDebug, false))

	payload := []byte("hello over udp")
	if got := udpRoundTrip(t, listenAddr, payload); !bytes.Equal(got, payload) {
		t.Errorf("echoed payload = %q, want %q", got, payload)
	}
}

// TestServeUDPEncodeOnly covers "gopr <target>/ssl 8888/udp": plaintext UDP
// in, DTLS originated toward target (README: /ssl secures whichever of
// TCP/UDP are active, regardless of where /udp was declared).
func TestServeUDPEncodeOnly(t *testing.T) {
	dir := t.TempDir()
	certPath := writeLeafCert(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	targetAddr := fmt.Sprintf("127.0.0.1:%d", freeUDPPort(t))
	runDTLSEcho(t, ctx, targetAddr, certPath)

	listenAddr := fmt.Sprintf("127.0.0.1:%d", freeUDPPort(t))
	cfg := &config.Config{
		Listen:    config.Endpoint{Addr: listenAddr, UDP: true},
		Target:    config.Endpoint{Addr: targetAddr, UDP: true, SSL: true},
		ClientTLS: config.ClientTLSConfig{Verify: false},
	}
	go serveUDP(ctx, cfg, logx.New(logx.LevelDebug, false))

	payload := []byte("hello plaintext to dtls")
	if got := udpRoundTrip(t, listenAddr, payload); !bytes.Equal(got, payload) {
		t.Errorf("echoed payload = %q, want %q", got, payload)
	}
}

// TestRelayUDPRepliesClientWriteErrorTearsDown checks that when relaying a
// reply back to the client fails, the session is closed and dropped from
// the session map. Left in place without its reply goroutine, it would keep
// forwarding the client's packets (and never be reaped, since each packet
// refreshes sess.last) while every reply was silently lost.
func TestRelayUDPRepliesClientWriteErrorTearsDown(t *testing.T) {
	target, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen target: %v", err)
	}
	defer target.Close()

	targetConn, err := net.Dial("udp", target.LocalAddr().String())
	if err != nil {
		t.Fatalf("dial target: %v", err)
	}

	// A closed listener makes every WriteToUDP back to the client fail.
	listenConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	listenConn.Close()

	clientAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}
	key := clientAddr.String()
	sess := &udpSession{conn: targetConn, done: make(chan struct{}), last: time.Now()}
	var mu sync.Mutex
	sessions := map[string]*udpSession{key: sess}

	go relayUDPReplies(listenConn, sess, clientAddr, &mu, sessions, key, logx.New(logx.LevelError, false))

	// Target replies; relaying it to the client fails.
	if _, err := target.WriteToUDP([]byte("reply"), targetConn.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatalf("target write: %v", err)
	}

	select {
	case <-sess.done:
	case <-time.After(3 * time.Second):
		t.Fatal("session not closed after client write error")
	}
	mu.Lock()
	_, ok := sessions[key]
	mu.Unlock()
	if ok {
		t.Error("session still registered after client write error")
	}
}
