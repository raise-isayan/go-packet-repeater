package relay

import (
	"bytes"
	"context"
	"fmt"
	"net"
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
