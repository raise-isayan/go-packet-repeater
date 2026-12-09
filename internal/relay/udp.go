package relay

import (
	"context"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/dtls/v3"

	"gopr/internal/config"
	"gopr/internal/logx"
)

// udpSessionIdleTimeout is how long a client's UDP "session" (the mapping
// from client address to the outbound connection toward Target) is kept
// alive without traffic before it is torn down.
const udpSessionIdleTimeout = 2 * time.Minute

const udpBufferSize = 64 * 1024

// udpDTLSQueueLen is how many client packets a DTLS-originating session
// buffers while its handshake with Target is still in progress; packets
// beyond that are dropped, as an overloaded UDP path would.
const udpDTLSQueueLen = 64

// udpSession tracks the connection used to relay one client's traffic to
// Target, and back again. sent/recv are updated from multiple goroutines
// (the main receive loop, writeUDPSession and relayUDPReplies), hence
// atomic.
type udpSession struct {
	conn net.Conn // connected socket toward Target: plain UDP, or DTLS when Target.SSL
	// out, when non-nil (DTLS toward Target), queues client packets for
	// writeUDPSession instead of the main loop writing them inline: a DTLS
	// Write blocks on the handshake, which must not stall every other
	// client's traffic.
	out       chan []byte
	done      chan struct{} // closed once the session is torn down
	closeOnce sync.Once
	last      time.Time
	sent      atomic.Int64
	recv      atomic.Int64
}

// close tears the session down exactly once: closing conn unblocks
// relayUDPReplies, closing done stops writeUDPSession.
func (s *udpSession) close() {
	s.closeOnce.Do(func() {
		s.conn.Close()
		close(s.done)
	})
}

// serveUDP listens for UDP packets on cfg.Listen and forwards each client's
// traffic to cfg.Target over its own outbound UDP socket, relaying replies
// back to the originating client address. When cfg.Target.SSL is set,
// each session's outbound socket is DTLS-wrapped (encode: plaintext ->
// DTLS). When cfg.Listen.SSL is set, it delegates to serveUDPDTLS instead:
// DTLS is connection-oriented (a handshake per client, demultiplexed by
// pion), which doesn't fit this function's plaintext client-address session
// map.
func serveUDP(ctx context.Context, cfg *config.Config, log *logx.Logger) error {
	if cfg.Listen.SSL {
		return serveUDPDTLS(ctx, cfg, log)
	}

	var targetDTLS *dtls.Config
	var targetUDPAddr *net.UDPAddr
	if cfg.Target.SSL {
		var err error
		if targetDTLS, err = clientDTLSConfig(cfg); err != nil {
			return err
		}
		if targetUDPAddr, err = net.ResolveUDPAddr("udp", cfg.Target.Addr); err != nil {
			return err
		}
	}

	listenAddr, err := net.ResolveUDPAddr("udp", cfg.Listen.Addr)
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp", listenAddr)
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		conn.Close()
	}()

	log.Print("udp: listening on %s -> %s", cfg.Listen.Addr, cfg.Target.Addr)

	var mu sync.Mutex
	sessions := make(map[string]*udpSession)

	stop := make(chan struct{})
	defer close(stop)
	go reapUDPSessions(stop, &mu, sessions, log)

	buf := make([]byte, udpBufferSize)
	for {
		n, clientAddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-ctx.Done():
				return nil
			default:
				return err
			}
		}

		// key doubles as the diagnostic label ("udp <clientAddr>"); no
		// eager formatting happens here so the hot path stays allocation-
		// free when no -d/-v is active.
		key := clientAddr.String()
		mu.Lock()
		sess, ok := sessions[key]
		if !ok {
			var targetConn net.Conn
			var err error
			if targetDTLS != nil {
				// dtls.Dial only sets up the socket; the handshake happens
				// in writeUDPSession, off this loop.
				targetConn, err = dtls.Dial("udp", targetUDPAddr, targetDTLS)
			} else {
				targetConn, err = net.Dial("udp", cfg.Target.Addr)
			}
			if err != nil {
				mu.Unlock()
				log.Error("udp: %s: dial %s: %v", key, cfg.Target.Addr, err)
				continue
			}
			sess = &udpSession{conn: targetConn, done: make(chan struct{}), last: time.Now()}
			if targetDTLS != nil {
				sess.out = make(chan []byte, udpDTLSQueueLen)
				go writeUDPSession(sess, key, log)
			}
			sessions[key] = sess
			log.Warn("udp %s: session created (-> %s)", key, cfg.Target.Addr)
			go relayUDPReplies(conn, sess, clientAddr, &mu, sessions, key, log)
		}
		sess.last = time.Now()
		mu.Unlock()

		if log.Verbose() {
			log.Data("udp "+key, true, buf[:n])
		}
		log.Debug("udp %s: -> %d bytes", key, n)

		if sess.out != nil {
			select {
			case sess.out <- append([]byte(nil), buf[:n]...):
			default:
				log.Debug("udp %s: send queue full, dropped %d bytes", key, n)
			}
			continue
		}
		if _, err := sess.conn.Write(buf[:n]); err != nil {
			log.Error("udp: %s: write to target: %v", key, err)
			continue
		}
		sess.sent.Add(int64(n))
	}
}

// writeUDPSession drains sess.out toward Target for a DTLS-originating
// session (see udpSession.out), until the session is torn down or a write
// fails (e.g. the DTLS handshake was rejected), which tears it down.
func writeUDPSession(sess *udpSession, key string, log *logx.Logger) {
	for {
		select {
		case <-sess.done:
			return
		case pkt := <-sess.out:
			if _, err := sess.conn.Write(pkt); err != nil {
				log.Error("udp: %s: write to target: %v", key, err)
				sess.close()
				return
			}
			sess.sent.Add(int64(len(pkt)))
		}
	}
}

// relayUDPReplies copies packets arriving from Target back to the client
// that owns sess, until the target connection is closed (idle reap) or
// errors out, or a write back to the client fails. Every exit tears the
// session down and drops it from sessions, so the client's next packet
// opens a fresh one: a session left in the map without this goroutine
// would keep accepting client packets (and stay unreaped, since each one
// refreshes sess.last) while its replies went nowhere.
func relayUDPReplies(listenConn *net.UDPConn, sess *udpSession, clientAddr *net.UDPAddr, mu *sync.Mutex, sessions map[string]*udpSession, key string, log *logx.Logger) {
	defer func() {
		mu.Lock()
		if sessions[key] == sess {
			delete(sessions, key)
		}
		mu.Unlock()
		sess.close()
		if log.InfoEnabled() {
			log.Info("udp %s: session closed (sent=%d recv=%d)", key, sess.sent.Load(), sess.recv.Load())
		} else {
			log.Warn("udp %s: session closed", key)
		}
	}()

	buf := make([]byte, udpBufferSize)
	for {
		n, err := sess.conn.Read(buf)
		if err != nil {
			return
		}

		if log.Verbose() {
			log.Data("udp "+key, false, buf[:n])
		}
		log.Debug("udp %s: <- %d bytes", key, n)
		sess.recv.Add(int64(n))

		mu.Lock()
		sess.last = time.Now()
		mu.Unlock()
		if _, err := listenConn.WriteToUDP(buf[:n], clientAddr); err != nil {
			log.Error("udp: %s: write to client: %v", key, err)
			return
		}
	}
}

func reapUDPSessions(stop <-chan struct{}, mu *sync.Mutex, sessions map[string]*udpSession, log *logx.Logger) {
	ticker := time.NewTicker(udpSessionIdleTimeout / 2)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			mu.Lock()
			now := time.Now()
			for key, sess := range sessions {
				if now.Sub(sess.last) > udpSessionIdleTimeout {
					sess.close()
					delete(sessions, key)
					log.Warn("udp %s: session reaped (idle %s)", key, udpSessionIdleTimeout)
				}
			}
			mu.Unlock()
		}
	}
}

// serveUDPDTLS listens for DTLS connections on cfg.Listen (decode: DTLS ->
// plaintext) and forwards each one to cfg.Target, optionally DTLS-wrapped
// itself (encode: plaintext -> DTLS) when cfg.Target.SSL is set. Unlike
// serveUDP, no client-address session map is needed: pion's DTLS listener
// already demultiplexes clients by source address during the handshake and
// hands back one net.Conn per client, mirroring serveTCP/handleTCPConn.
func serveUDPDTLS(ctx context.Context, cfg *config.Config, log *logx.Logger) error {
	dtlsCfg, err := serverDTLSConfig(cfg)
	if err != nil {
		return err
	}
	listenAddr, err := net.ResolveUDPAddr("udp", cfg.Listen.Addr)
	if err != nil {
		return err
	}
	ln, err := dtls.Listen("udp", listenAddr, dtlsCfg)
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		ln.Close()
	}()

	log.Print("udp+dtls: listening on %s -> %s", cfg.Listen.Addr, cfg.Target.Addr)
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return nil
			default:
				return err
			}
		}
		go handleUDPDTLSConn(conn, cfg, log)
	}
}

func handleUDPDTLSConn(src net.Conn, cfg *config.Config, log *logx.Logger) {
	defer src.Close()

	label := fmt.Sprintf("udp+dtls %s", src.RemoteAddr())
	log.Warn("%s: accepted", label)
	start := time.Now()

	var dst net.Conn
	var err error
	if cfg.Target.SSL {
		dtlsCfg, cfgErr := clientDTLSConfig(cfg)
		if cfgErr != nil {
			log.Error("udp+dtls: %s: %v", src.RemoteAddr(), cfgErr)
			return
		}
		targetAddr, resolveErr := net.ResolveUDPAddr("udp", cfg.Target.Addr)
		if resolveErr != nil {
			log.Error("udp+dtls: %s: resolve target %s: %v", src.RemoteAddr(), cfg.Target.Addr, resolveErr)
			return
		}
		dst, err = dtls.Dial("udp", targetAddr, dtlsCfg)
	} else {
		dst, err = net.Dial("udp", cfg.Target.Addr)
	}
	if err != nil {
		log.Error("udp+dtls: %s: dial %s: %v", src.RemoteAddr(), cfg.Target.Addr, err)
		return
	}
	defer dst.Close()

	log.Info("%s: connected to %s", label, cfg.Target.Addr)

	sent, recv := pipeConn(log, label, src, dst)
	if log.InfoEnabled() {
		log.Info("%s: closed (sent=%d recv=%d duration=%s)", label, sent, recv, time.Since(start).Round(time.Millisecond))
	} else {
		log.Warn("%s: closed", label)
	}
}
