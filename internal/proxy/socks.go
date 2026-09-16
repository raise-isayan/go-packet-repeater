package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	"gopr/internal/config"
	"gopr/internal/logx"
)

// RunSOCKS starts a SOCKS proxy on cfg.Listen.Addr, speaking SOCKS5 or
// SOCKS4/4a to clients depending on cfg.Mode (ModeSOCKSProxy vs
// ModeSOCKS4Proxy). Only the CONNECT command is supported (no BIND, no UDP
// ASSOCIATE); the SOCKS5 frontend offers "no authentication" as its sole
// method, and the SOCKS4 frontend ignores the USERID field it's handed (no
// authentication of any kind) -- sufficient for gopr's TCP relaying use
// case. cfg.LogLevel/cfg.Verbose select diagnostic detail and data dumping
// (-d/-v), same as forwarding mode.
//
// When cfg.UpstreamAddr is set (<target> was "<host:port>/proxy",
// "<host:port>/socks", or "<host:port>/socks4"), every accepted CONNECT is
// relayed through that upstream proxy/SOCKS server instead of being dialed
// directly, chosen by cfg.UpstreamKind: ModeSOCKSProxy issues a SOCKS5
// CONNECT to the upstream (see dialUpstreamSOCKS), ModeSOCKS4Proxy a
// SOCKS4/4a CONNECT (see dialUpstreamSOCKS4), ModeHTTPProxy an HTTP CONNECT
// instead (see dialUpstreamConnect in http.go). This lets <listen> speak
// one SOCKS wire version (or HTTP CONNECT) to clients while <target> chains
// to a differently-protocoled backend, converting between them (SKILL.md's
// "Proxy変換"); cfg.UpstreamKind == cfg.Mode reproduces the original,
// non-converting behavior.
func RunSOCKS(ctx context.Context, cfg *config.Config) error {
	log := logx.New(logx.Level(cfg.LogLevel), cfg.Verbose)
	addr := cfg.Listen.Addr
	upstream := cfg.UpstreamAddr
	backendKind := cfg.UpstreamKind
	auth := cfg.ForwardAuth

	frontendVersion := byte(socksVersion5)
	if cfg.Mode == config.ModeSOCKS4Proxy {
		frontendVersion = socksVersion4
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		ln.Close()
	}()

	proto := proxyKindLabel(cfg.Mode)
	if upstream != "" {
		log.Print("%s proxy: listening on %s, forwarding via upstream %s %s", proto, addr, proxyKindLabel(backendKind), upstream)
	} else {
		log.Print("%s proxy: listening on %s", proto, addr)
	}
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
		go handleSOCKSConn(conn, log, frontendVersion, upstream, backendKind, auth)
	}
}

// proxyKindLabel names a proxy/socks Mode for log messages: "proxy" for
// ModeHTTPProxy, "socks5" for ModeSOCKSProxy, "socks4" for
// ModeSOCKS4Proxy.
func proxyKindLabel(m config.Mode) string {
	switch m {
	case config.ModeHTTPProxy:
		return "proxy"
	case config.ModeSOCKS4Proxy:
		return "socks4"
	default:
		return "socks5"
	}
}

const (
	socksVersion5 = 0x05
	socksVersion4 = 0x04

	socksAuthNone           = 0x00
	socksAuthUserPass       = 0x02
	socksAuthNoAcceptable   = 0xFF
	socksUserPassVersion    = 0x01
	socksUserPassSuccess    = 0x00
	socksCmdConnect         = 0x01
	socksAtypIPv4           = 0x01
	socksAtypDomain         = 0x03
	socksAtypIPv6           = 0x04
	socksReplySucceeded     = 0x00
	socksReplyGeneralFail   = 0x01
	socksReplyCmdNotSupport = 0x07
	socksReplyAtypNotSupp   = 0x08

	// socks4CmdConnect is SOCKS4/4a's CD byte for a CONNECT request (its
	// only supported command here, mirroring socksCmdConnect for SOCKS5).
	socks4CmdConnect = 0x01
	// socks4ReplyGranted/socks4ReplyRejected are SOCKS4/4a's CD reply
	// codes ("request granted"/"request rejected or failed"); unlike
	// SOCKS5 there is no finer-grained failure taxonomy.
	socks4ReplyGranted  = 90
	socks4ReplyRejected = 91
)

// handleSOCKSConn serves one accepted SOCKS connection, speaking SOCKS5 or
// SOCKS4/4a to the client according to frontendVersion (socksVersion5 or
// socksVersion4, chosen by RunSOCKS from cfg.Mode), and dialing the
// requested destination according to backendKind and upstream exactly as
// RunSOCKS's doc comment describes.
func handleSOCKSConn(conn net.Conn, log *logx.Logger, frontendVersion byte, upstream string, backendKind config.Mode, auth config.ForwardAuthConfig) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))

	protoLabel := "socks5"
	if frontendVersion == socksVersion4 {
		protoLabel = "socks4"
	}
	label := fmt.Sprintf("%s %s", protoLabel, conn.RemoteAddr())
	log.Warn("%s: accepted", label)
	start := time.Now()

	var target string
	var err error
	if frontendVersion == socksVersion4 {
		target, err = socksReadRequest4(conn)
	} else {
		if err = socksHandshake(conn); err != nil {
			log.Error("socks: %s: handshake: %v", conn.RemoteAddr(), err)
			return
		}
		target, err = socksReadRequest(conn)
	}
	if err != nil {
		log.Error("%s: %s: request: %v", protoLabel, conn.RemoteAddr(), err)
		return
	}

	var dst net.Conn
	switch {
	case upstream == "":
		dst, err = net.DialTimeout("tcp", target, 10*time.Second)
	case backendKind == config.ModeHTTPProxy:
		dst, err = dialUpstreamConnect(upstream, target, auth)
	case backendKind == config.ModeSOCKS4Proxy:
		dst, err = dialUpstreamSOCKS4(upstream, target, auth)
	default:
		dst, err = dialUpstreamSOCKS(upstream, target, auth)
	}
	if err != nil {
		log.Error("%s: %s: dial %s: %v", protoLabel, conn.RemoteAddr(), target, err)
		if frontendVersion == socksVersion4 {
			socksWriteReply4(conn, socks4ReplyRejected)
		} else {
			socksWriteReply(conn, socksReplyGeneralFail)
		}
		return
	}
	defer dst.Close()

	if frontendVersion == socksVersion4 {
		err = socksWriteReply4(conn, socks4ReplyGranted)
	} else {
		err = socksWriteReply(conn, socksReplySucceeded)
	}
	if err != nil {
		return
	}
	log.Info("%s: connected to %s", label, target)

	conn.SetDeadline(time.Time{})
	sent, recv := pipeSOCKS(log, label, conn, dst)
	if log.InfoEnabled() {
		log.Info("%s: closed (sent=%d recv=%d duration=%s)", label, sent, recv, time.Since(start).Round(time.Millisecond))
	} else {
		log.Warn("%s: closed", label)
	}
}

func socksHandshake(conn net.Conn) error {
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return err
	}
	if hdr[0] != socksVersion5 {
		return fmt.Errorf("unsupported SOCKS version %d", hdr[0])
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return err
	}
	for _, m := range methods {
		if m == socksAuthNone {
			_, err := conn.Write([]byte{socksVersion5, socksAuthNone})
			return err
		}
	}
	conn.Write([]byte{socksVersion5, socksAuthNoAcceptable})
	return errors.New("no acceptable authentication method")
}

func socksReadRequest(conn net.Conn) (string, error) {
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return "", err
	}
	if hdr[0] != socksVersion5 {
		return "", fmt.Errorf("unsupported SOCKS version %d", hdr[0])
	}
	if hdr[1] != socksCmdConnect {
		socksWriteReply(conn, socksReplyCmdNotSupport)
		return "", fmt.Errorf("unsupported command %d (only CONNECT is supported)", hdr[1])
	}

	var host string
	switch hdr[3] {
	case socksAtypIPv4:
		b := make([]byte, 4)
		if _, err := io.ReadFull(conn, b); err != nil {
			return "", err
		}
		host = net.IP(b).String()
	case socksAtypIPv6:
		b := make([]byte, 16)
		if _, err := io.ReadFull(conn, b); err != nil {
			return "", err
		}
		host = net.IP(b).String()
	case socksAtypDomain:
		lenBuf := make([]byte, 1)
		if _, err := io.ReadFull(conn, lenBuf); err != nil {
			return "", err
		}
		b := make([]byte, lenBuf[0])
		if _, err := io.ReadFull(conn, b); err != nil {
			return "", err
		}
		host = string(b)
	default:
		socksWriteReply(conn, socksReplyAtypNotSupp)
		return "", fmt.Errorf("unsupported address type %d", hdr[3])
	}

	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(conn, portBuf); err != nil {
		return "", err
	}
	port := binary.BigEndian.Uint16(portBuf)

	return net.JoinHostPort(host, strconv.Itoa(int(port))), nil
}

func socksWriteReply(conn net.Conn, replyCode byte) error {
	// BND.ADDR/BND.PORT are not meaningful for this proxy; report the
	// wildcard address as most minimal SOCKS5 servers do.
	reply := []byte{socksVersion5, replyCode, 0x00, socksAtypIPv4, 0, 0, 0, 0, 0, 0}
	_, err := conn.Write(reply)
	return err
}

// socksReadRequest4 reads one SOCKS4/4a CONNECT request from conn and
// returns its "host:port" target. Unlike SOCKS5, SOCKS4 has no separate
// method-negotiation phase (see socksHandshake) -- the wire format is a
// single message: VN(1)=4 CD(1) DSTPORT(2) DSTIP(4) USERID(0-terminated)
// [DSTDOMAIN(0-terminated), present only under the SOCKS4A extension, see
// below]. USERID is read and discarded: gopr's SOCKS4 frontend performs no
// authentication of its own (mirroring socksHandshake's "no authentication"
// SOCKS5 method).
//
// SOCKS4 proper can only address an IPv4 host directly. SOCKS4A (a
// widely-implemented, de facto extension) layers hostname support on top:
// a client that wants to send a domain name sets DSTIP to the "invalid
// address" form 0.0.0.x (x != 0) and appends the domain, 0-terminated,
// after USERID; that convention is honored here so gopr's SOCKS4 frontend
// accepts hostnames from any SOCKS4A-capable client, not just raw IPv4
// literals.
func socksReadRequest4(conn net.Conn) (string, error) {
	hdr := make([]byte, 8) // VN CD DSTPORT(2) DSTIP(4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return "", err
	}
	if hdr[0] != socksVersion4 {
		return "", fmt.Errorf("unsupported SOCKS version %d (expected 4)", hdr[0])
	}
	if hdr[1] != socks4CmdConnect {
		socksWriteReply4(conn, socks4ReplyRejected)
		return "", fmt.Errorf("unsupported SOCKS4 command %d (only CONNECT is supported)", hdr[1])
	}
	port := binary.BigEndian.Uint16(hdr[2:4])
	ip := hdr[4:8]

	if _, err := socksReadNullTerminated(conn); err != nil { // USERID, ignored
		return "", err
	}

	host := net.IP(ip).String()
	if ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] != 0 {
		domain, err := socksReadNullTerminated(conn)
		if err != nil {
			return "", err
		}
		host = string(domain)
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port))), nil
}

// socksReadNullTerminated reads a SOCKS4/4a null-terminated field (USERID
// or, under SOCKS4A, DSTDOMAIN) byte by byte, since neither carries a
// length prefix on the wire. Bounded at 255 bytes -- generous for both
// fields in practice -- so a client that never sends the terminator can't
// make gopr buffer unboundedly.
func socksReadNullTerminated(conn net.Conn) ([]byte, error) {
	var out []byte
	b := make([]byte, 1)
	for {
		if _, err := io.ReadFull(conn, b); err != nil {
			return nil, err
		}
		if b[0] == 0 {
			return out, nil
		}
		if len(out) >= 255 {
			return nil, errors.New("SOCKS4 field exceeds 255 bytes without a terminator")
		}
		out = append(out, b[0])
	}
}

func socksWriteReply4(conn net.Conn, replyCode byte) error {
	// VN is conventionally 0x00 in a SOCKS4 reply (not the request's 0x04);
	// BND.PORT/BND.ADDR are not meaningful for this proxy, so the wildcard
	// address is reported, as socksWriteReply does for SOCKS5.
	reply := []byte{0x00, replyCode, 0, 0, 0, 0, 0, 0}
	_, err := conn.Write(reply)
	return err
}

// pipeSOCKS relays data bidirectionally between the client (a) and target
// (b) connections, honoring log's -ddd/-v instrumentation. sent is bytes
// a->b, recv is bytes b->a.
func pipeSOCKS(log *logx.Logger, label string, a, b net.Conn) (sent, recv int64) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		recv, _ = logx.Copy(log, label, false, a, b)
		if hc, ok := a.(halfCloser); ok {
			hc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		sent, _ = logx.Copy(log, label, true, b, a)
		if hc, ok := b.(halfCloser); ok {
			hc.CloseWrite()
		}
	}()
	wg.Wait()
	return sent, recv
}

type halfCloser interface {
	CloseWrite() error
}

// dialUpstreamSOCKS dials upstream (a SOCKS5 server address) and issues a
// CONNECT request for target ("host:port"), returning the established
// connection once the upstream reports success. Used by handleSOCKSConn
// when gopr's own SOCKS proxy is chained to an upstream one
// (cfg.UpstreamAddr). When auth is unset, only "no authentication" is
// offered, matching RunSOCKS's own server-side support; when set, only
// username/password (RFC 1929) is offered and negotiated.
func dialUpstreamSOCKS(upstream, target string, auth config.ForwardAuthConfig) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", upstream, 10*time.Second)
	if err != nil {
		return nil, fmt.Errorf("dial upstream socks %s: %w", upstream, err)
	}
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	defer conn.SetDeadline(time.Time{})

	wantMethod := byte(socksAuthNone)
	if auth.User != "" {
		wantMethod = socksAuthUserPass
	}
	if _, err := conn.Write([]byte{socksVersion5, 1, wantMethod}); err != nil {
		conn.Close()
		return nil, fmt.Errorf("upstream socks %s: write greeting: %w", upstream, err)
	}
	methodResp := make([]byte, 2)
	if _, err := io.ReadFull(conn, methodResp); err != nil {
		conn.Close()
		return nil, fmt.Errorf("upstream socks %s: read greeting response: %w", upstream, err)
	}
	if methodResp[0] != socksVersion5 || methodResp[1] != wantMethod {
		conn.Close()
		return nil, fmt.Errorf("upstream socks %s: no acceptable authentication method (server chose %d)", upstream, methodResp[1])
	}

	if wantMethod == socksAuthUserPass {
		if len(auth.User) > 255 || len(auth.Pass) > 255 {
			conn.Close()
			return nil, fmt.Errorf("upstream socks %s: -F -user= username/password must each be at most 255 bytes", upstream)
		}
		req := make([]byte, 0, 3+len(auth.User)+len(auth.Pass))
		req = append(req, socksUserPassVersion, byte(len(auth.User)))
		req = append(req, auth.User...)
		req = append(req, byte(len(auth.Pass)))
		req = append(req, auth.Pass...)
		if _, err := conn.Write(req); err != nil {
			conn.Close()
			return nil, fmt.Errorf("upstream socks %s: write username/password: %w", upstream, err)
		}
		authResp := make([]byte, 2)
		if _, err := io.ReadFull(conn, authResp); err != nil {
			conn.Close()
			return nil, fmt.Errorf("upstream socks %s: read username/password response: %w", upstream, err)
		}
		if authResp[1] != socksUserPassSuccess {
			conn.Close()
			return nil, fmt.Errorf("upstream socks %s: username/password authentication failed (status %d)", upstream, authResp[1])
		}
	}

	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("upstream socks %s: invalid target %q: %w", upstream, target, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("upstream socks %s: invalid target port %q: %w", upstream, portStr, err)
	}
	req := make([]byte, 0, 7+len(host))
	req = append(req, socksVersion5, socksCmdConnect, 0x00)
	switch ip := net.ParseIP(host); {
	case ip != nil && ip.To4() != nil:
		req = append(req, socksAtypIPv4)
		req = append(req, ip.To4()...)
	case ip != nil:
		req = append(req, socksAtypIPv6)
		req = append(req, ip.To16()...)
	case len(host) > 255:
		conn.Close()
		return nil, fmt.Errorf("upstream socks %s: target host too long: %q", upstream, host)
	default:
		req = append(req, socksAtypDomain, byte(len(host)))
		req = append(req, host...)
	}
	portBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(portBuf, uint16(port))
	req = append(req, portBuf...)
	if _, err := conn.Write(req); err != nil {
		conn.Close()
		return nil, fmt.Errorf("upstream socks %s: write CONNECT request: %w", upstream, err)
	}

	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		conn.Close()
		return nil, fmt.Errorf("upstream socks %s: read CONNECT reply: %w", upstream, err)
	}
	if hdr[0] != socksVersion5 {
		conn.Close()
		return nil, fmt.Errorf("upstream socks %s: unexpected SOCKS version %d in CONNECT reply", upstream, hdr[0])
	}
	if hdr[1] != socksReplySucceeded {
		conn.Close()
		return nil, fmt.Errorf("upstream socks %s: CONNECT %s failed: reply code %d", upstream, target, hdr[1])
	}

	// BND.ADDR/BND.PORT follow and must be consumed even though gopr has
	// no use for them, so the connection is left at the start of the
	// relayed byte stream.
	var addrLen int
	switch hdr[3] {
	case socksAtypIPv4:
		addrLen = 4
	case socksAtypIPv6:
		addrLen = 16
	case socksAtypDomain:
		lenBuf := make([]byte, 1)
		if _, err := io.ReadFull(conn, lenBuf); err != nil {
			conn.Close()
			return nil, fmt.Errorf("upstream socks %s: read CONNECT reply address: %w", upstream, err)
		}
		addrLen = int(lenBuf[0])
	default:
		conn.Close()
		return nil, fmt.Errorf("upstream socks %s: unknown address type %d in CONNECT reply", upstream, hdr[3])
	}
	if _, err := io.CopyN(io.Discard, conn, int64(addrLen+2)); err != nil {
		conn.Close()
		return nil, fmt.Errorf("upstream socks %s: read CONNECT reply address: %w", upstream, err)
	}

	return conn, nil
}

// dialUpstreamSOCKS4 dials upstream (a SOCKS4/4a server address) and issues
// a CONNECT request for target ("host:port"), returning the established
// connection once the upstream reports success. Used by handleSOCKSConn and
// RunHTTP when gopr chains to an upstream SOCKS4 server
// (cfg.UpstreamKind == config.ModeSOCKS4Proxy). Mirrors dialUpstreamSOCKS
// but speaks the much simpler SOCKS4 wire format: no method-negotiation
// handshake, and the closest thing to auth is a single USERID field with no
// password -- only auth.User (from -F -user=user:pass) is sent; auth.Pass
// has no SOCKS4 equivalent and is silently unused.
//
// SOCKS4 proper can only address an IPv4 host directly; a hostname target
// is sent via the SOCKS4A extension (DSTIP = 0.0.0.1, domain name appended
// after USERID) rather than resolved locally, so upstream does the DNS
// resolution, consistent with dialUpstreamSOCKS's own behavior for domain
// targets. An IPv6 target has no SOCKS4/4a representation at all and is
// rejected before dialing.
func dialUpstreamSOCKS4(upstream, target string, auth config.ForwardAuthConfig) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, fmt.Errorf("upstream socks4 %s: invalid target %q: %w", upstream, target, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, fmt.Errorf("upstream socks4 %s: invalid target port %q: %w", upstream, portStr, err)
	}
	if len(auth.User) > 255 {
		return nil, fmt.Errorf("upstream socks4 %s: -F -user= username must be at most 255 bytes", upstream)
	}

	req := make([]byte, 0, 9+len(auth.User)+len(host))
	req = append(req, socksVersion4, socks4CmdConnect)
	portBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(portBuf, uint16(port))
	req = append(req, portBuf...)

	var domain string
	switch ip := net.ParseIP(host); {
	case ip != nil && ip.To4() != nil:
		req = append(req, ip.To4()...)
	case ip != nil:
		return nil, fmt.Errorf("upstream socks4 %s: SOCKS4/4a cannot address an IPv6 target %q", upstream, host)
	case len(host) > 255:
		return nil, fmt.Errorf("upstream socks4 %s: target host too long: %q", upstream, host)
	default:
		// SOCKS4A: the "invalid address" 0.0.0.x (x != 0) form signals
		// that a domain name follows USERID.
		req = append(req, 0, 0, 0, 1)
		domain = host
	}
	req = append(req, auth.User...)
	req = append(req, 0x00)
	if domain != "" {
		req = append(req, domain...)
		req = append(req, 0x00)
	}

	conn, err := net.DialTimeout("tcp", upstream, 10*time.Second)
	if err != nil {
		return nil, fmt.Errorf("dial upstream socks4 %s: %w", upstream, err)
	}
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	defer conn.SetDeadline(time.Time{})

	if _, err := conn.Write(req); err != nil {
		conn.Close()
		return nil, fmt.Errorf("upstream socks4 %s: write CONNECT request: %w", upstream, err)
	}

	reply := make([]byte, 8) // VN CD DSTPORT(2) DSTIP(4)
	if _, err := io.ReadFull(conn, reply); err != nil {
		conn.Close()
		return nil, fmt.Errorf("upstream socks4 %s: read CONNECT reply: %w", upstream, err)
	}
	// reply[0] (VN) is conventionally 0x00 but some servers echo the
	// request's 0x04; only the CD status byte is checked, matching common
	// SOCKS4 client implementations' leniency here.
	if reply[1] != socks4ReplyGranted {
		conn.Close()
		return nil, fmt.Errorf("upstream socks4 %s: CONNECT %s failed: reply code %d", upstream, target, reply[1])
	}
	return conn, nil
}
