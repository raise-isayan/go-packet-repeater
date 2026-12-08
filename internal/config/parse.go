package config

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"gopr/internal/tlsutil"
)

// keywordOrder fixes the required TCP -> UDP -> SSL ordering for suffixes
// attached to a target/listen token (e.g. "8888/TCP/UDP/SSL").
var keywordOrder = map[string]int{
	"TCP": 0,
	"UDP": 1,
	"SSL": 2,
}

// Usage is gopr's command-line synopsis, printed by -help and appended to
// the error returned when the positional argument count is wrong.
const Usage = `gopr [option] [<target> <listen>]

<target>                ; normally <host:port>[/TCP|UDP][/SSL]; two more
                        ; forms select proxy/socks mode instead of
                        ; forwarding (see below)
  [proxy | socks |      ; run <listen> as an HTTP proxy or a SOCKS proxy
   socks5 | socks4]     ; (SOCKS5, or SOCKS4/4a with "socks4"; "socks" is
                        ; an alias for "socks5") instead of forwarding,
                        ; dialing each client's requested destination
                        ; directly. Cannot be combined with -Q/-Z/-M.
                        ; <listen> may carry a "/proxy", "/socks", or
                        ; "/socks4" suffix of its own (see below); no
                        ; other suffix (/TCP, /UDP, /SSL) is allowed.
  [<host:port>/proxy]   ; same, but chain to an upstream HTTP proxy,
  [<host:port>/socks]   ; SOCKS5 server, or SOCKS4/4a server at
  [<host:port>/socks4]  ; <host:port> instead of dialing directly.
  [<host:port>/socks5]  ; Upstream TLS (i.e. an HTTPS proxy) is not
                        ; supported; upstream auth is via -F below (SOCKS4
                        ; only sends -F's user as its USERID field;
                        ; the password has no SOCKS4 equivalent and is
                        ; unused).

<listen>                ; normally <port>[/TCP|UDP][/SSL]; in proxy/socks
                        ; mode (<target> above), <port> may instead carry
                        ; a "/proxy", "/socks" or  "/socks5", "/socks4"
                        ; suffix of its own, selecting which wire
                        ; protocol <listen> speaks to clients. Omitted,
                        ; it matches <target>'s own protocol (as before
                        ; this existed). Given and differing from <target>
                        ; protocol, it converts between the HTTP-proxy,
                        ; SOCKS5, and SOCKS4 wire protocols: <listen>
                        ; serves the protocol it names, while <target>
                        ; still determines how the request is ultimately
                        ; dialed (directly, or chained per <target>'s own
                        ; form above).

[option]
  [-C <file>]           ; read all arguments from <file> instead of the
                        ; command line. Same syntax as the command line
                        ; ("--" included); newlines are treated as
                        ; whitespace, and "..." / '...' quote a value
                        ; containing spaces. Inside "...", \" and \\
                        ; escape " and \; '...' has no escapes.
                        ; Nothing else may be given with -C, and
                        ; <file> may not contain -C.
  [-Q <SSL>]            ; SSL client option: TLS/DTLS origination toward
                        ; <target>. Requires <target>/SSL.
  [-Z <SSL>]            ; SSL server option: static TLS/DTLS termination
                        ; on <listen>. Requires <listen>/SSL. Mutually
                        ; exclusive with -M.
  [-M <MITM>]           ; SSL server MITM option: generated certificate
                        ; for TLS/DTLS termination on <listen>, instead
                        ; of -Z's static certificate. Requires
                        ; <listen>/SSL. Mutually exclusive with -Z.
  [-F <FORWARD>]        ; forward-proxy auth option: credentials gopr
                        ; presents to an upstream proxy/SOCKS server.
                        ; Requires <target> to be a chained upstream
                        ; (<host:port>/proxy, <host:port>/socks, or
                        ; <host:port>/socks4), not the bare
                        ; "proxy"/"socks"/"socks4" keyword. Unrelated to
                        ; -Q/-Z/-M (plain proxy-protocol auth, not TLS).
  [-d | -dd | -ddd]     ; debug output; each additional d prints one more,
                        ; less severe tier of diagnostics (socat-style):
                        ; -d = connection/session lifecycle, -dd = adds
                        ; per-connection detail (dial/handshake results,
                        ; byte counts), -ddd = adds per-chunk/per-packet
                        ; trace. Default (no -d) is errors only.
  [-v]                  ; dump the data relayed between target and listen
                        ; to stderr. Independent of -d. May reveal
                        ; sensitive content -- use with care.
  [-help]               ; show help
  [-version]            ; show version

<SSL>                   ; sub-options of -Q / -Z, in either order
  [-key=<path>]         ; this side's own key file
  [-cert=<path>]        ; this side's own cert file (optional under -Q;
                        ; required under -Z unless -M is used instead)
  [-ca=<path>]          ; CA verifying the peer's certificate (under -Q:
                        ; the target's cert; under -Z: requests and
                        ; verifies a client cert, i.e. mTLS)
  [-verify=<value>]     ; verify=0: under -Q, don't verify the target's
                        ; certificate; under -Z, still require a client
                        ; certificate (when -ca= is set) but don't verify
                        ; it against -ca=

<MITM>                  ; sub-options of -M, in any order
  [-signca=<path>]      ; CA (cert + private key) used to mint a leaf
                        ; certificate per connection for TLS termination
  [-servername=<value>] ; hostname for the generated certificate;
                        ; overrides the client's SNI. Required (not
                        ; optional) when <listen>/UDP/SSL is active, since
                        ; DTLS clients don't reliably send SNI
  [-algo=<value>]       ; key algorithm for the generated certificate:
                        ; rsa2048 (default), rsa3072, rsa4096,
                        ; ecdsa256, ecdsa384, ecdsa521 (aliases p256,
                        ; p384, p521). Note: Chrome and other
                        ; BoringSSL-based clients reject ecdsa521
  [-ca=<path>]          ; same as -Z's -ca= (mTLS)
  [-verify=<value>]     ; same as -Z's -verify=

<FORWARD>               ; sub-option of -F
  [-user=<user:pass>]   ; username/password presented to the upstream
                        ; proxy/SOCKS server (HTTP Basic auth, SOCKS5
                        ; username/password subnegotiation, or -- against
                        ; a SOCKS4 upstream -- the user half alone as its
                        ; USERID field, since SOCKS4 has no password).
                        ; Required when -F is given; user must be
                        ; non-empty. Against a SOCKS4 upstream, ":pass"
                        ; may be omitted (-user=<user>).`

// ParseAll builds one Config per "--"-separated group of arguments in args.
// "gopr A -- B" behaves like running "gopr A" and "gopr B" concurrently as
// a single process. With no "--" present, it behaves exactly like Parse and
// returns a single Config (which may be ModeHelp/ModeVersion).
//
// Parsing is all-or-nothing: every group must be individually valid, and
// -help/-version may only appear when args contains no "--" at all (they
// don't make sense mixed with other targets). If any group is invalid, or
// -help/-version is combined with "--", ParseAll returns a single combined
// error and no Configs, so a multi-target invocation never partially starts.
//
// args of the form "-C <file>" are first replaced by the arguments read
// from <file> (see expandConfigFile).
func ParseAll(args []string) ([]*Config, error) {
	args, err := expandConfigFile(args)
	if err != nil {
		return nil, err
	}
	groups := splitArgGroups(args)
	if len(groups) == 1 {
		cfg, err := Parse(groups[0])
		if err != nil {
			return nil, err
		}
		return []*Config{cfg}, nil
	}

	cfgs := make([]*Config, 0, len(groups))
	var errs []error
	for i, g := range groups {
		cfg, err := Parse(g)
		switch {
		case err != nil:
			errs = append(errs, fmt.Errorf("argument group %d (%q): %w", i+1, strings.Join(g, " "), err))
		case cfg.Mode == ModeHelp || cfg.Mode == ModeVersion:
			errs = append(errs, fmt.Errorf("argument group %d (%q): -help/-version cannot be combined with -- to specify multiple targets", i+1, strings.Join(g, " ")))
		default:
			cfgs = append(cfgs, cfg)
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return cfgs, nil
}

// splitArgGroups splits args into groups separated by the literal token
// "--". A single group (no "--" present) is returned as-is.
func splitArgGroups(args []string) [][]string {
	groups := [][]string{nil}
	for _, a := range args {
		if a == "--" {
			groups = append(groups, nil)
			continue
		}
		last := len(groups) - 1
		groups[last] = append(groups[last], a)
	}
	return groups
}

// Parse builds a Config from command-line arguments (os.Args[1:]).
func Parse(args []string) (*Config, error) {
	opts, rest, err := extractOptions(args)
	if err != nil {
		return nil, err
	}
	// -help and -version take precedence over every other option and need
	// no positional arguments; -help wins if both are given.
	if opts.help {
		return &Config{Mode: ModeHelp}, nil
	}
	if opts.version {
		return &Config{Mode: ModeVersion}, nil
	}
	if len(rest) != 2 {
		return nil, fmt.Errorf("expected exactly 2 positional arguments (<target> <listen>), got %d\n%s", len(rest), Usage)
	}
	targetTok, listenTok := rest[0], rest[1]

	if mode, upstream, isProxy, perr := classifyProxyTarget(targetTok); isProxy {
		if perr != nil {
			return nil, perr
		}
		if opts.q.seen || opts.z.seen || opts.m.seen {
			return nil, errors.New("proxy/socks mode cannot be combined with -Q/-Z/-M")
		}
		listenAddrTok, frontendMode, hasFrontendSuffix, serr := splitProxyListenSuffix(listenTok)
		if serr != nil {
			return nil, serr
		}
		if !hasFrontendSuffix {
			frontendMode = mode
		}
		addr, err := normalizeAddr(listenAddrTok, false)
		if err != nil {
			return nil, err
		}
		var auth ForwardAuthConfig
		if opts.f.seen {
			if upstream == "" {
				return nil, errors.New("-F requires chaining to an upstream proxy/socks server (<host:port>/proxy or <host:port>/socks), not the bare \"proxy\"/\"socks\" keyword")
			}
			if !opts.f.userSeen {
				return nil, errors.New("-F requires -user=<user:pass>")
			}
			if opts.f.userOnly && mode != ModeSOCKS4Proxy {
				return nil, fmt.Errorf("-F -user=%q must be in the form user:pass (only a SOCKS4 upstream accepts a bare user, since SOCKS4 has no password)", opts.f.user)
			}
			auth = ForwardAuthConfig{User: opts.f.user, Pass: opts.f.pass}
		}
		return &Config{
			Mode:         frontendMode,
			Listen:       Endpoint{Addr: addr, TCP: true},
			UpstreamAddr: upstream,
			UpstreamKind: mode,
			ForwardAuth:  auth,
			LogLevel:     opts.logLevel,
			Verbose:      opts.verbose,
		}, nil
	}
	if opts.f.seen {
		return nil, errors.New("-F is only valid with upstream proxy/socks chaining (<host:port>/proxy or <host:port>/socks)")
	}

	target, err := parseEndpoint(targetTok, true)
	if err != nil {
		return nil, err
	}
	listen, err := parseEndpoint(listenTok, false)
	if err != nil {
		return nil, err
	}

	// TCP/UDP are properties of the relay as a whole, and may only be
	// declared on the listen side (see parseEndpoint). Default to TCP-only
	// when the listen side says nothing.
	tcp := listen.tcp
	udp := listen.udp
	if !tcp && !udp {
		tcp = true
	}
	target.ep.TCP, listen.ep.TCP = tcp, tcp
	target.ep.UDP, listen.ep.UDP = udp, udp

	// SSL applies to whichever of TCP/UDP are active for a relay: TLS on
	// the TCP half, DTLS on the UDP half, sharing the same cert options.
	sslListenTCP := tcp && listen.ep.SSL
	sslListenUDP := udp && listen.ep.SSL
	sslTargetTCP := tcp && target.ep.SSL
	sslTargetUDP := udp && target.ep.SSL
	sslListen := sslListenTCP || sslListenUDP
	sslTarget := sslTargetTCP || sslTargetUDP
	if err := validateSSL(opts, sslListen, sslListenUDP, sslTarget); err != nil {
		return nil, err
	}

	return &Config{
		Mode:   ModeForward,
		Target: target.ep,
		Listen: listen.ep,
		ClientTLS: ClientTLSConfig{
			KeyPath:  opts.q.keyPath,
			CertPath: opts.q.certPath,
			CAPath:   opts.q.caPath,
			Verify:   opts.q.verify,
		},
		ServerTLS: ServerTLSConfig{
			KeyPath:      opts.z.keyPath,
			CertPath:     opts.z.certPath,
			CAPath:       opts.z.caPath,
			VerifyClient: opts.z.verify,
		},
		MITM: MITMConfig{
			SignCAPath:   opts.m.signCAPath,
			ServerName:   opts.m.serverName,
			KeyAlgo:      opts.m.keyAlgo,
			CAPath:       opts.m.caPath,
			VerifyClient: opts.m.verify,
		},
		LogLevel: opts.logLevel,
		Verbose:  opts.verbose,
	}, nil
}

// sslScope accumulates the -key=/-cert=/-ca=/-verify= sub-options given
// under a -Q or -Z block (see sslBlockScope). verify defaults to true; it
// is false only when -verify=0 was given within this block.
type sslScope struct {
	keyPath, certPath, caPath string
	verify                    bool
	// seen reports whether the block's own -Q/-Z token was given at all,
	// regardless of whether any sub-options followed it.
	seen bool
}

// mitmScope accumulates the -signca=/-servername=/-algo=/-ca=/-verify=
// sub-options given under a -M block.
type mitmScope struct {
	signCAPath, serverName, caPath string
	keyAlgo                        tlsutil.KeyAlgorithm
	keyAlgoSeen                    bool
	verify                         bool
	seen                           bool
}

// forwardAuthScope accumulates the -user= sub-option given under a -F
// block: credentials for an upstream proxy/SOCKS server, unrelated to TLS.
type forwardAuthScope struct {
	user, pass string
	// userSeen reports whether -user= was given inside this block; -F
	// without it is an error (see Parse).
	userSeen bool
	// userOnly reports that -user= carried no ":" at all (-user=alice),
	// which Parse accepts only for a SOCKS4 upstream, since SOCKS4 has no
	// password to give.
	userOnly bool
	seen     bool
}

// options holds every -flag= gopr accepts, before the target/listen
// positional arguments have been parsed.
type options struct {
	q sslScope         // -Q <SSL>: TLS/DTLS origination toward <target>
	z sslScope         // -Z <SSL>: static TLS/DTLS termination on <listen>
	m mitmScope        // -M <MITM>: generated-certificate termination on <listen>
	f forwardAuthScope // -F <FORWARD>: upstream proxy/SOCKS auth

	help, version bool
	// logLevel is the highest of any -d/-dd/-ddd given (0 if none), per
	// socat's stacking convention; see Config.LogLevel.
	logLevel int
	// verbose is set by -v; see Config.Verbose.
	verbose bool
}

// logLevelTokens maps the literal -d/-dd/-ddd tokens to the logx.Level they
// select. Stacking is by whichever token gives the highest level (so
// "-d -ddd" and "-ddd -d" both end up at level 3) rather than summing, to
// keep repeated/combined -d tokens forgiving instead of an error.
var logLevelTokens = map[string]int{
	"-d":   1,
	"-dd":  2,
	"-ddd": 3,
}

// sslScopeKind identifies which of -Q/-Z/-M block is currently open while
// walking the option tokens, so a following -key=/-cert=/-ca=/-verify=/
// -signca=/-servername= sub-option is assigned to the right one.
type sslScopeKind int

const (
	scopeNone sslScopeKind = iota
	scopeQ
	scopeZ
	scopeM
	scopeF
)

// extractOptions consumes leading option tokens (any order) and returns the
// remaining positional arguments.
//
// -Q, -Z, and -M each open a scope, at most once apiece, that every
// following -key=/-cert=/-ca=/-verify= (under -Q or -Z) or -signca=/
// -servername=/-algo=/-ca=/-verify= (under -M) sub-option belongs to, until the
// next -Q/-Z/-M token or the first positional argument. A sub-option
// appearing before any scope has been opened is an error. -d/-dd/-ddd/-v/
// -help/-version are global and do not open or close a scope; they may
// appear anywhere among the option tokens, including inside a -Q/-Z/-M
// block, without affecting it.
//
// verify defaults to true within each scope; it is false only when
// -verify=0 was given inside that scope.
func extractOptions(args []string) (options, []string, error) {
	opts := options{}
	opts.q.verify, opts.z.verify, opts.m.verify = true, true, true
	scope := scopeNone

	i := 0
	for ; i < len(args); i++ {
		tok := args[i]
		switch {
		case tok == "-help":
			opts.help = true
		case tok == "-version":
			opts.version = true
		case tok == "-v":
			opts.verbose = true
		case logLevelTokens[tok] != 0:
			if lvl := logLevelTokens[tok]; lvl > opts.logLevel {
				opts.logLevel = lvl
			}
		case tok == "-Q":
			if opts.q.seen {
				return options{}, nil, errors.New("-Q specified more than once")
			}
			opts.q.seen = true
			scope = scopeQ
		case tok == "-Z":
			if opts.z.seen {
				return options{}, nil, errors.New("-Z specified more than once")
			}
			opts.z.seen = true
			scope = scopeZ
		case tok == "-M":
			if opts.m.seen {
				return options{}, nil, errors.New("-M specified more than once")
			}
			opts.m.seen = true
			scope = scopeM
		case tok == "-F":
			if opts.f.seen {
				return options{}, nil, errors.New("-F specified more than once")
			}
			opts.f.seen = true
			scope = scopeF
		case strings.HasPrefix(tok, "-key="):
			val := strings.TrimPrefix(tok, "-key=")
			switch scope {
			case scopeQ:
				if opts.q.keyPath != "" {
					return options{}, nil, errors.New("-Q -key= specified more than once")
				}
				opts.q.keyPath = val
			case scopeZ:
				if opts.z.keyPath != "" {
					return options{}, nil, errors.New("-Z -key= specified more than once")
				}
				opts.z.keyPath = val
			default:
				return options{}, nil, errors.New("-key= requires -Q or -Z before it")
			}
		case strings.HasPrefix(tok, "-cert="):
			val := strings.TrimPrefix(tok, "-cert=")
			switch scope {
			case scopeQ:
				if opts.q.certPath != "" {
					return options{}, nil, errors.New("-Q -cert= specified more than once")
				}
				opts.q.certPath = val
			case scopeZ:
				if opts.z.certPath != "" {
					return options{}, nil, errors.New("-Z -cert= specified more than once")
				}
				opts.z.certPath = val
			default:
				return options{}, nil, errors.New("-cert= requires -Q or -Z before it")
			}
		case strings.HasPrefix(tok, "-ca="):
			val := strings.TrimPrefix(tok, "-ca=")
			switch scope {
			case scopeQ:
				if opts.q.caPath != "" {
					return options{}, nil, errors.New("-Q -ca= specified more than once")
				}
				opts.q.caPath = val
			case scopeZ:
				if opts.z.caPath != "" {
					return options{}, nil, errors.New("-Z -ca= specified more than once")
				}
				opts.z.caPath = val
			case scopeM:
				if opts.m.caPath != "" {
					return options{}, nil, errors.New("-M -ca= specified more than once")
				}
				opts.m.caPath = val
			default:
				return options{}, nil, errors.New("-ca= requires -Q, -Z, or -M before it")
			}
		case strings.HasPrefix(tok, "-verify="):
			val := strings.TrimPrefix(tok, "-verify=") != "0"
			switch scope {
			case scopeQ:
				opts.q.verify = val
			case scopeZ:
				opts.z.verify = val
			case scopeM:
				opts.m.verify = val
			default:
				return options{}, nil, errors.New("-verify= requires -Q, -Z, or -M before it")
			}
		case strings.HasPrefix(tok, "-signca="):
			if scope != scopeM {
				return options{}, nil, errors.New("-signca= requires -M before it")
			}
			if opts.m.signCAPath != "" {
				return options{}, nil, errors.New("-M -signca= specified more than once")
			}
			opts.m.signCAPath = strings.TrimPrefix(tok, "-signca=")
		case strings.HasPrefix(tok, "-servername="):
			if scope != scopeM {
				return options{}, nil, errors.New("-servername= requires -M before it")
			}
			if opts.m.serverName != "" {
				return options{}, nil, errors.New("-M -servername= specified more than once")
			}
			opts.m.serverName = strings.TrimPrefix(tok, "-servername=")
		case strings.HasPrefix(tok, "-algo="):
			if scope != scopeM {
				return options{}, nil, errors.New("-algo= requires -M before it")
			}
			if opts.m.keyAlgoSeen {
				return options{}, nil, errors.New("-M -algo= specified more than once")
			}
			algo, err := tlsutil.ParseKeyAlgorithm(strings.TrimPrefix(tok, "-algo="))
			if err != nil {
				return options{}, nil, fmt.Errorf("-M -algo=: %w", err)
			}
			opts.m.keyAlgo, opts.m.keyAlgoSeen = algo, true
		case strings.HasPrefix(tok, "-user="):
			if scope != scopeF {
				return options{}, nil, errors.New("-user= requires -F before it")
			}
			if opts.f.userSeen {
				return options{}, nil, errors.New("-F -user= specified more than once")
			}
			val := strings.TrimPrefix(tok, "-user=")
			user, pass, ok := strings.Cut(val, ":")
			if user == "" {
				return options{}, nil, fmt.Errorf("-F -user=%q must be in the form user:pass with a non-empty user", val)
			}
			opts.f.user, opts.f.pass = user, pass
			opts.f.userSeen = true
			opts.f.userOnly = !ok
		default:
			return opts, args[i:], nil
		}
	}
	return opts, args[i:], nil
}

// proxyMode reports whether tok is an exact, case-consistent match for the
// literal "proxy", "socks", "socks5", or "socks4" keyword, per SKILL.md's
// "ポート有無で判定するキーワード方式". "socks" is an alias for "socks5"
// (SOCKS5 was gopr's only SOCKS version before SOCKS4 support existed, so
// the unversioned spelling keeps meaning SOCKS5). A token like "Proxy"
// (mixed case) or "proxy:7777" (carries a port) does not match, and is left
// to fall through to normal hostname parsing.
func proxyMode(tok string) (Mode, bool) {
	switch {
	case matchKeyword(tok, "proxy"):
		return ModeHTTPProxy, true
	case matchKeyword(tok, "socks"), matchKeyword(tok, "socks5"):
		return ModeSOCKSProxy, true
	case matchKeyword(tok, "socks4"):
		return ModeSOCKS4Proxy, true
	default:
		return 0, false
	}
}

// matchKeyword reports whether tok equals word, either entirely uppercase
// or entirely lowercase. Mixed-case tokens (e.g. "Tcp") never match.
func matchKeyword(tok, word string) bool {
	return tok == strings.ToUpper(word) || tok == strings.ToLower(word)
}

// splitProxyListenSuffix splits a <listen> token used with proxy/socks mode
// into its address and an optional single "/proxy", "/socks", "/socks5", or
// "/socks4" suffix (case-consistent, per matchKeyword). That suffix selects
// which wire protocol <listen> speaks to clients -- the "frontend" -- which
// may differ from <target>'s own protocol (returned separately by
// classifyProxyTarget as its Mode result) -- the "backend": how the request
// is ultimately dialed, whether directly or chained via "<host:port>/proxy",
// "<host:port>/socks", or "<host:port>/socks4". A mismatch between the two
// converts between the HTTP-proxy, SOCKS5, and SOCKS4 wire protocols; see
// SKILL.md's "Proxy変換". No other suffix (e.g. /TCP, /UDP, /SSL) is valid
// here.
//
// hasSuffix is false (and frontendMode is meaningless) when tok carries no
// suffix at all, in which case the caller should use <target>'s own
// protocol as the frontend too, exactly as before this feature existed.
func splitProxyListenSuffix(tok string) (addrTok string, frontendMode Mode, hasSuffix bool, err error) {
	idx := strings.IndexByte(tok, '/')
	if idx < 0 {
		return tok, 0, false, nil
	}
	addrTok, suffix := tok[:idx], tok[idx+1:]
	if strings.Contains(suffix, "/") {
		return "", 0, false, fmt.Errorf("proxy/socks <listen> suffix must be a single /proxy or /socks: %q", tok)
	}
	m, matched := proxyMode(suffix)
	if !matched {
		return "", 0, false, fmt.Errorf("unknown <listen> suffix %q in %q (expected /proxy or /socks)", suffix, tok)
	}
	return addrTok, m, true, nil
}

// classifyProxyTarget reports whether targetTok selects proxy/socks mode,
// in either of two forms:
//
//   - the bare keyword ("proxy" / "socks" / "socks5" / "socks4", see
//     proxyMode): dial each client's requested destination directly, no
//     upstream.
//   - "<host:port>/proxy", "<host:port>/socks" (SOCKS5), or
//     "<host:port>/socks4": chain to the given upstream proxy/SOCKS server
//     instead of dialing directly.
//
// The returned Mode is targetTok's own protocol -- the "backend" -- which
// <listen> may request a different "frontend" wire protocol from via its
// own "/proxy"/"/socks"/"/socks4" suffix (see splitProxyListenSuffix) to
// convert between them.
//
// ok reports whether targetTok matched either form at all; when it does
// but the upstream address is invalid, ok is still true and err explains
// why (the caller should surface it rather than falling through to
// normal <target> endpoint parsing, which would produce a confusing
// unrelated error). When ok is false, targetTok is not a proxy/socks
// target of any kind and the caller should parse it as a normal
// forwarding endpoint.
func classifyProxyTarget(targetTok string) (mode Mode, upstream string, ok bool, err error) {
	if m, matched := proxyMode(targetTok); matched {
		return m, "", true, nil
	}

	idx := strings.IndexByte(targetTok, '/')
	if idx < 0 {
		return 0, "", false, nil
	}
	addrTok, suffix := targetTok[:idx], targetTok[idx+1:]
	// Only a single "/proxy" or "/socks" suffix triggers chain mode; a
	// token like "host:port/tcp/proxy" or "host:port/proxy/ssl" falls
	// through so normal endpoint parsing reports its own (accurate)
	// error about the unsupported suffix combination.
	if strings.Contains(suffix, "/") {
		return 0, "", false, nil
	}
	m, matched := proxyMode(suffix)
	if !matched {
		return 0, "", false, nil
	}

	addr, err := normalizeAddr(addrTok, true)
	if err != nil {
		return 0, "", true, fmt.Errorf("invalid upstream address %q: %w", addrTok, err)
	}
	return m, addr, true, nil
}

// parsedEndpoint carries the boolean TCP/UDP suffix presence separately
// from the final Endpoint. Only the listen token may carry /TCP or /UDP
// (see parseEndpoint); the final TCP/UDP flags mirror the listen side and
// are applied to both target.ep and listen.ep once parsing is done.
type parsedEndpoint struct {
	ep       Endpoint
	tcp, udp bool
}

// parseEndpoint splits tok into its address and "/TCP" "/UDP" "/SSL"
// suffixes, and validates each part. /TCP and /UDP are only valid on the
// listen token (isTarget == false); a target token carrying either is an
// error. /SSL is valid on both.
func parseEndpoint(tok string, isTarget bool) (parsedEndpoint, error) {
	addrTok := tok
	var suffixToks []string
	if idx := strings.IndexByte(tok, '/'); idx >= 0 {
		addrTok = tok[:idx]
		suffixToks = strings.Split(tok[idx+1:], "/")
	}

	addr, err := normalizeAddr(addrTok, isTarget)
	if err != nil {
		return parsedEndpoint{}, err
	}

	pe := parsedEndpoint{ep: Endpoint{Addr: addr}}
	last := -1
	seen := map[string]bool{}
	for _, s := range suffixToks {
		if s == "" {
			return parsedEndpoint{}, fmt.Errorf("empty protocol suffix in %q", tok)
		}
		upper := strings.ToUpper(s)
		if s != upper && s != strings.ToLower(s) {
			return parsedEndpoint{}, fmt.Errorf("protocol keyword %q must be entirely uppercase or entirely lowercase", s)
		}
		idx, ok := keywordOrder[upper]
		if !ok {
			return parsedEndpoint{}, fmt.Errorf("unknown protocol suffix %q in %q (expected TCP, UDP, or SSL)", s, tok)
		}
		if isTarget && (upper == "TCP" || upper == "UDP") {
			return parsedEndpoint{}, fmt.Errorf("protocol suffix %q not allowed on <target> (%q); specify /TCP and/or /UDP on <listen> instead", s, tok)
		}
		if seen[upper] {
			return parsedEndpoint{}, fmt.Errorf("protocol suffix %q repeated in %q", s, tok)
		}
		if idx <= last {
			return parsedEndpoint{}, fmt.Errorf("protocol suffixes in %q must appear in TCP, UDP, SSL order", tok)
		}
		seen[upper] = true
		last = idx

		switch upper {
		case "TCP":
			pe.tcp = true
		case "UDP":
			pe.udp = true
		case "SSL":
			pe.ep.SSL = true
		}
	}
	return pe, nil
}

// normalizeAddr parses an address token (without any protocol suffix) into
// a normalized "host:port" (or "[host]:port" for IPv6) string.
//
// A listen address may omit the host entirely and be given as a bare port
// (e.g. "8888"), which becomes the IPv4 wildcard "0.0.0.0:8888". A target
// address must always include a port.
func normalizeAddr(tok string, isTarget bool) (string, error) {
	if tok == "" {
		return "", errors.New("empty address")
	}

	if !strings.Contains(tok, ":") {
		if !isAllDigits(tok) {
			return "", fmt.Errorf("address %q is missing a port", tok)
		}
		if isTarget {
			return "", fmt.Errorf("target %q must include a port (host:port)", tok)
		}
		if err := validatePort(tok); err != nil {
			return "", err
		}
		return "0.0.0.0:" + tok, nil
	}

	host, port, err := net.SplitHostPort(tok)
	if err != nil {
		return "", fmt.Errorf("invalid address %q: %w", tok, err)
	}
	if err := validatePort(port); err != nil {
		return "", err
	}
	if host == "" {
		if isTarget {
			return "", fmt.Errorf("target %q must include a host", tok)
		}
		host = "0.0.0.0"
	}
	return net.JoinHostPort(host, port), nil
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func validatePort(p string) error {
	n, err := strconv.Atoi(p)
	if err != nil {
		return fmt.Errorf("invalid port %q", p)
	}
	if n < 1 || n > 65535 {
		return fmt.Errorf("port %d out of range (1-65535)", n)
	}
	return nil
}

// validateSSL enforces SKILL.md's -Q/-Z/-M combination rules. sslListen/
// sslTarget report whether /SSL takes effect on the listen (decode) and
// target (encode) side respectively (TCP TLS or UDP DTLS, or both);
// sslListenUDP separately reports whether the listen side's DTLS (UDP)
// half is active, since -M (MITM) requires -servername= in that case
// (DTLS clients don't reliably send SNI the way TLS clients do).
func validateSSL(opts options, sslListen, sslListenUDP, sslTarget bool) error {
	if opts.z.seen && opts.m.seen {
		return errors.New("-Z and -M cannot both be specified (mutually exclusive server-side TLS options)")
	}
	if opts.q.seen && !sslTarget {
		return errors.New("-Q requires TLS/DTLS origination toward target (<target>/SSL)")
	}
	if opts.z.seen && !sslListen {
		return errors.New("-Z requires TLS/DTLS termination on listen (<listen>/SSL)")
	}
	if opts.m.seen && !sslListen {
		return errors.New("-M requires TLS/DTLS termination on listen (<listen>/SSL)")
	}
	if opts.m.seen && sslListenUDP && opts.m.serverName == "" {
		return errors.New("-M -servername= is required when terminating DTLS over UDP (<listen>/UDP/SSL); DTLS clients don't reliably send SNI, unlike TLS over TCP")
	}
	if opts.m.serverName != "" && opts.m.signCAPath == "" {
		return errors.New("-M -servername= requires -M -signca=")
	}
	if opts.m.keyAlgoSeen && opts.m.signCAPath == "" {
		return errors.New("-M -algo= requires -M -signca=")
	}

	if err := validateSSLKeyCert("-Q", opts.q.keyPath, opts.q.certPath); err != nil {
		return err
	}
	if err := validateSSLKeyCert("-Z", opts.z.keyPath, opts.z.certPath); err != nil {
		return err
	}
	if sslListen && opts.z.certPath == "" && opts.m.signCAPath == "" {
		return errors.New("<listen>/SSL requires -Z -cert= (or -M -signca=) to be specified")
	}
	return nil
}

// validateSSLKeyCert enforces the -key=/-cert= pairing rule shared by -Q
// and -Z's blocks: -key= alone is an error, and a -cert= without -key=
// must embed its own private key. label ("-Q" or "-Z") only decorates the
// error messages.
func validateSSLKeyCert(label, keyPath, certPath string) error {
	if keyPath != "" && certPath == "" {
		return fmt.Errorf("%s -key= was specified without -cert=", label)
	}
	if certPath != "" && keyPath == "" {
		embedded, err := tlsutil.HasEmbeddedKey(certPath)
		if err != nil {
			return fmt.Errorf("failed to read %s -cert=%s: %w", label, certPath, err)
		}
		if !embedded {
			return fmt.Errorf("%s -cert=%s does not contain a private key; -key= is required", label, certPath)
		}
	}
	return nil
}
