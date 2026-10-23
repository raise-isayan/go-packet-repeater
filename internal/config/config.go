// Package config parses gopr's command-line arguments into a Config value,
// following the specification in SKILL.md.
package config

import "gopr/internal/tlsutil"

// Mode selects what gopr does with the parsed arguments.
type Mode int

const (
	// ModeForward relays TCP and/or UDP traffic from Listen to Target.
	ModeForward Mode = iota
	// ModeHTTPProxy runs an HTTP proxy on Listen.
	ModeHTTPProxy
	// ModeSOCKSProxy runs a SOCKS5 proxy on Listen.
	ModeSOCKSProxy
	// ModeSOCKS4Proxy runs a SOCKS4/4a proxy on Listen.
	ModeSOCKS4Proxy
	// ModeVersion prints the version and exits; no other fields are populated.
	ModeVersion
	// ModeHelp prints usage information and exits; no other fields are populated.
	ModeHelp
)

// Endpoint is one side (target or listen) of a forwarding relay: a network
// address plus which protocols and TLS behavior apply to it.
type Endpoint struct {
	// Addr is the normalized address, ready for net.Dial / net.Listen
	// (e.g. "192.168.0.2:7777", "[2001:db8::2]:7777", "0.0.0.0:8888").
	Addr string
	// TCP and UDP report which protocols this relay operates over. These
	// are declared on the listen side only (see Parse) and mirrored onto
	// both endpoints, so Target.TCP always equals Listen.TCP, and likewise
	// for UDP.
	TCP bool
	UDP bool
	// SSL reports whether this specific side is encrypted: TLS over its
	// TCP half, DTLS over its UDP half, whichever of the two are active
	// for this relay. Both share the same -cert=/-key=/-ca= (or -signca=)
	// options.
	SSL bool
}

// ClientTLSConfig is the -Q <SSL> block: how gopr behaves as a TLS/DTLS
// client originating encryption toward Target.
type ClientTLSConfig struct {
	// KeyPath/CertPath, if set, present a client certificate to Target.
	// Both are optional -- a plain TLS/DTLS client needs neither.
	KeyPath, CertPath string
	// CAPath, if set, verifies Target's certificate against this CA
	// instead of the system root pool.
	CAPath string
	// Verify reports whether Target's certificate is validated at all.
	// False only when -verify=0 was given under -Q; true (the default)
	// otherwise.
	Verify bool
}

// ServerTLSConfig is the -Z <SSL> block: a static certificate for TLS/DTLS
// termination on Listen.
type ServerTLSConfig struct {
	// KeyPath/CertPath are this side's own certificate, required whenever
	// Listen.SSL is set (unless MITM is used instead).
	KeyPath, CertPath string
	// CAPath, if set, requests and verifies a client certificate from the
	// connecting peer (mTLS).
	CAPath string
	// VerifyClient reports whether a client certificate presented under
	// CAPath is validated against it. False only when -verify=0 was given
	// under -Z; true (the default) otherwise. Has no effect when CAPath is
	// empty (no client certificate is requested at all).
	VerifyClient bool
}

// MITMConfig is the -M <MITM> block: mints a per-connection leaf
// certificate for TLS termination on Listen instead of a static
// ServerTLSConfig certificate.
type MITMConfig struct {
	// SignCAPath is a PEM file containing a CA certificate *and* its
	// private key (-signca=), used to sign generated leaf certificates.
	SignCAPath string
	// ServerName, when set (-servername=), is the hostname used for the
	// generated leaf certificate's CN/SAN, overriding whatever SNI the
	// connecting client presents. Required (not just optional) whenever
	// Listen's UDP half is active, since DTLS clients don't reliably send
	// SNI the way TLS clients do; TCP alone can still fall back to
	// per-connection SNI when this is empty.
	ServerName string
	// KeyAlgo is the key type/size generated for each leaf certificate
	// (-algo=); the zero value is tlsutil.KeyRSA2048.
	KeyAlgo tlsutil.KeyAlgorithm
	// CAPath, if set, requests and verifies a client certificate from the
	// connecting peer (mTLS), exactly as ServerTLSConfig.CAPath.
	CAPath string
	// VerifyClient behaves exactly as ServerTLSConfig.VerifyClient.
	VerifyClient bool
}

// ForwardAuthConfig is the -F <FORWARD> block: credentials gopr presents
// to an upstream proxy/SOCKS server when chained via "<host:port>/proxy",
// "<host:port>/socks" (SOCKS5), or "<host:port>/socks4" (see
// Config.UpstreamAddr). Distinct from ClientTLSConfig/ServerTLSConfig/
// MITMConfig, which are all TLS-specific; this is plain proxy-protocol
// authentication (HTTP Basic, SOCKS5 username/password, or the SOCKS4
// USERID field -- Pass is unused there, since SOCKS4 carries no password),
// unrelated to encryption.
type ForwardAuthConfig struct {
	// User and Pass are split from -F -user=<user:pass> on the first ':'.
	// User is never empty when set (see validation in Parse); Pass may be.
	User, Pass string
}

// Config is the fully parsed and validated representation of a gopr
// command line.
type Config struct {
	Mode Mode

	// Target and Listen are populated when Mode == ModeForward.
	Target Endpoint
	// Listen is always populated: it is the relay's listen address in
	// ModeForward, and the proxy's listen address in ModeHTTPProxy /
	// ModeSOCKSProxy.
	Listen Endpoint

	// UpstreamAddr, when non-empty, chains this proxy to an upstream
	// proxy/SOCKS server (of the kind named by UpstreamKind) instead of
	// dialing the client's requested destination directly. Only set when
	// Mode is ModeHTTPProxy, ModeSOCKSProxy, or ModeSOCKS4Proxy and
	// <target> was given as "<host:port>/proxy", "<host:port>/socks",
	// "<host:port>/socks5", or "<host:port>/socks4"; empty for the bare
	// "proxy"/"socks"/"socks5"/"socks4" keyword form, which dials directly
	// as before.
	UpstreamAddr string
	// UpstreamKind selects which proxy protocol is used on the "backend"
	// side of a proxy/socks relay: an HTTP CONNECT (or plain request) when
	// ModeHTTPProxy, a SOCKS5 CONNECT when ModeSOCKSProxy, a SOCKS4/4a
	// CONNECT when ModeSOCKS4Proxy -- applied both to UpstreamAddr (which
	// protocol it's chained through) and, when UpstreamAddr is empty,
	// conceptually to the direct dial (which has no observable
	// protocol-specific behavior either way). Taken from <target>'s own
	// "proxy"/"socks"/"socks5"/"socks4" keyword or "<host:port>/proxy"/
	// "<host:port>/socks"/"<host:port>/socks5"/"<host:port>/socks4" chain
	// suffix, independent of Mode (the "frontend" wire protocol <listen>
	// speaks to clients). Equal to Mode unless <listen> carries a
	// differing "/proxy", "/socks", "/socks5", or "/socks4" suffix, which
	// converts between the wire protocols -- see SKILL.md's "Proxy変換".
	// Only meaningful when Mode is ModeHTTPProxy, ModeSOCKSProxy, or
	// ModeSOCKS4Proxy.
	UpstreamKind Mode
	// ForwardAuth holds the -F <FORWARD> block: credentials presented to
	// the upstream proxy/SOCKS server named by UpstreamAddr (of the
	// protocol named by UpstreamKind). Only meaningful (and only ever
	// populated) when UpstreamAddr is non-empty.
	ForwardAuth ForwardAuthConfig

	// ClientTLS holds the -Q <SSL> block: gopr's own TLS/DTLS behavior when
	// it acts as the client originating encryption toward Target (only
	// meaningful when Target.SSL is set).
	ClientTLS ClientTLSConfig
	// ServerTLS holds the -Z <SSL> block: a static certificate for TLS/DTLS
	// termination on Listen (only meaningful when Listen.SSL is set).
	// Mutually exclusive with MITM.
	ServerTLS ServerTLSConfig
	// MITM holds the -M <MITM> block: an alternative to ServerTLS that
	// mints a leaf certificate for TLS/DTLS termination on Listen instead
	// of using a static certificate. Mutually exclusive with ServerTLS.
	// Covers both the TCP (TLS) and UDP (DTLS) halves of Listen; see
	// MITMConfig.ServerName for the UDP-specific -servername= requirement.
	MITM MITMConfig

	// LogLevel selects how much diagnostic detail gopr prints, following
	// socat's -d stacking convention: 0 (default, no -d) is errors only,
	// -d/-dd/-ddd raise it to 1/2/3 (see internal/logx for what each tier
	// adds). Always in [0,3].
	LogLevel int
	// Verbose reports whether -v was given: dump the actual content
	// relayed between target and listen to stderr. Independent of
	// LogLevel, mirroring socat's -v.
	Verbose bool
}
