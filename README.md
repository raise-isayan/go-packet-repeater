go packet repeter
=============
Language/[Japanese](README-ja.md)

# gopr

`gopr` is a single-binary Go tool for relaying TCP or UDP packets. Its main
features are:

* Listen on a given port and relay traffic to a given destination.
* Terminate or originate TLS along the way (including mutual TLS/mTLS).
* Function as a simple HTTP proxy or a SOCKS5/SOCKS4 proxy.

## Features

- **TCP and/or UDP forwarding** — either protocol, or both at once, per relay.
- **TLS termination** (decode: TLS → plaintext) and **TLS origination**
  (encode: plaintext → TLS), including **mutual TLS** (client certificate
  request/verification on termination, client certificate presentation on
  origination).
- **MITM-style TLS termination via `-M -signca=`**: mint a server certificate
  on the fly, per connection, from a CA (including its private key) for
  whatever hostname SNI or `-servername=` selects.
- **Independent certificates on each side** (`-Q` for the target side,
  `-Z`/`-M` for the listen side) when both terminate and originate TLS in
  the same relay.
- **IPv4, IPv6, and hostname** addressing, with a bare port shorthand for
  listen addresses (`8888` → `0.0.0.0:8888`).
- **HTTP proxy**, **SOCKS5 proxy**, and **SOCKS4/4a proxy** modes as
  alternatives to forwarding (`socks` is an alias for `socks5`), with
  optional **`-F -user=` authentication** to an upstream proxy/SOCKS server
  when chained (SOCKS4 sends only the username, as its USERID field), and an independent **`listen`-side `/proxy`/`/socks`/
  `/socks4` suffix to convert between the wire protocols** (e.g. serve
  SOCKS5 to clients while dialing out — directly or via an upstream — as an
  HTTP proxy or a SOCKS4 server, or any other combination).
- **Multiple targets in one invocation**, separated by `--`, all running
  concurrently in a single process.
- **`-verify=0`** (under `-Q`/`-Z`/`-M`) to skip certificate verification
  (e.g. for self-signed certs during testing).
- **tiered debug logging (`-d`/`-dd`/`-ddd`)** and **`-v`** to
  dump the relayed data itself.
- No config file, no daemon — a single static binary driven entirely by
  command-line arguments.

## Install / Build

Requires Go 1.24+.

```bash
./gradlew build     # builds a binary for the host OS at the project root
```

### Cross-compiled release builds (Gradle)

Builds are done via the Gradle wrapper.

```bash
./gradlew buildAll     # builds every target into dist/
./gradlew releaseAll   # zips each dist/ binary into release/
```

## Usage

```
gopr [option] <target> <listen>
gopr -C <file>

-C <file>                 ; read all arguments from <file> instead of the
                          ; command line (see "Reading arguments from a
                          ; file" below). Nothing else may be given with -C.

<target>                  ; normally <host:port>[/TCP|UDP][/SSL]; two more
                          ; forms select proxy/socks mode instead of
                          ; forwarding (see "proxy / socks modes" below)
  [proxy | socks |        ; run <listen> as an HTTP proxy or a SOCKS proxy
   socks5 | socks4]       ; (SOCKS5, or SOCKS4/4a with "socks4"; "socks" is
                          ; an alias for "socks5") instead of forwarding,
                          ; dialing each client's requested destination
                          ; directly. Cannot be combined with -Q/-Z/-M.
                          ; <listen> may carry a `/proxy`, `/socks`, 
                          ; `/socks5`, `/socks4` suffix of its own 
                          ; (see "Frontend/backend conversion" below);
                          ;  no other
                          ; suffix (/TCP, /UDP, /SSL) is allowed.
  [<host:port>/proxy]     ; same, but chain to an upstream HTTP proxy,
  [<host:port>/socks]     ; SOCKS5 server, or SOCKS4/4a server at
  [<host:port>/socks4]    ; <host:port> instead of dialing directly.
                          ; Upstream TLS (i.e. an HTTPS proxy) is not
                          ; supported; upstream auth is via -F below.

[option]
  [-Q <SSL>]              ; SSL client option: TLS/DTLS origination toward
                          ; <target>. Requires <target>/SSL.
  [-Z <SSL>]              ; SSL server option: static TLS/DTLS termination
                          ; on <listen>. Requires <listen>/SSL. Mutually
                          ; exclusive with -M.
  [-M <MITM>]             ; SSL server MITM option: generated certificate
                          ; for TLS/DTLS termination on <listen>, instead
                          ; of -Z's static certificate. Requires
                          ; <listen>/SSL. Mutually exclusive with -Z.
  [-F <FORWARD>]          ; forward-proxy auth option: credentials presented
                          ; to an upstream proxy/SOCKS server. Requires
                          ; chained upstream mode (<host:port>/proxy,
                          ; <host:port>/socks, or <host:port>/socks4), not
                          ; the bare keyword form. Unrelated to -Q/-Z/-M
                          ; (plain proxy-protocol auth, not TLS).
  [-d | -dd | -ddd]      ; debug output, each extra d prints
                         ; one more, less severe tier of diagnostics.
  [-v]                   ; dump the relayed data content to stderr,
                         ; independent of -d.
  [-help]                ; show help
  [-version]             ; show version

<SSL>                     ; sub-options of -Q / -Z, in either order
  [-key=<path>]           ; this side's own key file
  [-cert=<path>]          ; this side's own cert file (optional under -Q;
                          ; required under -Z unless -M is used instead)
  [-ca=<path>]            ; CA verifying the peer's certificate (under -Q:
                          ; the target's cert; under -Z: requests and
                          ; verifies a client cert, i.e. mTLS)
  [-verify=<value>]       ; verify=0: under -Q, don't verify the target's
                          ; certificate; under -Z, still require a client
                          ; certificate (when -ca= is set) but don't verify
                          ; it against -ca=

<MITM>                    ; sub-options of -M, in any order
  [-signca=<path>]        ; CA (cert + private key) used to mint a leaf
                          ; certificate per connection for TLS termination
  [-servername=<value>]   ; hostname for the generated certificate;
                          ; overrides the client's SNI. Required (not
                          ; optional) when <listen>/UDP/SSL is active,
                          ; since DTLS clients don't reliably send SNI
  [-algo=<value>]         ; key algorithm for the generated certificate:
                          ; rsa2048 (default), rsa3072, rsa4096,
                          ; ecdsa256, ecdsa384, ecdsa521 (aliases p256,
                          ; p384, p521). 
  [-ca=<path>]            ; same as -Z's -ca= (mTLS)
  [-verify=<value>]       ; same as -Z's -verify=

<FORWARD>                 ; sub-option of -F
  [-user=<user:pass>]     ; username/password presented to the upstream
                          ; proxy/SOCKS server (HTTP Basic auth, SOCKS5
                          ; username/password subnegotiation, or -- against
                          ; a SOCKS4 upstream -- the user half alone, as its
                          ; USERID field).
                          ; Required when -F is given; user must be
                          ; non-empty. Against a SOCKS4 upstream, ":pass"
                          ; may be omitted (-user=<user>).
```

- The two positional arguments are always `<target>` then `<listen>` (the
  forwarding destination, then the local address to listen on).
- `-Q`, `-Z`, `-M`, and `-F` each open a block, at most once apiece, that
  every following `-key=`/`-cert=`/`-ca=`/`-verify=` (under `-Q`/`-Z`),
  `-signca=`/`-servername=`/`-ca=`/`-verify=` (under `-M`), or `-user=`
  (under `-F`) belongs to, until the next `-Q`/`-Z`/`-M`/`-F` token or the
  first positional argument. These sub-options cannot appear before any
  block has been opened. `-d`/`-dd`/`-ddd`/`-v`/`-help`/`-version` are
  global and don't affect block scope.
- Options must appear before the positional arguments; `-Q`/`-Z`/`-M`/`-F`
  blocks may appear in any order, and are all optional.
- `-help` / `-version` print their respective output and exit immediately,
  ignoring any positional arguments; `-help` wins if both are given.

### Multiple targets (`--`)

Separate multiple full `[option] <target> <listen>` groups with `--` to run
them all concurrently from a single `gopr` process:

```bash
gopr 192.0.2.11:7777 8888 -- 192.0.2.11:5555 6666
```

This behaves the same as running two separate commands at once:

```bash
gopr 192.0.2.11:7777 8888
gopr 192.0.2.11:5555 6666
```

### Reading arguments from a file (`-C`)

`gopr -C <file>` reads all arguments from `<file>` instead of the command line.

- The file uses the same syntax as the command line, `--` groups included.
- Tokens are separated by whitespace; newlines count as whitespace, so the
  arguments may be split across lines freely.
- A `"..."` or `'...'` quoted section keeps spaces as part of a value
  (e.g. `-cert="/path with space/cert.pem"`).
  - Inside `'...'` there are no escapes: everything up to the next `'` is
    taken literally, `\` included.
  - Inside `"..."`, `\"` stands for `"` and `\\` for `\`. A `\` before any
    other character is kept as is (e.g. `"C:\dir"` is `C:\dir`).
- Outside quotes there are no escapes, and `\` is an ordinary character.
  There are no comments or line continuations: `#` is an ordinary character.
- Relative paths are resolved against the current directory, exactly as on
  the command line.
- `-C` must be the only argument on the command line, and the file itself
  may not contain `-C`.

```bash
gopr -C option.cfg
```

`option.cfg`:

```
-Z -key=/server/cert.key -cert=/server/cert.pem
   192.0.2.11:7777 8888/ssl
--
192.0.2.11:5555 6666
```

### Address notation

| Form | Syntax | Example |
|---|---|---|
| IPv4 | `host:port` | `192.0.2.11:7777` |
| IPv6 | `[host]:port` | `[2001:db8::2]:7777` |
| Hostname (FQDN) | `hostname:port` | `example.com:7777` |
| Listen, interface omitted | `port` only | `8888` → listens on `0.0.0.0:8888` |

`target` always requires a port (except in proxy/socks mode, see below);
`listen` may omit the host and default to the IPv4 wildcard. To listen on
all IPv6 interfaces (and, on most platforms, dual-stack IPv4 too), use
`[::]:port` explicitly.

### Protocol suffixes (`/tcp`, `/udp`, `/ssl`)

Append `/tcp`, `/udp`, and/or `/ssl` to `target` or `listen`, always in that
order. `/tcp` and `/udp` are only valid on `listen` — gopr only relays
TCP→TCP and UDP→UDP, never converts between them, so `target` carrying a
`/tcp` or `/udp` suffix is an error. Default protocol is TCP-only when
nothing is specified. `/ssl` always goes on whichever side speaks encrypted
traffic: `listen` for termination (configured via `-Z`/`-M`), `target` for
origination (configured via `-Q`), and it may appear on either side, or
both at once (see "Double TLS" below), regardless of where `/tcp`/`/udp`
was declared. `/ssl` secures whichever of TCP/UDP are active for that relay
— TLS over TCP, DTLS (via [pion/dtls](https://github.com/pion/dtls)) over
UDP — sharing the same `-key=`/`-cert=`/`-ca=` options within their block.
`-M` (MITM) covers DTLS too, but requires `-servername=` when `/udp/ssl`
is active on the listen side.

Suffix keywords may be all-uppercase or all-lowercase (not mixed within one
token), and case may differ between tokens in the same command.

### Double TLS: independent certificates on each side

Putting `/ssl` on both `target` and `listen` terminates the incoming
TLS/DTLS on `listen` and originates a *separate* TLS/DTLS connection toward
`target`, each with its own certificate configuration (`-Z`/`-M` for the
listen side, `-Q` for the target side):

```bash
# Decrypt incoming TLS on 8888, then re-encrypt toward target presenting a
# client certificate and verifying target's certificate against a CA
gopr -Q -key=/client/client.key -cert=/client/client.pem -ca=/server/ca.pem \
     -Z -key=/server/cert.key -cert=/server/cert.pem \
     192.0.2.11:7777/ssl 8888/ssl
```

`-Q` may be omitted entirely — the target side then originates TLS with no
client certificate, verified against the system root CA pool.

### MITM-style TLS termination (`-M`)

Instead of a static `-Z -cert=`/`-key=` pair, a CA file that includes its
own private key (`-M -signca=`) lets gopr mint a fresh server certificate
for each connection and terminate TLS with it:

```bash
gopr -M -signca=/server/ca.pem 192.0.2.11:7777 8888/ssl
```

- The generated certificate's hostname always comes from `-servername=`
  when given; otherwise it comes from that connection's SNI (a connection
  with neither is rejected).
- Keys are RSA 2048-bit by default; `-algo=` selects another key type
  (see below). Certificates are valid for 46 days and cached per hostname
  for the life of the process.
- `-M` is mutually exclusive with `-Z` (a listen side has either a static
  certificate or a MITM signing CA, never both). It can be combined with
  `-Q` for the target side (double TLS with a dynamically generated
  listen-side certificate), and with `-ca=`/`-verify=` for mTLS.
  `-servername=` and `-algo=` require `-signca=`.
- `-algo=` picks the generated key's algorithm (case-insensitive):

  | Value | Key |
  |---|---|
  | `rsa2048` (default) | RSA 2048-bit |
  | `rsa3072` | RSA 3072-bit |
  | `rsa4096` | RSA 4096-bit |
  | `ecdsa256` (alias `p256`) | ECDSA P-256 |
  | `ecdsa384` (alias `p384`) | ECDSA P-384 |
  | `ecdsa521` (alias `p521`) | ECDSA P-521 |

  Note: Chrome and other BoringSSL-based clients don't accept P-521 server
  certificates, so `ecdsa521` fails against them; prefer `ecdsa256` or
  `ecdsa384` for browsers. The algorithm of the leaf key is independent of
  the `-signca=` CA's own key type.

  ```bash
  gopr -M -signca=/server/ca.pem -algo=ecdsa256 192.0.2.11:7777 8888/ssl
  ```

- `-M` also covers DTLS termination on an active `/udp/ssl` listen side.
  DTLS clients don't reliably send SNI, so `-servername=` is required
  there (omitting it is an error), and the DTLS side always presents the
  certificate for that one hostname:

  ```bash
  gopr -M -signca=/server/ca.pem -servername=example.com 192.0.2.11:7777 8888/udp/ssl
  ```

## Examples

```bash
# Forward all interfaces:8888 -> 192.0.2.11:7777, TCP only (default)
gopr 192.0.2.11:7777 8888

# Same, but UDP only
gopr 192.0.2.11:7777 8888/udp

# TCP and UDP together
gopr 192.0.2.11:7777 8888/tcp/udp

# DTLS termination: decrypt incoming DTLS on 8888/udp, forward plaintext to target
gopr -Z -key=/server/cert.key -cert=/server/cert.pem 192.0.2.11:7777 8888/udp/ssl

# TLS+DTLS termination together: TCP gets TLS, UDP gets DTLS, same cert
gopr -Z -key=/server/cert.key -cert=/server/cert.pem 192.0.2.11:7777 8888/tcp/udp/ssl

# Hostname target, IPv6 listen on all interfaces
gopr backend.internal:7777 [::]:8888

# TLS termination: decrypt incoming TLS on 8888, forward plaintext to target
gopr -Z -key=/server/cert.key -cert=/server/cert.pem 192.0.2.11:7777 8888/ssl

# TLS termination, cert file has an embedded private key (-key= omitted)
gopr -Z -cert=/server/cert.pem 192.0.2.11:7777 8888/ssl

# TLS termination + mutual TLS (require & verify a client certificate)
gopr -Z -key=/server/cert.key -cert=/server/cert.pem -ca=/client/client-ca.pem \
     192.0.2.11:7777 8888/ssl

# TLS origination: accept plaintext on 8888, encrypt on the way to target,
# no client certificate needed
gopr 192.0.2.11:7777/ssl 8888

# TLS origination with a client certificate, verifying the server against a CA
gopr -Q -key=/client/client.key -cert=/client/client.pem -ca=/server/ca.pem \
     192.0.2.11:7777/ssl 8888

# Skip TLS certificate verification (e.g. self-signed server cert)
gopr -Q -verify=0 192.0.2.11:7777/ssl 8888

# TLS termination + MITM (certificate minted from the client's SNI)
gopr -M -signca=/server/ca.pem 192.0.2.11:7777 8888/ssl

# TLS termination + MITM with a fixed hostname
gopr -M -signca=/server/ca.pem -servername=example.com 192.0.2.11:7777 8888/ssl

# TLS termination with a different certificate on each side (double TLS)
gopr -Q -key=/client/client.key -cert=/client/client.pem -ca=/server/ca.pem \
     -Z -key=/server/cert.key -cert=/server/cert.pem \
     192.0.2.11:7777/ssl 8888/ssl

# HTTP proxy on 8888
gopr proxy 8888

# SOCKS5 proxy on 8888 ("socks5" is equivalent)
gopr socks 8888

# SOCKS4/4a proxy on 8888
gopr socks4 8888

# HTTP proxy on 8888, chained to an upstream HTTP proxy (192.0.2.11:7777)
gopr 192.0.2.11:7777/proxy 8888

# SOCKS5 proxy on 8888, chained to an upstream SOCKS5 proxy (192.0.2.11:7777)
gopr 192.0.2.11:7777/socks 8888

# SOCKS4 proxy on 8888, chained to an upstream SOCKS4 server (192.0.2.11:7777)
gopr 192.0.2.11:7777/socks4 8888

# HTTP proxy on 8888, chained to an upstream HTTP proxy that requires auth
gopr -F -user=alice:s3cret 192.0.2.11:7777/proxy 8888

# SOCKS5 proxy on 8888, chained to an upstream SOCKS proxy that requires auth
gopr -F -user=alice:s3cret 192.0.2.11:7777/socks 8888

# HTTP proxy on 8888, chained to an upstream SOCKS proxy (frontend/backend conversion)
gopr 192.0.2.11:7777/socks 8888/proxy

# SOCKS5 proxy on 8888, chained to an upstream HTTP proxy (frontend/backend conversion)
gopr 192.0.2.11:7777/proxy 8888/socks

# SOCKS5 proxy on 8888, chained to an upstream SOCKS4 server (SOCKS5<->SOCKS4 conversion)
gopr 192.0.2.11:7777/socks4 8888/socks5

# SOCKS4 proxy on 8888, chained to an upstream SOCKS5 server (SOCKS4<->SOCKS5 conversion)
gopr 192.0.2.11:7777/socks5 8888/socks4

# Two relays from one process (see "Multiple targets" above)
gopr 192.0.2.11:7777 8888 -- 192.0.2.11:5555 6666

gopr -help
gopr -version
```

## Options reference

| Option | Meaning | Required? |
|---|---|---|
| `-Q` | Opens the SSL client block: TLS/DTLS origination toward `target` | Optional; requires `<target>/SSL` when given |
| `-Z` | Opens the SSL server block: static TLS/DTLS termination on `listen` | Optional; requires `<listen>/SSL` when given. Mutually exclusive with `-M` |
| `-M` | Opens the SSL server MITM block: generated-certificate TLS/DTLS termination on `listen` | Optional; requires `<listen>/SSL` when given. Mutually exclusive with `-Z` |
| `-key=<path>` (under `-Q`/`-Z`) | Private key for that side | Only if `-cert=` has no embedded key |
| `-cert=<path>` (under `-Q`/`-Z`) | Certificate for that side | Optional under `-Q`; required under `-Z` unless `-M` is used instead |
| `-ca=<path>` (under `-Q`/`-Z`/`-M`) | CA used to verify the *peer's* certificate | Optional — under `-Q`, verifies the target's certificate; under `-Z`/`-M`, requests and verifies a client certificate (mTLS) |
| `-verify=<value>` (under `-Q`/`-Z`/`-M`) | `verify=0`: under `-Q`, skip verifying the target's certificate; under `-Z`/`-M`, still require a client certificate but skip verifying it against `-ca=` | Optional, defaults to verifying |
| `-signca=<path>` (under `-M`) | CA (cert + private key) used to mint a leaf certificate per connection for TLS termination | Required under `-M` |
| `-servername=<value>` (under `-M`) | Hostname for the generated certificate; defaults to the connection's SNI | Only meaningful with `-signca=`; required when `<listen>/UDP/SSL` is active |
| `-algo=<value>` (under `-M`) | Key algorithm for the generated certificate: `rsa2048`, `rsa3072`, `rsa4096`, `ecdsa256`, `ecdsa384`, `ecdsa521` (aliases `p256`/`p384`/`p521`) | Optional, defaults to `rsa2048`; requires `-signca=` |
| `-F` | Opens the forward-proxy auth block: credentials for an upstream proxy/SOCKS server | Optional; requires chained upstream mode (`<host:port>/proxy`, `<host:port>/socks`, or `<host:port>/socks4`) |
| `-user=<user:pass>` (under `-F`) | Username/password presented to the upstream proxy/SOCKS server (SOCKS4 only sends the username, as its USERID field) | Required under `-F`; user must be non-empty. `:pass` may be omitted only against a SOCKS4 upstream |
| `-d` / `-dd` / `-ddd` | Debug output, `-d` adds connection/session lifecycle notices, `-dd` adds per-connection detail and byte counts, `-ddd` adds per-chunk/per-packet trace | Optional, defaults to errors only |
| `-v` | Dump the actual data relayed between target and listen to stderr, independent of `-d` | Optional |
| `-C <file>` | Read all arguments from `<file>` (see "Reading arguments from a file") | Optional; cannot be combined with any other argument |
| `-help` | Print usage and exit | — |
| `-version` | Print version and exit | — |

## proxy / socks modes

If `target` is exactly the literal `proxy`, `socks`, `socks5`, or `socks4`
(any consistent casing, e.g. `PROXY`), with no port, `listen` is used as the
address for an HTTP proxy, a SOCKS5 proxy, or a SOCKS4/4a proxy
respectively, and normal forwarding is bypassed entirely. Each client's
requested destination is dialed directly; `HTTP_PROXY`/`HTTPS_PROXY`
environment variables are ignored (chain to an upstream via `target`
instead, see below). `socks` is an
alias for `socks5` (SOCKS5 was gopr's only SOCKS version before SOCKS4
support existed). These modes cannot be combined with `-Q`/`-Z`/`-M` (or
their sub-options) or any `/tcp`, `/udp`, `/ssl` suffix (`-d`/`-dd`/`-ddd`/
`-v` remain usable). `listen` may itself carry a `/proxy`, `/socks`, or
`/socks4` suffix — see "Frontend/backend conversion" below.

SOCKS4 (with the widely-implemented SOCKS4A hostname extension) has no
method-negotiation handshake and no real authentication — just a USERID
field that gopr's own SOCKS4 frontend reads and discards. Its addressing is
IPv4-only, plus SOCKS4A's convention for sending a hostname instead; an
IPv6 destination has no SOCKS4/4a representation and is rejected.

### Chaining to an upstream proxy (`<host:port>/proxy`, `<host:port>/socks`, `<host:port>/socks4`)

Giving `target` as `<host:port>/proxy`, `<host:port>/socks`, or
`<host:port>/socks4` instead of the bare keyword chains the proxy to an
upstream server instead of dialing each client's requested destination
directly: `/proxy` relays through an upstream HTTP proxy, `/socks` through
an upstream SOCKS5 server, `/socks4` through an upstream SOCKS4/4a server.
Without an explicit `/proxy`/`/socks`/`/socks4` suffix on `listen`, the
local listen mode matches the upstream's kind, same as before; giving
`listen` a differing suffix converts between the wire protocols instead —
see "Frontend/backend conversion" below.

```bash
# HTTP proxy on 8888, chained to an upstream HTTP proxy
gopr 192.0.2.11:7777/proxy 8888

# SOCKS5 proxy on 8888, chained to an upstream SOCKS5 proxy
gopr 192.0.2.11:7777/socks 8888

# SOCKS4 proxy on 8888, chained to an upstream SOCKS4 server
gopr 192.0.2.11:7777/socks4 8888

# SOCKS5 proxy on 8888, chained to an upstream SOCKS5 server
gopr 192.0.2.11:7777/socks5 8888
```

- `<host:port>` requires a port, same as a normal `target`.
- The same restrictions as the bare keyword form apply: no `-Q`/`-Z`/`-M`
  (or their sub-options) or `/tcp`/`/udp`/`/ssl` suffixes (`-d`/`-dd`/`-ddd`/
  `-v` remain usable).
- TLS to the upstream (i.e. an HTTPS proxy) is not supported; the
  connection to the upstream itself is always plaintext.
- SOCKS5/SOCKS4 chaining still only supports CONNECT, matching the existing
  SOCKS server implementation (no BIND, no UDP ASSOCIATE). A SOCKS4/4a
  chain sends a hostname destination via SOCKS4A rather than resolving it
  locally, and rejects an IPv6 destination (unrepresentable in SOCKS4/4a).

### Frontend/backend conversion (`listen`'s `/proxy`, `/socks`, `/socks4` suffix)

`listen` may also carry a single `/proxy`, `/socks`, or `/socks4` suffix of
its own. This selects the wire protocol `listen` speaks to clients (the
"frontend"), independently of whatever `target` says to dial with (the
"backend": direct dialing, or chained to an upstream via `<host:port>/proxy`,
`<host:port>/socks`, or `<host:port>/socks4`). When they match — including
when `listen`'s suffix is simply omitted — behavior is unchanged from
before; when they differ, gopr converts between the HTTP-proxy, SOCKS5, and
SOCKS4 wire protocols:

```bash
gopr socks 8888/proxy                   # serve HTTP proxy on 8888, dial directly
gopr proxy 8888/socks                   # serve SOCKS5 on 8888, dial directly

gopr proxy 8888/proxy                   # same as: gopr proxy 8888
gopr socks 8888/socks                   # same as: gopr socks 8888

gopr 192.0.2.11:7777/socks 8888/proxy   # serve HTTP proxy on 8888, chained to an upstream SOCKS5 server
gopr 192.0.2.11:7777/proxy 8888/socks   # serve SOCKS5 on 8888, chained to an upstream HTTP proxy

gopr 192.0.2.11:7777/socks4 8888/socks5  # serve SOCKS5 on 8888, chained to an upstream SOCKS4(192.0.2.11:7777) server (SOCKS5<->SOCKS4)
gopr 192.0.2.11:7777/socks5 8888/socks4  # serve SOCKS4 on 8888, chained to an upstream SOCKS5(192.0.2.11:7777) server (SOCKS4<->SOCKS5)
```

- `target` must still be given in one of its usual proxy/socks forms (bare
  keyword or `<host:port>/proxy`/`<host:port>/socks`/`<host:port>/socks4`);
  `listen`'s `/proxy`/`/socks`/`/socks4` suffix is only recognized alongside
  one of those, and can't be combined with `/tcp`/`/udp`/`/ssl`.
- Same casing policy as the `proxy`/`socks`/`socks4` keyword: `listen`'s
  suffix must be all-uppercase or all-lowercase as a token, independently
  of `target`'s own casing.
- A tunneled request (HTTP CONNECT or a SOCKS CONNECT) is received in the
  frontend's protocol and dialed out in the backend's (directly, or via an
  HTTP-CONNECT, SOCKS5-CONNECT, or SOCKS4/4a-CONNECT upstream chain), then
  relayed byte-for-byte either way.
- A plain (non-CONNECT) HTTP request arriving on an HTTP-proxy frontend
  chained to a SOCKS backend is still forwarded as an HTTP request — SOCKS
  itself only ever expresses a raw CONNECT-style tunnel, so gopr opens that
  tunnel to the destination (directly, or via the SOCKS upstream) and
  writes the HTTP request onto it, rather than rejecting it.
- A SOCKS5 or SOCKS4 frontend only ever sends CONNECT-style requests to
  begin with, so a `proxy`-kind backend behaves identically to a SOCKS-kind
  one there, and a SOCKS4 backend behaves identically to a SOCKS5-kind one
  — it's just a different mechanism (HTTP CONNECT, SOCKS5 CONNECT, or
  SOCKS4/4a CONNECT) for reaching the same destination. A SOCKS4 frontend
  converted to a SOCKS5 backend can still only ever request an IPv4 or
  hostname destination, since that's the limit of what a SOCKS4 client can
  ask for in the first place.
- `-F -user=` authenticates to the backend (`target`'s kind), independent of
  the frontend. Against a SOCKS4 backend, only the username is sent (as
  USERID).

### Authenticating to an upstream proxy (`-F -user=`)

When chained to an upstream proxy/SOCKS server that requires
authentication, `-F -user=<user:pass>` supplies the credentials:

```bash
gopr -F -user=alice:s3cret 192.0.2.11:7777/proxy 8888
gopr -F -user=alice:s3cret 192.0.2.11:7777/socks 8888
gopr -F -user=alice 192.0.2.11:7777/socks4 8888
```

- `-F` is only valid alongside chained upstream mode (`<host:port>/proxy`,
  `<host:port>/socks`, or `<host:port>/socks4`); it's an error with the bare
  `proxy`/`socks`/`socks4` keyword (no upstream to authenticate to) or in
  plain forwarding mode.
- For an HTTP proxy upstream, the credentials are first sent as an HTTP
  Basic `Proxy-Authorization` header. If the upstream instead responds
  `407 Proxy Authentication Required` with a `Proxy-Authenticate: Digest`
  challenge, gopr computes a Digest (RFC 2617, `qop=auth`, algorithm `MD5`
  or `MD5-sess`) response from that challenge and retries once with
  `Proxy-Authorization: Digest`. For a SOCKS5 upstream, credentials are
  sent via the SOCKS5 username/password subnegotiation (RFC 1929), which
  has no Digest equivalent. For a SOCKS4 upstream, only the username is
  sent, plaintext, as the CONNECT request's USERID field.
- `-F` is deliberately separate from `-Q`/`-Z`/`-M`: those are TLS-specific,
  while `-F` is plain proxy-protocol authentication, unrelated to
  encryption. `-F` is reserved specifically for the upstream (target) side;
  authenticating clients connecting to gopr's own listening proxy is not
  yet supported.
- `user` must be non-empty; `pass` may be empty (`-user=alice:`). A literal
  `:` in the password is fine — only the first `:` in `-user=` is treated
  as the separator. Against a SOCKS4 upstream, which has no password, the
  `:pass` part may be omitted entirely (`-user=alice`); elsewhere it is
  required.

## Limitations

- **`-M` (MITM) over DTLS (UDP) cannot follow the client's SNI.** It
  always presents a certificate for the fixed `-servername=` hostname.
- Binding "all interfaces for IPv4, one specific address for IPv6"
  asymmetrically in a single relay isn't expressible — run two `gopr`
  processes instead.

