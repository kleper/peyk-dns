# Peyk DNS

A small recursive-only DNS resolver for Linux, written in Rust (Edition 2024).
It starts at the root servers and follows the delegations itself, caches
what it learns, and answers only the clients you allow. It holds no zones
of its own and forwards to nobody.

A peyk was one of the Ottoman sultan's foot-runners: sent out with a
question, he ran the route and came back with the answer. Its sibling,
[Ferman DNS](https://github.com/mhmtkcn/ferman-dns), is the authoritative
server that issues the answers.

## Post-quantum status

**Post-quantum ready for client connections.** DNS over TLS and DNS over HTTPS use TLS 1.3 with the hybrid X25519 + ML-KEM-768 key exchange by default; `-pq-only` refuses clients without it.

Not post-quantum yet: Plain DNS on port 53, and Peyk's own queries to authoritative servers, are unencrypted (as with every resolver; there is no deployed standard for encrypting them). DNSSEC validation is available (`-dnssec validate`) and checks RSA, ECDSA and Ed25519 signatures, the algorithms zones are signed with today. None of those is post-quantum, and no post-quantum DNSSEC algorithm has been standardised yet; the validator takes algorithms from a table, so one can be added when it is, and until then a zone signed only with an algorithm Peyk does not know is treated as unsigned, not broken. Certificate signatures are classical (ECDSA/RSA) until public CAs issue post-quantum ones. Release signatures and build provenance are not post-quantum yet (they use ECDSA through Sigstore); ML-DSA signing is planned.

## What it does

- Full iterative resolution from built-in root hints, over IPv4 and IPv6
- Follows CNAMEs across zones, resolves name servers that come without glue,
  falls back to TCP when a reply is truncated
- Positive and negative caching (NXDOMAIN and NODATA) with TTL countdown
- **Serve-stale** (RFC 8767): when an authority is down or slow, clients
  get the last good answer (TTL 30) after at most 1.8 seconds instead of
  SERVFAIL, for up to a day after it expired (`-stale`)
- **DNSSEC validation** (`-dnssec validate`): answers are checked from the
  root trust anchor down, with AD set when they validate and SERVFAIL plus
  an Extended DNS Error saying why when they don't. NSEC and NSEC3,
  wildcards, DNAME, opt-out, RSA/SHA-256 and SHA-512, ECDSA P-256 and
  P-384, Ed25519. Negative trust anchors for when someone else's signing
  breaks
- **Encrypted DNS for clients:** DNS over TLS (port 853) and DNS over
  HTTPS (`/dns-query`, HTTP/2), TLS 1.3 only, with the post-quantum
  X25519+ML-KEM-768 key exchange preferred (or required, with `-pq-only`)
- **Forward zones:** send `corp.example` or `10.in-addr.arpa` to your own
  servers (`-forward corp.example=10.0.0.53`) for split DNS
- **Prefetch:** a popular answer asked for in the last 10% of its TTL is
  refreshed in the background, so nobody waits when it expires
- **QNAME minimisation** (RFC 9156): each server hears only as much of the
  name as it needs. The root servers learn you asked about something in
  `com`, the `com` servers learn `example.com`, and only `example.com`'s
  own servers see `www.example.com` and the record type. Servers that
  mishandle the short question get the full one instead
- **DNS cookies** (RFC 7873) in both directions: upstream queries carry a
  client cookie and replies with the wrong one are dropped as forgeries;
  clients get RFC 9018 server cookies, which every Peyk sharing a
  `-cookie-secret` accepts (anycast)
- Picks the fastest name server it knows and backs off from dead or lame ones
- UDP and TCP for clients, EDNS0, client letter case preserved
- Answers `localhost` itself and never sends private reverse zones,
  `.onion` or `.invalid` to the internet
- `SIGUSR1` prints query, cache and failure counters to the log
- `systemctl reload peyk` (SIGHUP) rereads `/etc/peyk/peyk.conf` and
  applies a new allow list or cache size **without dropping the cache**;
  `SIGUSR2` flushes the cache on purpose

## Security

- **Closed by default.** It listens on loopback only and answers only
  loopback and private address ranges. Other clients get no reply at all,
  so it cannot be used for reflection attacks.
- **Hard to forge answers to.** Every upstream query uses a random source
  port, a random ID and random letter case in the name (0x20), and the reply
  must match all three and come from the address that was asked. Servers
  that support DNS cookies must also echo Peyk's client cookie.
- **Discreet.** QNAME minimisation keeps the full name you looked up away
  from the root and top-level-domain servers.
- **Strict about what it believes.** A server is trusted only for names
  inside the zone it was asked about. Records for anything else in a reply
  are discarded. Glue addresses are used to reach name servers and are never
  handed to clients.
- **Bounded work.** Each client query has a time limit and a cap on upstream
  queries, CNAME hops, referrals and name-server lookups, so a hostile zone
  cannot turn one question into a flood.
- **No reach into your own network.** Name servers that claim loopback or
  link-local addresses are ignored.
- **Cryptographic proof, when asked for.** With `-dnssec validate` a forged
  or stripped answer from a signed zone is refused, whatever the attacker
  controls between Peyk and the authoritative servers. Signature checks and
  NSEC3 hashing per query are capped (KeyTrap, CVE-2023-50387 and
  CVE-2023-50868).

## What it does not do

- DNS over QUIC
- Local zones (answers written into Peyk itself) and blocklists
- Per-client rate limiting

If you need those, use Unbound or Knot Resolver.

## Build

    cargo build --release

Needs Rust 1.99 or newer (tested with Rust 1.100.1, Edition 2024) and `cmake` (for `aws-lc-rs`). The compiled binary is at `target/release/peyk`.

## Run with Docker

See [DOCKER.md](DOCKER.md) for the full Docker and Docker Compose quick-start guide:

    docker compose up -d --build
    dig @127.0.0.1 -p 5354 example.com

## Install

### From a package

Download the package for your system from the
[latest release](https://github.com/mhmtkcn/peyk-dns/releases/latest), then:

    sudo apt install ./peyk_0.1.0_amd64.deb        # Debian, Ubuntu
    sudo dnf install ./peyk-0.1.0-1.x86_64.rpm     # Fedora, RHEL, Rocky, Alma

ARM64 packages (`arm64` / `aarch64`) are there too. Each release also has
plain `.tar.gz` archives and a `SHA256SUMS` file.

On macOS, or with Homebrew on Linux:

    brew install mhmtkcn/tap/peyk

The package installs the binary to `/usr/bin`, a systemd unit and the man
page (`man peyk`). It does not start the service. It listens on 127.0.0.1 by
default. Start it with `sudo systemctl enable --now peyk`, and edit the unit
as described below to serve a network.

### From source

    install -m 755 target/release/peyk /usr/local/bin/peyk
    install -D -m 644 peyk.conf /etc/peyk/peyk.conf
    cp peyk.service /etc/systemd/system/
    systemctl enable --now peyk
    dig @127.0.0.1 example.com

To serve a network, edit `/etc/peyk/peyk.conf`:

    listen 10.0.0.53:53
    allow 10.0.0.0/8

then `systemctl restart peyk` (a new listen address needs a restart; a new
allow list only needs `systemctl reload peyk`).

## Encrypted DNS, post-quantum

    dot 10.0.0.53:853
    doh 10.0.0.53:443
    tls-cert /etc/peyk/tls.crt
    tls-key /run/credentials/peyk.service/tls.key

Queries over DNS over TLS and DNS over HTTPS are encrypted with TLS 1.3, and
Peyk prefers the hybrid **X25519MLKEM768** key exchange: classical X25519
combined with ML-KEM-768 (FIPS 203). Someone who records the traffic today
and gets a quantum computer later still can't read it, because breaking it
would need both X25519 and ML-KEM broken. Current Chrome, Firefox, Safari
and Go clients already offer it; older clients fall back to X25519. Set
`pq-only true` to refuse them instead. `kill -USR1` shows how many sessions
used each.

The certificate itself is still ECDSA or RSA, like every certificate on the
web today: it proves who the server is at connection time, which a future
quantum computer can't undo. Post-quantum certificates will follow when
certificate authorities issue them.

The service runs as a throwaway user, so give it the private key through
systemd rather than file permissions:

    systemctl edit peyk

    [Service]
    LoadCredential=tls.key:/etc/peyk/tls.key

A new certificate is picked up by `systemctl reload peyk`. The allow list
applies to encrypted clients too.

## DNSSEC validation

    dnssec validate

Off by default; turn it on in `peyk.conf`. Peyk then asks for signatures
with every upstream query and follows the chain of trust from the root
key-signing keys (KSK-2017 and KSK-2024, built in) down to the answer:

- **Secure:** every record set on the way, including each CNAME hop and
  any proof that a name or type does not exist, is signed by its zone's
  keys, and each zone's keys match the DS record its parent signed. The
  client gets AD if it set DO or AD, and with DO the signatures and NSEC
  records too, so it can check them itself.
- **Insecure:** the parent proves the zone is not signed (no DS), or it is
  signed only with algorithms Peyk does not implement, or its NSEC3 uses
  more than 150 iterations (RFC 9276). Answered normally, without AD. Most
  of the internet is in this state, and that is fine.
- **Bogus:** something that should be signed is not, a signature does not
  verify or has expired, or a zone's keys do not match its DS. The client
  gets SERVFAIL with an Extended DNS Error (RFC 8914) such as *Signature
  Expired* or *DNSKEY Missing* and a sentence saying what failed; `dig`
  shows it. A client that sets CD (checking disabled) gets the data anyway.

When a zone you depend on breaks its signing, which happens to large
operators too, don't turn validation off. Add a negative trust anchor and
reload:

    nta example.com

Names at or below it are answered without validation until you take the
line out again. Forward zones are never validated: they are your own
servers, usually for names the public DNS does not have.

Validation adds a DS and DNSKEY lookup for each zone on the way, once per
TTL; results are cached with the answers. The root keys are built in, so a
root KSK rollover means updating Peyk (or using `-trust-anchor` with a file
of DS records). Automatic RFC 5011 trust anchor updates are not
implemented.

## Forward zones

Names under a forward zone are resolved at your servers, not on the
internet:

    forward corp.example=10.0.0.53,10.0.0.54
    forward 10.in-addr.arpa=10.0.0.53

(in `/etc/peyk/peyk.conf`, or `-forward` on the command line). The servers
can be authoritative for the zone, like Ferman DNS, or recursive: queries to
them carry the RD bit. They are trusted only for names inside their zone,
with the same rules as any other server, and their private addresses are
allowed. A forwarded private reverse zone is sent there instead of being
answered locally with NXDOMAIN. An address may carry a port
(`10.0.0.53:5353`). Forward zones change on restart.

## Verify a download

Every file in a release comes with SLSA build provenance, signed by the
GitHub Actions run that built it:

    gh attestation verify peyk_0.5.0_amd64.deb --owner mhmtkcn

## Flags

    -listen ADDR   address to listen on, repeatable (default 127.0.0.1:53 and [::1]:53)
    -allow CIDR    client network allowed to query, repeatable
                   (default: loopback and private ranges)
    -cache N       maximum cached record sets (default 200000)
    -4             query upstream servers over IPv4 only
    -root ADDR     use these root servers instead of the built-in list (labs)
    -port N        upstream port (labs)
    -dot ADDR      DNS over TLS on this address (repeatable)
    -doh ADDR      DNS over HTTPS on this address, at /dns-query (repeatable)
    -tls-cert FILE, -tls-key FILE   certificate and key for -dot and -doh
    -pq-only       refuse TLS clients without the post-quantum key exchange
    -forward ZONE=ADDR[,ADDR]   resolve ZONE at these servers (repeatable)
    -stale DUR     serve expired answers for up to this long when lookups fail (default 24h, 0 = off)
    -prefetch=false   don't refresh popular answers before they expire
    -qname-minimisation=false   send the full name to every server
    -cookie-secret FILE   DNS cookie secret (32 hex digits), shared by a fleet;
                   default random, changed daily
    -dnssec validate   validate answers (default off)
    -nta ZONE      don't validate this zone (negative trust anchor; repeatable)
    -trust-anchor FILE   DS records to trust instead of the built-in root keys
    -config FILE   file of flags, one per line; reread on SIGHUP
    -healthcheck ADDR   send a localhost DNS probe to ADDR and exit 0 if healthy
    -version       print the version and exit

Giving `-allow` replaces the default list. Do not allow `0.0.0.0/0` on a
public address: that makes an open resolver.

## Test

`tests/lab.sh` builds a private DNS tree on loopback out of Ferman DNS
instances (a root, `com`, `net` and leaf zones) plus scripted servers: one
that stuffs replies with out-of-zone records, one that answers with the
wrong letter case, one that logs every question it gets and does DNS
cookies (including BADCOOKIE and a forged reply), and one that wrongly
answers NXDOMAIN for empty non-terminals. `tests/smoke.py` then runs the
functional, poisoning, privacy and fuzz checks against Peyk. Both need
`dnspython`.

`tests/dnssec-lab.sh` signs a whole tree with ldns (root, TLDs and children
with RSA, ECDSA P-256 and P-384, Ed25519, NSEC, NSEC3 and opt-out), adds
zones broken on purpose (expired signatures, a changed record, a DS for the
wrong key, an algorithm Peyk does not know) and a server that strips
signatures like an attacker, and serves it all with NSD. `tests/dnssec.py`
checks every case, and if BIND's `delv` is installed, has it validate the
same answers independently.

    tests/dnssec-lab.sh ./peyk /tmp/peyk-dnssec && python3 tests/dnssec.py /tmp/peyk-dnssec

`cargo test` checks signatures against the RFC 6605 and RFC 8080 examples and
RSA vectors, NSEC3 hashes against RFC 5155, DNS cookies against RFC 9018,
TLS 1.3 post-quantum DoT/DoH (`X25519MLKEM768`), iterative resolution,
serve-stale, bailiwick protection, and DNSSEC record parser robustness.

    tests/lab.sh /path/to/ferman ./target/release/peyk /tmp/peyk-lab && python3 tests/smoke.py /tmp/peyk-lab

## License

BSD 3-Clause. See LICENSE.
