# Changelog

All notable changes to Peyk DNS are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions
follow [Semantic Versioning](https://semver.org/).

## [0.7.0] - 2026-12-05

### Added
- DNSSEC validation (RFC 4033-4035, 5155, 6840), off by default; `-dnssec validate` turns it on. The chain of trust runs from the built-in root keys KSK-2017 and KSK-2024 down to every record set in the answer, including each CNAME hop, wildcard proofs and the NSEC or NSEC3 records proving a name or type does not exist (#6)
- Algorithms: RSA/SHA-256, RSA/SHA-512, ECDSA P-256 and P-384, Ed25519; DS digests SHA-256, SHA-384 and SHA-1 (only when nothing better is offered). Zones signed only with something else (Ed448, RSA/SHA-1, a future post-quantum algorithm) are treated as unsigned rather than broken, so adding an algorithm is one entry in a table
- Validated answers get AD when the client sets DO or AD; with DO, signatures and denial records are included. Failures get SERVFAIL with an Extended DNS Error (RFC 8914): DNSSEC Bogus, Signature Expired, Signature Not Yet Valid, DNSKEY Missing, RRSIGs Missing, NSEC Missing. CD (checking disabled) is honoured
- Negative trust anchors (`-nta zone`), applied on SIGHUP, for when someone else's signing breaks; forward zones are never validated
- NSEC3 with more than 150 iterations is treated as insecure (RFC 9276); signature checks and NSEC3 hashes per query are capped against KeyTrap (CVE-2023-50387, CVE-2023-50868)
- `-trust-anchor` file for other trust anchors (labs)
- SIGUSR1 counts secure, insecure and bogus answers
- `tests/dnssec-lab.sh` and `tests/dnssec.py`: a signed tree served by NSD with broken zones and a signature-stripping attacker, every result checked against BIND's `delv` too; Go tests against the RFC 6605 and RFC 8080 examples and RFC 5155 NSEC3 hashes

## [0.6.0] - 2026-12-05

### Added
- QNAME minimisation (RFC 9156, relaxed): the root and TLD servers no longer see the full name being looked up. Names are revealed one label at a time (larger steps after four, at most ten minimised questions), the record type only to the zone that answers. A server that answers the shortened question with NXDOMAIN, an error or a CNAME gets the full question; names already known to exist are not asked again. `-qname-minimisation=false` turns it off (#7)
- DNS cookies (RFC 7873) towards authoritative servers: a client cookie per server, the server cookie sent back, BADCOOKIE answered with one retry, and replies with the wrong client cookie dropped as forgeries (#7)
- DNS cookies for Peyk's clients, with RFC 9018 interoperable server cookies (SipHash-2-4): BADCOOKIE over UDP for a cookie that is not ours or is over an hour old, FORMERR for a malformed one. `-cookie-secret` shares the secret across a fleet; a secret changed on reload leaves the old one valid
- SIGUSR1 counts minimisation fallbacks and BADCOOKIE retries
- Lab servers that log questions, play cookie games and mishandle empty non-terminals

### Fixed
- The man page no longer lists DNS over TLS and HTTPS and forwarding as missing

## [0.5.0] - 2026-12-05

### Added
- DNS over TLS (`-dot`, RFC 7858) and DNS over HTTPS (`-doh`, RFC 8484, HTTP/2), TLS 1.3 only, preferring the post-quantum hybrid key exchange X25519MLKEM768; `-pq-only` refuses clients without it
- SIGUSR1 counts encrypted sessions by key exchange
- The TLS certificate is reloaded on SIGHUP

### Changed
- Built with Go 1.25

## [0.4.1] - 2026-12-05

### Fixed
- The release archives now include `peyk.conf`. Since 0.2.0 the systemd unit starts Peyk with `-config /etc/peyk/peyk.conf`, which the .deb and .rpm packages install but installs from the archive (AUR, by hand) did not have, so the service would not start
- The AUR package installs `/etc/peyk/peyk.conf` and keeps local changes to it on upgrade

## [0.4.0] - 2026-12-05

### Added
- Forward zones: `-forward ZONE=ADDR[,ADDR...]` resolves a zone, including a private reverse zone, at your own authoritative or recursive servers, trusted only for that zone (#5)

## [0.3.0] - 2026-12-05

### Added
- Serve-stale (RFC 8767): when a lookup fails or takes over 1.8 seconds, the last good answer is given with TTL 30, for up to `-stale` (default 24h) after it expired (#3)
- Prefetch: a cached answer asked for in the last 10% of its TTL is refreshed in the background (`-prefetch`, on by default) (#4)
- Stale-answer and prefetch counters in the SIGUSR1 report

### Changed
- Recent failures are remembered apart from the cache, so a failure no longer replaces a good answer that could be served stale

## [0.2.0] - 2026-12-05

### Added
- `-config FILE`: settings as one flag per line; the package installs `/etc/peyk/peyk.conf` and the unit uses it
- SIGHUP (`systemctl reload peyk`) applies a new allow list and cache size without dropping the cache; SIGUSR2 flushes the cache (#1)
- SLSA build provenance for every release file, checkable with `gh attestation verify` (#2)

## [0.1.0] - 2026-12-05

First release.

### Added
- Recursive-only DNS resolver that walks the tree from the root servers itself, over IPv4 and IPv6
- CNAME following across zones, glueless delegations, TCP fallback on truncated replies
- Positive and negative caching with TTL countdown; identical in-flight queries are merged
- Closed by default: listens on loopback and answers only loopback and private ranges; other clients get no reply
- Forgery resistance: random source port, random ID and 0x20 letter case on every upstream query
- Bailiwick checks on every record, glue never served to clients, per-query limits on time, queries, referrals and CNAME hops
- Local answers for localhost; private reverse zones, .onion and .invalid never leave the host
- `-version` flag, hardened systemd unit, man page, and .deb and .rpm packages

[0.7.0]: https://github.com/mhmtkcn/peyk-dns/releases/tag/v0.7.0
[0.6.0]: https://github.com/mhmtkcn/peyk-dns/releases/tag/v0.6.0
[0.5.0]: https://github.com/mhmtkcn/peyk-dns/releases/tag/v0.5.0
[0.4.1]: https://github.com/mhmtkcn/peyk-dns/releases/tag/v0.4.1
[0.4.0]: https://github.com/mhmtkcn/peyk-dns/releases/tag/v0.4.0
[0.3.0]: https://github.com/mhmtkcn/peyk-dns/releases/tag/v0.3.0
[0.2.0]: https://github.com/mhmtkcn/peyk-dns/releases/tag/v0.2.0
[0.1.0]: https://github.com/mhmtkcn/peyk-dns/releases/tag/v0.1.0
