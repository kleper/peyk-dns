# Changelog

All notable changes to Peyk DNS are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions
follow [Semantic Versioning](https://semver.org/).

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

[0.2.0]: https://github.com/mhmtkcn/peyk-dns/releases/tag/v0.2.0
[0.1.0]: https://github.com/mhmtkcn/peyk-dns/releases/tag/v0.1.0
