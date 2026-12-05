package main

import (
	"bytes"
	"crypto/hmac"
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/bits"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

// ---------------------------------------------------------------- DNS cookies

// DNS cookies (RFC 7873) are a lightweight defence against off-path
// spoofing. A client puts a random-looking client cookie in its queries; a
// server answers with a server cookie it can check later without keeping
// state. Peyk does both:
//
//   - towards authoritative servers it is the client: every query carries a
//     client cookie, the server cookie learned from that server is sent
//     back, and a reply carrying somebody else's client cookie is dropped
//     like any other forgery;
//   - towards its own clients it is the server, with the interoperable
//     server cookie of RFC 9018 (SipHash-2-4), so a fleet of resolvers that
//     share -cookie-secret accept each other's cookies behind anycast.

const (
	optCookie   = 10
	optEDE      = 15
	rcBadCookie = 23
)

// sipHash24 is SipHash-2-4 with a 128-bit key, as RFC 9018 asks for.
func sipHash24(key *[16]byte, msg []byte) uint64 {
	k0 := binary.LittleEndian.Uint64(key[:8])
	k1 := binary.LittleEndian.Uint64(key[8:])
	v0 := k0 ^ 0x736f6d6570736575
	v1 := k1 ^ 0x646f72616e646f6d
	v2 := k0 ^ 0x6c7967656e657261
	v3 := k1 ^ 0x7465646279746573
	round := func() {
		v0 += v1
		v1 = bits.RotateLeft64(v1, 13)
		v1 ^= v0
		v0 = bits.RotateLeft64(v0, 32)
		v2 += v3
		v3 = bits.RotateLeft64(v3, 16)
		v3 ^= v2
		v0 += v3
		v3 = bits.RotateLeft64(v3, 21)
		v3 ^= v0
		v2 += v1
		v1 = bits.RotateLeft64(v1, 17)
		v1 ^= v2
		v2 = bits.RotateLeft64(v2, 32)
	}
	n := len(msg)
	for len(msg) >= 8 {
		m := binary.LittleEndian.Uint64(msg)
		v3 ^= m
		round()
		round()
		v0 ^= m
		msg = msg[8:]
	}
	var last [8]byte
	copy(last[:], msg)
	last[7] = byte(n)
	m := binary.LittleEndian.Uint64(last[:])
	v3 ^= m
	round()
	round()
	v0 ^= m
	v2 ^= 0xff
	round()
	round()
	round()
	round()
	return v0 ^ v1 ^ v2 ^ v3
}

// cookieSecrets holds the server secret in use and the one before it, so
// cookies handed out just before a change of secret stay valid.
type cookieSecrets struct {
	cur, prev [16]byte
	hasPrev   bool
	random    bool // made up at startup (no -cookie-secret), rotated daily
	born      time.Time
}

var secrets atomic.Pointer[cookieSecrets]

// loadCookieSecret reads 32 hex digits (128 bits) from a file. An empty
// path makes a random secret.
func loadCookieSecret(path string) (*cookieSecrets, error) {
	s := &cookieSecrets{born: time.Now()}
	if path == "" {
		crand.Read(s.cur[:])
		s.random = true
		return s, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b, err := hex.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(b) != 16 {
		return nil, fmt.Errorf("%s: the cookie secret must be 32 hex digits (try: openssl rand -hex 16)", path)
	}
	copy(s.cur[:], b)
	return s, nil
}

// installSecret makes s the current secret, keeping the old one valid.
func installSecret(s *cookieSecrets) {
	if old := secrets.Load(); old != nil && old.cur != s.cur {
		s.prev, s.hasPrev = old.cur, true
	} else if old != nil {
		s.prev, s.hasPrev = old.prev, old.hasPrev
	}
	secrets.Store(s)
}

// rotateRandomSecret replaces a random secret once a day.
func rotateRandomSecret(now time.Time) {
	if s := secrets.Load(); s != nil && s.random && now.Sub(s.born) >= 24*time.Hour {
		n := &cookieSecrets{random: true, born: now}
		crand.Read(n.cur[:])
		installSecret(n)
	}
}

// serverCookie is the RFC 9018 server cookie: version 1, three reserved
// bytes, a timestamp and SipHash-2-4 over client cookie, those fields and
// the client's address.
func serverCookie(secret *[16]byte, cc []byte, ts uint32, client netip.Addr) []byte {
	head := binary.BigEndian.AppendUint32([]byte{1, 0, 0, 0}, ts)
	return cookieHash(secret, cc, head, client)
}

// cookieHash appends the hash to the cookie's first eight bytes (version,
// reserved, timestamp), hashing them as given.
func cookieHash(secret *[16]byte, cc, head []byte, client netip.Addr) []byte {
	in := make([]byte, 0, 32)
	in = append(in, cc...)
	in = append(in, head...)
	in = append(in, client.Unmap().AsSlice()...)
	out := append(make([]byte, 0, 16), head...)
	return binary.LittleEndian.AppendUint64(out, sipHash24(secret, in))
}

// checkServerCookie says whether sc is a server cookie we issued to this
// client, under either secret, between an hour ago and five minutes ahead.
// fresh is false when the cookie is more than half an hour old and should
// be replaced.
func checkServerCookie(cc, sc []byte, client netip.Addr, now time.Time) (ok, fresh bool) {
	if len(sc) != 16 || sc[0] != 1 {
		return false, false
	}
	ts := binary.BigEndian.Uint32(sc[4:])
	age := int32(uint32(now.Unix()) - ts) // serial arithmetic (RFC 1982)
	if age > 3600 || age < -300 {
		return false, false
	}
	s := secrets.Load()
	keys := [][16]byte{s.cur}
	if s.hasPrev {
		keys = append(keys, s.prev)
	}
	for i := range keys {
		if want := cookieHash(&keys[i], cc, sc[:8], client); hmac.Equal(want[8:], sc[8:]) {
			return true, age < 1800 && i == 0
		}
	}
	return false, false
}

// newServerCookie issues a cookie for the client now.
func newServerCookie(cc []byte, client netip.Addr, now time.Time) []byte {
	s := secrets.Load()
	return serverCookie(&s.cur, cc, uint32(now.Unix()), client)
}

// clientSecret keys the client cookies Peyk sends upstream. Each server
// gets its own client cookie, so servers cannot link Peyk's queries to
// each other through it (RFC 7873 4.1).
var clientSecret = func() []byte { b := make([]byte, 32); crand.Read(b); return b }()

func clientCookie(server netip.Addr) []byte {
	h := hmac.New(sha256.New, clientSecret)
	h.Write(server.Unmap().AsSlice())
	return h.Sum(nil)[:8]
}

var errBadCookie = errors.New("malformed DNS cookie")

// splitCookie checks a COOKIE option's length (RFC 7873 5.2.2): a client
// cookie of 8 bytes, optionally followed by a server cookie of 8 to 32.
func splitCookie(c []byte) (cc, sc []byte, err error) {
	if len(c) < 8 || (len(c) > 8 && len(c) < 16) || len(c) > 40 {
		return nil, nil, errBadCookie
	}
	return c[:8], c[8:], nil
}

// sameClientCookie reports whether a reply's cookie echoes ours.
func sameClientCookie(reply, ours []byte) bool {
	return len(reply) >= 8 && bytes.Equal(reply[:8], ours)
}

func init() {
	s, _ := loadCookieSecret("")
	secrets.Store(s)
}
