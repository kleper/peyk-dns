// Peyk DNS - a small recursive-only DNS resolver.
//
// One static binary, no dependencies outside the Go standard library.
// It walks the DNS tree from the root servers itself (no forwarding),
// caches what it learns, and answers only the clients you allow.
// No authoritative data; DNSSEC validation with -dnssec validate. See README.md.
package main

import (
	"bytes"
	crand "crypto/rand"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// version is set at build time with -ldflags "-X main.version=..."
var version = "dev"

const (
	typeA     = 1
	typeNS    = 2
	typeCNAME = 5
	typeSOA   = 6
	typePTR   = 12
	typeHINFO = 13
	typeMX    = 15
	typeAAAA  = 28
	typeSRV   = 33
	typeOPT   = 41
	typeDS    = 43
	typeANY   = 255

	rcNoError  = 0
	rcFormErr  = 1
	rcServFail = 2
	rcNXDomain = 3
	rcNotImp   = 4
	rcRefused  = 5
	rcBadVers  = 16

	maxUDPPayload = 1232            // EDNS size we advertise and honour
	maxTTL        = 86400           // cap on how long anything is cached
	maxNegTTL     = 3600            // cap on negative answers
	minInfraTTL   = 10              // floor for delegations and glue
	failTTL       = 5               // how long a SERVFAIL is remembered
	maxCNAME      = 12              // CNAME hops per query
	maxReferrals  = 30              // delegation steps per lookup
	maxDepth      = 6               // nested lookups for name-server addresses
	maxTries      = 5               // servers tried per delegation step
	maxNSLookups  = 3               // glueless name servers resolved per step
	queryBudget   = 64              // upstream queries allowed per client query
	clientTimeout = 8 * time.Second // total time allowed per client query
	udpTimeout    = 1500 * time.Millisecond
	tcpTimeout    = 3 * time.Second
	maxInflight   = 4000 // concurrent client queries being resolved
)

// name is a domain name in lowercase wire format, e.g. "\x03www\x07example\x03com\x00".
type name string

const root name = "\x00"

func (n name) parent() name {
	if len(n) <= 1 {
		return ""
	}
	return n[1+int(n[0]):]
}

// isSub reports whether child is at or below par.
func isSub(child, par name) bool {
	for c := child; c != ""; c = c.parent() {
		if c == par {
			return true
		}
	}
	return false
}

func (n name) String() string {
	if n == root || n == "" {
		return "."
	}
	var sb strings.Builder
	for len(n) > 1 {
		l := int(n[0])
		for _, c := range []byte(n[1 : 1+l]) {
			if c <= ' ' || c > '~' || c == '.' || c == '\\' {
				fmt.Fprintf(&sb, "\\%03d", c)
			} else {
				sb.WriteByte(c)
			}
		}
		sb.WriteByte('.')
		n = n[1+l:]
	}
	return sb.String()
}

func mustName(s string) name {
	var out []byte
	for _, l := range strings.Split(strings.Trim(strings.ToLower(s), "."), ".") {
		if l != "" {
			out = append(append(out, byte(len(l))), l...)
		}
	}
	return name(append(out, 0))
}

// parseName checks a name given by the operator and converts it.
func parseName(s string) (name, error) {
	s = strings.Trim(strings.ToLower(s), ".")
	if s == "" {
		return root, nil
	}
	for _, l := range strings.Split(s, ".") {
		if l == "" || len(l) > 63 {
			return "", fmt.Errorf("bad name %q", s)
		}
	}
	if len(s) > 253 {
		return "", fmt.Errorf("name %q is too long", s)
	}
	return mustName(s), nil
}

type rr struct {
	name   name
	typ    uint16
	class  uint16
	ttl    uint32
	data   []byte // rdata with any names decompressed
	target name   // name inside the rdata (NS, CNAME, MX, SRV ...), if any
}

// ---------------------------------------------------------------- wire

type msg struct {
	id, flags     uint16
	qname         name
	qraw          []byte // question name exactly as it appeared on the wire
	qtype, qclass uint16
	an, ns, ar    []rr
	edns          bool
	ednsSize      int
	ednsVer       byte
	ednsExt       byte   // upper bits of the response code
	do            bool   // DNSSEC OK
	cookie        []byte // COOKIE option, if one was sent
	hasCookie     bool
}

func (m *msg) rcode() int { return int(m.flags & 0xF) }

// fullRcode includes the EDNS extended bits (BADVERS, BADCOOKIE).
func (m *msg) fullRcode() int { return int(m.ednsExt)<<4 | m.rcode() }

var errWire = errors.New("malformed message")

// readName decodes a possibly compressed name starting at off.
func readName(b []byte, off int) (name, int, error) {
	out := make([]byte, 0, 64)
	next := -1
	for {
		if off >= len(b) {
			return "", 0, errWire
		}
		l := int(b[off])
		switch {
		case l == 0:
			if next < 0 {
				next = off + 1
			}
			return name(append(out, 0)), next, nil
		case l&0xC0 == 0xC0:
			if off+1 >= len(b) {
				return "", 0, errWire
			}
			p := (l&0x3F)<<8 | int(b[off+1])
			if next < 0 {
				next = off + 2
			}
			if p >= off { // pointers must go backwards, which also rules out loops
				return "", 0, errWire
			}
			off = p
		case l > 63:
			return "", 0, errWire
		default:
			if off+1+l > len(b) || len(out)+l+1 > 254 {
				return "", 0, errWire
			}
			out = append(out, byte(l))
			for _, c := range b[off+1 : off+1+l] {
				if c >= 'A' && c <= 'Z' {
					c += 0x20
				}
				out = append(out, c)
			}
			off += 1 + l
		}
	}
}

// normRdata copies rdata, expanding compressed names for the types that may
// carry them, so records can be re-sent in any message.
func normRdata(b []byte, s, e int, typ uint16) ([]byte, name, error) {
	one := func(skip int) ([]byte, name, error) {
		if e-s < skip+1 {
			return nil, "", errWire
		}
		n, end, err := readName(b, s+skip)
		if err != nil || end != e {
			return nil, "", errWire
		}
		return append(append([]byte{}, b[s:s+skip]...), n...), n, nil
	}
	switch typ {
	case typeNS, typeCNAME, typePTR, 39, 3, 4, 7, 8, 9: // + DNAME, MD, MF, MB, MG, MR
		return one(0)
	case typeMX, 18, 21, 36: // + AFSDB, RT, KX
		return one(2)
	case typeSRV:
		return one(6)
	case typeSOA, 14, 17: // + MINFO, RP
		n1, o, err := readName(b, s)
		if err != nil || o > e {
			return nil, "", errWire
		}
		n2, o2, err := readName(b, o)
		if err != nil || o2 > e || (typ == typeSOA && e-o2 != 20) || (typ != typeSOA && o2 != e) {
			return nil, "", errWire
		}
		return append(append([]byte(n1), n2...), b[o2:e]...), "", nil
	}
	return append([]byte{}, b[s:e]...), "", nil
}

func parseMsg(b []byte) (*msg, error) {
	if len(b) < 12 {
		return nil, errWire
	}
	m := &msg{id: binary.BigEndian.Uint16(b), flags: binary.BigEndian.Uint16(b[2:])}
	if binary.BigEndian.Uint16(b[4:]) != 1 {
		return nil, errWire
	}
	var err error
	off := 12
	if m.qname, off, err = readName(b, off); err != nil || off+4 > len(b) {
		return nil, errWire
	}
	m.qraw = b[12:off]
	m.qtype = binary.BigEndian.Uint16(b[off:])
	m.qclass = binary.BigEndian.Uint16(b[off+2:])
	off += 4
	truncated := m.flags&0x0200 != 0
	for sec, dst := range []*[]rr{&m.an, &m.ns, &m.ar} {
		for i := int(binary.BigEndian.Uint16(b[6+2*sec:])); i > 0; i-- {
			var r rr
			if r.name, off, err = readName(b, off); err != nil || off+10 > len(b) {
				if truncated {
					return m, nil
				}
				return nil, errWire
			}
			r.typ = binary.BigEndian.Uint16(b[off:])
			r.class = binary.BigEndian.Uint16(b[off+2:])
			r.ttl = binary.BigEndian.Uint32(b[off+4:])
			end := off + 10 + int(binary.BigEndian.Uint16(b[off+8:]))
			if end > len(b) {
				if truncated {
					return m, nil
				}
				return nil, errWire
			}
			if r.typ == typeOPT {
				if sec == 2 && !m.edns {
					m.edns, m.ednsSize, m.ednsVer = true, int(r.class), byte(r.ttl>>16)
					m.ednsExt, m.do = byte(r.ttl>>24), r.ttl&0x8000 != 0
					for o := off + 10; o+4 <= end; {
						code, l := binary.BigEndian.Uint16(b[o:]), int(binary.BigEndian.Uint16(b[o+2:]))
						if o+4+l > end {
							break
						}
						if code == optCookie && !m.hasCookie {
							m.cookie, m.hasCookie = append([]byte{}, b[o+4:o+4+l]...), true
						}
						o += 4 + l
					}
				}
				off = end
				continue
			}
			if r.ttl > 1<<31-1 {
				r.ttl = 0
			}
			if r.data, r.target, err = normRdata(b, off+10, end, r.typ); err != nil {
				return nil, errWire
			}
			off = end
			*dst = append(*dst, r)
		}
	}
	return m, nil
}

type packer struct {
	buf  []byte
	comp map[name]int
}

func (p *packer) name(n name) {
	for len(n) > 1 {
		if off, ok := p.comp[n]; ok {
			p.buf = append(p.buf, 0xC0|byte(off>>8), byte(off))
			return
		}
		if len(p.buf) < 0x4000 {
			p.comp[n] = len(p.buf)
		}
		l := 1 + int(n[0])
		p.buf = append(p.buf, n[:l]...)
		n = n[l:]
	}
	p.buf = append(p.buf, 0)
}

func (p *packer) rr(r rr) {
	p.name(r.name)
	p.buf = binary.BigEndian.AppendUint16(p.buf, r.typ)
	p.buf = binary.BigEndian.AppendUint16(p.buf, 1)
	p.buf = binary.BigEndian.AppendUint32(p.buf, r.ttl)
	p.buf = binary.BigEndian.AppendUint16(p.buf, uint16(len(r.data)))
	p.buf = append(p.buf, r.data...)
}

// ---------------------------------------------------------------- cache

type ckey struct {
	n name
	t uint16
}

// entry is a cached RRset or a cached negative answer. For negative answers
// rrs holds the SOA (if the server sent one) and rcode says which kind.
type entry struct {
	rrs   []rr
	exp   int64
	ttl   uint32      // as cached, to tell when it is nearly used up
	pf    atomic.Bool // a prefetch for it is under way
	neg   bool
	rcode int

	// DNSSEC: the RRSIGs over rrs, and the records proving a denial (or
	// that a wildcard answer is legitimate). Kept only when validating.
	sigs, proof []rr
	memo        atomic.Pointer[vmemo] // last validation verdict
	orig        *entry                // for copies: the cached entry
}

// copyOut returns a copy of the entry with every TTL set to ttl.
func (e *entry) copyOut(ttl uint32) *entry {
	out := &entry{neg: e.neg, rcode: e.rcode, orig: e}
	for _, src := range []struct {
		from []rr
		to   *[]rr
	}{{e.rrs, &out.rrs}, {e.sigs, &out.sigs}, {e.proof, &out.proof}} {
		if src.from == nil {
			continue
		}
		*src.to = make([]rr, len(src.from))
		copy(*src.to, src.from)
		for i := range *src.to {
			(*src.to)[i].ttl = ttl
		}
	}
	return out
}

type cache struct {
	mu    sync.RWMutex
	m     map[ckey]*entry
	max   int
	stale int64 // seconds an expired entry is kept for serve-stale
}

func newCache(max int) *cache { return &cache{m: make(map[ckey]*entry), max: max} }

// get returns a copy of the entry with TTLs counted down.
func (c *cache) get(n name, t uint16) (*entry, bool) {
	c.mu.RLock()
	e := c.m[ckey{n, t}]
	c.mu.RUnlock()
	if e == nil {
		return nil, false
	}
	left := e.exp - time.Now().Unix()
	if left <= 0 {
		return nil, false
	}
	return e.copyOut(uint32(left)), true
}

// staleTTL is the TTL given with stale answers (RFC 8767 suggests 30s).
const staleTTL = 30

// getStale is get for serve-stale: an entry that expired less than the
// stale window ago is returned, with a TTL of 30 seconds.
func (c *cache) getStale(n name, t uint16) (*entry, bool) {
	c.mu.RLock()
	e := c.m[ckey{n, t}]
	c.mu.RUnlock()
	if e == nil || e.exp+c.stale <= time.Now().Unix() {
		return nil, false
	}
	return e.copyOut(staleTTL), true
}

// nearlyExpired says whether a cached answer has used up 90% of its TTL,
// and claims the prefetch if so (only one per entry).
func (c *cache) nearlyExpired(n name, t uint16) bool {
	c.mu.RLock()
	e := c.m[ckey{n, t}]
	c.mu.RUnlock()
	if e == nil || e.neg || e.ttl < 10 {
		return false
	}
	left := e.exp - time.Now().Unix()
	return left > 0 && left*10 < int64(e.ttl) && e.pf.CompareAndSwap(false, true)
}

func (c *cache) put(n name, t uint16, e *entry, ttl uint32) {
	if ttl == 0 {
		return
	}
	now := time.Now().Unix()
	e.exp = now + int64(ttl)
	e.ttl = ttl
	c.mu.Lock()
	if len(c.m) >= c.max {
		// Make room: drop expired entries seen in a bounded scan, and if
		// that frees nothing, drop a handful of arbitrary ones.
		seen, freed := 0, 0
		for k, v := range c.m {
			if seen++; v.exp+c.stale <= now || (freed == 0 && seen > 200) {
				delete(c.m, k)
				freed++
			}
			if seen > 256 {
				break
			}
		}
	}
	c.m[ckey{n, t}] = e
	c.mu.Unlock()
}

func (c *cache) del(n name, t uint16) {
	c.mu.Lock()
	delete(c.m, ckey{n, t})
	c.mu.Unlock()
}

// ---------------------------------------------------------------- resolver

type srvStat struct {
	rtt       time.Duration
	failUntil time.Time
	cookie    []byte // the server cookie this server last gave us
}

type resolver struct {
	cache *cache // answers that may be given to clients
	fail  *cache // recent failures, kept apart so stale answers survive them
	deleg *cache // zone cuts: NS sets learned from referrals
	glue  *cache // name-server addresses from referrals; never served to clients
	roots []netip.Addr
	port  uint16
	use6  bool
	lab   bool                  // custom roots: allow loopback name servers (testing)
	fwd   []fwdZone             // forward zones, longest name first
	fwdTo map[netip.Addr]uint16 // forward targets and their ports

	statMu sync.Mutex
	stat   map[netip.Addr]*srvStat

	flightMu sync.Mutex
	flight   map[ckey]*call

	nQueries, nHits, nUpstream, nFail atomic.Uint64
	nStale, nPrefetch                 atomic.Uint64
	nMinFallback, nBadCookie          atomic.Uint64
	prefetch                          bool
	qmin                              bool       // QNAME minimisation (RFC 9156)
	dnssec                            *validator // nil: no validation
}

type call struct {
	done chan struct{}
	res  result
}

type result struct {
	rrs   []rr
	rcode int
	soa   []rr
	parts []part  // where the answer came from, for DNSSEC
	sec   verdict // DNSSEC outcome
}

// part is one piece of an answer: a record set on the way (a CNAME) or at
// the end, or a denial. owner and typ are what was asked; typ 0 with a
// negative entry means the name does not exist.
type part struct {
	owner name
	typ   uint16
	e     *entry
}

// reqCtx bounds the work done for one client query.
type reqCtx struct {
	deadline time.Time
	budget   int
}

var errGiveUp = errors.New("out of time or query budget")

func rttScore(s *srvStat, now time.Time) time.Duration {
	if s == nil {
		return time.Duration(rand.IntN(40)) * time.Millisecond // unknown: try it soon
	}
	if s.failUntil.After(now) {
		return 10*time.Second + s.rtt
	}
	return s.rtt
}

// order sorts servers fastest first, with failing servers last.
func (r *resolver) order(addrs []netip.Addr) []netip.Addr {
	type scored struct {
		a netip.Addr
		s time.Duration
	}
	now := time.Now()
	sc := make([]scored, 0, len(addrs))
	seen := make(map[netip.Addr]bool, len(addrs))
	r.statMu.Lock()
	for _, a := range addrs {
		if !seen[a] {
			seen[a] = true
			sc = append(sc, scored{a, rttScore(r.stat[a], now)})
		}
	}
	r.statMu.Unlock()
	sort.Slice(sc, func(i, j int) bool { return sc[i].s < sc[j].s })
	out := make([]netip.Addr, len(sc))
	for i := range sc {
		out[i] = sc[i].a
	}
	return out
}

func (r *resolver) record(a netip.Addr, rtt time.Duration, ok bool) {
	r.statMu.Lock()
	s := r.stat[a]
	if s == nil {
		if len(r.stat) > 50000 {
			clear(r.stat)
		}
		s = &srvStat{rtt: rtt}
		r.stat[a] = s
	}
	if ok {
		s.rtt = (s.rtt*7 + rtt) / 8
		s.failUntil = time.Time{}
	} else {
		s.failUntil = time.Now().Add(30 * time.Second)
	}
	r.statMu.Unlock()
}

// usable rejects name-server addresses a hostile zone could use to make the
// resolver talk to itself or to link-local hosts.
func (r *resolver) usable(a netip.Addr) bool {
	if !a.IsValid() || a.IsUnspecified() || a.IsMulticast() {
		return false
	}
	if a.Is6() && !r.use6 {
		return false
	}
	if _, fwd := r.fwdTo[a]; fwd {
		return true // configured by the operator, so private addresses are fine
	}
	return r.lab || (!a.IsLoopback() && !a.IsLinkLocalUnicast())
}

// buildQuery makes an upstream query with a random ID and random letter case
// in the name (0x20), both of which the reply must echo exactly. opts are
// EDNS options (the DNS cookie); do sets the DNSSEC OK bit.
func buildQuery(qname name, qtype uint16, edns bool, opts []byte, do bool) (q []byte, id uint16, qraw []byte) {
	var rnd [34]byte
	crand.Read(rnd[:])
	id = binary.BigEndian.Uint16(rnd[:])
	q = make([]byte, 12, 12+len(qname)+15)
	binary.BigEndian.PutUint16(q, id)
	q[5] = 1
	q = append(q, qname...)
	qraw = q[12:]
	bit := 0
	for i := 0; i < len(qraw)-1; {
		l := int(qraw[i])
		for j := i + 1; j <= i+l; j++ {
			if c := qraw[j]; c >= 'a' && c <= 'z' {
				if rnd[2+(bit>>3)&31]>>(bit&7)&1 == 1 {
					qraw[j] = c - 0x20
				}
				bit++
			}
		}
		i += 1 + l
	}
	q = binary.BigEndian.AppendUint16(q, qtype)
	q = binary.BigEndian.AppendUint16(q, 1)
	qraw = q[12 : 12+len(qname)]
	if edns {
		q[11] = 1
		var flags byte
		if do {
			flags = 0x80
		}
		q = append(q, 0, 0, typeOPT, maxUDPPayload>>8, maxUDPPayload&0xFF, 0, 0, flags, 0, byte(len(opts)>>8), byte(len(opts)))
		q = append(q, opts...)
	}
	return q, id, qraw
}

// accept checks that b is the reply to our query. Anything else is ignored,
// so a flood of forged packets cannot stand in for the real answer.
func accept(b []byte, id uint16, qraw []byte, qtype uint16) *msg {
	if len(b) < 12 || binary.BigEndian.Uint16(b) != id {
		return nil
	}
	flags := binary.BigEndian.Uint16(b[2:])
	if flags&0x8000 == 0 || flags>>11&0xF != 0 {
		return nil
	}
	if binary.BigEndian.Uint16(b[4:]) == 0 && flags&0xF == rcFormErr {
		return &msg{id: id, flags: flags} // old server that chokes on EDNS
	}
	m, err := parseMsg(b)
	if err != nil || !bytes.Equal(m.qraw, qraw) || m.qtype != qtype || m.qclass != 1 {
		return nil
	}
	return m
}

var bufPool = sync.Pool{New: func() any { b := make([]byte, 4096); return &b }}

func (r *resolver) exchange(rc *reqCtx, a netip.Addr, qname name, qtype uint16) (*msg, error) {
	m, err := r.exchangeOnce(rc, a, qname, qtype, true)
	if err == nil && m.fullRcode() == rcBadCookie {
		// The server wants its own cookie back, which it has just sent.
		r.nBadCookie.Add(1)
		m, err = r.exchangeOnce(rc, a, qname, qtype, true)
	}
	if err == nil && m.rcode() == rcFormErr {
		m, err = r.exchangeOnce(rc, a, qname, qtype, false)
	}
	return m, err
}

// cookieOpt is the COOKIE option for a query to a: our client cookie for
// that server, plus the server cookie it gave us last time.
func (r *resolver) cookieOpt(a netip.Addr) (opt, cc []byte) {
	cc = clientCookie(a)
	r.statMu.Lock()
	var sc []byte
	if s := r.stat[a]; s != nil {
		sc = s.cookie
	}
	r.statMu.Unlock()
	opt = binary.BigEndian.AppendUint16(nil, optCookie)
	opt = binary.BigEndian.AppendUint16(opt, uint16(8+len(sc)))
	return append(append(opt, cc...), sc...), cc
}

// checkCookie drops a reply that carries a client cookie other than ours
// (a forgery, RFC 7873 5.3) and remembers the server cookie of a good one.
func (r *resolver) checkCookie(m *msg, a netip.Addr, cc []byte) bool {
	if !m.hasCookie {
		return true // the server does not do cookies
	}
	if !sameClientCookie(m.cookie, cc) {
		return false
	}
	if sc := m.cookie[8:]; len(sc) >= 8 && len(sc) <= 32 {
		r.statMu.Lock()
		s := r.stat[a]
		if s == nil {
			s = &srvStat{}
			r.stat[a] = s
		}
		s.cookie = append([]byte{}, sc...)
		r.statMu.Unlock()
	}
	return true
}

func (r *resolver) exchangeOnce(rc *reqCtx, a netip.Addr, qname name, qtype uint16, edns bool) (*msg, error) {
	left := time.Until(rc.deadline)
	if rc.budget <= 0 || left <= 0 {
		return nil, errGiveUp
	}
	rc.budget--
	r.nUpstream.Add(1)
	port, fwd := r.fwdTo[a]
	if !fwd {
		port = r.port
	}
	var opt, cc []byte
	if edns {
		opt, cc = r.cookieOpt(a)
	}
	q, id, qraw := buildQuery(qname, qtype, edns, opt, r.dnssec != nil)
	if fwd {
		q[2] |= 0x01 // RD: lets a recursive server behind a forward zone recurse
	}
	ap := netip.AddrPortFrom(a, port)
	start := time.Now()

	// A fresh socket per query gives a random source port, and connecting it
	// means the kernel only delivers packets from the server we asked.
	c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(ap))
	if err != nil {
		r.record(a, 0, false)
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(start.Add(min(udpTimeout, left)))
	if _, err = c.Write(q); err != nil {
		r.record(a, 0, false)
		return nil, err
	}
	bp := bufPool.Get().(*[]byte)
	defer bufPool.Put(bp)
	var m *msg
	for m == nil {
		n, err := c.Read(*bp)
		if err != nil {
			r.record(a, 0, false)
			return nil, err
		}
		if m = accept((*bp)[:n], id, qraw, qtype); m != nil && !r.checkCookie(m, a, cc) {
			m = nil // wrong client cookie: not the reply to our query
		}
	}
	r.record(a, time.Since(start), true)
	if m.flags&0x0200 == 0 {
		return m, nil
	}

	// Truncated: ask again over TCP.
	left = time.Until(rc.deadline)
	if left <= 0 {
		return nil, errGiveUp
	}
	tc, err := net.DialTimeout("tcp", ap.String(), min(tcpTimeout, left))
	if err != nil {
		return nil, err
	}
	defer tc.Close()
	tc.SetDeadline(time.Now().Add(min(tcpTimeout, left)))
	out := binary.BigEndian.AppendUint16(make([]byte, 0, len(q)+2), uint16(len(q)))
	if _, err = tc.Write(append(out, q...)); err != nil {
		return nil, err
	}
	var lb [2]byte
	if _, err = io.ReadFull(tc, lb[:]); err != nil {
		return nil, err
	}
	body := make([]byte, binary.BigEndian.Uint16(lb[:]))
	if _, err = io.ReadFull(tc, body); err != nil {
		return nil, err
	}
	if m = accept(body, id, qraw, qtype); m == nil || m.flags&0x0200 != 0 || !r.checkCookie(m, a, cc) {
		return nil, errWire
	}
	return m, nil
}

// closestCut returns the deepest zone at or above n whose servers we know.
// fwdZone sends every name at or under zone to the operator's own servers
// instead of the public DNS. The servers are trusted only for that zone.
type fwdZone struct {
	zone  name
	addrs []netip.Addr
}

func (r *resolver) forwardFor(n name) *fwdZone {
	for i := range r.fwd {
		if isSub(n, r.fwd[i].zone) {
			return &r.fwd[i]
		}
	}
	return nil
}

// parseForward reads ZONE=ADDR[,ADDR...]; an address may carry a port.
func parseForward(spec string, defPort uint16) (fwdZone, map[netip.Addr]uint16, error) {
	z, list, ok := strings.Cut(spec, "=")
	if !ok || z == "" || list == "" {
		return fwdZone{}, nil, fmt.Errorf("bad -forward %q: use ZONE=ADDR[,ADDR...]", spec)
	}
	zn, err := parseName(strings.TrimSuffix(strings.ToLower(z), "."))
	if err != nil || zn == root {
		return fwdZone{}, nil, fmt.Errorf("bad -forward zone %q", z)
	}
	f := fwdZone{zone: zn}
	ports := map[netip.Addr]uint16{}
	for _, a := range strings.Split(list, ",") {
		ap, err := netip.ParseAddrPort(a)
		if err != nil {
			ip, e := netip.ParseAddr(strings.Trim(a, "[]"))
			if e != nil {
				return fwdZone{}, nil, fmt.Errorf("bad -forward address %q", a)
			}
			ap = netip.AddrPortFrom(ip, defPort)
		}
		ip := ap.Addr().Unmap()
		f.addrs = append(f.addrs, ip)
		ports[ip] = ap.Port()
	}
	return f, ports, nil
}

func (r *resolver) closestCut(n name) name {
	for ; n != root && n != ""; n = n.parent() {
		if _, ok := r.deleg.get(n, typeNS); ok {
			return n
		}
	}
	return root
}

func addrOf(x rr) (netip.Addr, bool) {
	if (x.typ == typeA && len(x.data) == 4) || (x.typ == typeAAAA && len(x.data) == 16) {
		return netip.AddrFromSlice(x.data)
	}
	return netip.Addr{}, false
}

// serverAddrs lists the addresses of a zone's name servers, best first.
func (r *resolver) serverAddrs(rc *reqCtx, zone name, depth int) []netip.Addr {
	if zone == root {
		return r.order(r.roots)
	}
	for _, f := range r.fwd {
		if f.zone == zone {
			return r.order(f.addrs)
		}
	}
	e, ok := r.deleg.get(zone, typeNS)
	if !ok {
		return nil
	}
	types := []uint16{typeA}
	if r.use6 {
		types = append(types, typeAAAA)
	}
	var out []netip.Addr
	add := func(rrs []rr) {
		for _, x := range rrs {
			if a, ok := addrOf(x); ok && r.usable(a) {
				out = append(out, a)
			}
		}
	}
	var missing []name
	for _, ns := range e.rrs {
		before := len(out)
		for _, t := range types {
			if g, ok := r.glue.get(ns.target, t); ok {
				add(g.rrs)
			} else if g, ok := r.cache.get(ns.target, t); ok && !g.neg {
				add(g.rrs)
			}
		}
		if len(out) == before {
			missing = append(missing, ns.target)
		}
	}
	// No glue at all: resolve a few name-server names ourselves. The cap
	// stops a zone with hundreds of bogus NS names from turning one client
	// query into a flood (the NXNS attack).
	for n := 0; len(out) == 0 && n < len(missing) && n < maxNSLookups; n++ {
		if isSub(missing[n], zone) {
			continue // would need the very zone we are trying to reach
		}
		for _, t := range types {
			add(r.resolve(rc, missing[n], t, depth+1).rrs)
		}
	}
	return r.order(out)
}

const (
	kLame = iota
	kAnswer
	kNegative
	kReferral
)

func capTTL(rrs []rr, limit uint32) uint32 {
	ttl := limit
	for _, x := range rrs {
		ttl = min(ttl, x.ttl)
	}
	for i := range rrs {
		rrs[i].ttl = ttl
	}
	return ttl
}

// classify decides what an upstream reply means and caches what is safe to
// keep. zone is the zone whose server we asked: nothing outside it is
// believed, whatever the reply contains. parts lists the cache entries the
// answer is made of, for DNSSEC validation.
func (r *resolver) classify(m *msg, zone, qname name, qtype uint16) (kind int, rrs []rr, next name, neg *entry, child name, parts []part) {
	rc := m.rcode()
	if rc != rcNoError && rc != rcNXDomain {
		return kLame, nil, "", nil, "", nil
	}
	dnssec := r.dnssec != nil

	// 1. Answer, possibly through a CNAME chain that stays inside the zone.
	cur := qname
	for hop := 0; hop <= maxCNAME; hop++ {
		var set []rr
		var cn *rr
		for i := range m.an {
			a := &m.an[i]
			if a.class != 1 || a.name != cur {
				continue
			}
			if a.typ == qtype {
				set = append(set, *a)
			} else if a.typ == typeCNAME && cn == nil {
				cn = a
			}
		}
		if len(set) > 0 {
			e := &entry{rrs: set}
			if dnssec {
				e.sigs = covering(m.an, cur, qtype)
				e.proof = proofRecords(m.ns, zone, false)
			}
			r.cache.put(cur, qtype, e, capTTL(set, maxTTL))
			return kAnswer, append(rrs, set...), "", nil, "", append(parts, part{cur, qtype, e})
		}
		if cn == nil {
			break
		}
		one := []rr{*cn}
		e := &entry{rrs: one}
		if dnssec {
			e.sigs = covering(m.an, cur, typeCNAME)
			if len(e.sigs) == 0 {
				e.proof = dnameRecords(m.an, cur, zone) // synthesised from a DNAME
			}
		}
		r.cache.put(cur, typeCNAME, e, capTTL(one, maxTTL))
		rrs = append(rrs, one[0])
		parts = append(parts, part{cur, typeCNAME, e})
		if cur = cn.target; !isSub(cur, zone) {
			break
		}
	}
	if len(rrs) > 0 {
		return kAnswer, rrs, cur, nil, "", parts
	}

	// 2. Negative answers. The SOA must belong to the zone we asked.
	var soa []rr
	for _, x := range m.ns {
		if x.typ == typeSOA && x.class == 1 && len(x.data) >= 22 && isSub(qname, x.name) && isSub(x.name, zone) {
			soa = []rr{x}
			break
		}
	}
	negTTL := uint32(30)
	if soa != nil {
		negTTL = min(soa[0].ttl, binary.BigEndian.Uint32(soa[0].data[len(soa[0].data)-4:]), maxNegTTL)
		soa[0].ttl = negTTL
	}
	var proof []rr
	if dnssec {
		proof = proofRecords(m.ns, zone, true)
	}
	if rc == rcNXDomain {
		neg = &entry{rrs: soa, neg: true, rcode: rcNXDomain, proof: proof}
		r.cache.put(qname, 0, neg, negTTL)
		return kNegative, nil, "", neg, "", []part{{qname, 0, neg}}
	}

	// 3. Referral to a child zone: strictly below the zone we asked and on
	// the way to the name we want. Anything else in the authority section
	// (sideways or upward "referrals") marks the server as lame.
	if soa == nil {
		var nsset []rr
		for _, x := range m.ns {
			if x.typ != typeNS || x.class != 1 {
				continue
			}
			if !isSub(x.name, zone) {
				return kLame, nil, "", nil, "", nil
			}
			if x.name != zone && isSub(qname, x.name) && (child == "" || x.name == child) {
				child = x.name
				nsset = append(nsset, x)
			}
		}
		if child != "" {
			r.deleg.put(child, typeNS, &entry{rrs: nsset}, max(capTTL(nsset, maxTTL), minInfraTTL))
			// Glue: only for the name servers just named, and only if the
			// zone we asked is entitled to speak for those names.
			glue := map[ckey][]rr{}
			for _, x := range m.ar {
				if _, ok := addrOf(x); !ok || x.class != 1 || !isSub(x.name, zone) {
					continue
				}
				for _, ns := range nsset {
					if ns.target == x.name {
						k := ckey{x.name, x.typ}
						glue[k] = append(glue[k], x)
						break
					}
				}
			}
			for k, set := range glue {
				r.glue.put(k.n, k.t, &entry{rrs: set}, max(capTTL(set, maxTTL), minInfraTTL))
			}
			if dnssec {
				r.referralDS(m, child)
			}
			return kReferral, nil, "", nil, child, nil
		}
	}

	// 4. The name exists but has no data of this type.
	neg = &entry{rrs: soa, neg: true, rcode: rcNoError, proof: proof}
	r.cache.put(qname, qtype, neg, negTTL)
	return kNegative, nil, "", neg, "", []part{{qname, qtype, neg}}
}

// proofRecords picks the DNSSEC denial records out of an authority
// section: NSEC and NSEC3 records inside the zone, their signatures, and
// (withSOA) the SOA's signatures.
func proofRecords(ns []rr, zone name, withSOA bool) []rr {
	var out []rr
	for _, x := range ns {
		if x.class != 1 || !isSub(x.name, zone) {
			continue
		}
		switch x.typ {
		case typeNSEC, typeNSEC3:
			out = append(out, x)
		case typeRRSIG:
			if len(x.data) >= 2 {
				if c := binary.BigEndian.Uint16(x.data); c == typeNSEC || c == typeNSEC3 || (withSOA && c == typeSOA) {
					out = append(out, x)
				}
			}
		}
	}
	return out
}

// dnameRecords finds the DNAME (and its signatures) a CNAME at n was
// synthesised from.
func dnameRecords(an []rr, n, zone name) []rr {
	var out []rr
	for _, x := range an {
		if x.typ == typeDNAME && x.class == 1 && isSub(n, x.name) && x.name != n && isSub(x.name, zone) {
			out = append(out, x)
			out = append(out, covering(an, x.name, typeDNAME)...)
			break
		}
	}
	return out
}

// referralDS caches the signed DS set a referral carries, which saves the
// validator a query. (A referral's proof that there is no DS comes without
// the SOA a proper negative answer has, so that is left to a DS query.)
func (r *resolver) referralDS(m *msg, child name) {
	var ds []rr
	for _, x := range m.ns {
		if x.typ == typeDS && x.class == 1 && x.name == child {
			ds = append(ds, x)
		}
	}
	if sigs := covering(m.ns, child, typeDS); len(ds) > 0 && len(sigs) > 0 {
		r.cache.put(child, typeDS, &entry{rrs: ds, sigs: sigs}, capTTL(ds, maxTTL))
	}
}

func labelCount(n name) int {
	c := 0
	for ; len(n) > 1; n = n[1+int(n[0]):] {
		c++
	}
	return c
}

// ancestor returns the ancestor of n (or n itself) with k labels.
func ancestor(n name, k int) name {
	for c := labelCount(n); c > k; c-- {
		n = n.parent()
	}
	return n
}

// QNAME minimisation limits (RFC 9156 2.3): at most this many minimised
// queries per lookup, the first few adding one label at a time.
const (
	maxMinimise    = 10
	minimiseOneLab = 4
)

// minimisedName is the next name to ask about below known on the way to
// qname, or qname itself when it is time to send the full question.
func minimisedName(qname, known name, count int) name {
	total, have := labelCount(qname), labelCount(known)
	if total-have <= 1 || count >= maxMinimise {
		return qname
	}
	add := 1
	if count >= minimiseOneLab {
		left := maxMinimise - count
		add = max(1, (total-have+left-1)/left)
	}
	if have+add >= total {
		return qname
	}
	return ancestor(qname, have+add)
}

// iterate walks down from the closest known zone cut until some server
// answers for qname. next is set when the answer ended in a CNAME that still
// has to be followed.
//
// With QNAME minimisation each server is only told as much of the name as
// it needs: the root hears "com", the com servers "example.com", and the
// full name and type go only to the zone that holds the answer. A server
// that answers a shortened question badly (NXDOMAIN for an empty
// non-terminal, an error, a CNAME) gets the full question instead.
func (r *resolver) iterate(rc *reqCtx, qname name, qtype uint16, depth int) (rrs []rr, next name, neg *entry, parts []part, ok bool) {
	start := qname
	if qtype == typeDS && qname != root {
		start = qname.parent() // DS records live in the parent zone
	}
	zone := r.closestCut(start)
	// A forward zone takes over from the public tree at its own cut.
	fwd := r.forwardFor(start)
	if fwd != nil && len(fwd.zone) > len(zone) {
		zone = fwd.zone
	}
	minimise := r.qmin && fwd == nil
	known, mcount := zone, 0
steps:
	for step := 0; step < maxReferrals; step++ {
		ask, atype := qname, qtype
		for minimise {
			if ask = minimisedName(qname, known, mcount); ask == qname {
				break
			}
			// Already known to exist from an earlier lookup: no need to ask.
			if e, ok := r.cache.get(ask, typeA); ok && (!e.neg || e.rcode == rcNoError) {
				known = ask
				continue
			}
			atype = typeA
			mcount++
			break
		}
		addrs := r.serverAddrs(rc, zone, depth)
		for i, a := range addrs {
			if i >= maxTries {
				break
			}
			m, err := r.exchange(rc, a, ask, atype)
			if errors.Is(err, errGiveUp) {
				return nil, "", nil, nil, false
			}
			if err != nil {
				continue
			}
			if ask != qname {
				// A minimised question. Only a referral or a plain answer
				// (data or NODATA: the name exists) moves us on; anything
				// else means this server needs the full question.
				var kind int
				var nx, child name
				if m.rcode() == rcNoError {
					kind, _, nx, _, child, _ = r.classify(m, zone, ask, atype)
				}
				switch {
				case kind == kReferral:
					zone, known = child, child
				case (kind == kAnswer && nx == "") || kind == kNegative:
					known = ask
				default:
					r.nMinFallback.Add(1)
					minimise = false
				}
				continue steps
			}
			kind, got, nx, ng, child, pp := r.classify(m, zone, qname, qtype)
			switch kind {
			case kAnswer:
				return got, nx, nil, pp, true
			case kNegative:
				return nil, "", ng, pp, true
			case kReferral:
				zone, known = child, child
				continue steps
			}
			r.record(a, 0, false) // lame
		}
		// Nobody useful at this cut: forget it so the next query re-learns it.
		if zone != root {
			r.deleg.del(zone, typeNS)
		}
		return nil, "", nil, nil, false
	}
	return nil, "", nil, nil, false
}

// resolve answers one question from the cache or by iterating.
func (r *resolver) resolve(rc *reqCtx, qname name, qtype uint16, depth int) (res result) {
	if depth > maxDepth {
		res.rcode = rcServFail
		return
	}
	for hop := 0; hop <= maxCNAME; hop++ {
		if e, ok := r.cache.get(qname, 0); ok { // cached NXDOMAIN
			res.rcode, res.soa = rcNXDomain, e.rrs
			res.parts = append(res.parts, part{qname, 0, e})
			return
		}
		if e, ok := r.cache.get(qname, qtype); ok {
			if e.neg {
				res.rcode, res.soa = e.rcode, e.rrs
			} else {
				res.rrs = append(res.rrs, e.rrs...)
			}
			res.parts = append(res.parts, part{qname, qtype, e})
			return
		}
		if qtype != typeCNAME {
			if e, ok := r.cache.get(qname, typeCNAME); ok && !e.neg && len(e.rrs) > 0 {
				res.rrs = append(res.rrs, e.rrs[0])
				res.parts = append(res.parts, part{qname, typeCNAME, e})
				qname = e.rrs[0].target
				continue
			}
		}
		rrs, next, neg, pp, ok := r.iterate(rc, qname, qtype, depth)
		if !ok {
			res.rrs, res.rcode, res.parts = nil, rcServFail, nil
			return
		}
		res.rrs = append(res.rrs, rrs...)
		res.parts = append(res.parts, pp...)
		if neg != nil {
			res.rcode, res.soa = neg.rcode, neg.rrs
			return
		}
		if next == "" {
			return
		}
		qname = next
	}
	res.rrs, res.rcode = nil, rcServFail
	return
}

// staleWait is how long a client waits for a fresh answer before getting
// a stale one, when there is one (RFC 8767 suggests 1.8 seconds).
const staleWait = 1800 * time.Millisecond

// staleResult answers from expired cache entries, following CNAMEs.
func (r *resolver) staleResult(qname name, qtype uint16) (res result, ok bool) {
	if r.cache.stale == 0 {
		return res, false
	}
	for hop := 0; hop <= maxCNAME; hop++ {
		if e, ok := r.cache.getStale(qname, 0); ok {
			res.rcode, res.soa = rcNXDomain, e.rrs
			res.parts = append(res.parts, part{qname, 0, e})
			return res, true
		}
		if e, ok := r.cache.getStale(qname, qtype); ok {
			if e.neg {
				res.rcode, res.soa = e.rcode, e.rrs
			} else {
				res.rrs = append(res.rrs, e.rrs...)
			}
			res.parts = append(res.parts, part{qname, qtype, e})
			return res, true
		}
		e, ok := r.cache.getStale(qname, typeCNAME)
		if qtype == typeCNAME || !ok || e.neg || len(e.rrs) == 0 {
			return res, false
		}
		res.rrs = append(res.rrs, e.rrs[0])
		res.parts = append(res.parts, part{qname, typeCNAME, e})
		qname = e.rrs[0].target
	}
	return res, false
}

// lookup is resolve for client queries: identical questions in flight share
// one resolution, and failures are remembered briefly. When the fresh
// answer fails or is slow, a stale one is given if there is one; the
// resolution carries on in the background and refreshes the cache.
func (r *resolver) lookup(qname name, qtype uint16) result {
	if _, failed := r.fail.get(qname, qtype); failed {
		if st, ok := r.staleResult(qname, qtype); ok {
			r.nStale.Add(1)
			return r.checked(st)
		}
		return result{rcode: rcServFail}
	}
	k := ckey{qname, qtype}
	r.flightMu.Lock()
	c, ok := r.flight[k]
	if !ok {
		c = &call{done: make(chan struct{})}
		r.flight[k] = c
		go func() {
			c.res = r.resolveTop(qname, qtype)
			r.flightMu.Lock()
			delete(r.flight, k)
			r.flightMu.Unlock()
			close(c.done)
		}()
	}
	r.flightMu.Unlock()

	var slow <-chan time.Time
	if r.cache.stale > 0 {
		t := time.NewTimer(staleWait)
		defer t.Stop()
		slow = t.C
	}
	for {
		select {
		case <-c.done:
			if c.res.rcode == rcServFail {
				if st, ok := r.staleResult(qname, qtype); ok {
					r.nStale.Add(1)
					return r.checked(st)
				}
			}
			return c.res
		case <-slow:
			slow = nil
			if st, ok := r.staleResult(qname, qtype); ok {
				r.nStale.Add(1)
				return r.checked(st)
			}
		}
	}
}

func (r *resolver) resolveTop(qname name, qtype uint16) result {
	before := r.nUpstream.Load()
	rc := &reqCtx{deadline: time.Now().Add(clientTimeout), budget: queryBudget}
	res := r.resolve(rc, qname, qtype, 0)
	switch {
	case res.rcode == rcServFail:
		r.nFail.Add(1)
		r.fail.put(qname, qtype, &entry{neg: true, rcode: rcServFail}, failTTL)
	case r.nUpstream.Load() == before:
		r.nHits.Add(1)
		if r.prefetch && r.cache.nearlyExpired(qname, qtype) {
			go r.refresh(qname, qtype)
		}
	}
	return r.checked(res)
}

// checked validates an answer when DNSSEC validation is on.
func (r *resolver) checked(res result) result {
	if r.dnssec != nil && res.rcode != rcServFail && len(res.parts) > 0 {
		res.sec = r.validate(&res)
	}
	return res
}

// refresh resolves a popular name again shortly before it expires, so the
// next client gets it from the cache instead of waiting.
func (r *resolver) refresh(qname name, qtype uint16) {
	r.nPrefetch.Add(1)
	rc := &reqCtx{deadline: time.Now().Add(clientTimeout), budget: queryBudget}
	r.iterate(rc, qname, qtype, 0)
}

// ---------------------------------------------------------------- front end

// Names that must never be sent to the public DNS (RFC 6303, 6761, 7686).
var localNX = func() (out []name) {
	for _, s := range []string{"invalid", "onion", "10.in-addr.arpa", "168.192.in-addr.arpa",
		"254.169.in-addr.arpa", "127.in-addr.arpa", "0.in-addr.arpa", "d.f.ip6.arpa",
		"8.e.f.ip6.arpa", "9.e.f.ip6.arpa", "a.e.f.ip6.arpa", "b.e.f.ip6.arpa"} {
		out = append(out, mustName(s))
	}
	for i := 16; i < 32; i++ {
		out = append(out, mustName(fmt.Sprintf("%d.172.in-addr.arpa", i)))
	}
	return
}()

var localhost = mustName("localhost")

// fwdAll lets localAnswer see the forward zones.
var fwdAll atomic.Pointer[*resolver]

func localAnswer(qname name, qtype uint16) (result, bool) {
	if isSub(qname, localhost) {
		var res result
		switch qtype {
		case typeA:
			res.rrs = []rr{{name: qname, typ: typeA, ttl: 3600, data: []byte{127, 0, 0, 1}}}
		case typeAAAA:
			res.rrs = []rr{{name: qname, typ: typeAAAA, ttl: 3600, data: append(make([]byte, 15), 1)}}
		}
		return res, true
	}
	if fwdAll.Load() != nil && (*fwdAll.Load()).forwardFor(qname) != nil {
		return result{}, false // the operator sends this zone somewhere on purpose
	}
	for _, z := range localNX {
		if isSub(qname, z) {
			return result{rcode: rcNXDomain}, true
		}
	}
	return result{}, false
}

func errReply(req []byte, rcode int) []byte {
	out := make([]byte, 12)
	copy(out, req[:2])
	flags := binary.BigEndian.Uint16(req[2:])
	binary.BigEndian.PutUint16(out[2:], 0x8080|flags&0x7900|uint16(rcode))
	return out
}

// handle turns one client request into one response. nil means drop.
// client is the address the query came from, for DNS cookies.
func (r *resolver) handle(req []byte, udp bool, client netip.Addr) (resp []byte) {
	if len(req) < 12 {
		return nil
	}
	flags := binary.BigEndian.Uint16(req[2:])
	if flags&0x8000 != 0 {
		return nil
	}
	defer func() {
		if e := recover(); e != nil {
			log.Printf("panic handling query: %v", e)
			resp = errReply(req, rcServFail)
		}
	}()
	if flags>>11&0xF != 0 {
		return errReply(req, rcNotImp)
	}
	m, err := parseMsg(req)
	if err != nil || len(m.qraw) != len(m.qname) { // compressed question names are not allowed
		return errReply(req, rcFormErr)
	}
	r.nQueries.Add(1)
	// DNS cookies (RFC 7873): a client cookie gets a server cookie back. A
	// server cookie that is not ours, or too old, gets BADCOOKIE over UDP
	// with a fresh one, so the client can retry with it.
	var cookieOut []byte
	badCookie := false
	if m.hasCookie {
		cc, sc, err := splitCookie(m.cookie)
		if err != nil {
			return errReply(req, rcFormErr)
		}
		now := time.Now()
		ok, fresh := false, false
		if len(sc) > 0 {
			ok, fresh = checkServerCookie(cc, sc, client, now)
		}
		switch {
		case ok && fresh:
			cookieOut = m.cookie
		case len(sc) > 0 && !ok && udp:
			badCookie = true
			fallthrough
		default:
			cookieOut = append(append([]byte{}, cc...), newServerCookie(cc, client, now)...)
		}
	}
	limit := 512
	if m.edns {
		limit = min(max(m.ednsSize, 512), maxUDPPayload)
	}
	if !udp {
		limit = 65535
	}

	var res result
	local := false
	switch {
	case m.edns && m.ednsVer != 0:
		res.rcode = rcBadVers
	case badCookie:
		res.rcode = rcBadCookie
	case m.qclass != 1 || flags&0x0100 == 0 || m.qtype == 0 || m.qtype == typeOPT || (m.qtype >= 249 && m.qtype <= 254):
		res.rcode = rcRefused // not class IN, recursion not requested, or a meta type
	case m.qtype == typeANY:
		res.rrs = []rr{{name: m.qname, typ: typeHINFO, ttl: 3600, data: []byte("\x07RFC8482\x00")}}
	default:
		if res, local = localAnswer(m.qname, m.qtype); !local {
			res = r.lookup(m.qname, m.qtype)
		}
	}

	// DNSSEC: a bogus answer becomes SERVFAIL with the reason, unless the
	// client set CD (checking disabled) to see it anyway. AD is set for
	// validated answers when the client shows it understands (DO or AD).
	cd := flags&0x0010 != 0
	var ede *verdict
	if res.sec.st == secBogus && !cd {
		v := res.sec
		ede, res = &v, result{rcode: rcServFail}
	}
	ad := res.sec.st == secSecure && (m.do || flags&0x0020 != 0)
	an, ns := res.rrs, res.soa
	if m.do && res.sec.st != secNone {
		an, ns = dnssecSections(res)
	}

	build := func(an, ns []rr, tc bool) []byte {
		p := packer{buf: make([]byte, 12, 512), comp: make(map[name]int, 8)}
		copy(p.buf, req[:2])
		p.buf = append(p.buf, req[12:12+len(m.qraw)+4]...)
		for n, off := m.qname, 12; len(n) > 1; n = n.parent() {
			p.comp[n] = off
			off += 1 + int(n[0])
		}
		for _, x := range an {
			p.rr(x)
		}
		for _, x := range ns {
			p.rr(x)
		}
		nar := 0
		if m.edns {
			var opts []byte
			if cookieOut != nil {
				opts = binary.BigEndian.AppendUint16(opts, optCookie)
				opts = binary.BigEndian.AppendUint16(opts, uint16(len(cookieOut)))
				opts = append(opts, cookieOut...)
			}
			if ede != nil {
				text := ede.why
				if len(text) > 200 {
					text = text[:200]
				}
				opts = binary.BigEndian.AppendUint16(opts, optEDE)
				opts = binary.BigEndian.AppendUint16(opts, uint16(2+len(text)))
				opts = binary.BigEndian.AppendUint16(opts, ede.ede)
				opts = append(opts, text...)
			}
			var doFlag byte
			if m.do {
				doFlag = 0x80
			}
			p.buf = append(p.buf, 0, 0, typeOPT, maxUDPPayload>>8, maxUDPPayload&0xFF, byte(res.rcode>>4), 0, doFlag, 0, byte(len(opts)>>8), byte(len(opts)))
			p.buf = append(p.buf, opts...)
			nar = 1
		}
		f := 0x8080 | flags&0x0110 | uint16(res.rcode&0xF) // QR, RA; RD and CD as asked
		if tc {
			f |= 0x0200
		}
		if ad {
			f |= 0x0020
		}
		binary.BigEndian.PutUint16(p.buf[2:], f)
		binary.BigEndian.PutUint16(p.buf[4:], 1)
		binary.BigEndian.PutUint16(p.buf[6:], uint16(len(an)))
		binary.BigEndian.PutUint16(p.buf[8:], uint16(len(ns)))
		binary.BigEndian.PutUint16(p.buf[10:], uint16(nar))
		return p.buf
	}
	if resp = build(an, ns, false); len(resp) > limit {
		resp = build(nil, nil, true)
	}
	return resp
}

// dnssecSections lays out an answer for a client that asked for DNSSEC
// records (DO): each record set with its signatures, and the denial or
// wildcard proofs in the authority section.
func dnssecSections(res result) (an, ns []rr) {
	for _, p := range res.parts {
		if p.e.neg {
			ns = append(append(ns, p.e.rrs...), p.e.proof...)
			continue
		}
		var dname, rest []rr
		for _, x := range p.e.proof {
			if x.typ == typeDNAME || (x.typ == typeRRSIG && len(x.data) >= 2 && binary.BigEndian.Uint16(x.data) == typeDNAME) {
				dname = append(dname, x)
			} else {
				rest = append(rest, x)
			}
		}
		an = append(append(append(an, dname...), p.e.rrs...), p.e.sigs...)
		ns = append(ns, rest...)
	}
	return an, ns
}

// ---------------------------------------------------------------- server

type acl []netip.Prefix

func (a acl) allows(ip netip.Addr) bool {
	ip = ip.Unmap()
	for _, p := range a {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

var slots = make(chan struct{}, maxInflight)

// clients is the allow list in force; SIGHUP can replace it.
var clients atomic.Pointer[acl]

func (r *resolver) serveUDP(c *net.UDPConn) {
	for {
		bp := bufPool.Get().(*[]byte)
		n, from, err := c.ReadFromUDPAddrPort(*bp)
		if err != nil {
			bufPool.Put(bp)
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		// Clients outside the allow list get silence, not REFUSED, so the
		// resolver cannot be used to bounce packets at a forged source.
		if from.Port() == 0 || !clients.Load().allows(from.Addr()) {
			bufPool.Put(bp)
			continue
		}
		select {
		case slots <- struct{}{}:
			go func() {
				if resp := r.handle((*bp)[:n], true, from.Addr()); resp != nil {
					c.WriteToUDPAddrPort(resp, from)
				}
				bufPool.Put(bp)
				<-slots
			}()
		default:
			bufPool.Put(bp) // overloaded: drop, the client will retry
		}
	}
}

var tcpSlots = make(chan struct{}, 512)

func (r *resolver) serveTCP(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		ap, _ := netip.ParseAddrPort(c.RemoteAddr().String())
		if !clients.Load().allows(ap.Addr()) {
			c.Close()
			continue
		}
		select {
		case tcpSlots <- struct{}{}:
			go func() {
				defer func() { c.Close(); <-tcpSlots }()
				var lb [2]byte
				for i := 0; i < 100; i++ {
					c.SetDeadline(time.Now().Add(clientTimeout + 2*time.Second))
					if _, err := io.ReadFull(c, lb[:]); err != nil {
						return
					}
					req := make([]byte, binary.BigEndian.Uint16(lb[:]))
					if _, err := io.ReadFull(c, req); err != nil {
						return
					}
					resp := r.handle(req, false, ap.Addr())
					if resp == nil {
						return
					}
					out := binary.BigEndian.AppendUint16(make([]byte, 0, len(resp)+2), uint16(len(resp)))
					if _, err := c.Write(append(out, resp...)); err != nil {
						return
					}
				}
			}()
		default:
			c.Close()
		}
	}
}

// expand turns a wildcard listen address into one address per local IP, so
// UDP replies always leave from the address the query was sent to.
func expand(addr string) (addrs []string, wildcard bool, err error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, false, err
	}
	want4, want6 := true, true
	if host != "" {
		ip, e := netip.ParseAddr(host)
		if e != nil || !ip.IsUnspecified() {
			return []string{addr}, false, nil
		}
		want4, want6 = ip.Is4(), ip.Is6()
	}
	ifaddrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, true, err
	}
	for _, a := range ifaddrs {
		n, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(n.IP)
		if !ok || ip.IsLinkLocalUnicast() {
			continue
		}
		ip = ip.Unmap()
		if (ip.Is4() && want4) || (ip.Is6() && want6) {
			addrs = append(addrs, net.JoinHostPort(ip.String(), port))
		}
	}
	return addrs, true, nil
}

// Root server addresses, a to m.
var rootHints = strings.Fields(`
198.41.0.4     2001:503:ba3e::2:30
170.247.170.2  2801:1b8:10::b
192.33.4.12    2001:500:2::c
199.7.91.13    2001:500:2d::d
192.203.230.10 2001:500:a8::e
192.5.5.241    2001:500:2f::f
192.112.36.4   2001:500:12::d0d
198.97.190.53  2001:500:1::53
192.36.148.17  2001:7fe::53
192.58.128.30  2001:503:c27::2:30
193.0.14.129   2001:7fd::1
199.7.83.42    2001:500:9f::42
202.12.27.33   2001:dc3::35`)

// By default only this machine and private networks may use the resolver.
var defaultAllow = []string{"127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12",
	"192.168.0.0/16", "100.64.0.0/10", "fc00::/7", "fe80::/10"}

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(s string) error { *l = append(*l, s); return nil }

// settings are the flags, from the command line and the -config file.
type settings struct {
	listen, allowed, roots listFlag
	forward                listFlag
	dot, doh               listFlag
	tlsCert, tlsKey        string
	pqOnly                 bool
	qmin                   bool
	cookieSecret           string
	dnssec, trustAnchor    string
	nta                    listFlag
	size                   int
	only4, prefetch        bool
	stale                  time.Duration
	port                   uint
	config                 string
	showVersion            bool
}

// parseSettings reads the -config file (if any), then the command line.
// Lists such as -allow add up; for single values the command line wins.
func parseSettings(args []string) (*settings, error) {
	st, err := parseArgs(args)
	if err != nil || st.config == "" {
		return st, err
	}
	data, err := os.ReadFile(st.config)
	if err != nil {
		return nil, err
	}
	var fileArgs []string
	for _, line := range strings.Split(string(data), "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if !strings.HasPrefix(f[0], "-") {
			f[0] = "-" + f[0]
		}
		if f[0] == "-config" || f[0] == "--config" {
			return nil, fmt.Errorf("%s: -config cannot be nested", st.config)
		}
		fileArgs = append(fileArgs, f...)
	}
	st, err = parseArgs(append(fileArgs, args...))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", st.config, err)
	}
	return st, nil
}

func parseArgs(args []string) (*settings, error) {
	st := &settings{}
	fs := flag.NewFlagSet("peyk", flag.ContinueOnError)
	fs.Var(&st.listen, "listen", "address to listen on, UDP and TCP; repeatable (default 127.0.0.1:53 and [::1]:53)")
	fs.Var(&st.allowed, "allow", "client network allowed to query, as a CIDR; repeatable (default: loopback and private ranges)")
	fs.Var(&st.roots, "root", "root server address to use instead of the built-in list; repeatable (for labs and testing)")
	fs.IntVar(&st.size, "cache", 200000, "maximum number of cached record sets")
	fs.BoolVar(&st.only4, "4", false, "query upstream servers over IPv4 only")
	fs.DurationVar(&st.stale, "stale", 24*time.Hour, "serve expired answers for up to this long when the fresh lookup fails or is slow (RFC 8767); 0 turns it off")
	fs.BoolVar(&st.prefetch, "prefetch", true, "refresh popular answers shortly before they expire")
	fs.UintVar(&st.port, "port", 53, "upstream server port (for labs and testing)")
	fs.Var(&st.forward, "forward", "ZONE=ADDR[,ADDR...]: resolve this zone at these servers instead of the public DNS; repeatable")
	fs.Var(&st.dot, "dot", "address for DNS over TLS (RFC 7858), e.g. 10.0.0.53:853; repeatable; needs -tls-cert and -tls-key")
	fs.Var(&st.doh, "doh", "address for DNS over HTTPS (RFC 8484) at /dns-query, e.g. 10.0.0.53:443; repeatable; needs -tls-cert and -tls-key")
	fs.StringVar(&st.tlsCert, "tls-cert", "", "certificate chain (PEM) for DNS over TLS and HTTPS; reread on SIGHUP")
	fs.StringVar(&st.tlsKey, "tls-key", "", "private key (PEM) for the certificate")
	fs.BoolVar(&st.pqOnly, "pq-only", false, "refuse TLS clients that cannot use the post-quantum X25519MLKEM768 key exchange")
	fs.BoolVar(&st.qmin, "qname-minimisation", true, "tell each server only as much of the name as it needs (RFC 9156)")
	fs.StringVar(&st.cookieSecret, "cookie-secret", "", "file with the 128-bit DNS cookie secret as 32 hex digits; servers sharing it accept each other's cookies (default: random, changed daily); reread on SIGHUP")
	fs.StringVar(&st.dnssec, "dnssec", "off", "DNSSEC: off, or validate (answers that fail validation get SERVFAIL)")
	fs.StringVar(&st.trustAnchor, "trust-anchor", "", "file of DS records to use as trust anchors instead of the built-in root KSKs (for labs)")
	fs.Var(&st.nta, "nta", "negative trust anchor: a zone not to validate, for when its signing is broken; repeatable; reread on SIGHUP")
	fs.StringVar(&st.config, "config", "", "file of flags, one per line (\"allow 10.0.0.0/8\"); reread on SIGHUP")
	fs.BoolVar(&st.showVersion, "version", false, "print the version and exit")
	if err := fs.Parse(args); err != nil {
		return st, err
	}
	if fs.NArg() > 0 {
		return st, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	if st.size < 100 {
		return st, errors.New("-cache must be at least 100")
	}
	if (len(st.dot) > 0 || len(st.doh) > 0) && (st.tlsCert == "" || st.tlsKey == "") {
		return st, errors.New("-dot and -doh need -tls-cert and -tls-key")
	}
	if st.dnssec != "off" && st.dnssec != "validate" {
		return st, fmt.Errorf("-dnssec must be off or validate, not %q", st.dnssec)
	}
	if _, err := st.ntas(); err != nil {
		return st, err
	}
	return st, nil
}

func (st *settings) ntas() ([]name, error) {
	var out []name
	for _, s := range st.nta {
		n, err := parseName(s)
		if err != nil {
			return nil, fmt.Errorf("bad -nta %q", s)
		}
		out = append(out, n)
	}
	return out, nil
}

func (st *settings) acl() (acl, error) {
	allowed := st.allowed
	if len(allowed) == 0 {
		allowed = defaultAllow
	}
	var allow acl
	for _, s := range allowed {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			if a, e := netip.ParseAddr(s); e == nil {
				p, err = netip.PrefixFrom(a, a.BitLen()), nil
			}
		}
		if err != nil {
			return nil, fmt.Errorf("bad -allow network %q", s)
		}
		allow = append(allow, p.Masked())
	}
	return allow, nil
}

func (c *cache) setMax(n int) {
	c.mu.Lock()
	c.max = n
	c.mu.Unlock()
}

func (c *cache) flush() int {
	c.mu.Lock()
	n := len(c.m)
	c.m = make(map[ckey]*entry)
	c.mu.Unlock()
	return n
}

// reload rereads the settings and applies what can change without a
// restart: the allow list and the cache size. The cache itself is kept.
func (r *resolver) reload(old *settings) *settings {
	st, err := parseSettings(os.Args[1:])
	if err != nil {
		log.Printf("reload failed, keeping the running settings: %v", err)
		return old
	}
	allow, err := st.acl()
	if err != nil {
		log.Printf("reload failed, keeping the running settings: %v", err)
		return old
	}
	clients.Store(&allow)
	if st.cookieSecret != "" {
		if cs, err := loadCookieSecret(st.cookieSecret); err != nil {
			log.Printf("reload: keeping the old cookie secret: %v", err)
		} else {
			installSecret(cs)
		}
	}
	if st.tlsCert != "" && certificate.Load() != nil {
		if err := loadCertificate(st.tlsCert, st.tlsKey); err != nil {
			log.Printf("reload: keeping the old TLS certificate: %v", err)
		} else {
			log.Printf("reload: TLS certificate reloaded")
		}
	}
	if r.dnssec != nil {
		ntas, _ := st.ntas()
		r.dnssec.setNTA(ntas)
		r.dnssec.flush()
		if len(ntas) > 0 {
			log.Printf("reload: not validating %v (negative trust anchors)", ntas)
		}
	}
	r.cache.setMax(st.size)
	r.deleg.setMax(st.size / 4)
	r.glue.setMax(st.size / 4)
	r.fail.setMax(st.size / 4)
	if fmt.Sprint(st.listen, st.roots, st.only4, st.port, st.forward, st.dot, st.doh, st.pqOnly, st.qmin, st.dnssec, st.trustAnchor) != fmt.Sprint(old.listen, old.roots, old.only4, old.port, old.forward, old.dot, old.doh, old.pqOnly, old.qmin, old.dnssec, old.trustAnchor) {
		log.Printf("reload: -listen, -root, -forward, -dot, -doh, -pq-only, -qname-minimisation, -dnssec, -trust-anchor, -4 and -port only change on restart")
	}
	log.Printf("reloaded: %d client networks allowed, cache size %d; cache kept", len(allow), st.size)
	return st
}

func main() {
	st, err := parseSettings(os.Args[1:])
	if err == flag.ErrHelp {
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if st.showVersion {
		fmt.Println("peyk", version)
		return
	}
	log.SetFlags(0)
	listen, roots := st.listen, st.roots
	if st.stale < 0 || st.stale > 7*24*time.Hour {
		log.Fatal("-stale must be between 0 and 7 days")
	}

	r := &resolver{cache: newCache(st.size), deleg: newCache(st.size / 4), glue: newCache(st.size / 4), fail: newCache(st.size / 4),
		prefetch: st.prefetch, qmin: st.qmin,
		stat: map[netip.Addr]*srvStat{}, flight: map[ckey]*call{}, port: uint16(st.port), lab: len(roots) > 0}
	r.cache.stale = int64(st.stale / time.Second)
	r.fwdTo = map[netip.Addr]uint16{}
	for _, spec := range st.forward {
		f, ports, err := parseForward(spec, 53)
		if err != nil {
			log.Fatal(err)
		}
		for a, p := range ports {
			if op, dup := r.fwdTo[a]; dup && op != p {
				log.Fatalf("-forward: %s is used with two different ports", a)
			}
			r.fwdTo[a] = p
		}
		r.fwd = append(r.fwd, f)
	}
	sort.Slice(r.fwd, func(i, j int) bool { return len(r.fwd[i].zone) > len(r.fwd[j].zone) })
	for _, f := range r.fwd {
		log.Printf("forwarding %s to %v", f.zone, f.addrs)
	}
	fwdAll.Store(&r)
	if st.dnssec == "validate" {
		anchors, err := loadAnchors(st.trustAnchor)
		if err != nil {
			log.Fatal(err)
		}
		ntas, _ := st.ntas()
		r.dnssec = newValidator(anchors, ntas)
		var zs []string
		for z := range anchors {
			zs = append(zs, z.String())
		}
		sort.Strings(zs)
		log.Printf("DNSSEC validation on; trust anchors for %s", strings.Join(zs, " "))
		if len(ntas) > 0 {
			log.Printf("not validating %v (negative trust anchors)", ntas)
		}
	}
	if !st.only4 {
		// Connecting a UDP socket sends nothing; it only checks for a route.
		if c, err := net.Dial("udp6", "[2001:500:2f::f]:53"); err == nil {
			c.Close()
			r.use6 = true
		}
	}
	hints := rootHints
	if r.lab {
		hints = roots
	}
	for _, h := range hints {
		a, err := netip.ParseAddr(h)
		if err != nil {
			log.Fatalf("bad root address %q", h)
		}
		if a.Is4() || r.use6 {
			r.roots = append(r.roots, a)
		}
	}
	if len(r.roots) == 0 {
		log.Fatal("no usable root servers")
	}

	allow, err := st.acl()
	if err != nil {
		log.Fatal(err)
	}
	clients.Store(&allow)
	cs, err := loadCookieSecret(st.cookieSecret)
	if err != nil {
		log.Fatal(err)
	}
	installSecret(cs)
	go func() {
		for now := range time.Tick(time.Hour) {
			rotateRandomSecret(now)
		}
	}()

	defaults := len(listen) == 0
	if defaults {
		listen = listFlag{"127.0.0.1:53", "[::1]:53"}
	}
	bound := 0
	for _, spec := range listen {
		addrs, wildcard, err := expand(spec)
		if err != nil {
			log.Fatalf("listen %s: %v", spec, err)
		}
		optional := wildcard || (defaults && spec == "[::1]:53") // hosts without IPv6
		for _, a := range addrs {
			pc, err := net.ListenPacket("udp", a)
			var l net.Listener
			if err == nil {
				if l, err = net.Listen("tcp", a); err != nil {
					pc.Close()
				}
			}
			if err != nil {
				if optional {
					log.Printf("skipping %s: %v", a, err)
					continue
				}
				log.Fatalf("listen %s: %v", a, err)
			}
			go r.serveUDP(pc.(*net.UDPConn))
			go r.serveTCP(l)
			log.Printf("listening on %s (udp+tcp)", a)
			bound++
		}
	}
	if len(st.dot) > 0 || len(st.doh) > 0 {
		if err := loadCertificate(st.tlsCert, st.tlsKey); err != nil {
			log.Fatal(err)
		}
		kx := "X25519MLKEM768 preferred"
		if st.pqOnly {
			kx = "X25519MLKEM768 only"
		}
		for _, a := range st.dot {
			l, err := net.Listen("tcp", a)
			if err != nil {
				log.Fatalf("-dot %s: %v", a, err)
			}
			go r.serveDoT(l, st.pqOnly)
			log.Printf("DNS over TLS on %s (TLS 1.3, %s)", a, kx)
			bound++
		}
		for _, a := range st.doh {
			l, err := net.Listen("tcp", a)
			if err != nil {
				log.Fatalf("-doh %s: %v", a, err)
			}
			go r.serveDoH(l, st.pqOnly)
			log.Printf("DNS over HTTPS on https://%s/dns-query (TLS 1.3, %s)", a, kx)
			bound++
		}
	}
	if bound == 0 {
		log.Fatal("could not listen on any address")
	}
	log.Printf("resolving from %d root addresses, IPv6 upstream: %v, QNAME minimisation: %v, %d client networks allowed", len(r.roots), r.use6, r.qmin, len(allow))

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGHUP, syscall.SIGUSR1, syscall.SIGUSR2, syscall.SIGINT, syscall.SIGTERM)
	for s := range sig {
		switch s {
		case syscall.SIGHUP:
			st = r.reload(st)
		case syscall.SIGUSR2:
			n := r.cache.flush() + r.deleg.flush() + r.glue.flush() + r.fail.flush()
			if r.dnssec != nil {
				r.dnssec.flush()
			}
			log.Printf("cache flushed (%d record sets dropped)", n)
		case syscall.SIGUSR1:
			r.cache.mu.RLock()
			n := len(r.cache.m)
			r.cache.mu.RUnlock()
			var sec, insec, bogus uint64
			if r.dnssec != nil {
				sec, insec, bogus = r.dnssec.nSecure.Load(), r.dnssec.nInsecure.Load(), r.dnssec.nBogus.Load()
			}
			log.Printf("queries %d, answered from cache %d, upstream queries %d, failures %d, stale answers %d, prefetches %d, cached sets %d, minimisation fallbacks %d, upstream BADCOOKIE retries %d, dnssec secure %d, dnssec insecure %d, dnssec bogus %d, encrypted sessions %d post-quantum / %d classical",
				r.nQueries.Load(), r.nHits.Load(), r.nUpstream.Load(), r.nFail.Load(), r.nStale.Load(), r.nPrefetch.Load(), n,
				r.nMinFallback.Load(), r.nBadCookie.Load(), sec, insec, bogus, pqConns.Load(), classicConns.Load())
		default:
			log.Printf("%v, exiting", s)
			return
		}
	}
}
