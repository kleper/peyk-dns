package main

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/big"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ---------------------------------------------------------------- DNSSEC

// DNSSEC validation (RFC 4033-4035, 5155, 6840), off unless -dnssec
// validate is given. Answers are checked from the root trust anchor down:
// each zone's keys must match the DS record its parent signed, and every
// record set must carry a signature by its zone's keys. A zone the parent
// proves unsigned is insecure: answered normally, without the AD flag.
// A record set that should be signed and is not, or whose signature does
// not check, is bogus: the client gets SERVFAIL with an Extended DNS Error
// saying why (RFC 8914), unless it set CD.
//
// Algorithms are a table. A zone signed only with algorithms Peyk does not
// implement is treated as insecure, not bogus (RFC 4035 5.2, RFC 6840 5.2),
// so adding a post-quantum algorithm such as ML-DSA once it has a DNSSEC
// number is one entry in that table.

const (
	typeDNAME  = 39
	typeRRSIG  = 46
	typeNSEC   = 47
	typeDNSKEY = 48
	typeNSEC3  = 50
)

// Validation outcomes.
const (
	secNone     = iota // not validated (validation off, or a local answer)
	secSecure          // signatures check all the way from the trust anchor
	secInsecure        // provably unsigned, or under a negative trust anchor
	secBogus           // should be signed and is not, or does not check
)

// Extended DNS Error codes (RFC 8914) used for bogus answers.
const (
	edeOther           = 0
	edeIndeterminate   = 5
	edeBogus           = 6
	edeSigExpired      = 7
	edeSigNotYetValid  = 8
	edeDNSKEYMissing   = 9
	edeRRSIGsMissing   = 10
	edeNSECMissing     = 12
	edeNSEC3Iterations = 27
)

type verdict struct {
	st  int
	ede uint16
	why string
}

var vSecure = verdict{st: secSecure}

func vInsecure(why string) verdict          { return verdict{st: secInsecure, why: why} }
func vBogus(ede uint16, why string) verdict { return verdict{st: secBogus, ede: ede, why: why} }
func (v verdict) String() string {
	return [...]string{"unchecked", "secure", "insecure", "bogus"}[v.st]
}

// worse combines the verdicts of the parts of one answer: bogus wins, then
// insecure, and the answer is secure only if every part is.
func worse(a, b verdict) verdict {
	if a.st == secBogus || b.st == secNone {
		return a
	}
	if b.st == secBogus || a.st == secNone {
		return b
	}
	if a.st == secInsecure {
		return a
	}
	return b
}

// ---------------------------------------------------------------- algorithms

type algorithm struct {
	name   string
	verify func(pub, data, sig []byte) bool
}

// algorithms Peyk validates. RSA/SHA-1 (5 and 7) is deliberately absent:
// SHA-1 signatures are no longer trusted, so such zones are insecure.
var algorithms = map[uint8]algorithm{
	8:  {"RSASHA256", rsaVerifier(crypto.SHA256)},
	10: {"RSASHA512", rsaVerifier(crypto.SHA512)},
	13: {"ECDSAP256SHA256", ecdsaVerifier(elliptic.P256(), crypto.SHA256)},
	14: {"ECDSAP384SHA384", ecdsaVerifier(elliptic.P384(), crypto.SHA384)},
	15: {"ED25519", func(pub, data, sig []byte) bool {
		return len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, data, sig)
	}},
}

func rsaVerifier(h crypto.Hash) func(pub, data, sig []byte) bool {
	return func(pub, data, sig []byte) bool {
		// RFC 3110: exponent length (one byte, or zero and two bytes),
		// exponent, modulus.
		if len(pub) < 3 {
			return false
		}
		el, off := int(pub[0]), 1
		if el == 0 {
			el, off = int(binary.BigEndian.Uint16(pub[1:])), 3
		}
		if el == 0 || el > 4 || off+el >= len(pub) {
			return false
		}
		e := new(big.Int).SetBytes(pub[off : off+el])
		n := new(big.Int).SetBytes(pub[off+el:])
		if !e.IsInt64() || e.Int64() < 3 || e.Int64() > 1<<31-1 || n.BitLen() > 4096 {
			return false
		}
		d := h.New()
		d.Write(data)
		return rsa.VerifyPKCS1v15(&rsa.PublicKey{N: n, E: int(e.Int64())}, h, d.Sum(nil), sig) == nil
	}
}

func ecdsaVerifier(c elliptic.Curve, h crypto.Hash) func(pub, data, sig []byte) bool {
	size := (c.Params().BitSize + 7) / 8
	return func(pub, data, sig []byte) bool {
		if len(pub) != 2*size || len(sig) != 2*size {
			return false
		}
		k, err := ecdsa.ParseUncompressedPublicKey(c, append([]byte{4}, pub...))
		if err != nil {
			return false
		}
		d := h.New()
		d.Write(data)
		r, s := new(big.Int).SetBytes(sig[:size]), new(big.Int).SetBytes(sig[size:])
		return ecdsa.Verify(k, d.Sum(nil), r, s)
	}
}

// DS digest types: SHA-1 (only when nothing better is offered, RFC 4509),
// SHA-256 and SHA-384.
func dsDigest(dt uint8, data []byte) []byte {
	switch dt {
	case 1:
		s := sha1.Sum(data)
		return s[:]
	case 2:
		s := sha256.Sum256(data)
		return s[:]
	case 4:
		s := sha512.Sum384(data)
		return s[:]
	}
	return nil
}

// ---------------------------------------------------------------- records

type sigRec struct {
	covered     uint16
	alg, labels uint8
	origTTL     uint32
	exp, inc    uint32
	tag         uint16
	signer      name
	sig         []byte
	head        []byte // RRSIG rdata without the signature, signer lowercased
}

func parseSig(x rr) (*sigRec, bool) {
	d := x.data
	if x.typ != typeRRSIG || len(d) < 19 {
		return nil, false
	}
	signer, end, err := readName(d, 18) // lowercased: its canonical form
	if err != nil || end >= len(d) {
		return nil, false
	}
	s := &sigRec{covered: binary.BigEndian.Uint16(d), alg: d[2], labels: d[3],
		origTTL: binary.BigEndian.Uint32(d[4:]), exp: binary.BigEndian.Uint32(d[8:]),
		inc: binary.BigEndian.Uint32(d[12:]), tag: binary.BigEndian.Uint16(d[16:]),
		signer: signer, sig: d[end:]}
	s.head = append(append([]byte{}, d[:18]...), signer...)
	return s, true
}

type dnskey struct {
	flags uint16
	alg   uint8
	pub   []byte
	tag   uint16
	rdata []byte
}

func parseKey(x rr) (dnskey, bool) {
	d := x.data
	if x.typ != typeDNSKEY || len(d) < 5 || d[2] != 3 {
		return dnskey{}, false
	}
	return dnskey{flags: binary.BigEndian.Uint16(d), alg: d[3], pub: d[4:], tag: keyTag(d), rdata: d}, true
}

// keyTag is RFC 4034 Appendix B.
func keyTag(rdata []byte) uint16 {
	var ac uint32
	for i, b := range rdata {
		if i&1 == 1 {
			ac += uint32(b)
		} else {
			ac += uint32(b) << 8
		}
	}
	ac += ac >> 16 & 0xFFFF
	return uint16(ac)
}

const (
	keyZone   = 0x0100
	keyRevoke = 0x0080
)

type dsRec struct {
	tag    uint16
	alg    uint8
	dt     uint8
	digest []byte
}

func parseDS(x rr) (dsRec, bool) {
	if len(x.data) < 5 {
		return dsRec{}, false
	}
	return dsRec{binary.BigEndian.Uint16(x.data), x.data[2], x.data[3], x.data[4:]}, true
}

func (d dsRec) matches(owner name, k dnskey) bool {
	if d.tag != k.tag || d.alg != k.alg {
		return false
	}
	got := dsDigest(d.dt, append([]byte(owner), k.rdata...))
	return got != nil && bytes.Equal(got, d.digest)
}

// typeBitmap reports whether an NSEC or NSEC3 type bitmap lists t.
func typeBitmap(bm []byte, t uint16) bool {
	for len(bm) >= 2 {
		win, l := bm[0], int(bm[1])
		if l < 1 || l > 32 || len(bm) < 2+l {
			return false
		}
		if byte(t>>8) == win {
			i := int(t&0xFF) / 8
			return i < l && bm[2+i]&(0x80>>(t%8)) != 0
		}
		bm = bm[2+l:]
	}
	return false
}

type nsecRec struct {
	owner, next name
	types       []byte
}

func parseNSEC(x rr) (nsecRec, bool) {
	next, end, err := readName(x.data, 0) // lowercased for comparisons
	if x.typ != typeNSEC || err != nil {
		return nsecRec{}, false
	}
	return nsecRec{x.name, next, x.data[end:]}, true
}

type nsec3Rec struct {
	owner      name
	zone       name
	hash, next []byte // owner hash (from the name) and next hashed owner
	alg, flags uint8
	iter       uint16
	salt       []byte
	types      []byte
}

var b32 = base32.HexEncoding.WithPadding(base32.NoPadding)

func parseNSEC3(x rr) (nsec3Rec, bool) {
	d := x.data
	if x.typ != typeNSEC3 || len(d) < 5 || len(x.name) < 2 {
		return nsec3Rec{}, false
	}
	sl := int(d[4])
	if len(d) < 6+sl {
		return nsec3Rec{}, false
	}
	hl := int(d[5+sl])
	if len(d) < 6+sl+hl || hl == 0 {
		return nsec3Rec{}, false
	}
	label := strings.ToUpper(string(x.name[1 : 1+int(x.name[0])]))
	h, err := b32.DecodeString(label)
	if err != nil || len(h) != hl {
		return nsec3Rec{}, false
	}
	return nsec3Rec{owner: x.name, zone: x.name.parent(), hash: h, alg: d[0], flags: d[1],
		iter: binary.BigEndian.Uint16(d[2:]), salt: d[5 : 5+sl], next: d[6+sl : 6+sl+hl], types: d[6+sl+hl:]}, true
}

// nsec3Hash is RFC 5155 section 5: iterated SHA-1 over the name and salt.
func nsec3Hash(n name, salt []byte, iter uint16) []byte {
	h := sha1.Sum(append([]byte(n), salt...))
	for i := 0; i < int(iter); i++ {
		h = sha1.Sum(append(h[:], salt...))
	}
	return h[:]
}

// ---------------------------------------------------------------- ordering

func labelsOf(n name) [][]byte {
	var out [][]byte
	for len(n) > 1 {
		l := int(n[0])
		out = append(out, []byte(n[1:1+l]))
		n = n[1+l:]
	}
	return out
}

// canonCmp is the canonical DNS name order (RFC 4034 6.1). Names are
// lowercase already.
func canonCmp(a, b name) int {
	la, lb := labelsOf(a), labelsOf(b)
	for i, j := len(la)-1, len(lb)-1; i >= 0 && j >= 0; i, j = i-1, j-1 {
		if c := bytes.Compare(la[i], lb[j]); c != 0 {
			return c
		}
	}
	return len(la) - len(lb)
}

// covers says whether n falls strictly between the NSEC's owner and next
// name, i.e. the NSEC proves n does not exist. The last NSEC of a zone
// points back to the apex, so its range wraps around.
func (s nsecRec) covers(n name) bool {
	after, before := canonCmp(s.owner, n) < 0, canonCmp(n, s.next) < 0
	if canonCmp(s.owner, s.next) < 0 {
		return after && before
	}
	return after || before
}

func (s nsec3Rec) covers(h []byte) bool {
	after, before := bytes.Compare(s.hash, h) < 0, bytes.Compare(h, s.next) < 0
	if bytes.Compare(s.hash, s.next) < 0 {
		return after && before
	}
	return after || before
}

// commonAncestor is the longest name both a and b are at or below.
func commonAncestor(a, b name) name {
	ca, cb := labelCount(a), labelCount(b)
	for ca > cb {
		a, ca = a.parent(), ca-1
	}
	for cb > ca {
		b, cb = b.parent(), cb-1
	}
	for a != b {
		a, b = a.parent(), b.parent()
	}
	return a
}

func wildcardOf(n name) name { return "\x01*" + n }

// ownerLabels is the label count an RRSIG's labels field is compared with:
// a leading "*" label does not count (RFC 4034 3.1.3).
func ownerLabels(n name) int {
	c := labelCount(n)
	if len(n) > 2 && n[0] == 1 && n[1] == '*' {
		c--
	}
	return c
}

// ---------------------------------------------------------------- signatures

// budget caps the signature checks and NSEC3 hashes one client query can
// cause, against KeyTrap-style attacks (CVE-2023-50387, CVE-2023-50868).
type budget struct{ sigs, hashes int }

func newBudget() *budget { return &budget{sigs: 64, hashes: 128} }

// signedData builds what an RRSIG signs (RFC 4034 3.1.8.1): the RRSIG
// fields and the record set in canonical form and order.
func signedData(s *sigRec, set []rr) []byte {
	owner := set[0].name
	if int(s.labels) < ownerLabels(owner) {
		owner = wildcardOf(ancestor(owner, int(s.labels)))
	}
	rds := make([][]byte, 0, len(set))
	for _, x := range set {
		rds = append(rds, canonRdata(x))
	}
	sort.Slice(rds, func(i, j int) bool { return bytes.Compare(rds[i], rds[j]) < 0 })
	buf := append([]byte{}, s.head...)
	for i, rd := range rds {
		if i > 0 && bytes.Equal(rd, rds[i-1]) {
			continue
		}
		buf = append(buf, owner...)
		buf = binary.BigEndian.AppendUint16(buf, set[0].typ)
		buf = binary.BigEndian.AppendUint16(buf, 1)
		buf = binary.BigEndian.AppendUint32(buf, s.origTTL)
		buf = binary.BigEndian.AppendUint16(buf, uint16(len(rd)))
		buf = append(buf, rd...)
	}
	return buf
}

// canonRdata is rdata in canonical form. Names in the types readName
// already expands are lowercase; NAPTR and PX are lowercased here.
func canonRdata(x rr) []byte {
	d := x.data
	switch x.typ {
	case 35: // NAPTR: order, preference, three strings, replacement
		o := 4
		for i := 0; i < 3 && o < len(d); i++ {
			o += 1 + int(d[o])
		}
		if o < len(d) {
			if n, end, err := readName(d, o); err == nil && end == len(d) {
				return append(append([]byte{}, d[:o]...), n...)
			}
		}
	case 26: // PX: preference, two names
		if n1, o, err := readName(d, 2); err == nil {
			if n2, end, err := readName(d, o); err == nil && end == len(d) {
				return append(append(append([]byte{}, d[:2]...), n1...), n2...)
			}
		}
	}
	return d
}

// timeValid checks the signature's validity period (serial arithmetic,
// RFC 4034 3.1.5). Five minutes of clock skew are allowed at the start;
// expiry is strict.
func timeValid(s *sigRec, now time.Time) uint16 {
	t := uint32(now.Unix())
	if int32(t+300-s.inc) < 0 {
		return edeSigNotYetValid
	}
	if int32(s.exp-t) < 0 {
		return edeSigExpired
	}
	return 0
}

// verifySet checks that one of sigs is a valid signature over set by one
// of keys, made by signer.
func verifySet(set, sigs []rr, signer name, keys []dnskey, now time.Time, b *budget) verdict {
	if len(set) == 0 {
		return vBogus(edeBogus, "empty record set")
	}
	owner, typ := set[0].name, set[0].typ
	if len(sigs) == 0 {
		return vBogus(edeRRSIGsMissing, fmt.Sprintf("no signature for %s %s", owner, typeName(typ)))
	}
	why := verdict{st: secBogus, ede: edeDNSKEYMissing, why: fmt.Sprintf("no key of %s signed %s %s", signer, owner, typeName(typ))}
	tried := 0
	for _, x := range sigs {
		s, ok := parseSig(x)
		if !ok || s.covered != typ || s.signer != signer || int(s.labels) > ownerLabels(owner) {
			continue
		}
		if _, ok := algorithms[s.alg]; !ok {
			continue
		}
		if e := timeValid(s, now); e != 0 {
			why = vBogus(e, fmt.Sprintf("signature on %s %s by key %d is %s", owner, typeName(typ), s.tag, map[uint16]string{edeSigExpired: "expired", edeSigNotYetValid: "not yet valid"}[e]))
			continue
		}
		if tried++; tried > 8 {
			break
		}
		data := signedData(s, set)
		for _, k := range keys {
			if k.tag != s.tag || k.alg != s.alg || k.flags&keyZone == 0 || k.flags&keyRevoke != 0 {
				continue
			}
			if b.sigs--; b.sigs < 0 {
				return vBogus(edeBogus, "too many signatures to check")
			}
			if algorithms[s.alg].verify(k.pub, data, s.sig) {
				return vSecure
			}
			why = vBogus(edeBogus, fmt.Sprintf("signature on %s %s by key %d does not verify", owner, typeName(typ), s.tag))
		}
	}
	return why
}

func typeName(t uint16) string {
	if n, ok := map[uint16]string{typeA: "A", typeNS: "NS", typeCNAME: "CNAME", typeSOA: "SOA", typeMX: "MX",
		16: "TXT", typeAAAA: "AAAA", typeDS: "DS", typeRRSIG: "RRSIG", typeNSEC: "NSEC", typeDNSKEY: "DNSKEY",
		typeNSEC3: "NSEC3", typeDNAME: "DNAME", typePTR: "PTR", typeSRV: "SRV"}[t]; ok {
		return n
	}
	return "TYPE" + strconv.Itoa(int(t))
}

// signerOf is the signer named by the first usable RRSIG in sigs.
func signerOf(sigs []rr, typ uint16) (name, bool) {
	for _, x := range sigs {
		if s, ok := parseSig(x); ok && s.covered == typ {
			return s.signer, true
		}
	}
	return "", false
}

// sigLabels is the label count of the first RRSIG over typ, to spot
// answers expanded from a wildcard.
func sigLabels(sigs []rr, typ uint16) (int, bool) {
	for _, x := range sigs {
		if s, ok := parseSig(x); ok && s.covered == typ {
			return int(s.labels), true
		}
	}
	return 0, false
}

// group splits records into sets by owner and type, keeping order.
func group(rrs []rr) [][]rr {
	var out [][]rr
	idx := map[ckey]int{}
	for _, x := range rrs {
		k := ckey{x.name, x.typ}
		if i, ok := idx[k]; ok {
			out[i] = append(out[i], x)
			continue
		}
		idx[k] = len(out)
		out = append(out, []rr{x})
	}
	return out
}

// covering returns the RRSIGs in rrs that cover owner/typ.
func covering(rrs []rr, owner name, typ uint16) []rr {
	var out []rr
	for _, x := range rrs {
		if x.typ == typeRRSIG && x.name == owner && len(x.data) >= 2 && binary.BigEndian.Uint16(x.data) == typ {
			out = append(out, x)
		}
	}
	return out
}

// ---------------------------------------------------------------- the validator

type validator struct {
	anchors map[name][]dsRec
	nta     atomic.Pointer[[]name]

	mu    sync.Mutex
	zones map[name]zstate
	gen   atomic.Uint64 // bumped on reload: verdicts remembered before are void

	nSecure, nInsecure, nBogus atomic.Uint64
}

// zstate is what is known about one name on the way down from a trust
// anchor: a signed zone (with its keys), a name inside the zone above it
// (no DS: not a delegation), an unsigned delegation, or a failure.
type zstate struct {
	kind int
	keys []dnskey
	v    verdict
	exp  int64
}

const (
	zSecure = iota
	zInside
	zInsecure
	zBogus
)

// The current root zone trust anchors: KSK-2017 and KSK-2024 (RFC 9718,
// https://data.iana.org/root-anchors/).
var rootAnchors = []string{
	". IN DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D",
	". IN DS 38696 8 2 683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16",
}

// parseAnchors reads DS records in zone-file form: owner [ttl] [IN] DS
// tag alg digest-type digest. Blank lines and ; comments are skipped.
func parseAnchors(lines []string) (map[name][]dsRec, error) {
	out := map[name][]dsRec{}
	for _, l := range lines {
		if i := strings.IndexByte(l, ';'); i >= 0 {
			l = l[:i]
		}
		f := strings.Fields(l)
		if len(f) == 0 {
			continue
		}
		owner, err := parseName(f[0])
		if err != nil {
			return nil, err
		}
		f = f[1:]
		for len(f) > 0 && !strings.EqualFold(f[0], "DS") {
			if _, err := strconv.Atoi(f[0]); err != nil && !strings.EqualFold(f[0], "IN") {
				return nil, fmt.Errorf("trust anchor %q: only DS records are accepted", l)
			}
			f = f[1:]
		}
		if len(f) < 5 {
			return nil, fmt.Errorf("bad trust anchor %q", l)
		}
		tag, e1 := strconv.ParseUint(f[1], 10, 16)
		alg, e2 := strconv.ParseUint(f[2], 10, 8)
		dt, e3 := strconv.ParseUint(f[3], 10, 8)
		dg, e4 := hex.DecodeString(strings.Join(f[4:], ""))
		if e1 != nil || e2 != nil || e3 != nil || e4 != nil || dsDigest(uint8(dt), nil) == nil || len(dg) != len(dsDigest(uint8(dt), nil)) {
			return nil, fmt.Errorf("bad trust anchor %q", l)
		}
		out[owner] = append(out[owner], dsRec{uint16(tag), uint8(alg), uint8(dt), dg})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no trust anchors")
	}
	return out, nil
}

func loadAnchors(path string) (map[name][]dsRec, error) {
	if path == "" {
		return parseAnchors(rootAnchors)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var lines []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	a, err := parseAnchors(lines)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return a, nil
}

func newValidator(anchors map[name][]dsRec, nta []name) *validator {
	v := &validator{anchors: anchors, zones: map[name]zstate{}}
	v.setNTA(nta)
	return v
}

func (v *validator) setNTA(nta []name) { v.nta.Store(&nta) }

// underNTA says whether n is at or below a negative trust anchor: a zone
// the operator has told Peyk not to validate, for when its signing breaks.
func (v *validator) underNTA(n name) bool {
	for _, z := range *v.nta.Load() {
		if isSub(n, z) {
			return true
		}
	}
	return false
}

func (v *validator) memo(n name) (zstate, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	z, ok := v.zones[n]
	if ok && z.exp <= time.Now().Unix() {
		delete(v.zones, n)
		return z, false
	}
	return z, ok
}

func (v *validator) remember(n name, z zstate, ttl int64) {
	ttl = min(max(ttl, 5), 3600)
	if z.kind == zBogus {
		ttl = min(ttl, 60) // retry soon: it may have been a passing failure
	}
	z.exp = time.Now().Unix() + ttl
	v.mu.Lock()
	if len(v.zones) > 100000 {
		clear(v.zones)
	}
	v.zones[n] = z
	v.mu.Unlock()
}

func (v *validator) flush() {
	v.mu.Lock()
	clear(v.zones)
	v.mu.Unlock()
	v.gen.Add(1)
}

// vctx carries one validation: the resolver for fetching DS and DNSKEY
// records, the query limits and the crypto budget.
type vctx struct {
	r   *resolver
	rc  *reqCtx
	b   *budget
	now time.Time
}

// keysFor fetches the DNSKEY set of zone and checks it against the DS
// records that vouch for it: a key matching one of them must sign the set.
func (c *vctx) keysFor(zone name, dss []dsRec) zstate {
	var usable []dsRec
	best := uint8(0)
	for _, d := range dss {
		if _, ok := algorithms[d.alg]; ok && dsDigest(d.dt, nil) != nil {
			usable = append(usable, d)
			best = max(best, d.dt)
		}
	}
	if len(usable) == 0 {
		return zstate{kind: zInsecure, v: vInsecure(fmt.Sprintf("%s is signed only with algorithms Peyk does not support", zone))}
	}
	if best > 1 { // RFC 4509: ignore SHA-1 DS records when a stronger one exists
		kept := usable[:0]
		for _, d := range usable {
			if d.dt != 1 {
				kept = append(kept, d)
			}
		}
		usable = kept
	}
	res := c.r.resolve(c.rc, zone, typeDNSKEY, 1)
	e := firstPositive(res, zone, typeDNSKEY)
	if e == nil {
		if res.rcode == rcServFail {
			return zstate{kind: zBogus, v: vBogus(edeIndeterminate, fmt.Sprintf("could not fetch the DNSKEY set of %s", zone))}
		}
		return zstate{kind: zBogus, v: vBogus(edeDNSKEYMissing, fmt.Sprintf("%s has a DS record but no DNSKEY set", zone))}
	}
	var keys, sep []dnskey
	for _, x := range e.rrs {
		if k, ok := parseKey(x); ok && k.flags&keyZone != 0 && k.flags&keyRevoke == 0 {
			keys = append(keys, k)
			for _, d := range usable {
				if d.matches(zone, k) {
					sep = append(sep, k)
					break
				}
			}
		}
	}
	if len(sep) == 0 {
		return zstate{kind: zBogus, v: vBogus(edeDNSKEYMissing, fmt.Sprintf("no DNSKEY of %s matches its DS records", zone))}
	}
	vd := verifySet(e.rrs, e.sigs, zone, sep, c.now, c.b)
	if vd.st != secSecure {
		return zstate{kind: zBogus, v: vd}
	}
	return zstate{kind: zSecure, keys: keys, v: vSecure, exp: int64(minTTL(e.rrs))}
}

func minTTL(rrs []rr) uint32 {
	t := uint32(3600)
	for _, x := range rrs {
		t = min(t, x.ttl)
	}
	return t
}

// firstPositive picks the cached record set (owner, typ) out of a result.
func firstPositive(res result, owner name, typ uint16) *entry {
	for _, p := range res.parts {
		if p.owner == owner && p.typ == typ && !p.e.neg && len(p.e.rrs) > 0 {
			return p.e
		}
	}
	return nil
}

// zoneFor walks from the closest trust anchor down to target, one label at
// a time, asking for DS records to find the zone cuts. It returns the
// deepest signed zone at or above target, with its keys, or says where the
// chain of trust stops (an unsigned delegation) or breaks.
func (c *vctx) zoneFor(target name) (zone name, z zstate) {
	v := c.r.dnssec
	if v.underNTA(target) {
		return "", zstate{kind: zInsecure, v: vInsecure("negative trust anchor")}
	}
	if c.r.forwardFor(target) != nil {
		return "", zstate{kind: zInsecure, v: vInsecure("forward zone")}
	}
	anchor := name("")
	for n := target; n != ""; n = n.parent() {
		if _, ok := v.anchors[n]; ok {
			anchor = n
			break
		}
	}
	if anchor == "" {
		return "", zstate{kind: zInsecure, v: vInsecure("no trust anchor above it")}
	}
	z, ok := v.memo(anchor)
	if !ok {
		z = c.keysFor(anchor, v.anchors[anchor])
		v.remember(anchor, z, z.exp)
	}
	if z.kind != zSecure {
		return anchor, z
	}
	zone, keys := anchor, z.keys
	for k := labelCount(anchor) + 1; k <= labelCount(target); k++ {
		n := ancestor(target, k)
		st, ok := v.memo(n)
		if !ok {
			var ttl int64
			st, ttl = c.step(n, zone, keys)
			v.remember(n, st, ttl)
		}
		switch st.kind {
		case zSecure:
			zone, keys = n, st.keys
		case zInside:
		default:
			return n, st
		}
	}
	return zone, zstate{kind: zSecure, keys: keys, v: vSecure}
}

// step decides what n is, given that its parent side is in the signed
// zone parent with these keys: it asks for n's DS records.
func (c *vctx) step(n, parent name, keys []dnskey) (zstate, int64) {
	res := c.r.resolve(c.rc, n, typeDS, 1)
	if res.rcode == rcServFail {
		return zstate{kind: zBogus, v: vBogus(edeIndeterminate, fmt.Sprintf("could not get the DS records of %s", n))}, 5
	}
	if e := firstPositive(res, n, typeDS); e != nil {
		vd := c.checkSet(e, parent, keys)
		if vd.st != secSecure {
			return zstate{kind: zBogus, v: vd}, 60
		}
		var dss []dsRec
		for _, x := range e.rrs {
			if d, ok := parseDS(x); ok {
				dss = append(dss, d)
			}
		}
		z := c.keysFor(n, dss)
		ttl := int64(minTTL(e.rrs))
		if z.exp > 0 {
			ttl = min(ttl, z.exp)
		}
		return z, ttl
	}
	if len(res.parts) == 0 {
		return zstate{kind: zBogus, v: vBogus(edeBogus, fmt.Sprintf("odd answer to the DS query for %s", n))}, 60
	}
	p := res.parts[0]
	ttl := int64(minTTL(p.e.rrs))
	if !p.e.neg {
		// A CNAME (or one synthesised from a DNAME) at n: n cannot be a
		// zone cut. Trusting this unchecked cannot make anything look
		// secure that is not: a hidden cut would only make what is below
		// it fail validation.
		if p.typ != typeCNAME || p.owner != n {
			return zstate{kind: zBogus, v: vBogus(edeBogus, fmt.Sprintf("odd answer to the DS query for %s", n))}, 60
		}
		return zstate{kind: zInside}, ttl
	}
	// No DS: the parent must prove it, and say whether n is a delegation.
	kind, vd := c.denyDS(n, parent, keys, p.e)
	switch vd.st {
	case secSecure:
		z := zstate{kind: kind}
		if kind == zInsecure {
			z.v = vInsecure(fmt.Sprintf("%s is an unsigned delegation", n))
		}
		return z, ttl
	case secInsecure:
		return zstate{kind: zInsecure, v: vd}, ttl
	}
	return zstate{kind: zBogus, v: vd}, 60
}

// checkSet validates a cached positive entry signed by zone.
func (c *vctx) checkSet(e *entry, zone name, keys []dnskey) verdict {
	return verifySet(e.rrs, e.sigs, zone, keys, c.now, c.b)
}

// proofSets validates every NSEC and NSEC3 set (and the SOA) in a proof
// against the zone's keys and returns the parsed denial records.
func (c *vctx) proofSets(proof, soa []rr, zone name, keys []dnskey) ([]nsecRec, []nsec3Rec, verdict) {
	var nsecs []nsecRec
	var n3s []nsec3Rec
	if len(soa) > 0 {
		if vd := verifySet(soa, covering(proof, soa[0].name, typeSOA), zone, keys, c.now, c.b); vd.st != secSecure {
			return nil, nil, vd
		}
	}
	for _, set := range group(proof) {
		t := set[0].typ
		if t != typeNSEC && t != typeNSEC3 {
			continue
		}
		if !isSub(set[0].name, zone) {
			continue
		}
		if vd := verifySet(set, covering(proof, set[0].name, t), zone, keys, c.now, c.b); vd.st != secSecure {
			return nil, nil, vd
		}
		for _, x := range set {
			if t == typeNSEC {
				if s, ok := parseNSEC(x); ok {
					nsecs = append(nsecs, s)
				}
			} else if s, ok := parseNSEC3(x); ok && s.zone == zone {
				n3s = append(n3s, s)
			}
		}
	}
	return nsecs, n3s, vSecure
}

// signerZone finds who signed a proof: the signer of its NSEC, NSEC3 or SOA
// signatures.
func signerZone(proof []rr) (name, bool) {
	for _, x := range proof {
		if s, ok := parseSig(x); ok && (s.covered == typeNSEC || s.covered == typeNSEC3 || s.covered == typeSOA) {
			return s.signer, true
		}
	}
	return "", false
}

// denyDS checks the proof that n has no DS record, given by n's parent
// zone, and says whether n is an unsigned delegation (zInsecure) or not a
// delegation at all (zInside).
func (c *vctx) denyDS(n, zone name, keys []dnskey, e *entry) (int, verdict) {
	if len(e.proof) == 0 {
		return 0, vBogus(edeNSECMissing, fmt.Sprintf("no proof that %s has no DS record", n))
	}
	if s, ok := signerZone(e.proof); !ok || s != zone {
		return 0, vBogus(edeBogus, fmt.Sprintf("the proof that %s has no DS record is not signed by %s", n, zone))
	}
	nsecs, n3s, vd := c.proofSets(e.proof, e.rrs, zone, keys)
	if vd.st != secSecure {
		return 0, vd
	}
	for _, s := range nsecs {
		if s.owner == n {
			switch {
			case typeBitmap(s.types, typeDS):
				return 0, vBogus(edeBogus, fmt.Sprintf("the NSEC record says %s has a DS record", n))
			case typeBitmap(s.types, typeSOA) && n != zone:
				return 0, vBogus(edeBogus, fmt.Sprintf("NSEC from the zone %s itself cannot deny its DS record", n))
			case typeBitmap(s.types, typeNS):
				return zInsecure, vSecure
			}
			return zInside, vSecure
		}
		if s.covers(n) {
			if s.owner != zone && isSub(n, s.owner) && typeBitmap(s.types, typeNS) && !typeBitmap(s.types, typeSOA) {
				return zInsecure, vSecure // n is below an unsigned delegation
			}
			return zInside, vSecure // n does not exist (or is an empty non-terminal)
		}
	}
	if len(n3s) > 0 {
		kind, vd := c.nsec3DenyDS(n, n3s)
		return kind, vd
	}
	return 0, vBogus(edeNSECMissing, fmt.Sprintf("nothing in the proof covers %s", n))
}

func (c *vctx) nsec3Params(n3s []nsec3Rec) (verdict, bool) {
	p := n3s[0]
	for _, s := range n3s {
		if s.alg != p.alg || s.iter != p.iter || !bytes.Equal(s.salt, p.salt) {
			return vBogus(edeBogus, "NSEC3 records with mixed parameters"), false
		}
	}
	if p.alg != 1 {
		return vInsecure("unknown NSEC3 hash algorithm"), false
	}
	if p.iter > maxNSEC3Iterations {
		return verdict{st: secInsecure, ede: edeNSEC3Iterations, why: fmt.Sprintf("NSEC3 with %d iterations", p.iter)}, false
	}
	return vSecure, true
}

// RFC 9276: above this many iterations NSEC3 proofs are not worth the CPU
// and the zone is treated as insecure.
const maxNSEC3Iterations = 150

func (c *vctx) hash(n name, p nsec3Rec) ([]byte, bool) {
	if c.b.hashes--; c.b.hashes < 0 {
		return nil, false
	}
	return nsec3Hash(n, p.salt, p.iter), true
}

// n3match and n3cover find the NSEC3 record matching or covering n.
func (c *vctx) n3match(n name, n3s []nsec3Rec) (*nsec3Rec, bool) {
	h, ok := c.hash(n, n3s[0])
	if !ok {
		return nil, false
	}
	for i := range n3s {
		if bytes.Equal(n3s[i].hash, h) {
			return &n3s[i], true
		}
	}
	return nil, true
}

func (c *vctx) n3cover(n name, n3s []nsec3Rec) (*nsec3Rec, bool) {
	h, ok := c.hash(n, n3s[0])
	if !ok {
		return nil, false
	}
	for i := range n3s {
		if n3s[i].covers(h) {
			return &n3s[i], true
		}
	}
	return nil, true
}

// closestEncloser is RFC 5155 8.3: the longest ancestor of n that exists
// (has a matching NSEC3) whose next closer name is covered.
func (c *vctx) closestEncloser(n, zone name, n3s []nsec3Rec) (ce, nc name, cover *nsec3Rec, ok bool) {
	for cand := n.parent(); cand != "" && isSub(cand, zone); cand = cand.parent() {
		m, ok := c.n3match(cand, n3s)
		if !ok {
			return "", "", nil, false
		}
		if m == nil {
			continue
		}
		if typeBitmap(m.types, typeDNAME) || (typeBitmap(m.types, typeNS) && !typeBitmap(m.types, typeSOA)) {
			return "", "", nil, false // a delegation or DNAME: it cannot vouch for names below
		}
		nc = ancestor(n, labelCount(cand)+1)
		cv, ok := c.n3cover(nc, n3s)
		if !ok || cv == nil {
			return "", "", nil, false
		}
		return cand, nc, cv, true
	}
	return "", "", nil, false
}

func (c *vctx) nsec3DenyDS(n name, n3s []nsec3Rec) (int, verdict) {
	if vd, ok := c.nsec3Params(n3s); !ok {
		return zInsecure, vd
	}
	zone := n3s[0].zone
	m, ok := c.n3match(n, n3s)
	if !ok {
		return 0, vBogus(edeBogus, "too many NSEC3 hashes")
	}
	if m != nil {
		switch {
		case typeBitmap(m.types, typeDS):
			return 0, vBogus(edeBogus, fmt.Sprintf("the NSEC3 record says %s has a DS record", n))
		case typeBitmap(m.types, typeSOA) && n != zone:
			return 0, vBogus(edeBogus, fmt.Sprintf("NSEC3 from the zone %s itself cannot deny its DS record", n))
		case typeBitmap(m.types, typeNS):
			return zInsecure, vSecure
		}
		return zInside, vSecure
	}
	// No record for n: the closest encloser proof. If the next closer name
	// is covered by an opt-out NSEC3, n may be an unsigned delegation.
	_, _, cover, ok := c.closestEncloser(n, zone, n3s)
	if !ok {
		return 0, vBogus(edeNSECMissing, fmt.Sprintf("no NSEC3 proof that %s has no DS record", n))
	}
	if cover.flags&1 != 0 {
		return zInsecure, vSecure
	}
	return zInside, vSecure
}

// ---------------------------------------------------------------- answers

// vmemo is a verdict remembered on a cache entry.
type vmemo struct {
	v   verdict
	exp int64
	gen uint64
}

func (e *entry) base() *entry {
	if e.orig != nil {
		return e.orig
	}
	return e
}

// validate checks a whole answer: every record set on the CNAME chain and
// the final data or denial.
func (r *resolver) validate(res *result) verdict {
	c := &vctx{r: r, rc: &reqCtx{deadline: time.Now().Add(clientTimeout), budget: queryBudget}, b: newBudget(), now: time.Now()}
	out := verdict{}
	for _, p := range res.parts {
		vd := c.part(p)
		out = worse(out, vd)
		if out.st == secBogus {
			break
		}
	}
	switch out.st {
	case secSecure:
		r.dnssec.nSecure.Add(1)
	case secInsecure:
		r.dnssec.nInsecure.Add(1)
	case secBogus:
		r.dnssec.nBogus.Add(1)
	}
	return out
}

func (c *vctx) part(p part) verdict {
	b := p.e.base()
	gen := c.r.dnssec.gen.Load()
	if m := b.memo.Load(); m != nil && m.exp > c.now.Unix() && m.gen == gen {
		return m.v
	}
	var vd verdict
	var exp int64
	if p.e.neg {
		vd, exp = c.negative(p)
	} else {
		vd, exp = c.positive(p)
	}
	if vd.st == secNone { // never let an unfinished verdict pass as secure
		vd = vInsecure("not validated")
	}
	if vd.st == secBogus {
		exp = min(exp, c.now.Unix()+60)
	}
	b.memo.Store(&vmemo{vd, exp, gen})
	return vd
}

// sigExpiry is the earliest expiration among the signatures, as a time.
func sigExpiry(sigs []rr, now time.Time) int64 {
	exp := now.Unix() + 3600
	for _, x := range sigs {
		if s, ok := parseSig(x); ok {
			left := int64(int32(s.exp - uint32(now.Unix())))
			exp = min(exp, now.Unix()+max(left, 0))
		}
	}
	return exp
}

func (c *vctx) positive(p part) (verdict, int64) {
	e := p.e
	set := e.rrs
	owner, typ := set[0].name, set[0].typ
	exp := c.now.Unix() + int64(minTTL(set))
	if typ == typeRRSIG {
		return vInsecure("RRSIG records are not signed themselves"), exp
	}
	signer, signed := signerOf(e.sigs, typ)
	if !signed && typ == typeCNAME {
		// Synthesised from a DNAME: the DNAME's signature vouches for it.
		if s, ok := signerOf(e.proof, typeDNAME); ok {
			if !isSub(owner, s) {
				return vBogus(edeBogus, fmt.Sprintf("DNAME for %s signed by %s, which is outside it", owner, s)), exp
			}
			zone, z := c.zoneFor(s)
			switch {
			case z.kind == zInsecure, z.kind == zBogus:
				return z.v, exp
			case zone != s:
				return vBogus(edeBogus, fmt.Sprintf("DNAME signed by %s, which is not a signed zone", s)), exp
			}
			return c.dname(e, zone, z.keys), min(exp, sigExpiry(e.proof, c.now))
		}
	}
	// The zone the set should come from: its signer if it has one, else
	// whatever zone holds its owner (the parent side, for DS).
	where := owner
	if typ == typeDS {
		where = owner.parent()
	}
	if signed {
		if !isSub(where, signer) {
			return vBogus(edeBogus, fmt.Sprintf("%s signed %s %s, which is outside it", signer, owner, typeName(typ))), exp
		}
		where = signer
	}
	zone, z := c.zoneFor(where)
	switch {
	case z.kind == zInsecure:
		return z.v, exp
	case z.kind == zBogus:
		return z.v, exp
	case signed && zone != signer:
		// A signer the chain of trust does not lead to: either below an
		// unsigned cut (handled above) or not a zone at all.
		return vBogus(edeBogus, fmt.Sprintf("%s %s is signed by %s, which is not a signed zone", owner, typeName(typ), signer)), exp
	case !signed:
		return vBogus(edeRRSIGsMissing, fmt.Sprintf("%s %s is not signed, but %s is a signed zone", owner, typeName(typ), zone)), exp
	}
	vd := verifySet(set, e.sigs, zone, z.keys, c.now, c.b)
	if vd.st != secSecure {
		return vd, exp
	}
	exp = min(exp, sigExpiry(e.sigs, c.now))
	// Expanded from a wildcard: prove the name itself does not exist.
	if l, _ := sigLabels(e.sigs, typ); l < ownerLabels(owner) {
		if vd := c.wildcardProof(owner, l, zone, z.keys, e.proof); vd.st != secSecure {
			return vd, exp
		}
	}
	return vSecure, exp
}

// dname accepts an unsigned CNAME when a signed DNAME above it explains it
// exactly (RFC 6672).
func (c *vctx) dname(e *entry, zone name, keys []dnskey) verdict {
	cn := e.rrs[0]
	for _, set := range group(e.proof) {
		d := set[0]
		if d.typ != typeDNAME || len(set) != 1 || !isSub(cn.name, d.name) || cn.name == d.name {
			continue
		}
		target, _, err := readName(d.data, 0)
		if err != nil {
			continue
		}
		prefix := cn.name[:len(cn.name)-len(d.name)]
		if name(prefix)+target != cn.target {
			continue
		}
		if vd := verifySet(set, covering(e.proof, d.name, typeDNAME), zone, keys, c.now, c.b); vd.st == secSecure {
			return vSecure
		}
	}
	return vBogus(edeRRSIGsMissing, "unsigned CNAME")
}

// wildcardProof checks that owner, answered from the wildcard below the
// labels-long closest encloser, does not exist itself (RFC 4035 5.3.4,
// RFC 5155 8.8).
func (c *vctx) wildcardProof(owner name, labels int, zone name, keys []dnskey, proof []rr) verdict {
	ce := ancestor(owner, labels)
	nsecs, n3s, vd := c.proofSets(proof, nil, zone, keys)
	if vd.st != secSecure {
		return vd
	}
	for _, s := range nsecs {
		if s.covers(owner) && labelCount(commonAncestor(owner, s.owner)) <= labels && labelCount(commonAncestor(owner, s.next)) <= labels {
			return vSecure
		}
	}
	if len(n3s) > 0 {
		if vd, ok := c.nsec3Params(n3s); !ok {
			return vd
		}
		nc := ancestor(owner, labelCount(ce)+1)
		if cv, ok := c.n3cover(nc, n3s); ok && cv != nil {
			return vSecure
		}
	}
	return vBogus(edeNSECMissing, fmt.Sprintf("no proof that %s does not exist, though it was answered from a wildcard", owner))
}

// negative validates NXDOMAIN and NODATA answers.
func (c *vctx) negative(p part) (verdict, int64) {
	e := p.e
	n, qtype := p.owner, p.typ
	exp := c.now.Unix() + int64(max(minTTL(e.rrs), 5))
	where := n
	if qtype == typeDS && n != root {
		where = n.parent()
	}
	signer, signed := signerZone(e.proof)
	if signed {
		if !isSub(where, signer) {
			return vBogus(edeBogus, fmt.Sprintf("denial for %s signed by %s, which is outside it", n, signer)), exp
		}
		where = signer
	}
	zone, z := c.zoneFor(where)
	switch {
	case z.kind == zInsecure, z.kind == zBogus:
		return z.v, exp
	case !signed:
		return vBogus(edeNSECMissing, fmt.Sprintf("no signed denial for %s, but %s is a signed zone", n, zone)), exp
	case zone != signer:
		return vBogus(edeBogus, fmt.Sprintf("denial for %s signed by %s, which is not a signed zone", n, signer)), exp
	}
	nsecs, n3s, vd := c.proofSets(e.proof, e.rrs, zone, z.keys)
	if vd.st != secSecure {
		return vd, exp
	}
	exp = min(exp, sigExpiry(e.proof, c.now))
	if len(nsecs) > 0 {
		return c.nsecDenial(n, qtype, e.rcode, zone, nsecs), exp
	}
	if len(n3s) > 0 {
		return c.nsec3Denial(n, qtype, e.rcode, zone, n3s), exp
	}
	return vBogus(edeNSECMissing, fmt.Sprintf("no NSEC or NSEC3 records denying %s", n)), exp
}

// noType says whether an NSEC/NSEC3 bitmap at n proves n has no qtype
// data. A delegation's NSEC (NS without SOA, from the parent) proves
// nothing about the child's data, only the absence of DS.
func noType(types []byte, n, zone name, qtype uint16) bool {
	if typeBitmap(types, qtype) || typeBitmap(types, typeCNAME) {
		return false
	}
	deleg := typeBitmap(types, typeNS) && !typeBitmap(types, typeSOA) && n != zone
	if qtype == typeDS {
		return !typeBitmap(types, typeSOA) || n == root
	}
	return !deleg
}

func (c *vctx) nsecDenial(n name, qtype uint16, rcode int, zone name, nsecs []nsecRec) verdict {
	// usable is false for an NSEC at a delegation or DNAME above n: the
	// parent cannot speak for names inside the child (RFC 6840 4.1).
	usable := func(s nsecRec) bool {
		if s.owner == n || !isSub(n, s.owner) {
			return true
		}
		return !typeBitmap(s.types, typeDNAME) && !(typeBitmap(s.types, typeNS) && !typeBitmap(s.types, typeSOA))
	}
	coverOf := func(x name) *nsecRec {
		for i := range nsecs {
			if nsecs[i].covers(x) && usable(nsecs[i]) {
				return &nsecs[i]
			}
		}
		return nil
	}
	matchOf := func(x name) *nsecRec {
		for i := range nsecs {
			if nsecs[i].owner == x {
				return &nsecs[i]
			}
		}
		return nil
	}
	if rcode == rcNXDomain {
		cv := coverOf(n)
		if cv == nil {
			return vBogus(edeNSECMissing, fmt.Sprintf("no NSEC proves %s does not exist", n))
		}
		ce := commonAncestor(n, cv.owner)
		if c2 := commonAncestor(n, cv.next); labelCount(c2) > labelCount(ce) {
			ce = c2
		}
		if coverOf(wildcardOf(ce)) == nil {
			return vBogus(edeNSECMissing, fmt.Sprintf("no NSEC proves there is no wildcard at %s", ce))
		}
		return vSecure
	}
	// NODATA: the name exists without the type, or is an empty
	// non-terminal, or a wildcard matches without the type.
	if m := matchOf(n); m != nil {
		if noType(m.types, n, zone, qtype) {
			return vSecure
		}
		return vBogus(edeBogus, fmt.Sprintf("the NSEC record at %s lists the type that was denied", n))
	}
	if cv := coverOf(n); cv != nil {
		if isSub(cv.next, n) && cv.next != n {
			return vSecure // empty non-terminal
		}
		if qtype == typeDS {
			return vSecure // no such name, so no DS
		}
		ce := commonAncestor(n, cv.owner)
		if c2 := commonAncestor(n, cv.next); labelCount(c2) > labelCount(ce) {
			ce = c2
		}
		if w := matchOf(wildcardOf(ce)); w != nil && noType(w.types, wildcardOf(ce), zone, qtype) {
			return vSecure
		}
	}
	return vBogus(edeNSECMissing, fmt.Sprintf("no NSEC proves %s has no %s data", n, typeName(qtype)))
}

func (c *vctx) nsec3Denial(n name, qtype uint16, rcode int, zone name, n3s []nsec3Rec) verdict {
	if vd, ok := c.nsec3Params(n3s); !ok {
		return vd
	}
	if rcode == rcNXDomain {
		ce, _, _, ok := c.closestEncloser(n, zone, n3s)
		if !ok {
			return vBogus(edeNSECMissing, fmt.Sprintf("no NSEC3 closest encloser proof for %s", n))
		}
		if cv, ok := c.n3cover(wildcardOf(ce), n3s); !ok || cv == nil {
			return vBogus(edeNSECMissing, fmt.Sprintf("no NSEC3 proves there is no wildcard at %s", ce))
		}
		return vSecure
	}
	m, ok := c.n3match(n, n3s)
	if !ok {
		return vBogus(edeBogus, "too many NSEC3 hashes")
	}
	if m != nil {
		if noType(m.types, n, zone, qtype) {
			return vSecure
		}
		return vBogus(edeBogus, fmt.Sprintf("the NSEC3 record for %s lists the type that was denied", n))
	}
	ce, _, cover, ok := c.closestEncloser(n, zone, n3s)
	if !ok {
		return vBogus(edeNSECMissing, fmt.Sprintf("no NSEC3 proves %s has no %s data", n, typeName(qtype)))
	}
	if qtype == typeDS && cover.flags&1 != 0 {
		return vInsecure("opt-out") // RFC 5155 8.6: may be an unsigned delegation
	}
	if w, ok := c.n3match(wildcardOf(ce), n3s); ok && w != nil && noType(w.types, wildcardOf(ce), zone, qtype) {
		return vSecure
	}
	return vBogus(edeNSECMissing, fmt.Sprintf("no NSEC3 proves %s has no %s data", n, typeName(qtype)))
}
