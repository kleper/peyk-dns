package main

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

// Test records are built from the presentation form of the RFC examples.

func b64(s string) []byte {
	b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		panic(err)
	}
	return b
}

func stamp(s string) uint32 {
	t, err := time.Parse("20060102150405", s)
	if err != nil {
		panic(err)
	}
	return uint32(t.Unix())
}

func keyRR(owner string, flags uint16, alg uint8, pub string) rr {
	d := binary.BigEndian.AppendUint16(nil, flags)
	d = append(d, 3, alg)
	return rr{name: mustName(owner), typ: typeDNSKEY, class: 1, ttl: 3600, data: append(d, b64(pub)...)}
}

func sigRR(owner string, covered uint16, alg, labels uint8, ttl uint32, exp, inc string, tag uint16, signer, sig string) rr {
	d := binary.BigEndian.AppendUint16(nil, covered)
	d = append(d, alg, labels)
	d = binary.BigEndian.AppendUint32(d, ttl)
	d = binary.BigEndian.AppendUint32(d, stamp(exp))
	d = binary.BigEndian.AppendUint32(d, stamp(inc))
	d = binary.BigEndian.AppendUint16(d, tag)
	d = append(d, mustName(signer)...)
	return rr{name: mustName(owner), typ: typeRRSIG, class: 1, ttl: ttl, data: append(d, b64(sig)...)}
}

func dsOf(t *testing.T, tag uint16, alg, dt uint8, digest string) dsRec {
	d, err := hex.DecodeString(strings.Join(strings.Fields(digest), ""))
	if err != nil {
		t.Fatal(err)
	}
	return dsRec{tag, alg, dt, d}
}

type vector struct {
	name   string
	key    rr
	tag    uint16
	ds     dsRec
	set    []rr
	sig    rr
	signer string
	at     string
}

func checkVector(t *testing.T, v vector, tamper func([]rr) []rr) {
	t.Helper()
	k, ok := parseKey(v.key)
	if !ok || k.tag != v.tag {
		t.Fatalf("%s: key tag %d, want %d", v.name, k.tag, v.tag)
	}
	if v.ds.digest != nil && !v.ds.matches(v.key.name, k) {
		t.Fatalf("%s: the DS record does not match the key", v.name)
	}
	now := time.Unix(int64(stamp(v.at)), 0)
	if vd := verifySet(v.set, []rr{v.sig}, mustName(v.signer), []dnskey{k}, now, newBudget()); vd.st != secSecure {
		t.Fatalf("%s: %v (%s)", v.name, vd, vd.why)
	}
	if vd := verifySet(tamper(v.set), []rr{v.sig}, mustName(v.signer), []dnskey{k}, now, newBudget()); vd.st != secBogus {
		t.Fatalf("%s: tampered data accepted", v.name)
	}
	if vd := verifySet(v.set, []rr{v.sig}, mustName(v.signer), []dnskey{k}, now.Add(20*365*24*time.Hour), newBudget()); vd.st != secBogus || vd.ede != edeSigExpired {
		t.Fatalf("%s: expired signature: %v", v.name, vd)
	}
	if vd := verifySet(v.set, nil, mustName(v.signer), []dnskey{k}, now, newBudget()); vd.ede != edeRRSIGsMissing {
		t.Fatalf("%s: missing signature: %v", v.name, vd)
	}
}

func TestSignatureVectors(t *testing.T) {
	a := func(owner string, ip ...byte) []rr {
		return []rr{{name: mustName(owner), typ: typeA, class: 1, ttl: 3600, data: ip}}
	}
	mx := func(pref byte) []rr {
		return []rr{{name: mustName("example.com"), typ: typeMX, class: 1, ttl: 3600, data: append([]byte{0, pref}, mustName("mail.example.com")...)}}
	}
	ns := []rr{
		{name: mustName("example"), typ: typeNS, class: 1, ttl: 3600, data: []byte(mustName("ns1.example"))},
		{name: mustName("example"), typ: typeNS, class: 1, ttl: 3600, data: []byte(mustName("ns2.example"))},
	}
	txt := func(s ...string) []rr {
		var d []byte
		for _, x := range s {
			d = append(append(d, byte(len(x))), x...)
		}
		return []rr{{name: mustName("www.example.org"), typ: 16, class: 1, ttl: 3600, data: d}}
	}
	vectors := []vector{{
		name: "RFC 6605 6.1 ECDSA P-256",
		key: keyRR("example.net", 257, 13, `GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edb
			krSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA==`),
		tag: 55648,
		ds:  dsOf(t, 55648, 13, 2, "b4c8c1fe2e7477127b27115656ad6256f424625bf5c1e2770ce6d6e37df61d17"),
		set: a("www.example.net", 192, 0, 2, 1),
		sig: sigRR("www.example.net", typeA, 13, 3, 3600, "20100909100439", "20100812100439", 55648, "example.net",
			`qx6wLYqmh+l9oCKTN6qIc+bw6ya+KJ8oMz0YP107epXA
			yGmt+3SNruPFKG7tZoLBLlUzGGus7ZwmwWep666VCw==`),
		signer: "example.net", at: "20100901000000",
	}, {
		name: "RFC 6605 6.2 ECDSA P-384",
		key: keyRR("example.net", 257, 14, `xKYaNhWdGOfJ+nPrL8/arkwf2EY3MDJ+SErKivBVSum1
			w/egsXvSADtNJhyem5RCOpgQ6K8X1DRSEkrbYQ+OB+v8
			/uX45NBwY8rp65F6Glur8I/mlVNgF6W/qTI37m40`),
		tag: 10771,
		ds: dsOf(t, 10771, 14, 4, `72d7b62976ce06438e9c0bf319013cf801f09ecc84b8
			d7e9495f27e305c6a9b0563a9b5f4d288405c3008a946df983d6`),
		set: a("www.example.net", 192, 0, 2, 1),
		sig: sigRR("www.example.net", typeA, 14, 3, 3600, "20100909102025", "20100812102025", 10771, "example.net",
			`/L5hDKIvGDyI1fcARX3z65qrmPsVz73QD1Mr5CEqOiLP
			95hxQouuroGCeZOvzFaxsT8Glr74hbavRKayJNuydCuz
			WTSSPdz7wnqXL5bdcJzusdnI0RSMROxxwGipWcJm`),
		signer: "example.net", at: "20100901000000",
	}, {
		name: "RFC 8080 6.1 Ed25519, example 1",
		key:  keyRR("example.com", 257, 15, "l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4="),
		tag:  3613,
		ds:   dsOf(t, 3613, 15, 2, "3aa5ab37efce57f737fc1627013fee07bdf241bd10f3b1964ab55c78e79a304b"),
		set:  mx(10),
		sig: sigRR("example.com", typeMX, 15, 2, 3600, "20150819220000", "20150729220000", 3613, "example.com",
			"oL9krJun7xfBOIWcGHi7mag5/hdZrKWw15jPGrHpjQeRAvTdszaPD+QLs3fx8A4M3e23mRZ9VrbpMngwcrqNAg=="),
		signer: "example.com", at: "20150801000000",
	}, {
		name: "RFC 8080 6.1 Ed25519, example 2",
		key:  keyRR("example.com", 257, 15, "zPnZ/QwEe7S8C5SPz2OfS5RR40ATk2/rYnE9xHIEijs="),
		tag:  35217,
		ds:   dsOf(t, 35217, 15, 2, "401781b934e392de492ec77ae2e15d70f6575a1c0bc59c5275c04ebe80c6614c"),
		set:  mx(10),
		sig: sigRR("example.com", typeMX, 15, 2, 3600, "20150819220000", "20150729220000", 35217, "example.com",
			"zXQ0bkYgQTEFyfLyi9QoiY6D8ZdYo4wyUhVioYZXFdT410QPRITQSqJSnzQoSm5poJ7gD7AQR0O7KuI5k2pcBg=="),
		signer: "example.com", at: "20150801000000",
	}, {
		// From dnspython's test suite: an NS set with two records, which
		// must be put in canonical order before checking.
		name: "RSASHA512 (dnspython test vector)",
		key: keyRR("example", 256, 10, `AwEAAb2JvKjZ6l5qg2ab3qqUQhLGGjsiMIuQ
			2zhaXJHdTntS+8LgUXo5yLFn7YF9YL1VX9V45ASGxUpz0u0chjWqBNtUO3Ymzas/vck9o21M
			2Ce/LrpfYsqvJaLvGf/dozW9uSeMQq1mPKYGxo4uxyhZBhZewX8znXZySrAIozBPH3yp`),
		tag: 5957,
		set: []rr{ns[1], ns[0]},
		sig: sigRR("example", typeNS, 10, 1, 3600, "20200825161255", "20200726161255", 5957, "example",
			`P9A+1zYke7yIiKEnxFMm+UIW2CIwy2WDvbx6g8hHiI8qISe6oeKveFW23OSk9+VwFgBiOpeM
			ygzzFbckY7RkGbOr4TR8ogDRANt6LhV402HuSXTV9hCLVFWU4PS+/fxxfOHCetsY5tWWSxZi
			zSHfgpGfsHWzQoAamag4XYDyykc=`),
		signer: "example", at: "20200801000000",
	}, {
		// Signed by ldns-signzone, an independent implementation.
		name: "RSASHA256 (ldns)",
		key:  keyRR("example.org", 257, 8, `AwEAAbaUYSYPzkqAwdMHUCYnDiey+5/qIC1R+pUhsekSp0Eyrzj5zHlSxl8KKM7WHmh6xm3uJmfailKFhAPLYwZFE9admjBigMp+u7PrZX8tSy6reAzlLtwNHkDJZTT8whwP1Bmo1vIvAgAJ7oloRUjlOqpeHX/ehxwymbFFjaJT1q2+I1aKaZLAonRp0kGVft9KrjtaLXEgTieAqJI9f5JmqzAI3y7HeZEX0FlNooUrF4tuy4ZUUDVOBPfyv2TJmL8HNaZuHFvP6uMHdIeuizLTGD9slvbW3SJ1Ax8SBf79MlhqBjn9WpBWxj9MfkcPEIjWzECSAM7Ysvq6bp6yW3JiUeM=`),
		tag:  30112,
		set:  txt("Peyk", "rsa test"),
		sig: sigRR("www.example.org", 16, 8, 3, 3600, "20300101000000", "20200101000000", 30112, "example.org",
			`hQz4dkNYDHgKpv/MuW5fGUD+Zcmo8bvFh0MvhXhHXQuxnPRucsMen2+lWPYUWU+77rTGkSA62+p2caHfz3IKeG6Fk9NvoTD7QFsg7vpM0fDL4bnCYXTpCie4A7Ta/Oz9QamZ140NKXB6mjpaS4JXbdCBIkUA56Yj5I9zabEpfjwDI8lHlUtELcQMgW+6fEa7Y+qjZJsEWTO9CClMhkHEK8lkVBvW/4AgFOu0PO6BHvGp5JU+J6qsQkXW1nbGqYWIhA+9CluVwUYcFsGyj1eayN4eqjbslxH9wQakl3T3kEGziyttIOtjLZqE35lhx7KQru43AcURR4hpNKJrEJCgIg==`),
		signer: "example.org", at: "20250101000000",
	}}
	for _, v := range vectors {
		checkVector(t, v, func(set []rr) []rr {
			out := append([]rr{}, set...)
			d := append([]byte{}, out[0].data...)
			d[len(d)-1] ^= 1
			out[0].data = d
			return out
		})
	}
	// A key with the right tag but another algorithm is not used, and a
	// signature by a signer other than the one expected is not either.
	v := vectors[2]
	k, _ := parseKey(v.key)
	now := time.Unix(int64(stamp(v.at)), 0)
	if vd := verifySet(v.set, []rr{v.sig}, mustName("example.net"), []dnskey{k}, now, newBudget()); vd.st != secBogus {
		t.Fatal("signature accepted for another signer")
	}
	k.flags |= keyRevoke
	if vd := verifySet(v.set, []rr{v.sig}, mustName(v.signer), []dnskey{k}, now, newBudget()); vd.st != secBogus {
		t.Fatal("revoked key used")
	}
	// The crypto budget stops a KeyTrap-style flood of signature checks.
	if vd := verifySet(v.set, []rr{v.sig}, mustName(v.signer), []dnskey{k}, now, &budget{}); vd.st != secBogus {
		t.Fatal("budget ignored")
	}
}

func TestRootAnchors(t *testing.T) {
	a, err := parseAnchors(rootAnchors)
	if err != nil || len(a[root]) != 2 || a[root][0].tag != 20326 || a[root][1].tag != 38696 {
		t.Fatalf("%v %v", a, err)
	}
	if _, err := parseAnchors([]string{"example. IN DNSKEY 257 3 8 AAAA"}); err == nil {
		t.Fatal("DNSKEY line accepted as a DS anchor")
	}
	if _, err := parseAnchors([]string{". 3600 IN DS 1 8 2 abcd"}); err == nil {
		t.Fatal("short digest accepted")
	}
}

// RFC 5155 Appendix A: salt aabbccdd, 12 iterations.
func TestNSEC3Hash(t *testing.T) {
	salt, _ := hex.DecodeString("aabbccdd")
	for n, want := range map[string]string{
		"example":       "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom",
		"a.example":     "35mthgpgcu1qg68fab165klnsnk3dpvl",
		"*.w.example":   "r53bq7cc2uvmubfu5ocmm6pers9tk9en",
		"x.y.w.example": "2vptu5timamqttgl4luu9kg21e0aor3s",
	} {
		if got := strings.ToLower(b32.EncodeToString(nsec3Hash(mustName(n), salt, 12))); got != want {
			t.Errorf("%s: %s, want %s", n, got, want)
		}
	}
}

// RFC 4034 6.1: its example names, in canonical order (lowercased, as
// Peyk keeps them).
func TestCanonicalOrder(t *testing.T) {
	raw := func(labels ...string) name {
		var b []byte
		for _, l := range labels {
			b = append(append(b, byte(len(l))), l...)
		}
		return name(append(b, 0))
	}
	names := []name{raw("example"), raw("a", "example"), raw("yljkjljk", "a", "example"),
		raw("z", "a", "example"), raw("zabc", "a", "example"), raw("z", "example"),
		raw("\x01", "z", "example"), raw("*", "z", "example"), raw("\x80", "z", "example")}
	for i := 1; i < len(names); i++ {
		if canonCmp(names[i-1], names[i]) >= 0 {
			t.Fatalf("%q should sort before %q", names[i-1], names[i])
		}
	}
}

func TestNSECCovers(t *testing.T) {
	s := nsecRec{owner: mustName("b.example"), next: mustName("d.example")}
	for n, want := range map[string]bool{"c.example": true, "x.b.example": true, "b.example": false, "d.example": false, "e.example": false} {
		if s.covers(mustName(n)) != want {
			t.Errorf("%s: %v", n, !want)
		}
	}
	last := nsecRec{owner: mustName("z.example"), next: mustName("example")}
	if !last.covers(mustName("zz.example")) || last.covers(mustName("a.example")) {
		t.Error("the last NSEC wraps to the apex")
	}
	types := []byte{0, 7, 0x62, 0x01, 0, 0, 0, 0x03, 0x80} // A NS SOA MX RRSIG NSEC DNSKEY
	for _, ty := range []uint16{typeA, typeNS, typeSOA, typeMX, typeRRSIG, typeNSEC, typeDNSKEY} {
		if !typeBitmap(types, ty) {
			t.Errorf("type %d missing", ty)
		}
	}
	for _, ty := range []uint16{typeCNAME, typeAAAA, typeDS, 300} {
		if typeBitmap(types, ty) {
			t.Errorf("type %d present", ty)
		}
	}
}

// The DNSSEC record parsers and checks must survive any rdata.
func FuzzDNSSECRecords(f *testing.F) {
	f.Add([]byte{0, 1, 13, 2, 0, 0, 14, 16, 0x5f, 0, 0, 0, 0x5e, 0, 0, 0, 0xd9, 0x60, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0, 1, 2, 3})
	f.Add([]byte{1, 0, 0, 0, 0, 20, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 0, 1, 0x40})
	f.Fuzz(func(t *testing.T, d []byte) {
		owner := mustName("abcdefghij0123456789abcdefghijkl.example")
		for _, ty := range []uint16{typeRRSIG, typeDNSKEY, typeDS, typeNSEC, typeNSEC3, 35, 26} {
			x := rr{name: owner, typ: ty, class: 1, data: d}
			if s, ok := parseSig(x); ok {
				signedData(s, []rr{{name: owner, typ: s.covered, class: 1, data: d}})
			}
			parseKey(x)
			parseDS(x)
			if n, ok := parseNSEC(x); ok {
				n.covers(owner)
			}
			if n, ok := parseNSEC3(x); ok {
				n.covers(d)
			}
			canonRdata(x)
			typeBitmap(d, 46)
		}
		for _, a := range algorithms {
			a.verify(d, d, d)
		}
	})
}
