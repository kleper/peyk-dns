package main

import (
	"encoding/hex"
	"net/netip"
	"testing"
	"time"
)

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func TestSipHash(t *testing.T) {
	// Reference vector from the SipHash paper: key 00..0f, message 00..0e.
	var k [16]byte
	for i := range k {
		k[i] = byte(i)
	}
	msg := make([]byte, 15)
	for i := range msg {
		msg[i] = byte(i)
	}
	if got := sipHash24(&k, msg); got != 0xa129ca6149be45e5 {
		t.Fatalf("siphash = %x", got)
	}
}

// RFC 9018 Appendix A.
func TestServerCookieVectors(t *testing.T) {
	var sec [16]byte
	copy(sec[:], unhex("e5e973e5a6b2a43f48e7dc849e37bfcf"))
	ip := netip.MustParseAddr("198.51.100.100")
	cc := unhex("2464c4abcf10c957")
	if got := hex.EncodeToString(serverCookie(&sec, cc, 1559731985, ip)); got != "010000005cf79f111f8130c3eee29480" {
		t.Fatalf("A.1: %s", got)
	}
	if got := hex.EncodeToString(serverCookie(&sec, cc, 1559734385, ip)); got != "010000005cf7a871d4a564a1442aca77" {
		t.Fatalf("A.2: %s", got)
	}
	secrets.Store(&cookieSecrets{cur: sec})
	// A.3: a cookie with non-zero reserved bytes still verifies, because the
	// hash covers the bytes as sent. Checked 40 minutes after it was made:
	// valid, but due for renewal.
	in := unhex("fc93fc62807ddb8601abcdef5cf78f71a314227b6679ebf5")
	ok, fresh := checkServerCookie(in[:8], in[8:], netip.MustParseAddr("203.0.113.203"), time.Unix(1559727985+2400, 0))
	if !ok || fresh {
		t.Fatalf("A.3: ok %v fresh %v (want valid but due for renewal)", ok, fresh)
	}
	if got := hex.EncodeToString(serverCookie(&sec, in[:8], 1559734700, netip.MustParseAddr("203.0.113.203"))); got != "010000005cf7a9acf73a7810aca2381e" {
		t.Fatalf("A.3 new: %s", got)
	}
	// A.4: IPv6, secret rolled over; the old secret still verifies.
	var old, nw [16]byte
	copy(old[:], unhex("dd3bdf9344b678b185a6f5cb60fca715"))
	copy(nw[:], unhex("445536bcd2513298075a5d379663c962"))
	secrets.Store(&cookieSecrets{cur: nw, prev: old, hasPrev: true})
	v6 := netip.MustParseAddr("2001:db8:220:1:59de:d0f4:8769:82b8")
	in = unhex("22681ab97d52c298010000005cf7c57926556bd0934c72f8")
	if ok, fresh := checkServerCookie(in[:8], in[8:], v6, time.Unix(1559741961, 0)); !ok || fresh {
		t.Fatalf("A.4: old secret: ok %v fresh %v", ok, fresh)
	}
	if got := hex.EncodeToString(newServerCookie(in[:8], v6, time.Unix(1559741961, 0))); got != "010000005cf7c609a6bb79d16625507a" {
		t.Fatalf("A.4 new: %s", got)
	}
	// Too old, from the future, another client, tampered: all refused.
	now := time.Unix(1559741961, 0)
	sc := newServerCookie(in[:8], v6, now)
	for name, c := range map[string]struct {
		at time.Time
		ip netip.Addr
		sc []byte
	}{
		"61 minutes old":  {now.Add(61 * time.Minute), v6, sc},
		"6 minutes ahead": {now.Add(-6 * time.Minute), v6, sc},
		"other client":    {now, netip.MustParseAddr("2001:db8::1"), sc},
		"tampered":        {now, v6, append(append([]byte{}, sc[:15]...), sc[15]^1)},
	} {
		if ok, _ := checkServerCookie(in[:8], c.sc, c.ip, c.at); ok {
			t.Errorf("%s: accepted", name)
		}
	}
	if ok, fresh := checkServerCookie(in[:8], sc, v6, now.Add(10*time.Minute)); !ok || !fresh {
		t.Errorf("own new cookie: ok %v fresh %v", ok, fresh)
	}
}

func TestSplitCookie(t *testing.T) {
	for n, want := range map[int]bool{0: false, 7: false, 8: true, 9: false, 15: false, 16: true, 24: true, 40: true, 41: false} {
		if _, _, err := splitCookie(make([]byte, n)); (err == nil) != want {
			t.Errorf("length %d: err %v", n, err)
		}
	}
}

func TestMinimisedName(t *testing.T) {
	q := mustName("a.b.c.d.e.f.g.h.i.j.k.l.m.n.o.p.example.com")
	known, seen := mustName("com"), []string{}
	for count := 0; ; count++ {
		ask := minimisedName(q, known, count)
		seen = append(seen, ask.String())
		if ask == q {
			break
		}
		if labelCount(ask) <= labelCount(known) {
			t.Fatalf("no progress at %s", ask)
		}
		known = ask
	}
	// One label at a time for the first four questions, then bigger steps,
	// and never more than ten minimised questions before the full name.
	if seen[0] != "example.com." || seen[3] != "n.o.p.example.com." || len(seen) > maxMinimise+1 || seen[len(seen)-1] != q.String() {
		t.Fatalf("%d steps: %v", len(seen), seen)
	}
	if got := minimisedName(mustName("www.example.com"), mustName("example.com"), 0); got != mustName("www.example.com") {
		t.Fatalf("one label left: %s", got)
	}
}
