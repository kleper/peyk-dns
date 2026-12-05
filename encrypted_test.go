package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// testCert writes a self-signed certificate for 127.0.0.1 and loads it.
func testCert(t *testing.T) *x509.CertPool {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "peyk test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:    x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalECPrivateKey(k)
	dir := t.TempDir()
	cf, kf := filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	os.WriteFile(cf, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.WriteFile(kf, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), 0o600)
	if err := loadCertificate(cf, kf); err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	c, _ := x509.ParseCertificate(der)
	pool.AddCert(c)
	return pool
}

func testResolver() *resolver {
	allow := acl{netip.MustParsePrefix("127.0.0.0/8")}
	clients.Store(&allow)
	return &resolver{cache: newCache(1000), deleg: newCache(100), glue: newCache(100), fail: newCache(100),
		stat: map[netip.Addr]*srvStat{}, flight: map[ckey]*call{}}
}

// query for localhost A, which Peyk answers itself.
func localhostQuery() []byte {
	q, _, _ := buildQuery(mustName("localhost"), typeA, false, nil, false)
	binary.BigEndian.PutUint16(q, 0)
	q[2] |= 0x01
	return q
}

func answersLocalhost(t *testing.T, resp []byte) {
	t.Helper()
	m, err := parseMsg(resp)
	if err != nil || len(m.an) != 1 || !bytes.Equal(m.an[0].data, []byte{127, 0, 0, 1}) {
		t.Fatalf("bad answer: %v %+v", err, m)
	}
}

func TestDoTPostQuantum(t *testing.T) {
	pool := testCert(t)
	r := testResolver()
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	go r.serveDoT(l, false)
	ask := func(groups []tls.CurveID) (tls.CurveID, error) {
		c, err := tls.Dial("tcp", l.Addr().String(), &tls.Config{RootCAs: pool, CurvePreferences: groups, NextProtos: []string{"dot"}})
		if err != nil {
			return 0, err
		}
		defer c.Close()
		q := localhostQuery()
		c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...))
		var lb [2]byte
		if _, err := io.ReadFull(c, lb[:]); err != nil {
			return 0, err
		}
		resp := make([]byte, binary.BigEndian.Uint16(lb[:]))
		io.ReadFull(c, resp)
		answersLocalhost(t, resp)
		return c.ConnectionState().CurveID, nil
	}
	if g, err := ask(nil); err != nil || g != tls.X25519MLKEM768 {
		t.Fatalf("default client: group %v, err %v; want X25519MLKEM768", g, err)
	}
	if g, err := ask([]tls.CurveID{tls.X25519}); err != nil || g != tls.X25519 {
		t.Fatalf("classical client should still work: %v %v", g, err)
	}
	if _, err := tls.Dial("tcp", l.Addr().String(), &tls.Config{RootCAs: pool, MaxVersion: tls.VersionTLS12}); err == nil {
		t.Fatal("TLS 1.2 accepted")
	}

	// -pq-only refuses clients without ML-KEM.
	l2, _ := net.Listen("tcp", "127.0.0.1:0")
	go r.serveDoT(l2, true)
	c, err := tls.Dial("tcp", l2.Addr().String(), &tls.Config{RootCAs: pool, CurvePreferences: []tls.CurveID{tls.X25519}})
	if err == nil {
		// the handshake may only fail on first use
		c.Write([]byte{0, 0})
		_, err = c.Read(make([]byte, 1))
	}
	if err == nil {
		t.Fatal("pq-only accepted a classical-only client")
	}
	c2, err := tls.Dial("tcp", l2.Addr().String(), &tls.Config{RootCAs: pool})
	if err != nil || c2.ConnectionState().CurveID != tls.X25519MLKEM768 {
		t.Fatalf("pq-only refused a post-quantum client: %v", err)
	}
	c2.Close()
}

func TestDoH(t *testing.T) {
	pool := testCert(t)
	r := testResolver()
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	go r.serveDoH(l, false)
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}, ForceAttemptHTTP2: true}
	cl := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	url := "https://" + l.Addr().String() + "/dns-query"
	q := localhostQuery()

	resp, err := cl.Get(url + "?dns=" + base64.RawURLEncoding.EncodeToString(q))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/dns-message" {
		t.Fatalf("GET: %d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	answersLocalhost(t, b)
	if resp.TLS.CurveID != tls.X25519MLKEM768 || resp.ProtoMajor != 2 {
		t.Fatalf("GET over %v, HTTP/%d; want X25519MLKEM768 over HTTP/2", resp.TLS.CurveID, resp.ProtoMajor)
	}

	resp, err = cl.Post(url, "application/dns-message", bytes.NewReader(q))
	if err != nil {
		t.Fatal(err)
	}
	b, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	answersLocalhost(t, b)

	for name, f := range map[string]func() (*http.Response, error){
		"bad base64":   func() (*http.Response, error) { return cl.Get(url + "?dns=!!!") },
		"wrong type":   func() (*http.Response, error) { return cl.Post(url, "text/plain", bytes.NewReader(q)) },
		"short":        func() (*http.Response, error) { return cl.Post(url, "application/dns-message", bytes.NewReader(q[:5])) },
		"wrong method": func() (*http.Response, error) { req, _ := http.NewRequest("PUT", url, nil); return cl.Do(req) },
		"wrong path":   func() (*http.Response, error) { return cl.Get("https://" + l.Addr().String() + "/") },
	} {
		resp, err := f()
		if err != nil || resp.StatusCode < 400 {
			t.Errorf("%s: %v %v", name, err, resp)
		}
		if resp != nil {
			resp.Body.Close()
		}
	}
}

func TestDoHRefusesOutsideAllowList(t *testing.T) {
	pool := testCert(t)
	r := testResolver()
	allow := acl{netip.MustParsePrefix("10.0.0.0/8")}
	clients.Store(&allow)
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	go r.serveDoH(l, false)
	cl := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}, Timeout: 3 * time.Second}
	if _, err := cl.Get("https://" + l.Addr().String() + "/dns-query?dns=AAAB"); err == nil {
		t.Fatal("client outside the allow list was served")
	}
}
