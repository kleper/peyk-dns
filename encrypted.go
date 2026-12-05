package main

import (
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"time"
)

// ---------------------------------------------------------------- encrypted DNS

// DNS over TLS (RFC 7858, port 853) and DNS over HTTPS (RFC 8484, port 443)
// keep client queries private on the wire. Both run TLS 1.3 only and prefer
// the hybrid X25519+ML-KEM-768 key exchange, so traffic recorded today
// cannot be decrypted later by a quantum computer. With -pq-only, clients
// that cannot do ML-KEM are refused.

// certificate is the server certificate in use; SIGHUP reloads it.
var certificate atomic.Pointer[tls.Certificate]

func loadCertificate(certFile, keyFile string) error {
	c, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return fmt.Errorf("loading the TLS certificate: %w", err)
	}
	certificate.Store(&c)
	return nil
}

func tlsConfig(pqOnly bool, alpn ...string) *tls.Config {
	groups := []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}
	if pqOnly {
		groups = []tls.CurveID{tls.X25519MLKEM768}
	}
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: groups,
		NextProtos:       alpn,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return certificate.Load(), nil
		},
	}
}

// pqConns and classicConns count DoT connections and DoH requests by key
// exchange, for SIGUSR1.
var pqConns, classicConns atomic.Uint64

func countGroup(cs tls.ConnectionState) {
	if cs.CurveID == tls.X25519MLKEM768 {
		pqConns.Add(1)
	} else {
		classicConns.Add(1)
	}
}

// countingListener records each DoT connection's key exchange once the
// handshake is done.
type countingConn struct {
	*tls.Conn
	counted bool
}

func (c *countingConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if !c.counted && c.Conn.ConnectionState().HandshakeComplete {
		c.counted = true
		countGroup(c.Conn.ConnectionState())
	}
	return n, err
}

type dotListener struct {
	net.Listener
	cfg *tls.Config
}

func (l *dotListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &countingConn{Conn: tls.Server(c, l.cfg)}, nil
}

// serveDoT answers DNS over TLS: the same framing as DNS over TCP.
func (r *resolver) serveDoT(l net.Listener, pqOnly bool) {
	r.serveTCP(&dotListener{Listener: l, cfg: tlsConfig(pqOnly, "dot")})
}

// serveDoH answers DNS over HTTPS at /dns-query, GET and POST.
func (r *resolver) serveDoH(l net.Listener, pqOnly bool) {
	mux := http.NewServeMux()
	mux.HandleFunc("/dns-query", r.dohHandler)
	srv := &http.Server{
		Handler:           mux,
		TLSConfig:         tlsConfig(pqOnly, "h2", "http/1.1"),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      clientTimeout + 5*time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          log.New(io.Discard, "", 0), // TLS noise from scanners
	}
	err := srv.Serve(tls.NewListener(&aclListener{l}, srv.TLSConfig))
	if err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, http.ErrServerClosed) {
		log.Printf("DNS over HTTPS stopped: %v", err)
	}
}

// aclListener drops connections from clients outside the allow list before
// any TLS work is done for them.
type aclListener struct{ net.Listener }

func (l *aclListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		ap, _ := netip.ParseAddrPort(c.RemoteAddr().String())
		if clients.Load().allows(ap.Addr()) {
			return c, nil
		}
		c.Close()
	}
}

func (r *resolver) dohHandler(w http.ResponseWriter, req *http.Request) {
	if req.TLS != nil {
		countGroup(*req.TLS)
	}
	var msg []byte
	switch req.Method {
	case http.MethodGet:
		q := req.URL.Query().Get("dns")
		b, err := base64.RawURLEncoding.DecodeString(q)
		if err != nil || len(b) == 0 {
			http.Error(w, "missing or bad dns parameter", http.StatusBadRequest)
			return
		}
		msg = b
	case http.MethodPost:
		if req.Header.Get("Content-Type") != "application/dns-message" {
			http.Error(w, "use Content-Type: application/dns-message", http.StatusUnsupportedMediaType)
			return
		}
		b, err := io.ReadAll(io.LimitReader(req.Body, 65536))
		if err != nil || len(b) == 0 || len(b) > 65535 {
			http.Error(w, "bad request body", http.StatusBadRequest)
			return
		}
		msg = b
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "use GET or POST", http.StatusMethodNotAllowed)
		return
	}
	if len(msg) < 12 {
		http.Error(w, "message too short", http.StatusBadRequest)
		return
	}
	// RFC 8484 asks clients to send ID 0 so answers cache well; keep
	// whatever they sent.
	ap, _ := netip.ParseAddrPort(req.RemoteAddr)
	resp := r.handle(msg, false, ap.Addr())
	if resp == nil {
		http.Error(w, "not a DNS query", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/dns-message")
	w.Header().Set("Cache-Control", "max-age=0")
	w.Write(resp)
}
