package front

import (
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"strings"
	"time"
)

// CTR is optional. Only the non-PS3, unnamed TLS 1.1 branch can reach it.
func CTR(certFile, keyFile, target string) (func(net.Conn), error) {
	if certFile == "" && keyFile == "" && target == "" {
		return nil, nil
	}
	if host, port, err := net.SplitHostPort(target); err != nil || host == "" || port == "" || strings.ContainsAny(target, "/?#@") {
		return nil, errors.New("NP_CTR_TARGET must be a private account service host:port")
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	return ctrHandler(cert, target), nil
}

func ctrHandler(cert tls.Certificate, target string) func(net.Conn) {
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS11,
		MaxVersion:   tls.VersionTLS11,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
			tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.TLS_RSA_WITH_AES_256_CBC_SHA,
		},
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			if h.ServerName != "" {
				return nil, errors.New("unexpected server name")
			}
			return nil, nil
		},
	}
	// Never use an environment proxy or a client-supplied destination for account requests.
	upstream := &url.URL{Scheme: "http", Host: target}
	proxy := &httputil.ReverseProxy{
		Transport: &http.Transport{ResponseHeaderTimeout: 15 * time.Second, IdleConnTimeout: 30 * time.Second},
		Rewrite: func(p *httputil.ProxyRequest) {
			p.SetURL(upstream)
			p.Out.Host = p.In.Host
			p.Out.Header.Set("X-Forwarded-Proto", "https")
		},
		ErrorLog: log.New(io.Discard, "", 0),
	}
	srv := &http.Server{
		Handler: ctrRoutes(proxy), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 32768,
		ErrorLog: log.New(io.Discard, "", 0),
	}
	return func(c net.Conn) {
		// Serve gives net/http ownership of the accepted connection, including keep-alive.
		srv.Serve(&singleConn{conn: tls.Server(c, cfg), addr: c.LocalAddr()})
	}
}

type singleConn struct {
	conn net.Conn
	addr net.Addr
}

func (l *singleConn) Accept() (net.Conn, error) {
	if l.conn == nil {
		return nil, net.ErrClosed
	}
	c := l.conn
	l.conn = nil
	return c, nil
}
func (l *singleConn) Close() error   { return nil }
func (l *singleConn) Addr() net.Addr { return l.addr }

func ctrRoutes(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.IsAbs() || r.Method == http.MethodConnect || r.Header.Get("Upgrade") != "" {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		p := r.URL.Path
		allowed := false
		switch strings.TrimSuffix(strings.ToLower(r.Host), ":443") {
		case "account.openpak.org", "account.nintendo.net":
			allowed = strings.HasPrefix(p, "/v1/api/") || strings.HasPrefix(p, "/mii/")
		case "nasc.openpak.org", "nasc.dev.openpak.org", "nasc.nintendowifi.net":
			allowed = p == "/ac" || p == "/ac/"
		case "cbvc.cdn.openpak.org", "cbvc.cdn.nintendo.net":
			allowed = strings.HasPrefix(p, "/cbvc/")
		case "conntest.openpak.org", "conntest.nintendowifi.net":
			allowed = p == "/" || p == "/test.html" || p == "/conntest"
			r.URL.Path = "/conntest"
			r.URL.RawPath = ""
		default:
			http.Error(w, "unknown host", http.StatusMisdirectedRequest)
			return
		}
		if !allowed || (p != "/" && path.Clean(p) != strings.TrimSuffix(p, "/")) {
			http.NotFound(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}
