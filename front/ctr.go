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
	"regexp"
	"strings"
	"time"
)

// CTR is optional. Only the non-PS3, unnamed TLS 1.1 branch can reach it.
func CTR(certFile, keyFile, target, shopTarget string) (func(net.Conn), error) {
	if certFile == "" && keyFile == "" && target == "" && shopTarget == "" {
		return nil, nil
	}
	if host, port, err := net.SplitHostPort(target); err != nil || host == "" || port == "" || strings.ContainsAny(target, "/?#@") {
		return nil, errors.New("NP_CTR_TARGET must be a private account service host:port")
	}
	if shopTarget != "" {
		if host, port, err := net.SplitHostPort(shopTarget); err != nil || host == "" || port == "" || strings.ContainsAny(shopTarget, "/?#@") {
			return nil, errors.New("NP_CTR_SHOP_TARGET must be a private SOAP service host:port")
		}
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	return ctrHandler(cert, target, shopTarget), nil
}

func ctrHandler(cert tls.Certificate, target, shopTarget string) func(net.Conn) {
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
	var shop http.Handler
	if shopTarget != "" {
		shop = ctrProxy(shopTarget)
	}
	srv := &http.Server{
		Handler: ctrRoutes(ctrProxy(target), shop), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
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

func ctrProxy(target string) http.Handler {
	// Never use an environment proxy or a client-supplied destination for console requests.
	upstream := &url.URL{Scheme: "http", Host: target}
	return &httputil.ReverseProxy{
		Transport: &http.Transport{ResponseHeaderTimeout: 15 * time.Second, IdleConnTimeout: 30 * time.Second},
		Rewrite: func(p *httputil.ProxyRequest) {
			p.SetURL(upstream)
			p.Out.Host = p.In.Host
			p.Out.Header.Set("X-Forwarded-Proto", "https")
		},
		ErrorLog: log.New(io.Discard, "", 0),
	}
}

var ctrMetadata = regexp.MustCompile(`^/ccs/download/[0-9A-Fa-f]{16}/tmd([.][0-9]+)?$`)

func ctrRoutes(account, shop http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.IsAbs() || r.Method == http.MethodConnect || r.Header.Get("Upgrade") != "" {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		next := account
		isShop := false
		p := r.URL.Path
		allowed := false
		host := strings.TrimSuffix(strings.ToLower(r.Host), ":443")
		switch host {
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
		case "ecs.c.shop.openpak.org", "ecs.c.shop.nintendowifi.net":
			next = shop
			isShop = true
			allowed = r.Method == http.MethodPost && p == "/ecs/services/ECommerceSOAP"
		case "ccs.c.shop.openpak.org", "ccs.c.shop.nintendowifi.net":
			next = shop
			isShop = true
			allowed = (r.Method == http.MethodGet || r.Method == http.MethodHead) && ctrMetadata.MatchString(p)
		default:
			switch host {
			case "ias.c.shop.openpak.org", "ias.c.shop.nintendowifi.net":
				log.Print("CTR shop unsupported service=ias")
			case "cas.c.shop.openpak.org", "cas.c.shop.nintendowifi.net":
				log.Print("CTR shop unsupported service=cas")
			case "nus.c.shop.openpak.org", "nus.c.shop.nintendowifi.net":
				log.Print("CTR shop unsupported service=nus")
			case "samurai.ctr.shop.openpak.org", "ninja.ctr.shop.openpak.org":
				log.Print("CTR shop unsupported service=storefront")
			default:
				log.Print("CTR unsupported host")
			}
			http.Error(w, "unknown host", http.StatusMisdirectedRequest)
			return
		}
		if next == nil {
			http.Error(w, "shop disabled", http.StatusMisdirectedRequest)
			return
		}
		if !allowed || (p != "/" && path.Clean(p) != strings.TrimSuffix(p, "/")) {
			http.NotFound(w, r)
			return
		}
		if isShop {
			if r.Header.Get("Content-Encoding") != "" || r.URL.RawQuery != "" {
				http.Error(w, "unsupported shop request", http.StatusBadRequest)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
			r.Header.Del("Authorization")
			r.Header.Del("Cookie")
		}
		next.ServeHTTP(w, r)
	})
}
