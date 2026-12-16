package front

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestCTRProxy(t *testing.T) {
	// Reuse a test-only RSA certificate. The client dials an IP to omit SNI.
	seed := httptest.NewTLSServer(nil)
	cert := seed.TLS.Certificates[0]
	seed.Close()
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Forwarded-Proto") != "https" || r.Header.Get("X-Forwarded-For") != "" {
			t.Error("incorrect forwarding headers")
		}
		io.WriteString(w, r.Host+r.URL.RequestURI())
	}))
	defer backend.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go Serve(ln, Handlers{CTR: ctrHandler(cert, backend.Listener.Addr().String(), ""), Other: func(c net.Conn) { c.Close() }})
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS11, MaxVersion: tls.VersionTLS11, CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA}}}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 3 * time.Second}
	for _, tc := range []struct {
		host, path string
		status     int
		want       string
	}{
		{"account.openpak.org", "/v1/api/devices/@current/status?a=1", 200, "/v1/api/devices/@current/status?a=1"},
		{"nasc.openpak.org:443", "/ac/", 200, "/ac/"},
		{"cbvc.cdn.openpak.org", "/cbvc/CTR/1/US", 200, "/cbvc/CTR/1/US"},
		{"conntest.openpak.org", "/test.html", 200, "/conntest"},
		{"example.org", "/ac", 421, ""},
		{"account.openpak.org", "/internal/resolve/", 404, ""},
		{"account.openpak.org", "/v1/api/%2e%2e/%2e%2e/internal/resolve/", 404, ""},
		{"nasc.openpak.org", "/v1/api/devices/@current/status", 404, ""},
	} {
		req, err := http.NewRequest("GET", "https://"+ln.Addr().String()+tc.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = tc.host
		req.Header.Set("X-Forwarded-For", "192.0.2.1")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != tc.status || (tc.want != "" && string(body) != tc.host+tc.want) {
			t.Fatalf("%s %s: %d %q %v", tc.host, tc.path, resp.StatusCode, body, err)
		}
	}
}

func TestCTRDispatch(t *testing.T) {
	if f, err := CTR("", "", "", ""); err != nil || f != nil {
		t.Fatal("must default off")
	}
	if _, err := CTR("", "", "localhost:80", ""); err == nil {
		t.Fatal("partial configuration accepted")
	}
	for _, tc := range []struct {
		v           uint16
		name, route string
		enabled     bool
	}{
		{tls.VersionTLS11, "", "ctr", true},
		{tls.VersionTLS11, "", "other", false},
		{tls.VersionTLS11, "example.org", "other", true},
		{tls.VersionTLS11, AgentName, "ps3", true},
		{tls.VersionTLS10, "", "other", true},
		{tls.VersionTLS12, "", "other", true},
		{tls.VersionTLS11, "firmware", "ps3", true},
	} {
		a, b := net.Pipe()
		a.SetDeadline(time.Now().Add(2 * time.Second))
		got := make(chan string, 1)
		report := func(s string) func(net.Conn) { return func(c net.Conn) { got <- s; c.Close() } }
		h := Handlers{Legacy: report("ps3"), Other: report("other")}
		if tc.enabled {
			h.CTR = report("ctr")
		}
		go h.handle(b)
		if tc.name == "firmware" {
			rec := legacyHello()
			rec[10] = 2
			a.Write(rec)
		} else {
			tls.Client(a, &tls.Config{ServerName: tc.name, InsecureSkipVerify: true, MinVersion: tc.v, MaxVersion: tc.v}).Handshake()
		}
		a.Close()
		select {
		case dest := <-got:
			if dest != tc.route {
				t.Errorf("%+v went to %s", tc, dest)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("dispatch stalled")
		}
	}
}

func TestCTRShopIsolation(t *testing.T) {
	account := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(202) })
	shop := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Error("account credentials forwarded")
		}
		w.WriteHeader(204)
	})
	for _, test := range []struct {
		host, method, path string
		status             int
	}{
		{"ecs.c.shop.openpak.org", "POST", "/ecs/services/ECommerceSOAP", 204},
		{"ecs.c.shop.nintendowifi.net", "POST", "/ecs/services/ECommerceSOAP", 204},
		{"ccs.c.shop.openpak.org", "GET", "/ccs/download/0004000000000000/tmd.1", 204},
		{"ccs.c.shop.openpak.org", "GET", "/ccs/download/0004000000000000/content", 404},
		{"ecs.c.shop.openpak.org", "POST", "/v1/api/people", 404},
		{"account.openpak.org", "POST", "/ecs/services/ECommerceSOAP", 404},
		{"account.openpak.org", "GET", "/v1/api/admin/time", 202},
		{"ninja.wup.shop.openpak.org", "GET", "/ninja", 421},
	} {
		r := httptest.NewRequest(test.method, test.path, nil)
		r.Host = test.host
		r.Header.Set("Authorization", "synthetic")
		r.Header.Set("Cookie", "test=1")
		w := httptest.NewRecorder()
		ctrRoutes(account, shop).ServeHTTP(w, r)
		if w.Code != test.status {
			t.Errorf("%+v got %d", test, w.Code)
		}
		if test.status == 204 {
			disabled := httptest.NewRecorder()
			ctrRoutes(account, nil).ServeHTTP(disabled, r)
			if disabled.Code != 421 {
				t.Error("shop should default off")
			}
		}
	}
}
