package qauth

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

type upCall struct {
	URL     string
	Method  string
	Header  http.Header
	Body    string
	HasBody bool
}

type fwdRig struct {
	*bffRig
	up    *httptest.Server
	mu    sync.Mutex
	calls []upCall
	reply func(w http.ResponseWriter, r *http.Request)
	fwd   http.Handler
}

func (f *fwdRig) n() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.calls) }

func newFwdRig(t *testing.T, mod func(*ForwardConfig), bffMod ...func(*BFFConfig)) *fwdRig {
	t.Helper()
	f := &fwdRig{bffRig: newBFFRig(t, "", bffMod...)}
	f.reply = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"ok":true}`))
	}
	f.up = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.calls = append(f.calls, upCall{URL: r.URL.RequestURI(), Method: r.Method, Header: r.Header.Clone(), Body: string(b), HasBody: len(b) > 0})
		reply := f.reply
		f.mu.Unlock()
		reply(w, r)
	}))
	t.Cleanup(f.up.Close)
	cfg := ForwardConfig{
		Mount: "/api",
		Upstreams: map[string]Upstream{
			"qphone": {BaseURL: f.up.URL + "/qphone", Paths: []*regexp.Regexp{regexp.MustCompile(`^/v1/.*$`)}},
			"admin":  {BaseURL: f.up.URL + "/admin", Paths: []*regexp.Regexp{regexp.MustCompile(`^/v1/x$`)}, Methods: []string{"GET"}},
		},
	}
	if mod != nil {
		mod(&cfg)
	}
	h, err := f.bff.Forwarder(cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.fwd = h
	f.signIn()
	return f
}

func (f *fwdRig) call(method, path string, headers map[string]string, body io.Reader) *http.Response {
	return bffServe(f.fwd.ServeHTTP, bffReq(method, path, f.jar, headers, body))
}

var csrfH = map[string]string{"x-qauth-request": "1"}

func with(h map[string]string, kv ...string) map[string]string {
	out := map[string]string{}
	for k, v := range h {
		out[k] = v
	}
	for i := 0; i+1 < len(kv); i += 2 {
		out[kv[i]] = kv[i+1]
	}
	return out
}

func TestForwardTokenCookiesAndSetCookie(t *testing.T) {
	f := newFwdRig(t, nil)
	f.reply = func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Type", "application/json")
		h.Set("Set-Cookie", "evil=1; Path=/")
		h.Set("X-Secret", "no")
		h.Set("Server", "up")
		w.Write([]byte(`{"a":1}`))
	}
	res := f.call("GET", "/api/qphone/v1/calls?limit=5", map[string]string{"Authorization": "Bearer browser-forged", "X-Api-Key": "k", "X-Forwarded-For": "6.6.6.6", "Origin": "https://evil.example", "Accept": "application/json", "Accept-Language": "ar"}, nil)
	if res.StatusCode != 200 {
		t.Fatal(res.StatusCode)
	}
	if m := bodyJSON(t, res); m["a"] != json.Number("1") && m["a"] != float64(1) {
		t.Fatalf("%v", m)
	}
	for _, k := range []string{"Set-Cookie", "X-Secret", "Server"} {
		if res.Header.Get(k) != "" {
			t.Errorf("%s came back", k)
		}
	}
	if res.Header.Get("Cache-Control") != "no-store" || res.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Error("hardening headers missing")
	}
	c := f.calls[0]
	if c.URL != "/qphone/v1/calls?limit=5" || c.Method != "GET" {
		t.Fatalf("%+v", c)
	}
	if c.Header.Get("Authorization") != "Bearer "+f.session(f.jar).AccessToken() {
		t.Fatal("the person's token must be sent, not the browser's")
	}
	for _, k := range []string{"Cookie", "X-Api-Key", "X-Forwarded-For", "Origin"} {
		if c.Header.Get(k) != "" {
			t.Errorf("%s went upstream", k)
		}
	}
	if c.Header.Get("Accept-Language") != "ar" {
		t.Error("safe header lost")
	}
}

func TestForwardSignedOut(t *testing.T) {
	f := newFwdRig(t, nil)
	res := bffServe(f.fwd.ServeHTTP, bffReq("GET", "/api/qphone/v1/calls", nil, nil, nil))
	if res.StatusCode != 401 || errCode(t, res) != "UNAUTHORIZED" || f.n() != 0 {
		t.Fatalf("%d %d", res.StatusCode, f.n())
	}
}

func TestForwardPathAttacks(t *testing.T) {
	f := newFwdRig(t, nil)
	bad := []string{
		"/api/qphone/v1/../admin/x", "/api/qphone/v1/%2e%2e/admin/x", "/api/qphone/v1/%2E%2E/x", "/api/qphone/v1/.%2e/x", "/api/qphone/v1/..%2f/x",
		"/api/qphone/v1/a%2fb", "/api/qphone/v1/a%2Fb", "/api/qphone/v1/a%5cb", "/api/qphone/v1/a\\b", "/api/qphone/v1/a%00b", "/api/qphone/v1/a%25252e",
		"/api/qphone/v1/a%0Ab", "/api/qphone/v1/a%7f", "/api/qphone/v1/a%3Bb", "/api/qphone/v1/a%3fb", "/api/qphone/v1/a%23b",
		"/api/qphone/v1//x", "/api/qphone//v1/x", "/api/qphone/v1/./x", "/api/qphone/v1/..;/x", "/api/qphone/v1/a;b", "/api/qphone/v1/%0d%0aSet-Cookie:x",
		"/api/qphone/v2/x", "/api/qphone/", "/api/qphone", "/api//v1/x", "/api/unknown/v1/x", "/api/QPHONE/v1/x", "/api/__proto__/v1/x", "/api/constructor/v1/x", "/api/admin/v1/other",
		"/api/admin/v1/x/extra", "/apix/qphone/v1/x", "/other/qphone/v1/x", "/v1/x",
	}
	for _, p := range bad {
		r := &http.Request{Method: "GET", URL: mustURL(t, p), Header: http.Header{"Cookie": {f.jar.header()}}}
		res := bffServe(f.fwd.ServeHTTP, r)
		if res.StatusCode != 404 {
			t.Errorf("%s: %d", p, res.StatusCode)
		}
	}
	// two that url.Parse refuses outright (a real server answers them 400 before any handler sees them)
	for _, p := range []string{"/v1/a%zz", "/v1/a%"} {
		if forwardPathClean(p) {
			t.Errorf("%s must not be clean", p)
		}
	}
	if f.n() != 0 {
		t.Fatalf("%d calls reached the upstream", f.n())
	}
	if res := f.call("GET", "/api/qphone/v1/a-b_c.d~e/1234", nil, nil); res.StatusCode != 200 {
		t.Fatal(res.StatusCode)
	}
	if f.calls[0].URL != "/qphone/v1/a-b_c.d~e/1234" {
		t.Fatal(f.calls[0].URL)
	}
}

func mustURL(t *testing.T, p string) *url.URL {
	t.Helper()
	u, err := url.Parse(bffSite + p)
	if err != nil {
		t.Fatalf("%s: %v", p, err)
	}
	return u
}

func TestForwardMethods(t *testing.T) {
	f := newFwdRig(t, nil)
	for _, m := range []string{"GET", "POST", "PUT", "PATCH", "DELETE"} {
		if res := f.call(m, "/api/qphone/v1/x", csrfH, nil); res.StatusCode != 200 {
			t.Errorf("%s: %d", m, res.StatusCode)
		}
	}
	for _, m := range []string{"OPTIONS", "HEAD", "TRACE", "CONNECT"} {
		if res := f.call(m, "/api/qphone/v1/x", csrfH, nil); res.StatusCode != 405 {
			t.Errorf("%s: %d", m, res.StatusCode)
		}
	}
	if res := f.call("POST", "/api/admin/v1/x", csrfH, nil); res.StatusCode != 405 {
		t.Errorf("admin POST: %d", res.StatusCode)
	}
	if f.n() != 5 {
		t.Fatalf("%d calls", f.n())
	}
}

func TestForwardCSRF(t *testing.T) {
	f := newFwdRig(t, nil)
	for _, m := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		for _, h := range []map[string]string{nil, {"x-qauth-request": "0"}, with(csrfH, "Sec-Fetch-Site", "cross-site"), with(csrfH, "Sec-Fetch-Site", "same-site")} {
			if res := f.call(m, "/api/qphone/v1/x", h, nil); res.StatusCode != 403 {
				t.Errorf("%s %v: %d", m, h, res.StatusCode)
			}
		}
	}
	if f.n() != 0 {
		t.Fatal("a refused change reached the upstream")
	}
	for _, site := range []string{"same-origin", "none"} {
		if res := f.call("POST", "/api/qphone/v1/x", with(csrfH, "Sec-Fetch-Site", site), nil); res.StatusCode != 200 {
			t.Errorf("%s: %d", site, res.StatusCode)
		}
	}
	g := newFwdRig(t, nil, func(c *BFFConfig) { c.CSRFHeader = "x-portal" })
	if g.call("POST", "/api/qphone/v1/x", csrfH, nil).StatusCode != 403 || g.call("POST", "/api/qphone/v1/x", map[string]string{"x-portal": "1"}, nil).StatusCode != 200 {
		t.Fatal("the header's name is configurable")
	}
}

func TestForwardBodies(t *testing.T) {
	f := newFwdRig(t, func(c *ForwardConfig) { c.MaxBodyBytes = 1000 })
	js := with(csrfH, "Content-Type", "application/json")
	if res := f.call("POST", "/api/qphone/v1/x", js, strings.NewReader(`{"a":1}`)); res.StatusCode != 200 || f.calls[0].Body != `{"a":1}` || f.calls[0].Header.Get("Content-Type") != "application/json" {
		t.Fatalf("%d %+v", res.StatusCode, f.calls)
	}
	for _, ct := range []string{"text/plain", "application/x-www-form-urlencoded"} {
		if res := f.call("POST", "/api/qphone/v1/x", with(csrfH, "Content-Type", ct), strings.NewReader("a=1")); res.StatusCode != 415 {
			t.Errorf("%s: %d", ct, res.StatusCode)
		}
	}
	if res := f.call("POST", "/api/qphone/v1/x", with(csrfH, "Content-Type", "application/vnd.api+json"), strings.NewReader("{}")); res.StatusCode != 200 {
		t.Errorf("+json: %d", res.StatusCode)
	}
	if res := f.call("POST", "/api/qphone/v1/x", js, strings.NewReader(strings.Repeat("x", 1001))); res.StatusCode != 413 {
		t.Errorf("declared: %d", res.StatusCode)
	}
	// no declared length (a stream): counted as it is read
	r := bffReq("POST", "/api/qphone/v1/x", f.jar, js, io.MultiReader(strings.NewReader(strings.Repeat("x", 600)), strings.NewReader(strings.Repeat("x", 600))))
	r.ContentLength = -1
	if res := bffServe(f.fwd.ServeHTTP, r); res.StatusCode != 413 {
		t.Errorf("chunked: %d", res.StatusCode)
	}
	if f.n() != 2 {
		t.Fatalf("only the two good ones went upstream, got %d", f.n())
	}
	if res := f.call("DELETE", "/api/qphone/v1/x", csrfH, nil); res.StatusCode != 200 || f.calls[2].HasBody {
		t.Fatal("an empty body is fine")
	}
}

func TestForwardOrgHeader(t *testing.T) {
	f := newFwdRig(t, func(c *ForwardConfig) { c.OrgHeader = "x-org-id" })
	f.call("GET", "/api/qphone/v1/x", map[string]string{"X-Org-Id": "org_123"}, nil)
	if f.calls[0].Header.Get("X-Org-Id") != "org_123" {
		t.Fatal("org header lost")
	}
	f.call("GET", "/api/qphone/v1/x", nil, nil)
	if f.calls[1].Header.Get("X-Org-Id") != "" {
		t.Fatal("invented an org")
	}
	for _, v := range []string{"a b", "a,b", strings.Repeat("x", 200), "../x"} {
		if res := f.call("GET", "/api/qphone/v1/x", map[string]string{"X-Org-Id": v}, nil); res.StatusCode != 400 {
			t.Errorf("%q: %d", v, res.StatusCode)
		}
	}
	if f.n() != 2 {
		t.Fatalf("%d calls", f.n())
	}
	f.call("GET", "/api/qphone/v1/x", map[string]string{"X-Other": "1"}, nil)
	if f.calls[2].Header.Get("X-Other") != "" {
		t.Fatal("an unnamed header was passed")
	}
	g := newFwdRig(t, func(c *ForwardConfig) { c.ForwardHeaders = []string{"x-other"} })
	g.call("GET", "/api/qphone/v1/x", map[string]string{"X-Other": "1"}, nil)
	if g.calls[0].Header.Get("X-Other") != "1" {
		t.Fatal("a named header must pass")
	}
	for _, c := range []ForwardConfig{{ForwardHeaders: []string{"cookie"}}, {OrgHeader: "authorization"}} {
		c.Mount = "/api"
		c.Upstreams = map[string]Upstream{"a": {BaseURL: "https://a.example", Paths: []*regexp.Regexp{regexp.MustCompile(`^/.*$`)}}}
		if _, err := g.bff.Forwarder(c); err == nil {
			t.Errorf("%+v must be refused", c)
		}
	}
}

func TestForwardBrowserHeaders(t *testing.T) {
	hdr := map[string]string{"User-Agent": "Mozilla/5.0", "X-Forwarded-For": "9.9.9.9", "X-Qauth-Client-Ip": "6.6.6.6"}
	off := newFwdRig(t, nil)
	off.call("GET", "/api/qphone/v1/x", hdr, nil)
	if off.calls[0].Header.Get("X-Qauth-Client-Ua") != "" {
		t.Fatal("off by default")
	}
	on := newFwdRig(t, func(c *ForwardConfig) { c.BrowserIP = func(*http.Request) string { return "203.0.113.7" } })
	on.call("GET", "/api/qphone/v1/x", hdr, nil)
	h := on.calls[0].Header
	if h.Get("X-Qauth-Client-Ua") != "Mozilla/5.0" || h.Get("X-Qauth-Client-Ip") != "203.0.113.7" {
		t.Fatalf("%v", h)
	}
	noIP := newFwdRig(t, func(c *ForwardConfig) { c.Browser = true })
	noIP.call("GET", "/api/qphone/v1/x", hdr, nil)
	if noIP.calls[0].Header.Get("X-Qauth-Client-Ip") != "" {
		t.Fatal("the address is never guessed")
	}
}

func TestForwardStreamsAreNotBuffered(t *testing.T) {
	f := newFwdRig(t, nil)
	release := make(chan struct{})
	f.reply = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		io.WriteString(w, "data: one\n\n")
		w.(http.Flusher).Flush()
		<-release
		io.WriteString(w, "data: two\n\n")
	}
	srv := httptest.NewServer(f.fwd)
	defer srv.Close()
	req, _ := http.NewRequest("GET", srv.URL+"/api/qphone/v1/events", nil)
	req.Header.Set("Cookie", f.jar.header())
	req.Header.Set("Accept", "text/event-stream")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/event-stream") || res.Header.Get("X-Accel-Buffering") != "no" {
		t.Fatalf("%d %v", res.StatusCode, res.Header)
	}
	buf := make([]byte, 64)
	n, _ := res.Body.Read(buf) // the first event arrives while the upstream is still open
	if string(buf[:n]) != "data: one\n\n" {
		t.Fatalf("first read %q", buf[:n])
	}
	close(release)
	rest, _ := io.ReadAll(res.Body)
	if string(rest) != "data: two\n\n" {
		t.Fatalf("rest %q", rest)
	}
	if f.calls[0].Header.Get("Accept") != "text/event-stream" {
		t.Fatal("accept lost")
	}
}

func TestForwardStreamEndsWhenTheBrowserGoes(t *testing.T) {
	f := newFwdRig(t, func(c *ForwardConfig) { c.Timeout = 50 * time.Millisecond }) // a stream has no total timeout
	upDone := make(chan struct{})
	f.reply = func(w http.ResponseWriter, r *http.Request) {
		defer close(upDone)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}
	srv := httptest.NewServer(f.fwd)
	defer srv.Close()
	req, _ := http.NewRequest("GET", srv.URL+"/api/qphone/v1/events", nil)
	req.Header.Set("Cookie", f.jar.header())
	req.Header.Set("Accept", "text/event-stream")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond) // longer than the plain timeout: the stream is still open
	select {
	case <-upDone:
		t.Fatal("the stream was cut by the plain-call timeout")
	default:
	}
	res.Body.Close() // the browser goes
	select {
	case <-upDone:
	case <-time.After(3 * time.Second):
		t.Fatal("the upstream call must end when the browser goes")
	}
}

func TestForwardPlainCallTimesOut(t *testing.T) {
	f := newFwdRig(t, func(c *ForwardConfig) { c.Timeout = 30 * time.Millisecond })
	f.reply = func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
		}
	}
	res := f.call("GET", "/api/qphone/v1/slow", nil, nil)
	if res.StatusCode != 504 || errCode(t, res) != "UPSTREAM_TIMEOUT" {
		t.Fatalf("%d", res.StatusCode)
	}
}

func TestForwardAnswers(t *testing.T) {
	f := newFwdRig(t, nil)
	set := func(h func(w http.ResponseWriter, r *http.Request)) { f.mu.Lock(); f.reply = h; f.mu.Unlock() }
	set(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, "<script>alert(1)</script>")
	})
	if res := f.call("GET", "/api/qphone/v1/x", nil, nil); res.StatusCode != 502 || errCode(t, res) != "UPSTREAM_BAD_TYPE" {
		t.Fatalf("html: %d", res.StatusCode)
	}
	set(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil.example/", http.StatusFound)
	})
	red := f.call("GET", "/api/qphone/v1/x", nil, nil)
	if red.StatusCode != 502 || red.Header.Get("Location") != "" || errCode(t, red) != "UPSTREAM_REDIRECT" {
		t.Fatalf("redirect: %d", red.StatusCode)
	}
	set(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	if res := f.call("DELETE", "/api/qphone/v1/x", csrfH, nil); res.StatusCode != 204 {
		t.Fatalf("204: %d", res.StatusCode)
	}
	set(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		io.WriteString(w, "a,b")
	})
	if res := f.call("GET", "/api/qphone/v1/x", nil, nil); res.StatusCode != 200 {
		t.Fatalf("csv: %d", res.StatusCode)
	}
	set(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(422)
		io.WriteString(w, `{"error":"no"}`)
	})
	if res := f.call("GET", "/api/qphone/v1/x", nil, nil); res.StatusCode != 422 {
		t.Fatalf("problem+json: %d", res.StatusCode)
	}
	f.up.Close()
	if res := f.call("GET", "/api/qphone/v1/x", nil, nil); res.StatusCode != 502 || errCode(t, res) != "UPSTREAM_UNAVAILABLE" {
		t.Fatalf("down: %d", res.StatusCode)
	}
}

func TestForwardRenewsOnlyForInvalidToken(t *testing.T) {
	f := newFwdRig(t, nil)
	first := f.session(f.jar).AccessToken()
	f.reply = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Authorization") == "Bearer "+first {
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
			w.WriteHeader(401)
			io.WriteString(w, `{"e":1}`)
			return
		}
		io.WriteString(w, `{"ok":true}`)
	}
	res := f.call("POST", "/api/qphone/v1/x", with(csrfH, "Content-Type", "application/json"), strings.NewReader(`{"a":1}`))
	if res.StatusCode != 200 || f.n() != 2 || f.fake.refreshCalls.Load() != 1 || f.calls[1].Body != `{"a":1}` {
		t.Fatalf("%d calls %d refreshes %d", res.StatusCode, f.n(), f.fake.refreshCalls.Load())
	}
	// a plain 401 is the API's own answer (no permission to look): no renewal, no retry
	f.mu.Lock()
	f.reply = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(401)
		io.WriteString(w, `{"e":1}`)
	}
	f.mu.Unlock()
	before, refreshes := f.n(), f.fake.refreshCalls.Load()
	if res := f.call("GET", "/api/qphone/v1/x", nil, nil); res.StatusCode != 401 || f.n()-before != 1 || f.fake.refreshCalls.Load() != refreshes {
		t.Fatalf("plain 401: %d, %d calls", res.StatusCode, f.n()-before)
	}
	// invalid_token but a renewal does not help: 401 goes back, tried once more
	f.mu.Lock()
	f.reply = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		w.WriteHeader(401)
	}
	f.mu.Unlock()
	before = f.n()
	if res := f.call("GET", "/api/qphone/v1/x", nil, nil); res.StatusCode != 401 || f.n()-before != 2 {
		t.Fatalf("%d, %d calls", res.StatusCode, f.n()-before)
	}
}

func TestForwardQAuthUnreachableWithEndedToken(t *testing.T) {
	f := newFwdRig(t, nil)
	f.fake.set(func(x *fakeIdP) { x.failRefresh = 100 })
	f.clk.advance(400)
	res := f.call("GET", "/api/qphone/v1/x", nil, nil)
	if res.StatusCode != 503 || res.Header.Get("Retry-After") == "" || f.n() != 0 {
		t.Fatalf("%d", res.StatusCode)
	}
}

func TestForwardUpstreamsAreChecked(t *testing.T) {
	g := newBFFRig(t, "")
	paths := []*regexp.Regexp{regexp.MustCompile(`^/.*$`)}
	mk := func(u Upstream) error {
		_, err := g.bff.Forwarder(ForwardConfig{Mount: "/api", Upstreams: map[string]Upstream{"a": u}})
		return err
	}
	for name, u := range map[string]Upstream{
		"http":        {BaseURL: "http://api.example.com", Paths: paths},
		"no paths":    {BaseURL: "https://api.example.com"},
		"credentials": {BaseURL: "https://u:p@api.example.com", Paths: paths},
		"query":       {BaseURL: "https://api.example.com/x?y=1", Paths: paths},
		"method":      {BaseURL: "https://api.example.com", Paths: paths, Methods: []string{"TRACE"}},
	} {
		if mk(u) == nil {
			t.Errorf("%s must be refused", name)
		}
	}
	if _, err := g.bff.Forwarder(ForwardConfig{Mount: "/api", Upstreams: map[string]Upstream{"Bad Name": {BaseURL: "https://a.example", Paths: paths}}}); err == nil {
		t.Error("upstream name")
	}
}

func TestForwardNoRedirectsEvenWithOwnClient(t *testing.T) {
	f := newFwdRig(t, func(c *ForwardConfig) {
		c.HTTPClient = &http.Client{Timeout: time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return nil }}
	})
	f.reply = func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/qphone/v1/other", http.StatusFound)
	}
	if res := f.call("GET", "/api/qphone/v1/x", nil, nil); res.StatusCode != 502 || f.n() != 1 {
		t.Fatalf("%d, %d calls", res.StatusCode, f.n())
	}
}

func TestForwardEndToEndOverHTTP(t *testing.T) {
	f := newFwdRig(t, nil)
	mux := http.NewServeMux()
	mux.Handle("/auth/", f.bff.Handler("/auth"))
	mux.Handle("/api/", f.fwd)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	do := func(method, path string, headers map[string]string, body []byte) *http.Response {
		req, _ := http.NewRequest(method, srv.URL+path, bytes.NewReader(body))
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	if r := do("GET", "/auth/me", nil, nil); r.StatusCode != 401 {
		t.Fatal(r.StatusCode)
	}
	ck := map[string]string{"Cookie": f.jar.header(), "Content-Type": "application/json", "x-qauth-request": "1"}
	if r := do("POST", "/api/qphone/v1/x", ck, []byte(`{"n":1}`)); r.StatusCode != 200 {
		t.Fatal(r.StatusCode)
	}
	if f.calls[0].Body != `{"n":1}` {
		t.Fatal("body lost")
	}
	delete(ck, "x-qauth-request")
	if r := do("POST", "/api/qphone/v1/x", ck, []byte(`{}`)); r.StatusCode != 403 {
		t.Fatal(r.StatusCode)
	}
	// the mux itself cleans ".." and redirects: the forwarder is never reached with it
	if r := do("GET", "/api/qphone/v1/../../auth/me", map[string]string{"Cookie": f.jar.header()}, nil); r.StatusCode == 200 && f.n() > 1 {
		t.Fatal("traversal reached the upstream")
	}
}

func TestForwardPathsMustBeAnchored(t *testing.T) {
	g := newBFFRig(t, "")
	mk := func(re string) error {
		_, err := g.bff.Forwarder(ForwardConfig{Mount: "/api", Upstreams: map[string]Upstream{"a": {BaseURL: "https://a.example", Paths: []*regexp.Regexp{regexp.MustCompile(re)}}}})
		return err
	}
	for _, bad := range []string{`^/v1/`, `/v1/x$`, `/v1/`, `^/a$|^/b$`, `^/a|/b$`, `^/a\$`, `(?m)^/a$`} {
		if err := mk(bad); err == nil || !strings.Contains(err.Error(), "not anchored") {
			t.Errorf("%s: %v", bad, err)
		}
	}
	for _, good := range []string{`^/v1/.*$`, `^/v1/calls$`, `^/(?:a|b)$`, `^/v1/invoices(/[\w-]+)?$`, `^/[|]$`} {
		if err := mk(good); err != nil {
			t.Errorf("%s: %v", good, err)
		}
	}
}

func TestForwardAnswersThatAreNotStreamsAreCapped(t *testing.T) {
	f := newFwdRig(t, func(c *ForwardConfig) { c.MaxResponseBytes = 100 })
	set := func(h func(w http.ResponseWriter, r *http.Request)) { f.mu.Lock(); f.reply = h; f.mu.Unlock() }
	tooLarge := func(res *http.Response, what string) {
		t.Helper()
		if res.StatusCode != 502 || errCode(t, res) != "UPSTREAM_TOO_LARGE" {
			t.Errorf("%s: %d", what, res.StatusCode)
		}
	}
	set(func(w http.ResponseWriter, r *http.Request) { // declared length
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, strings.Repeat("x", 300))
	})
	tooLarge(f.call("GET", "/api/qphone/v1/x", nil, nil), "declared")
	set(func(w http.ResponseWriter, r *http.Request) { // chunked: counted as it is read
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(200)
		for i := 0; i < 3; i++ {
			io.WriteString(w, strings.Repeat("y", 60))
			w.(http.Flusher).Flush()
		}
	})
	tooLarge(f.call("GET", "/api/qphone/v1/x", nil, nil), "chunked")
	set(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, strings.Repeat("z", 100))
	})
	if res := f.call("GET", "/api/qphone/v1/x", nil, nil); res.StatusCode != 200 {
		t.Errorf("at the cap: %d", res.StatusCode)
	} else if b, _ := io.ReadAll(res.Body); len(b) != 100 {
		t.Errorf("body %d", len(b))
	}
	// a stream is never capped
	set(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		for i := 0; i < 20; i++ {
			io.WriteString(w, "data: "+strings.Repeat("e", 50)+"\n\n")
		}
	})
	if res := f.call("GET", "/api/qphone/v1/events", map[string]string{"Accept": "text/event-stream"}, nil); res.StatusCode != 200 {
		t.Errorf("stream: %d", res.StatusCode)
	} else if b, _ := io.ReadAll(res.Body); len(b) < 1000 {
		t.Errorf("stream body %d", len(b))
	}
	// default 10 MiB
	d := newFwdRig(t, nil)
	d.reply = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Write(bytes.Repeat([]byte("w"), 1<<20))
	}
	if res := d.call("GET", "/api/qphone/v1/x", nil, nil); res.StatusCode != 200 {
		t.Errorf("1 MiB under the default: %d", res.StatusCode)
	}
}

// The page a change is for goes upstream as a hint (EXA-2621), never as Origin.
func TestForwardNamesThePage(t *testing.T) {
	f := newFwdRig(t, nil)
	f.call("POST", "/api/qphone/v1/calls", with(csrfH, "Origin", "https://app.test", "X-Qauth-Page-Origin", "https://forged.test", "Content-Type", "application/json"), strings.NewReader(`{}`))
	f.call("GET", "/api/qphone/v1/calls", map[string]string{"X-Qauth-Page-Origin": "https://forged.test"}, nil)
	if len(f.calls) != 2 {
		t.Fatalf("calls: %d", len(f.calls))
	}
	if f.calls[0].Header.Get("X-Qauth-Page-Origin") != "https://app.test" || f.calls[0].Header.Get("Origin") != "" {
		t.Fatalf("%v", f.calls[0].Header)
	}
	if f.calls[1].Header.Get("X-Qauth-Page-Origin") != "" {
		t.Fatal("a page's own hint went upstream")
	}
}

// A caller's own page hint never goes upstream, even where the app forwards that header.
func TestForwardRemovesACallersOwnPage(t *testing.T) {
	f := newFwdRig(t, func(c *ForwardConfig) { c.ForwardHeaders = []string{"X-Qauth-Page-Origin"} })
	f.call("GET", "/api/qphone/v1/calls", map[string]string{"X-Qauth-Page-Origin": "https://forged.test"}, nil)
	if len(f.calls) != 1 || f.calls[0].Header.Get("X-Qauth-Page-Origin") != "" {
		t.Fatalf("%d %v", len(f.calls), f.calls)
	}
}

// An app behind a reverse proxy names its fixed public address as the page a change is for (EXA-2621).
func TestForwardPageOrigin(t *testing.T) {
	f := newFwdRig(t, func(c *ForwardConfig) { c.PageOrigin = "https://app.acme.test" })
	f.call("POST", "/api/qphone/v1/calls", with(csrfH, "Origin", "https://other.test", "Content-Type", "application/json"), strings.NewReader(`{}`))
	f.call("GET", "/api/qphone/v1/calls", nil, nil)
	if len(f.calls) != 2 || f.calls[0].Header.Get("X-Qauth-Page-Origin") != "https://app.acme.test" || f.calls[1].Header.Get("X-Qauth-Page-Origin") != "" {
		t.Fatalf("%+v", f.calls)
	}
	for _, bad := range []string{"app.acme.test", "https://app.acme.test/path", "http://app.acme.test", "https://*.acme.test"} {
		cfg := ForwardConfig{Mount: "/api", PageOrigin: bad, Upstreams: map[string]Upstream{"a": {BaseURL: "https://a.example", Paths: []*regexp.Regexp{regexp.MustCompile(`^/.*$`)}}}}
		if _, err := f.bff.Forwarder(cfg); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
