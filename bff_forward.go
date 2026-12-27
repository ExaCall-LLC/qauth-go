package qauth

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The forwarder: the page calls YOUR backend (/api/qphone/v1/...) with its
// session cookie; this forwards the call to the product API with the person's
// access token. It follows qauthProxy's rules (TypeScript SDK):
//
//   - only the named upstreams, and on each only paths its allow-list names; no
//     "..", no ".", no encoded slashes, dots, percent signs, ; ? # or control
//     characters, no backslash, no ";", no "//";
//   - GET, POST, PUT, PATCH, DELETE; a change must carry the CSRF header
//     (default "x-qauth-request: 1") and may not come from another site
//     (Sec-Fetch-Site must be same-origin or none when sent);
//   - the browser's cookies and Authorization header never go upstream, and
//     Set-Cookie never comes back; only a short list of safe headers goes
//     upstream, and a short list comes back;
//   - request bodies are JSON, capped (default 1 MiB); answers are streamed
//     through (text/event-stream flushed as it comes) and may only be of the
//     listed types, so an upstream cannot serve a page from your origin;
//   - redirects from the upstream are never followed or passed on.

// Upstream is one product API the page may reach through the forwarder.
type Upstream struct {
	// BaseURL is the API's address, e.g. https://api.exacall.com/qphone
	// (https://, or http:// on localhost).
	BaseURL string
	// Paths are the patterns (matched against the path below BaseURL, no
	// query, e.g. "/v1/calls/123") the page may reach. At least one. Each must
	// be anchored at both ends (^...$): an unanchored pattern would match a
	// piece in the middle of a path, and Forwarder refuses it.
	Paths []*regexp.Regexp
	// Methods allowed here. Default: GET, POST, PUT, PATCH, DELETE.
	Methods []string
}

// ForwardConfig configures BFF.Forwarder.
type ForwardConfig struct {
	// Mount is where the forwarder is mounted on your site, e.g. "/api": a call
	// to /api/qphone/v1/x goes to the upstream "qphone".
	Mount string
	// Upstreams are the named upstreams.
	Upstreams map[string]Upstream
	// MaxBodyBytes is the longest request body. Default 1048576.
	MaxBodyBytes int64
	// OrgHeader carries the organization the page works in (e.g. "x-org-id"),
	// passed to the API as it came. It is a HINT chosen by the browser: the API
	// must check the person belongs to that organization (qAuth's
	// /v1/me/permissions does).
	OrgHeader string
	// ForwardHeaders are more request headers to pass on. Cookie, Authorization, Host and the like are never passed.
	ForwardHeaders []string
	// Browser adds the person's browser to the call (x-qauth-client-ua; with
	// BrowserIP also x-qauth-client-ip), as Browser/AsBrowser do for qAuth's own
	// calls. The address comes only from BrowserIP: you know which proxy header
	// your platform sets; it is never guessed. BrowserIP alone implies Browser.
	Browser   bool
	BrowserIP func(*http.Request) string
	// PageOrigin is your app's own public address (e.g.
	// "https://app.example.com"), for an app behind a reverse proxy: qAuth is
	// told it as the page a change is for, so it offers only second steps that
	// work there. It must be your fixed public address: never build it from the
	// request (Host, Origin, X-Forwarded-*). Default: the request's Origin header.
	PageOrigin string
	// ResponseTypes are the media types an answer may have. Default: JSON,
	// text/event-stream, text/plain, text/csv, application/octet-stream.
	ResponseTypes []*regexp.Regexp
	// MaxResponseBytes is the longest answer that is not a stream (an event
	// stream is never capped): a longer one is refused with 502
	// UPSTREAM_TOO_LARGE. Such answers are read whole before they go on. Default 10485760 (10 MiB).
	MaxResponseBytes int64
	// Timeout of a call that is not a stream. Default 30 seconds.
	Timeout time.Duration
	// HTTPClient makes the calls (its redirects are switched off, its Timeout is not used).
	HTTPClient *http.Client
}

var (
	fwdMethods = []string{"GET", "POST", "PUT", "PATCH", "DELETE"}
	fwdSafeIn  = []string{"accept", "accept-language", "content-type", "if-match", "if-none-match", "if-modified-since", "idempotency-key", "x-request-id", "last-event-id"}
	fwdNever   = []string{
		"cookie", "authorization", "proxy-authorization", "host", "connection", "content-length", "transfer-encoding", "upgrade", "te", "trailer",
		"forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-real-ip", "origin", "referer", "set-cookie",
	}
	fwdSafeOut   = []string{"Content-Type", "Content-Language", "Content-Disposition", "Etag", "Last-Modified", "Retry-After", "X-Request-Id"}
	fwdTypes     = []*regexp.Regexp{regexp.MustCompile(`(?i)^application/(?:[\w.+-]+\+)?json\s*(?:;|$)`), regexp.MustCompile(`(?i)^text/event-stream\s*(?:;|$)`), regexp.MustCompile(`(?i)^text/(?:plain|csv)\s*(?:;|$)`), regexp.MustCompile(`(?i)^application/octet-stream\s*(?:;|$)`)}
	fwdJSON      = regexp.MustCompile(`(?i)^application/(?:[\w.+-]+\+)?json\s*(?:;|$)`)
	fwdOrg       = regexp.MustCompile(`^[A-Za-z0-9._:@-]{1,128}$`)
	fwdName      = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)
	fwdHdrName   = regexp.MustCompile(`^[a-z0-9-]+$`)
	fwdPathChars = regexp.MustCompile(`^[A-Za-z0-9._~!$&'()*+,=:@/%-]*$`)
	fwdBadEnc    = regexp.MustCompile(`(?i)%2f|%5c|%2e|%25|%3b|%3f|%23|%[01][0-9a-f]|%7f`)
	fwdDots      = regexp.MustCompile(`^\.+$`)
	fwdStreamHdr = regexp.MustCompile(`(?i)text/event-stream`)
	fwdInvalid   = regexp.MustCompile(`(?i)invalid_token`)
)

// forwardPathClean says whether a raw (still percent-encoded) upstream path may be forwarded at all.
func forwardPathClean(path string) bool {
	if !strings.HasPrefix(path, "/") || len(path) > 2048 || !fwdPathChars.MatchString(path) {
		return false
	}
	for i := 0; i < len(path); i++ { // a "%" needs two hex digits
		if path[i] == '%' {
			if i+2 >= len(path) || !isHex(path[i+1]) || !isHex(path[i+2]) {
				return false
			}
		}
	}
	if fwdBadEnc.MatchString(path) || strings.Contains(path, "//") {
		return false
	}
	for _, s := range strings.Split(path, "/") {
		if fwdDots.MatchString(s) {
			return false
		}
	}
	return true
}

func isHex(c byte) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' }

type fwdUpstream struct {
	base    *url.URL
	prefix  string
	paths   []*regexp.Regexp
	methods []string
}

type forwarder struct {
	page     string // ForwardConfig.PageOrigin
	b        *BFF
	mount    string
	ups      map[string]*fwdUpstream
	maxBody  int64
	maxResp  int64
	org      string
	passIn   []string
	browser  bool
	ip       func(*http.Request) string
	types    []*regexp.Regexp
	timeout  time.Duration
	client   *http.Client
	agentUA  string
	csrfName string
}

// Forwarder returns the handler that forwards the page's calls to the product
// APIs. Mount it on a catch-all route: mux.Handle("/api/", handler).
func (b *BFF) Forwarder(cfg ForwardConfig) (http.Handler, error) {
	f := &forwarder{b: b, maxBody: cfg.MaxBodyBytes, org: strings.ToLower(cfg.OrgHeader), browser: cfg.Browser || cfg.BrowserIP != nil, ip: cfg.BrowserIP,
		types: cfg.ResponseTypes, timeout: cfg.Timeout, ups: map[string]*fwdUpstream{}, agentUA: "qauth-go-bff/" + Version, csrfName: b.csrf}
	if o := cfg.PageOrigin; o != "" {
		u, err := url.Parse(o)
		local := err == nil && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1" || u.Hostname() == "::1")
		if err != nil || u.Host == "" || strings.Contains(o, "*") || o != u.Scheme+"://"+u.Host || (u.Scheme != "https" && !(u.Scheme == "http" && local)) {
			return nil, fmt.Errorf("qauth: forwarder: PageOrigin must be your app's own address like \"https://app.example.com\" (no path), not %q", o)
		}
		f.page = o
	}
	f.mount = "/" + strings.Trim(cfg.Mount, "/")
	if f.mount == "/" {
		return nil, errors.New("qauth: forwarder: Mount must be a path like /api")
	}
	if f.maxBody <= 0 {
		f.maxBody = 1 << 20
	}
	f.maxResp = cfg.MaxResponseBytes
	if f.maxResp <= 0 {
		f.maxResp = 10 << 20
	}
	if f.types == nil {
		f.types = fwdTypes
	}
	if f.timeout <= 0 {
		f.timeout = 30 * time.Second
	}
	f.passIn = slices.Clone(fwdSafeIn)
	for _, h := range cfg.ForwardHeaders {
		f.passIn = append(f.passIn, strings.ToLower(h))
	}
	check := slices.Clone(f.passIn)
	if f.org != "" {
		check = append(check, f.org)
	}
	for _, h := range check {
		if slices.Contains(fwdNever, h) || !fwdHdrName.MatchString(h) {
			return nil, fmt.Errorf("qauth: forwarder: the header %q can not be passed on", h)
		}
	}
	for name, u := range cfg.Upstreams {
		if !fwdName.MatchString(name) {
			return nil, fmt.Errorf("qauth: forwarder: upstream name %q must be lower case letters, digits, - or _", name)
		}
		if !secureURL(u.BaseURL) {
			return nil, fmt.Errorf("qauth: forwarder: %s.BaseURL must be https:// (http:// only for localhost)", name)
		}
		if len(u.Paths) == 0 {
			return nil, fmt.Errorf("qauth: forwarder: %s.Paths needs at least one allowed path", name)
		}
		for i, re := range u.Paths {
			if err := checkAnchored(re); err != nil {
				return nil, fmt.Errorf("qauth: forwarder: %s.Paths[%d] %q %v", name, i, re, err)
			}
		}
		base, err := url.Parse(u.BaseURL)
		if err != nil || base.RawQuery != "" || base.Fragment != "" || base.User != nil || strings.Contains(u.BaseURL, "?") || strings.Contains(u.BaseURL, "#") {
			return nil, fmt.Errorf("qauth: forwarder: %s.BaseURL must have no query, fragment or credentials", name)
		}
		methods := u.Methods
		if len(methods) == 0 {
			methods = fwdMethods
		}
		ms := make([]string, 0, len(methods))
		for _, m := range methods {
			m = strings.ToUpper(m)
			if !slices.Contains(fwdMethods, m) {
				return nil, fmt.Errorf("qauth: forwarder: %s.Methods may only be %s", name, strings.Join(fwdMethods, ", "))
			}
			ms = append(ms, m)
		}
		f.ups[name] = &fwdUpstream{base: base, prefix: strings.TrimRight(base.EscapedPath(), "/"), paths: u.Paths, methods: ms}
	}
	f.client = &http.Client{CheckRedirect: noRedirect}
	if cfg.HTTPClient != nil {
		c := *cfg.HTTPClient
		c.CheckRedirect = noRedirect
		c.Timeout = 0
		f.client = &c
	}
	return f, nil
}

func (f *forwarder) notFound(w http.ResponseWriter) {
	bffEnvelope(w, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Not found.", nil)
}

func (f *forwarder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw := r.URL.EscapedPath() // still percent-encoded
	if !strings.HasPrefix(raw, f.mount+"/") {
		f.notFound(w)
		return
	}
	rest := raw[len(f.mount)+1:]
	slash := strings.Index(rest, "/")
	if slash < 1 {
		f.notFound(w)
		return
	}
	up := f.ups[rest[:slash]]
	path := rest[slash:]
	if up == nil || !forwardPathClean(path) || !slices.ContainsFunc(up.paths, func(re *regexp.Regexp) bool { return re.MatchString(path) }) {
		f.notFound(w)
		return
	}
	if len(r.URL.RawQuery) > 8192 {
		bffEnvelope(w, http.StatusRequestURITooLong, "URI_TOO_LONG", "The address is too long.", nil)
		return
	}
	method := strings.ToUpper(r.Method)
	if !slices.Contains(up.methods, method) {
		bffEnvelope(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.", map[string]string{"Allow": strings.Join(up.methods, ", ")})
		return
	}
	changes := method != http.MethodGet
	if changes {
		if r.Header.Get(f.csrfName) != "1" {
			bffEnvelope(w, http.StatusForbidden, "FORBIDDEN", "Missing the "+f.csrfName+" header.", nil)
			return
		}
		// browsers send Sec-Fetch-Site; a sibling subdomain is "same-site", not ours
		if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
			bffEnvelope(w, http.StatusForbidden, "FORBIDDEN", "Requests from other sites are not accepted.", nil)
			return
		}
	}
	org := ""
	if f.org != "" {
		if v := r.Header.Values(f.org); len(v) > 0 {
			if len(v) > 1 || !fwdOrg.MatchString(v[0]) {
				bffEnvelope(w, http.StatusBadRequest, "BAD_ORGANIZATION", "The "+f.org+" header is not valid.", nil)
				return
			}
			org = v[0]
		}
	}
	var body []byte
	if changes {
		b, err := readCapped(r, f.maxBody)
		if errors.Is(err, errTooLarge) {
			bffEnvelope(w, http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", "The request body is too large.", nil)
			return
		}
		if err != nil {
			bffEnvelope(w, http.StatusBadRequest, "BAD_REQUEST", "The request body could not be read.", nil)
			return
		}
		if len(b) > 0 {
			if !fwdJSON.MatchString(r.Header.Get("Content-Type")) {
				bffEnvelope(w, http.StatusUnsupportedMediaType, "UNSUPPORTED_MEDIA_TYPE", "Only JSON is accepted.", nil)
				return
			}
			body = b
		}
	}
	token, err := f.b.AccessTokenFor(r, "")
	if err != nil {
		f.refusal(w, err)
		return
	}
	if token == "" {
		bffEnvelope(w, http.StatusUnauthorized, "UNAUTHORIZED", "Please sign in.", nil)
		return
	}
	stream := method == http.MethodGet && fwdStreamHdr.MatchString(r.Header.Get("Accept"))
	target := up.base.Scheme + "://" + up.base.Host + up.prefix + path
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	if tu, err := url.Parse(target); err != nil || tu.Host != up.base.Host || tu.Scheme != up.base.Scheme || !strings.HasPrefix(tu.EscapedPath(), up.prefix+"/") {
		f.notFound(w)
		return
	}
	call := func(t string) (*http.Response, context.CancelFunc, error) {
		ctx, cancel := r.Context(), context.CancelFunc(func() {})
		if !stream { // a stream has no total timeout: it ends when the browser goes
			ctx, cancel = context.WithTimeout(ctx, f.timeout)
		}
		var rd io.Reader
		if body != nil {
			rd = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, target, rd)
		if err != nil {
			cancel()
			return nil, nil, err
		}
		req.Header.Set("User-Agent", f.agentUA)
		for _, h := range f.passIn {
			if v := r.Header.Get(h); v != "" && !(h == "content-type" && body == nil) {
				req.Header.Set(h, v)
			}
		}
		if req.Header.Get("Accept") == "" {
			req.Header.Set("Accept", "application/json")
		}
		// which page a change is for (qAuth offers only second steps that work
		// there); never the caller's own word for it
		req.Header.Del("X-Qauth-Page-Origin")
		if o := cmp.Or(f.page, r.Header.Get("Origin")); o != "" && method != http.MethodGet {
			req.Header.Set("X-Qauth-Page-Origin", o)
		}
		if org != "" {
			req.Header.Set(f.org, org)
		}
		if f.browser {
			if ua := cleanHeader(r.Header.Get("User-Agent")); ua != "" {
				req.Header.Set("X-Qauth-Client-Ua", ua)
			}
			if f.ip != nil {
				if a := cleanHeader(f.ip(r)); a != "" {
					req.Header.Set("X-Qauth-Client-Ip", a)
				}
			}
		}
		req.Header.Set("Authorization", "Bearer "+t) // the person's token, set last: nothing above can replace it
		res, err := f.client.Do(req)
		if err != nil {
			cancel()
			return nil, nil, err
		}
		return res, cancel, nil
	}
	res, cancel, err := call(token)
	// only an API that says the token is the problem (WWW-Authenticate: Bearer error="invalid_token") gets a renewed token;
	// any other 401 is the API's own answer
	if err == nil && res.StatusCode == http.StatusUnauthorized && fwdInvalid.MatchString(res.Header.Get("WWW-Authenticate")) {
		t2, terr := f.b.AccessTokenFor(r, token)
		if terr != nil {
			// it can't be renewed right now: 503, never the API's 401 (which pages read as signed out)
			res.Body.Close()
			cancel()
			f.refusal(w, terr)
			return
		}
		if t2 != "" && t2 != token {
			_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
			res.Body.Close()
			cancel()
			res, cancel, err = call(t2)
		}
	}
	if err != nil {
		var e *Error
		switch {
		case errors.As(err, &e):
			f.refusal(w, err)
		case errors.Is(err, context.DeadlineExceeded):
			bffEnvelope(w, http.StatusGatewayTimeout, "UPSTREAM_TIMEOUT", "The service did not answer in time.", nil)
		case r.Context().Err() != nil:
			w.WriteHeader(499) // the browser went
		default:
			bffEnvelope(w, http.StatusBadGateway, "UPSTREAM_UNAVAILABLE", "The service could not be reached.", nil)
		}
		return
	}
	defer cancel()
	defer res.Body.Close()
	if res.StatusCode >= 300 && res.StatusCode < 400 && res.StatusCode != http.StatusNotModified {
		bffEnvelope(w, http.StatusBadGateway, "UPSTREAM_REDIRECT", "The service answered with a redirect.", nil)
		return
	}
	ct := res.Header.Get("Content-Type")
	if ct != "" && !slices.ContainsFunc(f.types, func(re *regexp.Regexp) bool { return re.MatchString(ct) }) {
		bffEnvelope(w, http.StatusBadGateway, "UPSTREAM_BAD_TYPE", "The service answered with a type that is not passed on.", nil)
		return
	}
	isStream := ct != "" && strings.HasPrefix(strings.ToLower(ct), "text/event-stream")
	noBody := res.StatusCode == http.StatusNoContent || res.StatusCode == http.StatusResetContent || res.StatusCode == http.StatusNotModified
	var whole []byte
	if !isStream && !noBody {
		// an answer that is not a stream is read whole, up to the cap, before anything is sent: a longer one is a 502, not a half answer
		if res.ContentLength > f.maxResp {
			bffEnvelope(w, http.StatusBadGateway, "UPSTREAM_TOO_LARGE", "The service's answer is too large.", nil)
			return
		}
		b, rerr := io.ReadAll(io.LimitReader(res.Body, f.maxResp+1))
		switch {
		case int64(len(b)) > f.maxResp:
			bffEnvelope(w, http.StatusBadGateway, "UPSTREAM_TOO_LARGE", "The service's answer is too large.", nil)
			return
		case errors.Is(rerr, context.DeadlineExceeded):
			bffEnvelope(w, http.StatusGatewayTimeout, "UPSTREAM_TIMEOUT", "The service did not answer in time.", nil)
			return
		case rerr != nil:
			bffEnvelope(w, http.StatusBadGateway, "UPSTREAM_UNAVAILABLE", "The service could not be reached.", nil)
			return
		}
		if b == nil {
			b = []byte{}
		}
		whole = b
	}
	h := w.Header()
	if ct == "" {
		h.Set("Content-Type", "application/octet-stream") // never let net/http sniff a type
	}
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	for _, k := range fwdSafeOut {
		if v := res.Header.Get(k); v != "" {
			h.Set(k, v)
		}
	}
	if isStream {
		h.Set("X-Accel-Buffering", "no")
	}
	w.WriteHeader(res.StatusCode)
	if noBody {
		return
	}
	if whole != nil {
		_, _ = w.Write(whole)
		return
	}
	rc := http.NewResponseController(w)
	if isStream {
		_ = rc.Flush() // the headers go now: the page knows the stream is open
	}
	buf := make([]byte, 32*1024)
	for {
		n, rerr := res.Body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			if isStream {
				_ = rc.Flush() // unbuffered: every event goes at once
			}
		}
		if rerr != nil {
			return
		}
	}
}

func (f *forwarder) refusal(w http.ResponseWriter, err error) {
	var e *Error
	if errors.As(err, &e) {
		h := map[string]string{}
		if e.RetryAfter > 0 {
			h["Retry-After"] = strconv.Itoa(int((e.RetryAfter + time.Second - 1) / time.Second))
		}
		if e.Status == http.StatusUnauthorized {
			bffEnvelope(w, 401, "UNAUTHORIZED", "Please sign in.", h)
		} else {
			bffEnvelope(w, 503, e.Code, e.Message, h)
		}
		return
	}
	bffEnvelope(w, http.StatusBadGateway, "UPSTREAM_UNAVAILABLE", "The service could not be reached.", nil)
}

// cleanHeader drops control characters and keeps at most 512 characters.
func cleanHeader(v string) string {
	var sb strings.Builder
	for _, c := range v {
		if c < 0x20 || (c >= 0x7f && c <= 0x9f) {
			continue
		}
		sb.WriteRune(c)
	}
	s := strings.TrimSpace(sb.String())
	if len(s) > 512 {
		s = s[:512]
	}
	return s
}

// checkAnchored refuses a path pattern that is not anchored at both ends as a
// whole: it must be "^...$" (no multi-line flag, no top-level alternation such
// as "^a|b$", where "b$" alone would match the end of any path).
func checkAnchored(re *regexp.Regexp) error {
	if re == nil {
		return errors.New("is nil")
	}
	t, err := syntax.Parse(re.String(), syntax.Perl)
	if err != nil {
		return err
	}
	if t.Op == syntax.OpConcat && len(t.Sub) >= 2 && t.Sub[0].Op == syntax.OpBeginText && t.Sub[len(t.Sub)-1].Op == syntax.OpEndText {
		return nil
	}
	return errors.New("is not anchored: write it as ^...$ (the whole path must match, e.g. ^/v1/calls$ or ^/v1/.*$)")
}
