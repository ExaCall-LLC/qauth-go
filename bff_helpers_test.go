package qauth

// A fake qAuth for the BFF tests: discovery, JWKS, the authorize step, a token
// endpoint (PKCE S256, client authentication, rotating refresh tokens with reuse
// detection), an end-session endpoint that, like qAuth's, ends a sign-in only for
// a verifiable id_token_hint, and a revocation endpoint. httptest, no network.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	bffSite     = "https://portal.example.com"
	bffRedirect = bffSite + "/auth/callback"
	bffClient   = "client-web"
)

type bffClock struct {
	mu sync.Mutex
	t  time.Time
}

func newBFFClock() *bffClock       { return &bffClock{t: time.Now()} }
func (c *bffClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *bffClock) advance(s float64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(time.Duration(s * float64(time.Second)))
}

type tokenCall struct {
	Form url.Values
	Auth string
}

type fakeIdP struct {
	t      *testing.T
	srv    *httptest.Server
	key    signingKey
	secret string

	mu           sync.Mutex
	codes        map[string]codeInfo
	refresh      map[string]*refreshInfo
	calls        []tokenCall
	revoked      []string
	ended        map[string]bool
	idOverrides  map[string]any // nil value deletes the claim
	idTyp        *string
	idKey        *signingKey
	refreshDelay time.Duration
	failRefresh  int
	codeDown     bool // the token endpoint answers 503 to a code
	expiresIn    int
	noRefreshTok bool
	noEndSession bool
	revocation   bool
	failRevoke   bool
	nextSid      int
	lastAuth     url.Values

	refreshCalls atomic.Int32
}

type codeInfo struct {
	challenge, nonce, redirect, sub, sid string
}

type refreshInfo struct {
	sub, sid, family string
	used             bool
}

func newFakeIdP(t *testing.T, secret string) *fakeIdP {
	x := &fakeIdP{t: t, secret: secret, codes: map[string]codeInfo{}, refresh: map[string]*refreshInfo{}, ended: map[string]bool{}, expiresIn: 300, nextSid: 1}
	x.key = newKey(t, "k1", jose.RS256)
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		x.mu.Lock()
		defer x.mu.Unlock()
		d := map[string]any{"issuer": x.srv.URL, "jwks_uri": x.srv.URL + "/keys", "authorization_endpoint": x.srv.URL + "/authorize", "token_endpoint": x.srv.URL + "/token"}
		if !x.noEndSession {
			d["end_session_endpoint"] = x.srv.URL + "/end_session"
		}
		if x.revocation {
			d["revocation_endpoint"] = x.srv.URL + "/revoke"
		}
		_ = json.NewEncoder(w).Encode(d)
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		jwk := jose.JSONWebKey{Key: x.key.pub, KeyID: x.key.kid, Algorithm: string(x.key.alg), Use: "sig"}
		b, _ := jwk.MarshalJSON()
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []json.RawMessage{b}})
	})
	mux.HandleFunc("/token", x.token)
	// as qAuth answers for an app people sign in to: it has no secret, so Basic is
	// refused here; a revoked refresh token takes its whole sign-in with it
	mux.HandleFunc("/revoke", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(b))
		if r.Header.Get("Authorization") != "" || form.Get("client_id") != bffClient {
			x.tokenErr(w, 401, "invalid_client")
			return
		}
		x.mu.Lock()
		defer x.mu.Unlock()
		if x.failRevoke {
			x.tokenErr(w, 500, "server_error")
			return
		}
		x.revoked = append(x.revoked, string(b))
		if ri := x.refresh[form.Get("token")]; ri != nil {
			for _, v := range x.refresh {
				if v.family == ri.family {
					v.used = true
				}
			}
		}
	})
	mux.HandleFunc("/end_session", func(w http.ResponseWriter, r *http.Request) {
		if hint := r.URL.Query().Get("id_token_hint"); hint != "" {
			tok, err := jwt.ParseSigned(hint, []jose.SignatureAlgorithm{jose.RS256})
			var c map[string]any
			if err == nil && tok.Claims(x.key.pub, &c) == nil && c["iss"] == x.srv.URL {
				x.mu.Lock()
				x.ended[fmt.Sprint(c["sid"])] = true
				x.mu.Unlock()
			}
		}
		http.Redirect(w, r, "https://portal.example.com/bye", http.StatusFound)
	})
	x.srv = httptest.NewServer(mux)
	t.Cleanup(x.srv.Close)
	return x
}

func (x *fakeIdP) issuer() string { return x.srv.URL }

func (x *fakeIdP) tokenErr(w http.ResponseWriter, status int, e string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": e})
}

func (x *fakeIdP) token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	form := r.PostForm
	auth := r.Header.Get("Authorization")
	x.mu.Lock()
	x.calls = append(x.calls, tokenCall{Form: form, Auth: auth})
	x.mu.Unlock()
	// an app people sign in to: the token endpoint takes the client's name from
	// the form or from Basic, and never checks a secret
	id, _, basic := r.BasicAuth()
	if !basic {
		id = form.Get("client_id")
	}
	if id != bffClient {
		x.tokenErr(w, 400, "invalid_client")
		return
	}
	switch form.Get("grant_type") {
	case "authorization_code":
		x.mu.Lock()
		if x.codeDown {
			x.mu.Unlock()
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		c, ok := x.codes[form.Get("code")]
		delete(x.codes, form.Get("code"))
		x.mu.Unlock()
		sum := sha256.Sum256([]byte(form.Get("code_verifier")))
		if !ok || c.redirect != form.Get("redirect_uri") || base64.RawURLEncoding.EncodeToString(sum[:]) != c.challenge {
			x.tokenErr(w, 400, "invalid_grant")
			return
		}
		_ = json.NewEncoder(w).Encode(x.mint(c.sub, c.sid, c.nonce, ""))
	case "refresh_token":
		x.refreshCalls.Add(1)
		x.mu.Lock()
		delay := x.refreshDelay
		x.mu.Unlock()
		if delay > 0 {
			time.Sleep(delay)
		}
		x.mu.Lock()
		if x.failRefresh > 0 {
			x.failRefresh--
			x.mu.Unlock()
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		ri := x.refresh[form.Get("refresh_token")]
		if ri == nil || ri.used {
			if ri != nil {
				for _, v := range x.refresh {
					if v.family == ri.family {
						v.used = true // reuse: the whole family dies
					}
				}
			}
			x.mu.Unlock()
			x.tokenErr(w, 400, "invalid_grant")
			return
		}
		ri.used = true
		sub, sid, fam := ri.sub, ri.sid, ri.family
		x.mu.Unlock()
		_ = json.NewEncoder(w).Encode(x.mint(sub, sid, "", fam))
	default:
		x.tokenErr(w, 400, "unsupported_grant_type")
	}
}

var idpCounter atomic.Int64

func (x *fakeIdP) mint(sub, sid, nonce, family string) map[string]any {
	n := idpCounter.Add(1)
	if family == "" {
		family = fmt.Sprintf("fam-%d", n)
	}
	x.mu.Lock()
	rt := fmt.Sprintf("rt-%d", n)
	x.refresh[rt] = &refreshInfo{sub: sub, sid: sid, family: family}
	expires := x.expiresIn
	noRT := x.noRefreshTok
	x.mu.Unlock()
	now := time.Now()
	out := map[string]any{
		"access_token": x.signRaw(x.key, "JWT", map[string]any{"iss": x.srv.URL, "sub": sub, "client_id": bffClient, "aud": []string{bffClient}, "iat": now.Unix(), "exp": now.Add(15 * time.Minute).Unix(), "jti": fmt.Sprintf("at-%d", n)}),
		"token_type":   "Bearer", "expires_in": expires,
	}
	if !noRT {
		out["refresh_token"] = rt
	}
	if nonce != "" {
		c := map[string]any{"iss": x.srv.URL, "sub": sub, "aud": bffClient, "azp": bffClient, "nonce": nonce, "sid": sid, "name": "Sara Ali", "email": "sara@example.com", "email_verified": true,
			"iat": now.Unix(), "exp": now.Add(time.Hour).Unix()}
		x.mu.Lock()
		for k, v := range x.idOverrides {
			if v == nil {
				delete(c, k)
			} else {
				c[k] = v
			}
		}
		typ, key := "JWT", x.key
		if x.idTyp != nil {
			typ = *x.idTyp
		}
		if x.idKey != nil {
			key = *x.idKey
		}
		x.mu.Unlock()
		out["id_token"] = x.signRaw(key, typ, c)
	}
	return out
}

func (x *fakeIdP) signRaw(k signingKey, typ string, claims map[string]any) string {
	opts := &jose.SignerOptions{}
	if typ != "" {
		opts = opts.WithType(jose.ContentType(typ))
	}
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: k.alg, Key: jose.JSONWebKey{Key: k.priv, KeyID: k.kid}}, opts)
	if err != nil {
		x.t.Fatal(err)
	}
	tok, err := jwt.Signed(s).Claims(claims).Serialize()
	if err != nil {
		x.t.Fatal(err)
	}
	return tok
}

// logoutToken signs a back-channel logout token (typ logout+jwt) with these claims over the defaults.
func (x *fakeIdP) logoutToken(over map[string]any, typ string, key *signingKey) string {
	now := time.Now()
	c := map[string]any{"iss": x.srv.URL, "aud": bffClient, "sid": "sid-1", "sub": "user-1", "jti": fmt.Sprintf("lt-%d", idpCounter.Add(1)),
		"iat": now.Unix(), "exp": now.Add(2 * time.Minute).Unix(), "events": map[string]any{bffLogoutEvent: map[string]any{}}}
	for k, v := range over {
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
	}
	k := x.key
	if key != nil {
		k = *key
	}
	return x.signRaw(k, typ, c)
}

// authorize is what the browser does at qAuth: follow the login redirect, sign in as sub, get the callback address.
func (x *fakeIdP) authorize(location, sub, sid string) string {
	u, err := url.Parse(location)
	if err != nil {
		x.t.Fatal(err)
	}
	q := u.Query()
	x.mu.Lock()
	defer x.mu.Unlock()
	x.lastAuth = q
	if sid == "" {
		sid = fmt.Sprintf("sid-%d", x.nextSid)
		x.nextSid++
	}
	if sub == "" {
		sub = "user-1"
	}
	code := fmt.Sprintf("code-%d", idpCounter.Add(1))
	x.codes[code] = codeInfo{challenge: q.Get("code_challenge"), nonce: q.Get("nonce"), redirect: q.Get("redirect_uri"), sub: sub, sid: sid}
	return q.Get("redirect_uri") + "?code=" + code + "&state=" + url.QueryEscape(q.Get("state"))
}

func (x *fakeIdP) set(f func(x *fakeIdP)) { x.mu.Lock(); defer x.mu.Unlock(); f(x) }

// ---- a browser ------------------------------------------------------------------

type jar struct{ m map[string]string }

func newJar() *jar { return &jar{m: map[string]string{}} }

func (j *jar) take(res *http.Response) {
	for _, c := range res.Cookies() {
		if c.MaxAge < 0 || c.Value == "" {
			delete(j.m, c.Name)
		} else {
			j.m[c.Name] = c.Value
		}
	}
}

func (j *jar) header() string {
	var parts []string
	for k, v := range j.m {
		parts = append(parts, k+"="+v)
	}
	return strings.Join(parts, "; ")
}

func (j *jar) flowNames() (n []string) {
	for k := range j.m {
		if strings.HasPrefix(k, "__Host-qauth-flow") {
			n = append(n, k)
		}
	}
	return
}

func bffReq(method, path string, j *jar, headers map[string]string, body io.Reader) *http.Request {
	r, err := http.NewRequest(method, bffSite+path, body)
	if err != nil {
		panic(err)
	}
	if j != nil && len(j.m) > 0 {
		r.Header.Set("Cookie", j.header())
	}
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	return r
}

func bffServe(h func(http.ResponseWriter, *http.Request), r *http.Request) *http.Response {
	rec := httptest.NewRecorder()
	h(rec, r)
	return rec.Result()
}

func bodyJSON(t *testing.T, res *http.Response) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.NewDecoder(res.Body).Decode(&m); err != nil {
		t.Fatal(err)
	}
	return m
}

func errCode(t *testing.T, res *http.Response) string {
	t.Helper()
	m := bodyJSON(t, res)
	e, _ := m["error"].(map[string]any)
	c, _ := e["code"].(string)
	return c
}

func cookieNamed(res *http.Response, prefix string) *http.Cookie {
	for _, c := range res.Cookies() {
		if strings.HasPrefix(c.Name, prefix) {
			return c
		}
	}
	return nil
}

// ---- the rig ----------------------------------------------------------------------

type bffRig struct {
	t     *testing.T
	fake  *fakeIdP
	clk   *bffClock
	store *MemoryStore
	bff   *BFF
	jar   *jar
}

func newBFFRig(t *testing.T, secret string, mod ...func(*BFFConfig)) *bffRig {
	t.Helper()
	fake := newFakeIdP(t, secret)
	clk := newBFFClock()
	store := &MemoryStore{Now: clk.now}
	cfg := BFFConfig{Issuer: fake.issuer(), ClientID: bffClient, ClientSecret: secret, RedirectURI: bffRedirect, Store: store, Now: clk.now}
	for _, m := range mod {
		m(&cfg)
	}
	b, err := NewBFF(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return &bffRig{t: t, fake: fake, clk: clk, store: store, bff: b, jar: newJar()}
}

type signInOpts struct {
	returnTo string
	sub, sid string
	browser  *jar
}

// signIn is the whole sign-in as one browser; it answers the callback's response.
func (g *bffRig) signIn(o ...signInOpts) *http.Response {
	g.t.Helper()
	var opt signInOpts
	if len(o) > 0 {
		opt = o[0]
	}
	br := opt.browser
	if br == nil {
		br = g.jar
	}
	path := "/auth/login"
	if opt.returnTo != "" {
		path += "?returnTo=" + url.QueryEscape(opt.returnTo)
	}
	l := bffServe(g.bff.Login, bffReq("GET", path, br, nil, nil))
	br.take(l)
	if l.StatusCode != 302 {
		g.t.Fatalf("login answered %d", l.StatusCode)
	}
	cb := g.fake.authorize(l.Header.Get("Location"), opt.sub, opt.sid)
	res := bffServe(g.bff.Callback, bffReq("GET", strings.TrimPrefix(cb, bffSite), br, nil, nil))
	br.take(res)
	return res
}

func (g *bffRig) session(j *jar) *BFFSession {
	g.t.Helper()
	s, err := g.bff.GetSession(bffReq("GET", "/x", j, nil, nil))
	if err != nil {
		g.t.Fatal(err)
	}
	return s
}

func (g *bffRig) signedIn(j *jar) bool { return g.session(j) != nil }

var _ = context.Background

func newRecorder() *httptest.ResponseRecorder { return httptest.NewRecorder() }

func bffServeWith(h func(http.ResponseWriter, *http.Request), r *http.Request) *http.Response {
	return bffServe(h, r)
}

func errorsAs(err error, target **Error) bool { return errors.As(err, target) }
