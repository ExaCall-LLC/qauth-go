package qauth

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

func TestBFFLoginRedirect(t *testing.T) {
	g := newBFFRig(t, "sh")
	res := bffServe(g.bff.Login, bffReq("GET", "/auth/login", nil, nil, nil))
	if res.StatusCode != 302 {
		t.Fatalf("status %d", res.StatusCode)
	}
	u, _ := url.Parse(res.Header.Get("Location"))
	q := u.Query()
	if u.Scheme+"://"+u.Host+u.Path != g.fake.issuer()+"/authorize" {
		t.Fatalf("location %s", u)
	}
	for k, want := range map[string]string{"response_type": "code", "client_id": bffClient, "redirect_uri": bffRedirect, "code_challenge_method": "S256"} {
		if q.Get(k) != want {
			t.Errorf("%s = %q", k, q.Get(k))
		}
	}
	if len(q.Get("code_challenge")) != 43 || len(q.Get("state")) < 40 || len(q.Get("nonce")) < 20 || !strings.Contains(q.Get("scope"), "openid") {
		t.Errorf("query %v", q)
	}
	c := cookieNamed(res, "__Host-qauth-flow-")
	if c == nil || c.Value != q.Get("state") || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.MaxAge != 600 || c.Domain != "" {
		t.Fatalf("flow cookie %+v", c)
	}
	again := bffServe(g.bff.Login, bffReq("GET", "/auth/login", nil, nil, nil))
	u2, _ := url.Parse(again.Header.Get("Location"))
	if u2.Query().Get("state") == q.Get("state") || u2.Query().Get("code_challenge") == q.Get("code_challenge") {
		t.Fatal("every attempt must differ")
	}
}

func TestBFFLoginMethodAndHints(t *testing.T) {
	g := newBFFRig(t, "")
	if r := bffServe(g.bff.Login, bffReq("POST", "/auth/login", nil, nil, nil)); r.StatusCode != 405 {
		t.Fatalf("POST: %d", r.StatusCode)
	}
	rec := bffServeWith(func(w http.ResponseWriter, r *http.Request) {
		if err := g.bff.LoginWith(w, r, LoginOptions{AuthorizeParams: map[string]string{"prompt": "login"}}); err != nil {
			t.Fatal(err)
		}
	}, bffReq("GET", "/auth/login", nil, nil, nil))
	u, _ := url.Parse(rec.Header.Get("Location"))
	if u.Query().Get("prompt") != "login" {
		t.Fatal("hint missing")
	}
	for _, k := range []string{"state", "redirect_uri", "client_id"} {
		w := newRecorder()
		if err := g.bff.LoginWith(w, bffReq("GET", "/auth/login", nil, nil, nil), LoginOptions{AuthorizeParams: map[string]string{k: "x"}}); err == nil {
			t.Fatalf("%s must be refused", k)
		}
	}
}

// an app people sign in to has no secret: one that is set is never sent (EXA-2060)
func TestBFFSignInWithASecretSetNeverSendsIt(t *testing.T) {
	g := newBFFRig(t, "sh")
	res := g.signIn(signInOpts{returnTo: "/reports?x=1"})
	if res.StatusCode != 302 || res.Header.Get("Location") != "/reports?x=1" {
		t.Fatalf("callback: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	sc := cookieNamed(res, "__Host-session")
	if sc == nil || !sc.HttpOnly || !sc.Secure || sc.SameSite != http.SameSiteLaxMode || sc.Path != "/" || sc.MaxAge != 43200 || len(sc.Value) != 43 {
		t.Fatalf("session cookie %+v", sc)
	}
	if c := cookieNamed(res, "__Host-qauth-flow-"); c == nil || c.MaxAge >= 0 {
		t.Fatalf("flow cookie not cleared: %+v", c)
	}
	if len(g.jar.flowNames()) != 0 {
		t.Fatal("flow cookie still in the jar")
	}
	call := g.fake.calls[len(g.fake.calls)-1]
	if call.Form.Get("grant_type") != "authorization_code" || call.Form.Get("redirect_uri") != bffRedirect || len(call.Form.Get("code_verifier")) < 43 ||
		call.Auth != "" || call.Form.Get("client_secret") != "" || call.Form.Get("client_id") != bffClient {
		t.Fatalf("token call %+v", call)
	}
	me := bffServe(g.bff.Me, bffReq("GET", "/auth/me", g.jar, nil, nil))
	if me.StatusCode != 200 {
		t.Fatalf("me %d", me.StatusCode)
	}
	var sb strings.Builder
	m := bodyJSON(t, me)
	b, _ := json.Marshal(m)
	sb.Write(b)
	data := m["data"].(map[string]any)
	if data["subject"] != "user-1" || data["profile"].(map[string]any)["email"] != "sara@example.com" {
		t.Fatalf("me body %s", b)
	}
	for _, bad := range []string{"eyJ", "rt-", "access", "refresh", "token"} {
		if strings.Contains(strings.ToLower(sb.String()), bad) {
			t.Fatalf("/me leaks %q: %s", bad, b)
		}
	}
	s := g.session(g.jar)
	if s.Subject != "user-1" || !strings.HasPrefix(s.AccessToken(), "eyJ") {
		t.Fatalf("session %+v", s)
	}
	for _, out := range []string{fmt.Sprintf("%v", s), fmt.Sprintf("%+v", s), fmt.Sprintf("%#v", s), fmt.Sprint(*s)} {
		if strings.Contains(out, s.AccessToken()) {
			t.Fatalf("the token is printed: %s", out)
		}
	}
	jb, _ := json.Marshal(s)
	if strings.Contains(string(jb), s.AccessToken()) {
		t.Fatal("the token is in JSON")
	}
	var log strings.Builder
	slog.New(slog.NewTextHandler(&log, nil)).Info("x", "session", s)
	if strings.Contains(log.String(), s.AccessToken()) {
		t.Fatal("the token is in a log line")
	}
	if r := bffServe(g.bff.Me, bffReq("GET", "/auth/me", nil, nil, nil)); r.StatusCode != 401 {
		t.Fatalf("anonymous me %d", r.StatusCode)
	}
}

func TestBFFSignInPublicClient(t *testing.T) {
	g := newBFFRig(t, "")
	if r := g.signIn(); r.StatusCode != 302 {
		t.Fatalf("%d", r.StatusCode)
	}
	call := g.fake.calls[len(g.fake.calls)-1]
	if call.Auth != "" || call.Form.Get("client_id") != bffClient || call.Form.Get("code_verifier") == "" {
		t.Fatalf("token call %+v", call)
	}
	if !g.signedIn(g.jar) {
		t.Fatal("not signed in")
	}
}

func TestBFFCallbackStateMismatches(t *testing.T) {
	g := newBFFRig(t, "")
	l := bffServe(g.bff.Login, bffReq("GET", "/auth/login", nil, nil, nil))
	loc := l.Header.Get("Location")
	u, _ := url.Parse(loc)
	state := u.Query().Get("state")
	flow := cookieNamed(l, "__Host-qauth-flow-")
	cb := g.fake.authorize(loc, "", "")
	path := strings.TrimPrefix(cb, bffSite)
	no := func(path, cookie, code string) {
		t.Helper()
		h := map[string]string{}
		if cookie != "" {
			h["Cookie"] = cookie
		}
		r := bffServe(g.bff.Callback, bffReq("GET", path, nil, h, nil))
		if r.StatusCode != 400 || errCode(t, r) != code {
			t.Fatalf("%s: %d", code, r.StatusCode)
		}
		if cookieNamed(r, "__Host-session") != nil {
			t.Fatal("a session was started")
		}
	}
	good := flow.Name + "=" + flow.Value
	no(path, "", "STATE_MISMATCH")                                                                  // another browser: no flow cookie (login CSRF)
	no(path, flow.Name+"="+strings.Repeat("a", 43), "STATE_MISMATCH")                               // someone else's state in the cookie
	no(strings.Replace(path, state, strings.Repeat("b", 43), 1), good, "STATE_MISMATCH")            // state in the URL altered
	no(strings.Replace(path, "&state="+url.QueryEscape(state), "", 1), good, "STATE_MISMATCH")      // no state
	r := bffServe(g.bff.Callback, bffReq("GET", path, nil, map[string]string{"Cookie": good}, nil)) // the genuine one works, once
	if r.StatusCode != 302 {
		t.Fatalf("genuine: %d", r.StatusCode)
	}
	// loaded again by the same browser: on to the page, with no new session (EXA-2251)
	again := bffServe(g.bff.Callback, bffReq("GET", path, nil, map[string]string{"Cookie": good}, nil))
	if again.StatusCode != 302 || len(again.Header.Values("Set-Cookie")) != 0 {
		t.Fatalf("again: %d", again.StatusCode)
	}
	g.clk.advance(61)
	no(path, good, "STATE_EXPIRED") // later: a replay
}

func TestBFFCallbackFailures(t *testing.T) {
	g := newBFFRig(t, "")
	start := func() (string, string) {
		l := bffServe(g.bff.Login, bffReq("GET", "/auth/login", nil, nil, nil))
		u, _ := url.Parse(l.Header.Get("Location"))
		c := cookieNamed(l, "__Host-qauth-flow-")
		return u.Query().Get("state"), c.Name + "=" + c.Value
	}
	try := func(query, cookie string) string {
		r := bffServe(g.bff.Callback, bffReq("GET", "/auth/callback?"+query, nil, map[string]string{"Cookie": cookie}, nil))
		if r.StatusCode != 400 {
			t.Fatalf("%s: %d", query, r.StatusCode)
		}
		return errCode(t, r)
	}
	st, ck := start()
	if c := try("error=access_denied&state="+st, ck); c != "SIGN_IN_REFUSED" {
		t.Fatal(c)
	}
	st, ck = start()
	if c := try("state="+st, ck); c != "BAD_CALLBACK" {
		t.Fatal(c)
	}
	st, ck = start()
	if c := try("code=forged&state="+st, ck); c != "CODE_REFUSED" {
		t.Fatal(c)
	}
}

func TestBFFErrorRedirect(t *testing.T) {
	g := newBFFRig(t, "", func(c *BFFConfig) { c.ErrorRedirect = "/sign-in-failed" })
	r := bffServe(g.bff.Callback, bffReq("GET", "/auth/callback?state=x", nil, nil, nil))
	if r.StatusCode != 302 || r.Header.Get("Location") != "/sign-in-failed?error=STATE_MISMATCH" {
		t.Fatalf("%d %s", r.StatusCode, r.Header.Get("Location"))
	}
}

func TestBFFPKCEIsEnforced(t *testing.T) {
	g := newBFFRig(t, "")
	l := bffServe(g.bff.Login, bffReq("GET", "/auth/login", nil, nil, nil))
	cb := g.fake.authorize(l.Header.Get("Location"), "", "")
	code := mustQuery(cb)["code"]
	// a thief with the code but not the verifier
	res, _ := http.PostForm(g.fake.issuer()+"/token", url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {bffRedirect}, "code_verifier": {strings.Repeat("x", 50)}, "client_id": {bffClient}})
	if res.StatusCode != 400 {
		t.Fatalf("status %d", res.StatusCode)
	}
}

func mustQuery(raw string) map[string]string {
	u, _ := url.Parse(raw)
	out := map[string]string{}
	for k, v := range u.Query() {
		out[k] = v[0]
	}
	return out
}

func TestBFFIDTokenChecks(t *testing.T) {
	now := time.Now().Unix()
	logout := map[string]any{bffLogoutEvent: map[string]any{}}
	cases := []struct {
		name string
		over map[string]any
		typ  *string
		code string
	}{
		{"nonce differs", map[string]any{"nonce": "other"}, nil, "NONCE_MISMATCH"},
		{"no nonce", map[string]any{"nonce": nil}, nil, "NONCE_MISMATCH"},
		{"wrong audience", map[string]any{"aud": "someone-else", "azp": nil}, nil, "ID_TOKEN_REFUSED"},
		{"two audiences, azp not ours", map[string]any{"aud": []string{bffClient, "x"}, "azp": "x"}, nil, "ID_TOKEN_REFUSED"},
		{"two audiences, no azp", map[string]any{"aud": []string{bffClient, "x"}, "azp": nil}, nil, "ID_TOKEN_REFUSED"},
		{"azp not ours", map[string]any{"azp": "x"}, nil, "ID_TOKEN_REFUSED"},
		{"wrong issuer", map[string]any{"iss": "https://evil.example"}, nil, "ID_TOKEN_REFUSED"},
		{"expired", map[string]any{"exp": now - 600, "iat": now - 1200}, nil, "ID_TOKEN_REFUSED"},
		{"no subject", map[string]any{"sub": ""}, nil, "ID_TOKEN_REFUSED"},
		{"a logout token", map[string]any{"events": logout}, nil, "ID_TOKEN_REFUSED"},
		{"typ at+jwt", nil, ptr("at+jwt"), "ID_TOKEN_REFUSED"},
		{"typ logout+jwt", nil, ptr("logout+jwt"), "ID_TOKEN_REFUSED"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			g := newBFFRig(t, "")
			g.fake.set(func(x *fakeIdP) { x.idOverrides = c.over; x.idTyp = c.typ })
			res := g.signIn()
			if res.StatusCode != 400 || errCode(t, res) != c.code {
				t.Fatalf("%d %s", res.StatusCode, c.code)
			}
			if _, ok := g.jar.m["__Host-session"]; ok {
				t.Fatal("a session was started")
			}
		})
	}
	t.Run("a key qAuth does not publish", func(t *testing.T) {
		g := newBFFRig(t, "")
		rogue := newKey(t, "rogue", jose.RS256)
		g.fake.set(func(x *fakeIdP) { x.idKey = &rogue })
		if res := g.signIn(); res.StatusCode != 400 {
			t.Fatalf("%d", res.StatusCode)
		}
	})
}

func ptr(s string) *string { return &s }

func TestSafeReturnTo(t *testing.T) {
	for _, ok := range []string{"/", "/reports", "/a/b?x=1&y=2#top", "/%2F/x", "/a%20b"} {
		if got := SafeReturnTo(ok, "/home"); got != ok {
			t.Errorf("%q -> %q", ok, got)
		}
	}
	bad := []string{"//evil.com", "///evil.com", "/\\evil.com", "\\\\evil.com", "https://evil.com", "http://evil.com/", "javascript:alert(1)", "evil.com", "",
		"/\t/evil.com", "/\n/evil.com", "/\r/evil.com", "/\x00/evil.com", "/.//evil.com", "/a/..//evil.com", "/..//evil.com", "/a\\b", "/x" + strings.Repeat("a", 3000), "/%0d%0a" + "\x7f"}
	for _, v := range bad {
		if got := SafeReturnTo(v, "/home"); got != "/home" {
			t.Errorf("%q -> %q", v, got)
		}
	}
	if got := SafeReturnTo("/a/../b", "/home"); got != "/b" {
		t.Errorf("dot segments: %q", got)
	}
}

func TestBFFOpenRedirect(t *testing.T) {
	for _, evil := range []string{"//evil.com/x", "https://evil.com", "/\\evil.com", "/.//evil.com"} {
		g := newBFFRig(t, "", func(c *BFFConfig) { c.DefaultReturnTo = "/home" })
		if got := g.signIn(signInOpts{returnTo: evil}).Header.Get("Location"); got != "/home" {
			t.Errorf("%s -> %s", evil, got)
		}
	}
}

func TestBFFSessionFixation(t *testing.T) {
	g := newBFFRig(t, "")
	g.signIn(signInOpts{sub: "alice"})
	alice := g.jar.m["__Host-session"]
	for _, planted := range []string{strings.Repeat("x", 43), alice} {
		victim := newJar()
		victim.m["__Host-session"] = planted
		if res := g.signIn(signInOpts{sub: "victim", browser: victim}); res.StatusCode != 302 {
			t.Fatalf("%d", res.StatusCode)
		}
		fresh := victim.m["__Host-session"]
		if fresh == planted || len(fresh) != 43 {
			t.Fatalf("the planted id was kept: %q", fresh)
		}
	}
	old := newJar()
	old.m["__Host-session"] = alice
	if g.signedIn(old) {
		t.Fatal("the session whose cookie was planted must be ended")
	}
}

func TestBFFSessionIDsAreHashedInTheStore(t *testing.T) {
	g := newBFFRig(t, "")
	g.signIn()
	id := g.jar.m["__Host-session"]
	if g.store.Len() < 3 {
		t.Fatalf("store holds %d", g.store.Len())
	}
	for k := range g.store.m {
		if strings.Contains(k, id) {
			t.Fatalf("key %q holds the session id", k)
		}
	}
	other := newJar()
	g.signIn(signInOpts{browser: other})
	if other.m["__Host-session"] == id {
		t.Fatal("ids must be random")
	}
}

func TestBFFIdleAndAbsoluteLifetimes(t *testing.T) {
	g := newBFFRig(t, "", func(c *BFFConfig) { c.IdleTimeout = 600 * time.Second; c.AbsoluteTimeout = time.Hour })
	g.fake.set(func(x *fakeIdP) { x.expiresIn = 86400 })
	g.signIn()
	for i := 0; i < 4; i++ {
		g.clk.advance(500)
		if !g.signedIn(g.jar) {
			t.Fatalf("activity must keep it alive (%d)", i)
		}
	}
	g.clk.advance(601)
	if g.signedIn(g.jar) {
		t.Fatal("idle must end it")
	}
	if g.store.Len() != callbackMarks {
		t.Fatalf("the ended session left %d entries", g.store.Len())
	}
	h := newBFFRig(t, "", func(c *BFFConfig) { c.IdleTimeout = 600 * time.Second; c.AbsoluteTimeout = 1800 * time.Second })
	h.fake.set(func(x *fakeIdP) { x.expiresIn = 86400 })
	res := h.signIn()
	if c := cookieNamed(res, "__Host-session"); c.MaxAge != 1800 {
		t.Fatalf("cookie max-age %d", c.MaxAge)
	}
	for i := 0; i < 3; i++ {
		h.clk.advance(500)
		if !h.signedIn(h.jar) {
			t.Fatal("still in")
		}
	}
	h.clk.advance(500)
	if h.signedIn(h.jar) {
		t.Fatal("the absolute lifetime must end it")
	}
}

func TestBFFRefreshSingleFlightAndRotation(t *testing.T) {
	g := newBFFRig(t, "sh")
	g.signIn()
	first := g.session(g.jar).AccessToken()
	if g.fake.refreshCalls.Load() != 0 {
		t.Fatal("no refresh while fresh")
	}
	g.clk.advance(250) // 50 s left of 300: inside the 60 s lead
	g.fake.set(func(x *fakeIdP) { x.refreshDelay = 40 * time.Millisecond })
	var wg sync.WaitGroup
	toks := make([]string, 8)
	for i := range toks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, err := g.bff.GetSession(bffReq("GET", "/x", g.jar, nil, nil))
			if err != nil || s == nil {
				t.Errorf("session %v %v", s, err)
				return
			}
			toks[i] = s.AccessToken()
		}()
	}
	wg.Wait()
	if n := g.fake.refreshCalls.Load(); n != 1 {
		t.Fatalf("eight requests made %d refreshes", n)
	}
	for _, x := range toks {
		if x != toks[0] || x == first {
			t.Fatal("all must share the one new token")
		}
	}
	if g.fake.calls[len(g.fake.calls)-1].Form.Get("grant_type") != "refresh_token" {
		t.Fatal("not a refresh")
	}
	// the rotated token was stored: the next refresh uses it (the fake kills the family on reuse)
	for i := 2; i <= 3; i++ {
		g.clk.advance(250)
		if !g.signedIn(g.jar) {
			t.Fatalf("signed out at rotation %d", i)
		}
		if g.fake.refreshCalls.Load() != int32(i) {
			t.Fatalf("refreshes %d", g.fake.refreshCalls.Load())
		}
	}
}

func TestBFFRefreshSeparateSessions(t *testing.T) {
	g := newBFFRig(t, "")
	b := newJar()
	g.signIn()
	g.signIn(signInOpts{browser: b, sub: "user-2"})
	g.clk.advance(250)
	g.signedIn(g.jar)
	g.signedIn(b)
	if g.fake.refreshCalls.Load() != 2 {
		t.Fatalf("refreshes %d", g.fake.refreshCalls.Load())
	}
}

func TestBFFRefreshInvalidGrantEndsTheSession(t *testing.T) {
	g := newBFFRig(t, "")
	g.signIn()
	g.fake.set(func(x *fakeIdP) {
		for _, r := range x.refresh {
			r.used = true
		}
	})
	g.clk.advance(250)
	if g.signedIn(g.jar) || g.store.Len() != callbackMarks {
		t.Fatalf("must be signed out, store %d", g.store.Len())
	}
}

func TestBFFRefreshUnreachableKeepsTheSession(t *testing.T) {
	g := newBFFRig(t, "")
	g.signIn()
	g.fake.set(func(x *fakeIdP) { x.failRefresh = 100 })
	g.clk.advance(250)
	if !g.signedIn(g.jar) {
		t.Fatal("still valid for 50 s: served")
	}
	g.clk.advance(100) // ended
	_, err := g.bff.GetSession(bffReq("GET", "/x", g.jar, nil, nil))
	var e *Error
	if !errorsAs(err, &e) || e.Status != 503 || e.Code != "REFRESH_UNAVAILABLE" || e.RetryAfter == 0 {
		t.Fatalf("err %v", err)
	}
	rec := bffServe(g.bff.RequireSession(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP, bffReq("GET", "/x", g.jar, nil, nil))
	if rec.StatusCode != 503 || rec.Header.Get("Retry-After") == "" {
		t.Fatalf("middleware %d", rec.StatusCode)
	}
	g.fake.set(func(x *fakeIdP) { x.failRefresh = 0 })
	g.clk.advance(10)
	if !g.signedIn(g.jar) {
		t.Fatal("qAuth is back: the session must recover")
	}
}

func TestBFFNoRefreshTokenEndsWithTheAccessToken(t *testing.T) {
	g := newBFFRig(t, "", func(c *BFFConfig) { c.Scope = "openid" })
	g.fake.set(func(x *fakeIdP) { x.noRefreshTok = true })
	g.signIn()
	if !g.signedIn(g.jar) {
		t.Fatal("signed in")
	}
	g.clk.advance(290)
	if !g.signedIn(g.jar) {
		t.Fatal("still valid")
	}
	g.clk.advance(20)
	if g.signedIn(g.jar) {
		t.Fatal("ended with its access token")
	}
}

func TestBFFRequireSessionAndAccessTokenFor(t *testing.T) {
	g := newBFFRig(t, "")
	h := g.bff.RequireSession(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, ok := SessionFrom(r.Context())
		if !ok {
			t.Error("no session on the context")
			return
		}
		fmt.Fprint(w, s.Subject)
	}))
	if r := bffServe(h.ServeHTTP, bffReq("GET", "/x", nil, nil, nil)); r.StatusCode != 401 || errCode(t, r) != "UNAUTHORIZED" {
		t.Fatalf("anonymous %d", r.StatusCode)
	}
	g.signIn()
	if r := bffServe(h.ServeHTTP, bffReq("GET", "/x", g.jar, nil, nil)); r.StatusCode != 200 {
		t.Fatalf("signed in %d", r.StatusCode)
	}
	tok, err := g.bff.AccessTokenFor(bffReq("GET", "/x", g.jar, nil, nil), "")
	if err != nil || !strings.HasPrefix(tok, "eyJ") {
		t.Fatalf("%q %v", tok, err)
	}
	if tok, _ := g.bff.AccessTokenFor(bffReq("GET", "/x", nil, nil, nil), ""); tok != "" {
		t.Fatal("anonymous gets a token")
	}
}

func TestBFFLogoutSendsTheHintAndEndsTheQAuthSignIn(t *testing.T) {
	g := newBFFRig(t, "", func(c *BFFConfig) { c.PostLogoutRedirectURI = "https://portal.example.com/bye" })
	g.signIn(signInOpts{sid: "sid-1"})
	if r := bffServe(g.bff.Logout, bffReq("GET", "/auth/logout", g.jar, nil, nil)); r.StatusCode != 405 {
		t.Fatalf("GET %d", r.StatusCode)
	}
	if r := bffServe(g.bff.Logout, bffReq("POST", "/auth/logout", g.jar, nil, nil)); r.StatusCode != 403 {
		t.Fatalf("no header %d", r.StatusCode)
	}
	if !g.signedIn(g.jar) {
		t.Fatal("a refused logout leaves the session")
	}
	res := bffServe(g.bff.Logout, bffReq("POST", "/auth/logout", g.jar, map[string]string{"x-qauth-request": "1"}, nil))
	if res.StatusCode != 200 {
		t.Fatalf("%d", res.StatusCode)
	}
	if c := cookieNamed(res, "__Host-session"); c == nil || c.MaxAge >= 0 {
		t.Fatalf("cookie not cleared %+v", c)
	}
	to, _ := url.Parse(bodyJSON(t, res)["data"].(map[string]any)["redirectTo"].(string))
	q := to.Query()
	if to.Scheme+"://"+to.Host+to.Path != g.fake.issuer()+"/end_session" || q.Get("client_id") != bffClient || len(q.Get("state")) < 16 || q.Get("post_logout_redirect_uri") != "https://portal.example.com/bye" {
		t.Fatalf("redirect %s", to)
	}
	if q.Get("id_token_hint") == "" {
		t.Fatal("the hint must come with the redirect")
	}
	// qAuth's real end_session ends the sign-in only for a verifiable id_token_hint: the fake insists on it too
	if len(g.fake.ended) != 0 {
		t.Fatal("nothing ended yet")
	}
	noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r2, _ := noFollow.Get(to.String())
	r2.Body.Close()
	if !g.fake.ended["sid-1"] {
		t.Fatalf("the sign-in at qAuth did not end: %v", g.fake.ended)
	}
	g.fake.ended = map[string]bool{}
	r3, _ := noFollow.Get(g.fake.issuer() + "/end_session?client_id=" + bffClient)
	r3.Body.Close()
	if len(g.fake.ended) != 0 {
		t.Fatal("without the hint it only redirects")
	}
	stale := newJar()
	stale.m["__Host-session"] = g.jar.m["__Host-session"]
	if g.signedIn(stale) || g.store.Len() != callbackMarks {
		t.Fatalf("the session must be gone, store %d", g.store.Len())
	}
}

func TestBFFLogoutWithoutEndSessionAddress(t *testing.T) {
	g := newBFFRig(t, "")
	g.fake.set(func(x *fakeIdP) { x.noEndSession = true })
	g.signIn()
	res := bffServe(g.bff.Logout, bffReq("POST", "/auth/logout", g.jar, map[string]string{"x-qauth-request": "1"}, nil))
	if bodyJSON(t, res)["data"].(map[string]any)["redirectTo"] != "/" || g.signedIn(g.jar) {
		t.Fatal("only the local session ends")
	}
}

func TestBFFLogoutRevokesTheRefreshToken(t *testing.T) {
	g := newBFFRig(t, "sh")
	g.fake.set(func(x *fakeIdP) { x.revocation = true })
	g.signIn()
	res := bffServe(g.bff.Logout, bffReq("POST", "/auth/logout", g.jar, map[string]string{"x-qauth-request": "1"}, nil))
	if res.StatusCode != 200 || len(g.fake.revoked) != 1 || !strings.Contains(g.fake.revoked[0], "token=rt-") || !strings.Contains(g.fake.revoked[0], "token_type_hint=refresh_token") {
		t.Fatalf("%d %v", res.StatusCode, g.fake.revoked)
	}
	// a failing revocation never fails the logout
	h := newBFFRig(t, "")
	h.fake.set(func(x *fakeIdP) { x.revocation = true })
	h.signIn()
	h.fake.srv.Config.Handler = http.NotFoundHandler()
	if r := bffServe(h.bff.Logout, bffReq("POST", "/auth/logout", h.jar, map[string]string{"x-qauth-request": "1"}, nil)); r.StatusCode != 200 {
		t.Fatalf("%d", r.StatusCode)
	}
}

// ---- back-channel logout -------------------------------------------------------------

func postLogout(g *bffRig, token string) *http.Response {
	return bffServe(g.bff.BackChannelLogout, bffReq("POST", "/auth/backchannel-logout", nil,
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, strings.NewReader(url.Values{"logout_token": {token}}.Encode())))
}

func TestBFFBackChannelLogoutGoodToken(t *testing.T) {
	g := newBFFRig(t, "")
	other := newJar()
	g.signIn(signInOpts{sid: "sid-1"})
	g.signIn(signInOpts{sid: "sid-2", browser: other})
	res := postLogout(g, g.fake.logoutToken(nil, "logout+jwt", nil))
	if res.StatusCode != 200 || res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("%d", res.StatusCode)
	}
	if g.signedIn(g.jar) || !g.signedIn(other) {
		t.Fatal("only sid-1 must end")
	}
}

func TestBFFBackChannelLogoutReplay(t *testing.T) {
	g := newBFFRig(t, "")
	g.signIn(signInOpts{sid: "sid-1"})
	tok := g.fake.logoutToken(nil, "logout+jwt", nil)
	if r := postLogout(g, tok); r.StatusCode != 200 {
		t.Fatalf("%d", r.StatusCode)
	}
	g.signIn(signInOpts{sid: "sid-1"})
	if r := postLogout(g, tok); r.StatusCode != 400 {
		t.Fatalf("replay %d", r.StatusCode)
	}
	if !g.signedIn(g.jar) {
		t.Fatal("the replay changed nothing")
	}
	t2 := g.fake.logoutToken(map[string]any{"jti": "same"}, "logout+jwt", nil)
	var wg sync.WaitGroup
	codes := make([]int, 2)
	for i := range codes {
		wg.Add(1)
		go func() { defer wg.Done(); codes[i] = postLogout(g, t2).StatusCode }()
	}
	wg.Wait()
	if !(codes[0] == 200 && codes[1] == 400 || codes[0] == 400 && codes[1] == 200) {
		t.Fatalf("two at once: %v", codes)
	}
}

func TestBFFBackChannelLogoutRefusals(t *testing.T) {
	g := newBFFRig(t, "")
	g.signIn(signInOpts{sid: "sid-1"})
	now := time.Now().Unix()
	rogue := newKey(t, "rogue", jose.RS256)
	bad := map[string]string{
		"wrong aud":               g.fake.logoutToken(map[string]any{"aud": "other-client"}, "logout+jwt", nil),
		"wrong iss":               g.fake.logoutToken(map[string]any{"iss": "https://evil.example"}, "logout+jwt", nil),
		"unpublished key":         g.fake.logoutToken(nil, "logout+jwt", &rogue),
		"an ID token as a logout": g.fake.logoutToken(map[string]any{"events": nil, "nonce": "n"}, "JWT", nil),
		"typ JWT":                 g.fake.logoutToken(nil, "JWT", nil),
		"typ at+jwt":              g.fake.logoutToken(nil, "at+jwt", nil),
		"no typ":                  g.fake.logoutToken(nil, "", nil),
		"no events":               g.fake.logoutToken(map[string]any{"events": nil}, "logout+jwt", nil),
		"other event":             g.fake.logoutToken(map[string]any{"events": map[string]any{"http://example.com/other": map[string]any{}}}, "logout+jwt", nil),
		"with a nonce":            g.fake.logoutToken(map[string]any{"nonce": "n"}, "logout+jwt", nil),
		"no jti":                  g.fake.logoutToken(map[string]any{"jti": nil}, "logout+jwt", nil),
		"no sid and no sub":       g.fake.logoutToken(map[string]any{"sid": nil, "sub": nil}, "logout+jwt", nil),
		"too old":                 g.fake.logoutToken(map[string]any{"iat": now - 3600, "exp": now + 60}, "logout+jwt", nil),
		"from the future":         g.fake.logoutToken(map[string]any{"iat": now + 3600, "exp": now + 7200}, "logout+jwt", nil),
		"expired":                 g.fake.logoutToken(map[string]any{"iat": now - 7200, "exp": now - 3600}, "logout+jwt", nil),
		"not a token":             "abc.def.ghi",
	}
	for name, tok := range bad {
		if r := postLogout(g, tok); r.StatusCode != 400 {
			t.Errorf("%s: %d", name, r.StatusCode)
		}
		if !g.signedIn(g.jar) {
			t.Fatalf("%s: the session must stay", name)
		}
	}
	if r := bffServe(g.bff.BackChannelLogout, bffReq("GET", "/x", nil, nil, nil)); r.StatusCode != 405 {
		t.Errorf("GET %d", r.StatusCode)
	}
	form := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	for name, c := range map[string]struct {
		h    map[string]string
		body string
	}{
		"json":      {map[string]string{"Content-Type": "application/json"}, "{}"},
		"too large": {form, "logout_token=" + strings.Repeat("a", 40_000)},
		"no token":  {form, "x=1"},
	} {
		if r := bffServe(g.bff.BackChannelLogout, bffReq("POST", "/x", nil, c.h, strings.NewReader(c.body))); r.StatusCode != 400 {
			t.Errorf("%s: %d", name, r.StatusCode)
		}
	}
}

func TestBFFBackChannelLogoutBySubAndMismatch(t *testing.T) {
	g := newBFFRig(t, "")
	a2, b := newJar(), newJar()
	g.signIn(signInOpts{sub: "alice", sid: "sid-a1"})
	g.signIn(signInOpts{sub: "alice", sid: "sid-a2", browser: a2})
	g.signIn(signInOpts{sub: "bob", sid: "sid-b", browser: b})
	if r := postLogout(g, g.fake.logoutToken(map[string]any{"sid": "sid-a1", "sub": "bob"}, "logout+jwt", nil)); r.StatusCode != 200 || !g.signedIn(g.jar) {
		t.Fatal("a sid of another person ends nothing")
	}
	if r := postLogout(g, g.fake.logoutToken(map[string]any{"sid": "nobody", "sub": "nobody"}, "logout+jwt", nil)); r.StatusCode != 200 {
		t.Fatalf("unknown is 200: %d", r.StatusCode)
	}
	if r := postLogout(g, g.fake.logoutToken(map[string]any{"sid": nil, "sub": "alice"}, "logout+jwt", nil)); r.StatusCode != 200 {
		t.Fatal(r.StatusCode)
	}
	if g.signedIn(g.jar) || g.signedIn(a2) || !g.signedIn(b) {
		t.Fatal("sub alice ends both of alice's sessions, not bob's")
	}
}

func TestBFFBackChannelLogoutSharedSid(t *testing.T) {
	g := newBFFRig(t, "")
	first := newJar()
	g.signIn(signInOpts{sid: "sid-1", browser: first})
	g.signIn(signInOpts{sid: "sid-1"}) // a new browser, same qAuth session
	if r := postLogout(g, g.fake.logoutToken(nil, "logout+jwt", nil)); r.StatusCode != 200 {
		t.Fatal(r.StatusCode)
	}
	if g.signedIn(first) || g.signedIn(g.jar) {
		t.Fatal("both sessions share the qAuth session: both end")
	}
}

// ---- the rest ---------------------------------------------------------------------------

func TestBFFTwoTabsAndRootHandler(t *testing.T) {
	g := newBFFRig(t, "")
	tab1 := bffServe(g.bff.Login, bffReq("GET", "/auth/login?returnTo=/one", nil, nil, nil))
	tab2 := bffServe(g.bff.Login, bffReq("GET", "/auth/login?returnTo=/two", nil, nil, nil))
	j := newJar()
	j.take(tab1)
	j.take(tab2)
	if len(j.m) != 2 {
		t.Fatalf("two flow cookies expected, got %v", j.m)
	}
	cb1 := g.fake.authorize(tab1.Header.Get("Location"), "", "")
	cb2 := g.fake.authorize(tab2.Header.Get("Location"), "", "")
	r2 := bffServe(g.bff.Callback, bffReq("GET", strings.TrimPrefix(cb2, bffSite), j, nil, nil))
	j.take(r2)
	if r2.Header.Get("Location") != "/two" {
		t.Fatal(r2.Header.Get("Location"))
	}
	r1 := bffServe(g.bff.Callback, bffReq("GET", strings.TrimPrefix(cb1, bffSite), j, nil, nil))
	if r1.Header.Get("Location") != "/one" {
		t.Fatalf("tab 1: %d %s", r1.StatusCode, r1.Header.Get("Location"))
	}
	root := g.bff.Handler("/")
	if r := bffServe(root.ServeHTTP, bffReq("GET", "/login", nil, nil, nil)); r.StatusCode != 302 {
		t.Fatalf("/login %d", r.StatusCode)
	}
	if r := bffServe(root.ServeHTTP, bffReq("GET", "/me", nil, nil, nil)); r.StatusCode != 401 {
		t.Fatalf("/me %d", r.StatusCode)
	}
}

func TestBFFHandlerRoutes(t *testing.T) {
	g := newBFFRig(t, "")
	h := g.bff.Handler("/auth")
	for path, want := range map[string]int{"/auth/login": 302, "/auth/me": 401, "/auth/nope": 404, "/other": 404, "/auth/me/": 401} {
		if r := bffServe(h.ServeHTTP, bffReq("GET", path, nil, nil, nil)); r.StatusCode != want {
			t.Errorf("%s: %d", path, r.StatusCode)
		}
	}
}

func TestBFFRefreshAfterLogoutDoesNotResurrect(t *testing.T) {
	g := newBFFRig(t, "")
	g.signIn()
	g.clk.advance(250)
	g.fake.set(func(x *fakeIdP) { x.refreshDelay = 80 * time.Millisecond })
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = g.bff.GetSession(bffReq("GET", "/x", g.jar, nil, nil)) // refreshing at qAuth
	}()
	time.Sleep(25 * time.Millisecond)
	out := bffServe(g.bff.Logout, bffReq("POST", "/auth/logout", g.jar, map[string]string{"x-qauth-request": "1"}, nil))
	if out.StatusCode != 200 {
		t.Fatal(out.StatusCode)
	}
	<-done
	if g.signedIn(g.jar) || g.store.Len() != callbackMarks {
		t.Fatalf("the refresh brought the session back (store %d)", g.store.Len())
	}
}

type lockingStore struct {
	*MemoryStore
	mu   sync.Mutex
	held []string
}

func (l *lockingStore) Lock(_ context.Context, key string, _ time.Duration) (func(), error) {
	l.mu.Lock()
	l.held = append(l.held, key)
	l.mu.Unlock()
	return func() {}, nil
}

func TestBFFLockingStoreIsUsed(t *testing.T) {
	clk := newBFFClock()
	ls := &lockingStore{MemoryStore: &MemoryStore{Now: clk.now}}
	fake := newFakeIdP(t, "")
	b, err := NewBFF(BFFConfig{Issuer: fake.issuer(), ClientID: bffClient, RedirectURI: bffRedirect, Store: ls, Now: clk.now})
	if err != nil {
		t.Fatal(err)
	}
	g := &bffRig{t: t, fake: fake, clk: clk, bff: b, jar: newJar()}
	g.signIn(signInOpts{sid: "sid-1"})
	has := func(p string) bool {
		for _, k := range ls.held {
			if strings.HasPrefix(k, p) {
				return true
			}
		}
		return false
	}
	if !has("lock:sid:") || !has("lock:sub:") {
		t.Fatalf("indexes not locked: %v", ls.held)
	}
	clk.advance(250)
	g.signedIn(g.jar)
	if !has("lock:" + sha256Hex("x")[:0]) { // any lock
		t.Fatal("no lock")
	}
	found := false
	for _, k := range ls.held {
		if !strings.HasPrefix(k, "lock:sid:") && !strings.HasPrefix(k, "lock:sub:") {
			found = true
		}
	}
	if !found {
		t.Fatal("the refresh was not locked")
	}
}

func TestBFFConfigIsChecked(t *testing.T) {
	base := BFFConfig{Issuer: "https://id.example.com", ClientID: "c", RedirectURI: "https://p.example.com/auth/callback"}
	with := func(f func(*BFFConfig)) error { c := base; f(&c); _, err := NewBFF(c); return err }
	cases := map[string]func(*BFFConfig){
		"issuer":         func(c *BFFConfig) { c.Issuer = "http://id.example.com" },
		"redirect":       func(c *BFFConfig) { c.RedirectURI = "/auth/callback" },
		"openid":         func(c *BFFConfig) { c.Scope = "email" },
		"__Host-path":    func(c *BFFConfig) { c.Cookie = BFFCookie{Name: "__Host-s", Path: "/app"} },
		"__Host-secure":  func(c *BFFConfig) { c.Cookie = BFFCookie{Name: "__Host-s", Insecure: true} },
		"home":           func(c *BFFConfig) { c.DefaultReturnTo = "//evil.com" },
		"names":          func(c *BFFConfig) { c.FlowCookieName = "__Host-session" },
		"client":         func(c *BFFConfig) { c.ClientID = "" },
		"error redirect": func(c *BFFConfig) { c.ErrorRedirect = "https://evil.com" },
	}
	for name, f := range cases {
		if with(f) == nil {
			t.Errorf("%s must be refused", name)
		}
	}
	if err := with(func(c *BFFConfig) {
		c.Issuer, c.RedirectURI, c.Cookie = "http://localhost:9000", "http://localhost:3000/auth/callback", BFFCookie{Insecure: true}
	}); err != nil {
		t.Errorf("localhost development: %v", err)
	}
}

func TestMemoryStore(t *testing.T) {
	clk := newBFFClock()
	s := &MemoryStore{Now: clk.now, MaxEntries: 4}
	ctx := context.Background()
	_ = s.Set(ctx, "a", "1", time.Second)
	if v, ok, _ := s.Get(ctx, "a"); !ok || v != "1" {
		t.Fatal("get")
	}
	clk.advance(2)
	if _, ok, _ := s.Get(ctx, "a"); ok {
		t.Fatal("expired")
	}
	// over the cap: sign-in attempts go before sessions
	for _, k := range []string{"s:1", "s:2", "f:1", "f:2", "f:3"} {
		_ = s.Set(ctx, k, "x", time.Hour)
	}
	if s.Len() > 4 {
		t.Fatalf("len %d", s.Len())
	}
	if _, ok, _ := s.Get(ctx, "s:1"); !ok {
		t.Fatal("a session was evicted before sign-in attempts")
	}
	// churn does not grow the order list without bound
	c := &MemoryStore{Now: clk.now, MaxEntries: 10}
	for i := 0; i < 1000; i++ {
		_ = c.Set(ctx, fmt.Sprintf("k%d", i), "x", time.Hour)
		_ = c.Delete(ctx, fmt.Sprintf("k%d", i))
	}
	if len(c.order) > 100 {
		t.Fatalf("order grew to %d", len(c.order))
	}
}

func TestBFFStoreErrorsAre503(t *testing.T) {
	g := newBFFRig(t, "")
	g.bff.store = failingStore{}
	r := bffServe(g.bff.Login, bffReq("GET", "/auth/login", nil, nil, nil))
	if r.StatusCode != 503 || errCode(t, r) != "STORE_UNAVAILABLE" {
		t.Fatalf("%d", r.StatusCode)
	}
}

type failingStore struct{}

func (failingStore) Get(context.Context, string) (string, bool, error)        { return "", false, errStore }
func (failingStore) Set(context.Context, string, string, time.Duration) error { return errStore }
func (failingStore) Delete(context.Context, string) error                     { return errStore }

var errStore = fmt.Errorf("down")

// flakyStore fails the calls named while the flag is set.
type flakyStore struct {
	SessionStore
	mu         sync.Mutex
	failGet    bool
	failDelete bool
}

func (f *flakyStore) set(get, del bool) {
	f.mu.Lock()
	f.failGet, f.failDelete = get, del
	f.mu.Unlock()
}

func (f *flakyStore) Get(ctx context.Context, k string) (string, bool, error) {
	f.mu.Lock()
	fail := f.failGet
	f.mu.Unlock()
	if fail {
		return "", false, errStore
	}
	return f.SessionStore.Get(ctx, k)
}

func (f *flakyStore) Delete(ctx context.Context, k string) error {
	f.mu.Lock()
	fail := f.failDelete
	f.mu.Unlock()
	if fail {
		return errStore
	}
	return f.SessionStore.Delete(ctx, k)
}

func TestBFFLogoutStoreFailureIs503AndKeepsTheCookie(t *testing.T) {
	g := newBFFRig(t, "")
	fs := &flakyStore{SessionStore: g.store}
	g.bff.store = fs
	g.signIn()
	fs.set(true, false)
	res := bffServe(g.bff.Logout, bffReq("POST", "/auth/logout", g.jar, map[string]string{"x-qauth-request": "1"}, nil))
	if res.StatusCode != 503 || errCode(t, res) != "STORE_UNAVAILABLE" {
		t.Fatalf("%d", res.StatusCode)
	}
	if len(res.Cookies()) != 0 {
		t.Fatal("the cookie must not be cleared")
	}
	fs.set(false, false)
	if !g.signedIn(g.jar) {
		t.Fatal("the session must still be there")
	}
}

func TestBFFLogoutRevokesTheLatestRefreshToken(t *testing.T) {
	g := newBFFRig(t, "sh")
	g.fake.set(func(x *fakeIdP) { x.revocation = true })
	g.signIn()
	first := ""
	g.fake.set(func(x *fakeIdP) {
		for k := range x.refresh {
			first = k
		}
	})
	g.clk.advance(250)
	g.fake.set(func(x *fakeIdP) { x.refreshDelay = 80 * time.Millisecond })
	done := make(chan struct{})
	go func() { defer close(done); _, _ = g.bff.GetSession(bffReq("GET", "/x", g.jar, nil, nil)) }()
	time.Sleep(25 * time.Millisecond)
	out := bffServe(g.bff.Logout, bffReq("POST", "/auth/logout", g.jar, map[string]string{"x-qauth-request": "1"}, nil))
	if out.StatusCode != 200 {
		t.Fatal(out.StatusCode)
	}
	<-done
	g.fake.mu.Lock()
	defer g.fake.mu.Unlock()
	latest := ""
	for k := range g.fake.refresh {
		if k != first {
			latest = k
		}
	}
	if len(g.fake.refresh) != 2 || len(g.fake.revoked) != 1 || !strings.Contains(g.fake.revoked[0], "token="+latest+"&") {
		t.Fatalf("latest %q, revoked %v", latest, g.fake.revoked)
	}
}

type ttlStore struct {
	*MemoryStore
	mu    sync.Mutex
	locks map[string]time.Duration
}

func (l *ttlStore) Lock(_ context.Context, key string, ttl time.Duration) (func(), error) {
	l.mu.Lock()
	l.locks[key] = ttl
	l.mu.Unlock()
	return func() {}, nil
}

func TestBFFBackChannelLockOutlivesTheWorstCase(t *testing.T) {
	clk := newBFFClock()
	ls := &ttlStore{MemoryStore: &MemoryStore{Now: clk.now}, locks: map[string]time.Duration{}}
	fake := newFakeIdP(t, "")
	b, err := NewBFF(BFFConfig{Issuer: fake.issuer(), ClientID: bffClient, RedirectURI: bffRedirect, Store: ls, Now: clk.now})
	if err != nil {
		t.Fatal(err)
	}
	g := &bffRig{t: t, fake: fake, clk: clk, bff: b, jar: newJar()}
	g.signIn(signInOpts{sid: "sid-1"})
	if r := postLogout(g, g.fake.logoutToken(nil, "logout+jwt", nil)); r.StatusCode != 200 {
		t.Fatal(r.StatusCode)
	}
	for k, ttl := range ls.locks {
		switch {
		case strings.HasPrefix(k, "lock:j:") && ttl < 60*time.Second:
			t.Errorf("token-id lock %v", ttl)
		case strings.HasPrefix(k, "lock:sid:") && ttl != 10*time.Second:
			t.Errorf("index lock %v", ttl)
		}
	}
}

func TestBFFBackChannelStoreFailureLeavesTheTokenUsable(t *testing.T) {
	g := newBFFRig(t, "")
	fs := &flakyStore{SessionStore: g.store}
	g.bff.store = fs
	g.signIn(signInOpts{sid: "sid-1"})
	tok := g.fake.logoutToken(nil, "logout+jwt", nil)
	fs.set(false, true)
	if r := postLogout(g, tok); r.StatusCode != 503 {
		t.Fatalf("%d", r.StatusCode)
	}
	fs.set(false, false)
	if r := postLogout(g, tok); r.StatusCode != 200 {
		t.Fatalf("the retry: %d", r.StatusCode)
	}
	if g.signedIn(g.jar) {
		t.Fatal("must be signed out")
	}
}

func TestBFFErrorRedirectKeepsTheFragmentLast(t *testing.T) {
	for target, want := range map[string]string{
		"/failed":         "/failed?error=STATE_MISMATCH",
		"/failed#top":     "/failed?error=STATE_MISMATCH#top",
		"/failed?x=1#top": "/failed?x=1&error=STATE_MISMATCH#top",
	} {
		g := newBFFRig(t, "", func(c *BFFConfig) { c.ErrorRedirect = target })
		r := bffServe(g.bff.Callback, bffReq("GET", "/auth/callback?state=x", nil, nil, nil))
		if r.StatusCode != 302 || r.Header.Get("Location") != want {
			t.Errorf("%s: %d %s", target, r.StatusCode, r.Header.Get("Location"))
		}
	}
}

func TestBFFIndexCapEndsTheOldestSessions(t *testing.T) {
	g := newBFFRig(t, "")
	var jars []*jar
	for i := 0; i < 52; i++ {
		j := newJar()
		jars = append(jars, j)
		g.signIn(signInOpts{sub: "user-1", sid: "sid-shared", browser: j})
	}
	if g.signedIn(jars[0]) || g.signedIn(jars[1]) {
		t.Fatal("the two oldest must have ended")
	}
	if !g.signedIn(jars[2]) || !g.signedIn(jars[51]) {
		t.Fatal("the newest 50 stay")
	}
	n := 0
	g.store.mu.Lock()
	for k := range g.store.m {
		if strings.HasPrefix(k, "s:") {
			n++
		}
	}
	g.store.mu.Unlock()
	if n != 50 {
		t.Fatalf("%d sessions in the store", n)
	}
	if r := postLogout(g, g.fake.logoutToken(map[string]any{"sid": "sid-shared"}, "logout+jwt", nil)); r.StatusCode != 200 {
		t.Fatal(r.StatusCode)
	}
	for i, j := range jars {
		if g.signedIn(j) {
			t.Fatalf("jar %d still signed in", i)
		}
	}
}

// callbackMarks is what a sign-in's callback leaves for a second load of it: two entries that expire by themselves.
const callbackMarks = 2
