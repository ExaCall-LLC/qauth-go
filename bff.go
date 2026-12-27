package qauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The backend-for-frontend kit: sign people in, keep their tokens on YOUR
// server, give the browser one HttpOnly session cookie, and forward the page's
// calls to your product APIs with the person's access token. It is the Go
// twin of the TypeScript SDK's createBff, with the same defaults and answers.
//
//	bff, err := qauth.NewBFF(qauth.BFFConfig{
//		Issuer: "https://acme.qapps.dev", ClientID: "web-client-id",
//		RedirectURI:  "https://portal.example.com/auth/callback",
//		Store:        store, // Redis, a database, ... (MemoryStore is for development only)
//	})
//	mux.Handle("/auth/", bff.Handler("/auth"))        // login, callback, logout, me, backchannel-logout
//	api, err := bff.Forwarder(qauth.ForwardConfig{Mount: "/api", Upstreams: ...})
//	mux.Handle("/api/", api)
//
// Rules: PKCE (S256), state and nonce on every sign-in; the ID token is
// verified (signature, issuer, audience, expiry, nonce) before a session exists;
// a NEW session id at every sign-in (no session fixation); access and refresh
// tokens never reach the browser (only the ID token, as the logout hint);
// "returnTo" is a same-site path only; idle and absolute lifetimes; refresh is
// single-flight per session and keeps the rotated refresh token. See
// docs/backend-for-frontend.md.

const (
	// the back-channel logout token id lock: longer than the worst case of ending sessions, refresh-lock waits included
	bffLogoutLockTTL = 60 * time.Second
	// at most this many sessions per qAuth session and per person; a newer sign-in past it ends the oldest
	bffIndexCap    = 50
	bffLogoutEvent = "http://schemas.openid.net/event/backchannel-logout"
	// the issuer's own small answers (token endpoint, discovery) are never longer than this
	bffMaxAnswer = 1 << 20
)

var bffAuthorizeHints = []string{"prompt", "login_hint", "max_age", "ui_locales", "acr_values"}

var bffSessionID = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// BFFCookie says how the session cookie is written.
type BFFCookie struct {
	// Name defaults to "__Host-session" ("session" when Insecure).
	Name string
	// Path defaults to "/". A __Host- cookie must use "/".
	Path string
	// Insecure drops the Secure attribute: for http://localhost development only.
	Insecure bool
	// SameSite defaults to Lax (the sign-in comes back as a top-level GET).
	SameSite http.SameSite
}

// BFFConfig configures NewBFF. Issuer, ClientID and RedirectURI are required.
type BFFConfig struct {
	// Issuer is your tenant's issuer, e.g. https://acme.qapps.dev.
	Issuer string
	// ClientID is your app's client id.
	ClientID string
	// Deprecated: ClientSecret is ignored and never sent. An app people sign in
	// to has no secret (PKCE protects the sign-in), and qAuth refused to revoke
	// the refresh token at sign-out when one came with the call. Leave it empty.
	ClientSecret string
	// RedirectURI is the callback address registered for the app, absolute
	// (https://, or http:// on localhost).
	RedirectURI string
	// Scope defaults to "openid profile email offline_access" (offline_access
	// gives the refresh token that keeps the session alive).
	Scope string
	// Store is where sessions live. Default: a MemoryStore for development
	// only (a warning is logged when NODE_ENV or GO_ENV says production).
	Store SessionStore
	// Cookie is the session cookie.
	Cookie BFFCookie
	// FlowCookieName is the prefix of the short-lived cookie that binds a
	// sign-in attempt to the browser that began it (one cookie per attempt).
	// Default "__Host-qauth-flow".
	FlowCookieName string
	// IdleTimeout: a session with no request for this long ends. Default 1 hour.
	IdleTimeout time.Duration
	// AbsoluteTimeout: no session lasts longer, however active. Default 12 hours.
	AbsoluteTimeout time.Duration
	// RefreshBefore: renew the access token when it ends within this time. Default 60 seconds.
	RefreshBefore time.Duration
	// DefaultReturnTo is where people land when the sign-in names no (safe)
	// returnTo, and after logout: a same-site path. Default "/".
	DefaultReturnTo string
	// ErrorRedirect is a same-site path to redirect to when sign-in fails (it
	// gets ?error=<code>). Default: a JSON error answer.
	ErrorRedirect string
	// PostLogoutRedirectURI is the registered post-logout address (absolute)
	// for the end-session redirect.
	PostLogoutRedirectURI string
	// CSRFHeader is the header a request that changes something must carry
	// (value "1"). Default "x-qauth-request".
	CSRFHeader string
	// BackChannelMaxAge is the oldest iat a logout token may have. Default 5 minutes.
	BackChannelMaxAge time.Duration
	// Leeway is the clock leeway for tokens. Default 60 seconds.
	Leeway time.Duration
	// Timeout bounds each call to the issuer. Default 10 seconds.
	Timeout time.Duration
	// HTTPClient makes the calls to the issuer (discovery, keys, token, revocation).
	// Default: a client that never follows redirects. Yours must not either.
	HTTPClient *http.Client
	// Now is the clock (tests). Default time.Now.
	Now func() time.Time
}

// BFFProfile holds the profile fields safe to show the page: never a token.
type BFFProfile struct {
	Name          string `json:"name,omitempty"`
	GivenName     string `json:"givenName,omitempty"`
	FamilyName    string `json:"familyName,omitempty"`
	Email         string `json:"email,omitempty"`
	EmailVerified *bool  `json:"emailVerified,omitempty"`
	Picture       string `json:"picture,omitempty"`
	Locale        string `json:"locale,omitempty"`
}

// BFFSession is the signed-in person, for your own server code. The access
// token is behind a method: it never ends up in a JSON encoding or a log line
// of the session (fmt, slog).
type BFFSession struct {
	Subject string
	Issuer  string
	// SessionID is the sign-in session's id at qAuth (from the ID token), when it names one.
	SessionID string
	Profile   BFFProfile
	CreatedAt time.Time
	// ExpiresAt is when the session ends whatever happens (the absolute lifetime).
	ExpiresAt time.Time

	accessToken string
}

// AccessToken is the person's access token (fresh when the session was read
// with GetSession). Never send it to the browser.
func (s *BFFSession) AccessToken() string { return s.accessToken }

// String and GoString never show the token.
func (s BFFSession) String() string {
	return "qauth.BFFSession{Subject: " + s.Subject + ", ExpiresAt: " + s.ExpiresAt.Format(time.RFC3339) + "}"
}
func (s BFFSession) GoString() string { return s.String() }

// LogValue keeps the token out of structured logs.
func (s BFFSession) LogValue() slog.Value {
	return slog.GroupValue(slog.String("subject", s.Subject), slog.Time("expiresAt", s.ExpiresAt))
}

type bffRec struct {
	V       int        `json:"v"`
	Sub     string     `json:"sub"`
	Iss     string     `json:"iss"`
	Sid     string     `json:"sid,omitempty"`
	Profile BFFProfile `json:"profile"`
	At      string     `json:"at"`
	AtExp   int64      `json:"atExp"`
	Rt      string     `json:"rt,omitempty"`
	// Idt is kept only to be the end-session redirect's id_token_hint: it goes with the session.
	Idt     string `json:"idt,omitempty"`
	Created int64  `json:"created"`
	AbsExp  int64  `json:"absExp"`
}

type bffFlow struct {
	Verifier string `json:"verifier"`
	Nonce    string `json:"nonce"`
	ReturnTo string `json:"returnTo"`
}

type bffDisc struct {
	authorization, token, endSession, revocation string
}

// BFF is the backend-for-frontend kit. It is safe for concurrent use.
type BFF struct {
	cfg      BFFConfig
	issuer   string
	store    SessionStore
	locker   LockingStore
	verifier *Verifier
	hc       *http.Client
	session  cookieSpec
	flow     cookieSpec
	csrf     string
	scope    string
	idle     time.Duration
	absolute time.Duration
	skew     time.Duration
	home     string
	timeout  time.Duration
	bcMaxAge time.Duration
	leeway   time.Duration
	queue    keyedMutex
	mu       sync.Mutex
	failed   map[string]time.Time
	disc     *bffDisc
	discAt   time.Time
	nowFn    func() time.Time
}

type ctxBFFSession struct{}

// SessionFrom is the session RequireSession put on the request's context.
func SessionFrom(ctx context.Context) (*BFFSession, bool) {
	s, ok := ctx.Value(ctxBFFSession{}).(*BFFSession)
	return s, ok && s != nil
}

// NewBFF checks the configuration and returns the kit. Nothing is fetched until the first request.
func NewBFF(cfg BFFConfig) (*BFF, error) {
	if cfg.Issuer == "" || !secureURL(cfg.Issuer) {
		return nil, errors.New("qauth: BFFConfig.Issuer must be an https:// address (http:// only for localhost)")
	}
	if cfg.ClientID == "" {
		return nil, errors.New("qauth: BFFConfig.ClientID is required")
	}
	if cfg.RedirectURI == "" || !secureURL(cfg.RedirectURI) {
		return nil, errors.New("qauth: BFFConfig.RedirectURI must be an absolute https:// address (http:// only for localhost)")
	}
	b := &BFF{cfg: cfg, issuer: cfg.Issuer, failed: map[string]time.Time{}}
	b.nowFn = cfg.Now
	if b.nowFn == nil {
		b.nowFn = time.Now
	}
	b.timeout = orDefault(cfg.Timeout, 10*time.Second)
	b.idle = orDefault(cfg.IdleTimeout, time.Hour)
	b.absolute = orDefault(cfg.AbsoluteTimeout, 12*time.Hour)
	b.skew = orDefault(cfg.RefreshBefore, 60*time.Second)
	b.bcMaxAge = orDefault(cfg.BackChannelMaxAge, 5*time.Minute)
	b.leeway = orDefault(cfg.Leeway, 60*time.Second)
	b.scope = cfg.Scope
	if b.scope == "" {
		b.scope = "openid profile email offline_access"
	}
	if !slices.Contains(strings.Fields(b.scope), "openid") {
		return nil, errors.New("qauth: BFFConfig.Scope must include openid")
	}
	home := cfg.DefaultReturnTo
	if home == "" {
		home = "/"
	}
	b.home = SafeReturnTo(home, "")
	if b.home == "" {
		return nil, errors.New("qauth: BFFConfig.DefaultReturnTo must be a path on your site, like /")
	}
	if cfg.ErrorRedirect != "" && SafeReturnTo(cfg.ErrorRedirect, "") == "" {
		return nil, errors.New("qauth: BFFConfig.ErrorRedirect must be a path on your site")
	}
	if cfg.PostLogoutRedirectURI != "" && !secureURL(cfg.PostLogoutRedirectURI) {
		return nil, errors.New("qauth: BFFConfig.PostLogoutRedirectURI must be an absolute https:// address")
	}
	b.csrf = strings.ToLower(cfg.CSRFHeader)
	if b.csrf == "" {
		b.csrf = "x-qauth-request"
	}
	secure := !cfg.Cookie.Insecure
	sc := cookieSpec{Name: cfg.Cookie.Name, Path: cfg.Cookie.Path, Secure: secure, SameSite: cfg.Cookie.SameSite}
	if sc.Name == "" {
		sc.Name = "__Host-session"
		if !secure {
			sc.Name = "session"
		}
	}
	if sc.Path == "" {
		sc.Path = "/"
	}
	if sc.SameSite == 0 {
		sc.SameSite = http.SameSiteLaxMode
	}
	fc := cookieSpec{Name: cfg.FlowCookieName, Path: "/", Secure: secure, SameSite: http.SameSiteLaxMode}
	if fc.Name == "" {
		fc.Name = "__Host-qauth-flow"
		if !secure {
			fc.Name = "qauth-flow"
		}
	}
	if err := sc.check("BFFConfig session cookie"); err != nil {
		return nil, err
	}
	if err := fc.check("BFFConfig flow cookie"); err != nil {
		return nil, err
	}
	if sc.Name == fc.Name {
		return nil, errors.New("qauth: the session and flow cookies need different names")
	}
	b.session, b.flow = sc, fc
	if cfg.ClientSecret != "" {
		slog.Warn("qauth bff: BFFConfig.ClientSecret is ignored and never sent: an app people sign in to has no secret. Remove it.")
	}
	b.hc = cfg.HTTPClient
	if b.hc == nil {
		b.hc = &http.Client{CheckRedirect: noRedirect}
	}
	if cfg.Store != nil {
		b.store = cfg.Store
	} else {
		b.store = &MemoryStore{Now: b.nowFn}
		if os.Getenv("NODE_ENV") == "production" || os.Getenv("GO_ENV") == "production" {
			slog.Warn("qauth bff: using the in-memory session store. It is for development only: give BFFConfig.Store a real store (Redis, a database).")
		}
	}
	b.locker, _ = b.store.(LockingStore)
	v, err := NewVerifier(VerifierConfig{Issuers: []string{cfg.Issuer}, ClientIDs: []string{cfg.ClientID}, Leeway: b.leeway, HTTPClient: b.hc, FetchTimeout: b.timeout, Now: b.nowFn})
	if err != nil {
		return nil, err
	}
	b.verifier = v
	return b, nil
}

func (b *BFF) now() time.Time { return b.nowFn() }
func (b *BFF) nowMs() int64   { return b.nowFn().UnixMilli() }

// ---- sign in -----------------------------------------------------------------

// LoginOptions are the optional parts of LoginWith.
type LoginOptions struct {
	// ReturnTo overrides ?returnTo=; it must be a same-site path or it is ignored.
	ReturnTo string
	// AuthorizeParams may carry prompt, login_hint, max_age, ui_locales, acr_values.
	AuthorizeParams map[string]string
}

// Login starts a sign-in (GET): it stores the PKCE verifier, state and nonce on
// the server, binds the attempt to this browser with a short-lived cookie and
// redirects to qAuth. ?returnTo= must be a same-site path, else it is ignored.
func (b *BFF) Login(w http.ResponseWriter, r *http.Request) {
	if err := b.LoginWith(w, r, LoginOptions{}); err != nil {
		bffEnvelope(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Something went wrong.", nil)
	}
}

// LoginWith is Login with options. It answers an error only for a mistake in
// the options (nothing was written then).
func (b *BFF) LoginWith(w http.ResponseWriter, r *http.Request, o LoginOptions) error {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		bffEnvelope(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.", map[string]string{"Allow": "GET"})
		return nil
	}
	for k := range o.AuthorizeParams {
		if !slices.Contains(bffAuthorizeHints, k) {
			return fmt.Errorf("qauth: LoginOptions.AuthorizeParams may only carry %s", strings.Join(bffAuthorizeHints, ", "))
		}
	}
	d, err := b.discovery(r.Context())
	if err != nil {
		b.fail(w, err)
		return nil
	}
	asked := o.ReturnTo
	if asked == "" {
		asked = r.URL.Query().Get("returnTo")
	}
	f := bffFlow{Verifier: randomToken(32), Nonce: randomToken(24), ReturnTo: SafeReturnTo(asked, b.home)}
	state := randomToken(32)
	fb, _ := json.Marshal(f)
	if err := b.store.Set(r.Context(), "f:"+sha256Hex(state), string(fb), 10*time.Minute); err != nil {
		b.fail(w, storeErr(err))
		return nil
	}
	u, err := url.Parse(d.authorization)
	if err != nil {
		b.fail(w, tokenErr(CodeKeysUnavailable, "qAuth's sign-in settings are not usable.", err))
		return nil
	}
	q := u.Query()
	for k, v := range o.AuthorizeParams {
		q.Set(k, v)
	}
	q.Set("response_type", "code")
	q.Set("client_id", b.cfg.ClientID)
	q.Set("redirect_uri", b.cfg.RedirectURI)
	q.Set("scope", b.scope)
	q.Set("state", state)
	q.Set("nonce", f.Nonce)
	q.Set("code_challenge", base64.RawURLEncoding.EncodeToString(sha256Raw(f.Verifier)))
	q.Set("code_challenge_method", "S256")
	u.RawQuery = q.Encode()
	b.flowFor(state).set(w, state, 600)
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, u.String(), http.StatusFound)
	return nil
}

// flowFor is the flow cookie of one attempt: its name carries a short hash of
// the state, so two tabs signing in don't clash.
func (b *BFF) flowFor(state string) cookieSpec {
	c := b.flow
	c.Name = c.Name + "-" + sha256Hex(state)[:12]
	return c
}

var bffStateRe = regexp.MustCompile(`^[A-Za-z0-9_-]{20,128}$`)

// Callback is the redirect address's handler: it checks state (against the
// cookie and the stored attempt, once), exchanges the code, verifies the ID
// token, starts a NEW session (an old session cookie is ended, never adopted)
// and redirects to the safe returnTo.
func (b *BFF) Callback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		bffEnvelope(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.", map[string]string{"Allow": "GET"})
		return
	}
	ctx := r.Context()
	q := r.URL.Query()
	state := q.Get("state")
	var flowSpec cookieSpec
	bound := ""
	if bffStateRe.MatchString(state) {
		flowSpec = b.flowFor(state)
		if c, err := r.Cookie(flowSpec.Name); err == nil {
			bound = c.Value
		}
	} else {
		flowSpec = b.flow
	}
	fail := func(status int, code, message string) { b.signInFailed(w, r, flowSpec, status, code, message) }
	if !bffStateRe.MatchString(state) || bound == "" || !sameString(state, bound) {
		fail(400, "STATE_MISMATCH", "This sign-in was not started in this browser. Please try again.")
		return
	}
	h := sha256Hex(state)
	key, underway, outcome := "f:"+h, "f:u:"+h, "f:o:"+h
	raw, ok, err := b.store.Get(ctx, key)
	if err == nil && ok { // an attempt works once
		// said before it is taken: a load that finds the attempt gone finds this
		_ = b.store.Set(ctx, underway, "1", callbackKeep)
		raw, ok, err = b.take(ctx, key)
	}
	if err != nil {
		b.fail(w, storeErr(err))
		return
	}
	var flow bffFlow
	if !ok || json.Unmarshal([]byte(raw), &flow) != nil {
		b.secondLoad(w, r, flowSpec, underway, outcome)
		return
	}
	// The attempt is this load's alone now. A browser that drops it for a second
	// load must not stop it: the second one waits for what comes of it.
	ctx, stop := context.WithTimeout(context.WithoutCancel(ctx), callbackKeep)
	defer stop()
	r = r.WithContext(ctx)
	signedIn := false
	defer func() {
		if !signedIn {
			_ = b.store.Set(context.WithoutCancel(ctx), outcome, "{}", callbackKeep)
		}
	}()
	if e := q.Get("error"); e != "" {
		fail(400, "SIGN_IN_REFUSED", "qAuth did not sign you in ("+cleanCode(e)+").")
		return
	}
	code := q.Get("code")
	if code == "" || len(code) > 2048 {
		fail(400, "BAD_CALLBACK", "The sign-in answer has no code.")
		return
	}
	status, tokens, err := b.tokenCall(ctx, url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {b.cfg.RedirectURI}, "code_verifier": {flow.Verifier}})
	if err != nil {
		fail(502, "ISSUER_UNAVAILABLE", "qAuth could not be reached. Please try again.")
		return
	}
	if status >= http.StatusInternalServerError || status == http.StatusTooManyRequests {
		// qAuth's own trouble, not the code's
		fail(503, "ISSUER_UNAVAILABLE", "qAuth could not be reached. Please try again.")
		return
	}
	if status != http.StatusOK {
		fail(400, "CODE_REFUSED", "qAuth refused the sign-in code. Please try again.")
		return
	}
	at, _ := tokens["access_token"].(string)
	idt, _ := tokens["id_token"].(string)
	if at == "" || idt == "" {
		fail(502, "BAD_TOKEN_ANSWER", "qAuth's answer had no access token and ID token.")
		return
	}
	if tt, ok := tokens["token_type"].(string); ok && !strings.EqualFold(tt, "bearer") {
		fail(502, "BAD_TOKEN_ANSWER", "qAuth's answer is not a bearer token.")
		return
	}
	claims, err := b.verifier.VerifySigned(ctx, idt, b.cfg.ClientID, []string{"", "jwt"})
	if err != nil {
		var e *Error
		if errors.As(err, &e) && e.Status == http.StatusServiceUnavailable {
			fail(503, "ISSUER_UNAVAILABLE", "qAuth could not be reached. Please try again.")
		} else {
			fail(400, "ID_TOKEN_REFUSED", "The ID token was refused.")
		}
		return
	}
	aud, _ := audiences(claims)
	azp, hasAzp := claims["azp"]
	if (len(aud) > 1 && azp != b.cfg.ClientID) || (hasAzp && azp != b.cfg.ClientID) {
		fail(400, "ID_TOKEN_REFUSED", "The ID token was refused.")
		return
	}
	if _, ok := claims["events"]; ok {
		fail(400, "ID_TOKEN_REFUSED", "The ID token was refused.")
		return
	}
	if n, _ := claims["nonce"].(string); n == "" || !sameString(n, flow.Nonce) {
		fail(400, "NONCE_MISMATCH", "The sign-in answer does not match this sign-in. Please try again.")
		return
	}
	sub, _ := claims["sub"].(string)
	if sub == "" {
		fail(400, "ID_TOKEN_REFUSED", "The ID token names no person.")
		return
	}
	// session fixation: whatever session cookie the browser sent is ended, and a new id is made
	if c, err := r.Cookie(b.session.Name); err == nil && bffSessionID.MatchString(c.Value) {
		if err := b.end(ctx, sha256Hex(c.Value)); err != nil { // the sign-in goes on either way
			slog.Warn("qauth bff: the session store failed, so the old session was not ended at sign-in")
		}
	}
	now := b.nowMs()
	sid, _ := claims["sid"].(string)
	rec := &bffRec{
		V: 1, Sub: sub, Iss: b.issuer, Sid: sid, Profile: profileOf(claims), At: at, AtExp: now + expiresIn(tokens)*1000,
		Idt: idt, Created: now, AbsExp: now + b.absolute.Milliseconds(),
	}
	rec.Rt, _ = tokens["refresh_token"].(string)
	id := randomToken(32)
	if err := b.create(ctx, sha256Hex(id), rec); err != nil {
		b.fail(w, storeErr(err))
		return
	}
	signedIn = true
	done, _ := json.Marshal(callbackOutcome{ReturnTo: &flow.ReturnTo, Session: sha256Hex(id)})
	_ = b.store.Set(ctx, outcome, string(done), callbackKeep)
	b.session.set(w, id, int(b.absolute/time.Second))
	flowSpec.clear(w)
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, SafeReturnTo(flow.ReturnTo, b.home), http.StatusFound)
}

// callbackKeep is how long a callback's marks are kept, and callbackWait how
// long a second load of it waits for the first.
const callbackKeep = time.Minute

var callbackWait = 5 * time.Second

// callbackOutcome is what came of a callback: where the person wanted to go
// when it signed them in, nothing when it did not.
type callbackOutcome struct {
	ReturnTo *string `json:"r,omitempty"`
	Session  string  `json:"s,omitempty"` // the new session, hashed
}

// take reads a value and deletes it, so that of two callers only one gets it.
func (b *BFF) take(ctx context.Context, key string) (value string, ok bool, err error) {
	if t, is := b.store.(TakingStore); is {
		return t.Take(ctx, key)
	}
	err = b.indexed(ctx, key, func() error {
		var err error
		if value, ok, err = b.store.Get(ctx, key); err != nil || !ok {
			return err
		}
		_ = b.store.Delete(ctx, key) // it expires, and qAuth takes a code once
		return nil
	})
	return value, ok, err
}

// secondLoad answers a callback whose attempt another load has: the same
// browser (its cookie was checked), so where the person wanted to go, but only
// if that load signed them in. It sets no cookie: the session is the first
// load's to give.
func (b *BFF) secondLoad(w http.ResponseWriter, r *http.Request, flow cookieSpec, underway, outcome string) {
	ctx := r.Context()
	for end := time.Now().Add(callbackWait); ; {
		raw, ok, err := b.store.Get(ctx, outcome)
		if err != nil {
			b.fail(w, storeErr(err))
			return
		}
		if ok {
			var o callbackOutcome
			if json.Unmarshal([]byte(raw), &o) == nil && o.ReturnTo != nil {
				// an earlier session on this browser that still works (ending
				// it may have failed): not sent on into it
				old, err := b.load(ctx, r, true)
				if err != nil {
					b.fail(w, err)
					return
				}
				if old != nil && old.h != o.Session {
					break
				}
				w.Header().Set("Cache-Control", "no-store")
				http.Redirect(w, r, SafeReturnTo(*o.ReturnTo, b.home), http.StatusFound)
				return
			}
			break
		}
		if _, on, err := b.store.Get(ctx, underway); err != nil || !on {
			break
		}
		if time.Now().After(end) {
			// still running: its cookie stays, so a reload can still find the outcome
			flow = cookieSpec{}
			break
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(100 * time.Millisecond):
		}
	}
	if e := r.URL.Query().Get("error"); e != "" {
		b.signInFailed(w, r, flow, 400, "SIGN_IN_REFUSED", "qAuth did not sign you in ("+cleanCode(e)+").")
		return
	}
	b.signInFailed(w, r, flow, 400, "STATE_EXPIRED", "This sign-in expired or was already used. Please try again.")
}

func cleanCode(s string) string {
	var sb strings.Builder
	for _, c := range s {
		if c < 128 && (c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '-') {
			sb.WriteRune(c)
		}
	}
	out := sb.String()
	if len(out) > 40 {
		out = out[:40]
	}
	return out
}

func (b *BFF) signInFailed(w http.ResponseWriter, r *http.Request, flow cookieSpec, status int, code, message string) {
	if flow.Name != "" { // none: the attempt's cookie is left as it is
		flow.clear(w)
	}
	if e := b.cfg.ErrorRedirect; e != "" {
		w.Header().Set("Cache-Control", "no-store")
		target := SafeReturnTo(e, "/")
		if u, err := url.Parse(target); err == nil { // error= goes into the query, before any #fragment
			if u.RawQuery != "" {
				u.RawQuery += "&"
			}
			u.RawQuery += "error=" + url.QueryEscape(code)
			target = u.String()
		}
		http.Redirect(w, r, target, http.StatusFound)
		return
	}
	bffEnvelope(w, status, code, message, nil)
}

// fail answers an *Error with qAuth's envelope; anything else is a 502.
func (b *BFF) fail(w http.ResponseWriter, err error) {
	var e *Error
	if errors.As(err, &e) {
		status := e.Status
		if status == 0 {
			status = http.StatusBadGateway
		}
		msg := e.Message
		if status == http.StatusUnauthorized {
			msg = "Please sign in."
		}
		h := map[string]string{}
		if e.RetryAfter > 0 {
			h["Retry-After"] = strconv.Itoa(int((e.RetryAfter + time.Second - 1) / time.Second))
		}
		bffEnvelope(w, status, e.Code, msg, h)
		return
	}
	bffEnvelope(w, http.StatusBadGateway, "ISSUER_UNAVAILABLE", "qAuth could not be reached.", nil)
}

func storeErr(err error) error {
	slog.Warn("qauth bff: the session store failed") // never the error itself: it may name keys or values
	return &Error{Status: http.StatusServiceUnavailable, Code: "STORE_UNAVAILABLE", Message: "The session store is not available. Please try again.", Err: err}
}

// ---- the session ---------------------------------------------------------------

// GetSession answers the signed-in person, or nil (no cookie, unknown, idle,
// past its absolute lifetime, or qAuth refused the refresh token). The access
// token is renewed first when it is about to end; an *Error with status 503 when
// it ended and qAuth can't be reached (the session is kept).
func (b *BFF) GetSession(r *http.Request) (*BFFSession, error) {
	l, err := b.load(r.Context(), r, false)
	if err != nil || l == nil {
		return nil, err
	}
	rec, err := b.fresh(r.Context(), l.h, l.rec, "")
	if err != nil || rec == nil {
		return nil, err
	}
	return sessionOf(rec), nil
}

// GetSessionNoRefresh is GetSession without renewing the access token (it
// answers what is stored): for pages that only show who is signed in.
func (b *BFF) GetSessionNoRefresh(r *http.Request) (*BFFSession, error) {
	l, err := b.load(r.Context(), r, false)
	if err != nil || l == nil {
		return nil, err
	}
	return sessionOf(l.rec), nil
}

// RequireSession is middleware: a request without a session gets 401 (the page
// goes to the login), otherwise the session is on the context (SessionFrom).
func (b *BFF) RequireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, err := b.GetSession(r)
		if err != nil {
			b.fail(w, err)
			return
		}
		if s == nil {
			bffEnvelope(w, http.StatusUnauthorized, "UNAUTHORIZED", "Please sign in.", nil)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxBFFSession{}, s)))
	})
}

// AccessTokenFor answers a fresh access token for this request's session, or ""
// when signed out. With rejected (a token the API refused with 401) the token
// is renewed once more even though it looked fine.
func (b *BFF) AccessTokenFor(r *http.Request, rejected string) (string, error) {
	l, err := b.load(r.Context(), r, false)
	if err != nil || l == nil {
		return "", err
	}
	rec, err := b.fresh(r.Context(), l.h, l.rec, rejected)
	if err != nil || rec == nil {
		return "", err
	}
	return rec.At, nil
}

// Me answers who is signed in, safe fields only (never a token); 401 when nobody is.
func (b *BFF) Me(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		bffEnvelope(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.", map[string]string{"Allow": "GET"})
		return
	}
	s, err := b.GetSessionNoRefresh(r)
	if err != nil {
		b.fail(w, err)
		return
	}
	if s == nil {
		bffEnvelope(w, http.StatusUnauthorized, "UNAUTHORIZED", "Please sign in.", nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "status": 200, "data": map[string]any{
		"authenticated": true, "subject": s.Subject, "profile": s.Profile, "expiresAt": s.ExpiresAt.UTC().Format(time.RFC3339Nano),
	}})
}

// ---- sign out ------------------------------------------------------------------

// Logout ends the session here and answers {"data":{"redirectTo": ...}}:
// qAuth's end-session address when its discovery offers one, else
// DefaultReturnTo. POST with the CSRF header only (a link on another site
// cannot sign people out).
//
// The end-session address carries id_token_hint (the person's ID token),
// client_id, state and, if configured, post_logout_redirect_uri. The BROWSER
// has to follow it: qAuth's own sign-in cookie lives in the browser, and qAuth
// ends the sign-in (and tells the person's other apps) only when the hint
// verifies. An ID token is not a credential for any API; it is kept in the
// session only for this redirect and goes with the session.
func (b *BFF) Logout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		bffEnvelope(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.", map[string]string{"Allow": "POST"})
		return
	}
	if r.Header.Get(b.csrf) != "1" {
		bffEnvelope(w, http.StatusForbidden, "FORBIDDEN", "Missing the "+b.csrf+" header.", nil)
		return
	}
	ctx := r.Context()
	l, err := b.load(ctx, r, true)
	if err != nil { // the store could not be read: nothing was ended, so say so and keep the cookie
		b.fail(w, err)
		return
	}
	if l != nil {
		// the record is read again under the refresh queue and lock, so a refresh that just rotated the refresh token is the one revoked
		// revoked as soon as the record is gone, before the tidying up: a store that hangs there can't delay it
		revoked := false
		revoke := func(rec *bffRec) {
			if rec.Rt == "" {
				return
			}
			revoked = true
			// the session is deleted by now: a browser that goes away must not keep the token alive
			b.revoke(context.WithoutCancel(ctx), rec.Rt)
		}
		last, err := b.endRec(ctx, l.h, revoke)
		if err != nil {
			b.fail(w, storeErr(err))
			return
		}
		if last == nil {
			last = l.rec
		}
		l.rec = last
		if !revoked {
			revoke(l.rec)
		}
	}
	redirectTo := b.home
	if d, err := b.discovery(ctx); err == nil && d.endSession != "" {
		if u, err := url.Parse(d.endSession); err == nil {
			q := u.Query()
			if l != nil && l.rec.Idt != "" {
				q.Set("id_token_hint", l.rec.Idt)
			}
			q.Set("client_id", b.cfg.ClientID)
			if b.cfg.PostLogoutRedirectURI != "" {
				q.Set("post_logout_redirect_uri", b.cfg.PostLogoutRedirectURI)
			}
			q.Set("state", randomToken(16))
			u.RawQuery = q.Encode()
			redirectTo = u.String()
		}
	}
	b.session.clear(w)
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "status": 200, "data": map[string]any{"redirectTo": redirectTo}})
}

// revoke tells qAuth (RFC 7009) the refresh token is finished. Best effort:
// logout never waits long on it or fails because of it, but says so in the log.
func (b *BFF) revoke(ctx context.Context, rt string) {
	const failed = "qauth bff: the refresh token was not revoked at sign-out"
	d, err := b.discovery(ctx)
	if err != nil {
		slog.Warn(failed, "reason", "qAuth's sign-in settings could not be read")
		return
	}
	if d.revocation == "" {
		return
	}
	req, cancel, err := b.formRequest(ctx, d.revocation, url.Values{"token": {rt}, "token_type_hint": {"refresh_token"}}, 3*time.Second)
	if err != nil {
		slog.Warn(failed, "reason", "the request could not be made")
		return
	}
	defer cancel()
	res, err := b.hc.Do(req)
	if err != nil { // never the error itself: it may carry what was sent
		slog.Warn(failed, "reason", "qAuth could not be reached")
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
	res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode > 299 {
		slog.Warn(failed, "status", res.StatusCode)
	}
}

// BackChannelLogout is OpenID Connect Back-Channel Logout: qAuth POSTs
// logout_token=... here when a sign-in session ends. The token is verified
// (signature, issuer, audience = your client, typ logout+jwt, the logout
// event, no nonce, iat fresh, jti never seen before) and the matching sessions
// end (by sid, else by sub). It answers 200, also when no session matched; 400
// for a token that is not valid.
func (b *BFF) BackChannelLogout(w http.ResponseWriter, r *http.Request) {
	bad := func(why string) {
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_request", "error_description": why})
	}
	if r.Method != http.MethodPost {
		bffEnvelope(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.", map[string]string{"Allow": "POST"})
		return
	}
	if !strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/x-www-form-urlencoded") {
		bad("Send logout_token as a form.")
		return
	}
	body, err := readCapped(r, 16*1024)
	if err != nil {
		bad("Too large.")
		return
	}
	form, _ := url.ParseQuery(string(body))
	token := form.Get("logout_token")
	if token == "" {
		bad("No logout_token.")
		return
	}
	ctx := r.Context()
	c, err := b.verifier.VerifySigned(ctx, token, b.cfg.ClientID, []string{"logout+jwt"})
	if err != nil {
		var e *Error
		if errors.As(err, &e) && e.Status == http.StatusServiceUnavailable {
			bffEnvelope(w, http.StatusServiceUnavailable, "KEYS_UNAVAILABLE", "Try again.", map[string]string{"Retry-After": "5"})
			return
		}
		bad("The logout token is not valid.")
		return
	}
	if ev, ok := c["events"].(map[string]any); !ok {
		bad("Not a logout event.")
		return
	} else if _, ok := ev[bffLogoutEvent]; !ok {
		bad("Not a logout event.")
		return
	}
	if _, ok := c["nonce"]; ok {
		bad("A logout token has no nonce.")
		return
	}
	sid, _ := c["sid"].(string)
	sub, _ := c["sub"].(string)
	if sid == "" && sub == "" {
		bad("The logout token names no session or person.")
		return
	}
	iat, ok, _ := numericDate(c, "iat")
	now := b.now()
	if !ok || iat.After(now.Add(b.leeway)) || iat.Before(now.Add(-b.bcMaxAge)) {
		bad("The logout token is too old.")
		return
	}
	jti, _ := c["jti"].(string)
	if jti == "" || len(jti) > 512 {
		bad("The logout token has no jti.")
		return
	}
	jkey := "j:" + sha256Hex(b.issuer+"\n"+jti)
	seen := false
	// the token id is recorded only after the sessions ended: a store failure
	// answers 503 and the retry of the same token still works
	err = b.indexedFor(ctx, jkey, bffLogoutLockTTL, func() error {
		if _, ok, err := b.store.Get(ctx, jkey); err != nil {
			return err
		} else if ok {
			seen = true
			return nil
		}
		var err error
		if sid != "" {
			err = b.endBySid(ctx, sid, sub)
		} else {
			err = b.endBySub(ctx, sub)
		}
		if err != nil {
			return err
		}
		return b.store.Set(ctx, jkey, "1", 2*b.bcMaxAge+b.leeway)
	})
	if err != nil {
		b.fail(w, storeErr(err))
		return
	}
	if seen {
		bad("This logout token was already used.")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
}

// ---- routing -------------------------------------------------------------------

// Handler serves the five routes under basePath (default "/auth"): GET /login,
// GET /callback, POST /logout, GET /me, POST /backchannel-logout. The
// RedirectURI must be basePath + "/callback".
func (b *BFF) Handler(basePath string) http.Handler {
	trimmed := strings.Trim(basePath, "/")
	if basePath == "" {
		trimmed = "auth"
	}
	base := ""
	if trimmed != "" {
		base = "/" + trimmed
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimRight(r.URL.Path, "/")
		if p == "" {
			p = "/"
		}
		switch p {
		case base + "/login":
			b.Login(w, r)
		case base + "/callback":
			b.Callback(w, r)
		case base + "/logout":
			b.Logout(w, r)
		case base + "/me":
			b.Me(w, r)
		case base + "/backchannel-logout":
			b.BackChannelLogout(w, r)
		default:
			bffEnvelope(w, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Not found.", nil)
		}
	})
}

// ---- internals -----------------------------------------------------------------

func (b *BFF) discovery(ctx context.Context) (*bffDisc, error) {
	b.mu.Lock()
	if b.disc != nil && b.now().Sub(b.discAt) < time.Hour {
		d := b.disc
		b.mu.Unlock()
		return d, nil
	}
	b.mu.Unlock()
	unusable := func(cause error) error {
		return tokenErr(CodeKeysUnavailable, "Could not read qAuth's sign-in settings. Please try again.", cause)
	}
	var doc map[string]any
	rctx, cancel := context.WithTimeout(ctx, b.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodGet, strings.TrimSuffix(b.issuer, "/")+"/.well-known/openid-configuration", nil)
	if err != nil {
		return nil, unusable(err)
	}
	req.Header.Set("Accept", "application/json")
	res, err := b.hc.Do(req)
	if err != nil {
		return nil, unusable(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, unusable(fmt.Errorf("discovery answered HTTP %d", res.StatusCode))
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, bffMaxAnswer)).Decode(&doc); err != nil {
		return nil, unusable(err)
	}
	ok := func(k string) string {
		s, _ := doc[k].(string)
		if s != "" && secureURL(s) {
			return s
		}
		return ""
	}
	d := &bffDisc{authorization: ok("authorization_endpoint"), token: ok("token_endpoint"), endSession: ok("end_session_endpoint"), revocation: ok("revocation_endpoint")}
	if doc["issuer"] != b.issuer || d.authorization == "" || d.token == "" {
		return nil, tokenErr(CodeKeysUnavailable, "qAuth's sign-in settings are not usable.", nil)
	}
	b.mu.Lock()
	b.disc, b.discAt = d, b.now()
	b.mu.Unlock()
	return d, nil
}

// formRequest builds a form POST to a qAuth endpoint, naming the client. An app
// people sign in to has no secret, so none is sent.
func (b *BFF) formRequest(ctx context.Context, endpoint string, form url.Values, timeout time.Duration) (*http.Request, context.CancelFunc, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	form.Set("client_id", b.cfg.ClientID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		cancel()
		return nil, nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	return req, cancel, nil
}

// tokenCall is a call to the token endpoint.
func (b *BFF) tokenCall(ctx context.Context, form url.Values) (int, map[string]any, error) {
	d, err := b.discovery(ctx)
	if err != nil {
		return 0, nil, err
	}
	req, cancel, err := b.formRequest(ctx, d.token, form, b.timeout)
	if err != nil {
		return 0, nil, err
	}
	defer cancel()
	res, err := b.hc.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	out := map[string]any{}
	dec := json.NewDecoder(io.LimitReader(res.Body, bffMaxAnswer))
	dec.UseNumber()
	_ = dec.Decode(&out)
	if out == nil {
		out = map[string]any{}
	}
	return res.StatusCode, out, nil
}

func expiresIn(t map[string]any) int64 {
	n, ok := t["expires_in"].(json.Number)
	if !ok {
		return 300
	}
	f, err := n.Float64()
	if err != nil || f <= 0 {
		return 300
	}
	if f > 86400 {
		f = 86400
	}
	return int64(f)
}

func profileOf(c map[string]any) BFFProfile {
	s := func(k string) string {
		v, _ := c[k].(string)
		if len(v) > 512 {
			v = v[:512]
		}
		return v
	}
	p := BFFProfile{Name: s("name"), GivenName: s("given_name"), FamilyName: s("family_name"), Email: s("email"), Picture: s("picture"), Locale: s("locale")}
	if v, ok := c["email_verified"].(bool); ok {
		p.EmailVerified = &v
	}
	return p
}

func sessionOf(r *bffRec) *BFFSession {
	return &BFFSession{
		Subject: r.Sub, Issuer: r.Iss, SessionID: r.Sid, Profile: r.Profile,
		CreatedAt: time.UnixMilli(r.Created), ExpiresAt: time.UnixMilli(r.AbsExp), accessToken: r.At,
	}
}

func (b *BFF) readRec(ctx context.Context, h string) (*bffRec, error) {
	raw, ok, err := b.store.Get(ctx, "s:"+h)
	if err != nil || !ok {
		return nil, err
	}
	var r bffRec
	if json.Unmarshal([]byte(raw), &r) != nil || r.V != 1 || r.At == "" {
		return nil, nil
	}
	return &r, nil
}

func (b *BFF) writeRec(ctx context.Context, h string, r *bffRec) error {
	ttl := time.Duration(r.AbsExp-b.nowMs()) * time.Millisecond
	if ttl <= 0 {
		return b.destroy(ctx, h, r, nil)
	}
	raw, _ := json.Marshal(r)
	return b.store.Set(ctx, "s:"+h, string(raw), ttl)
}

func (b *BFF) create(ctx context.Context, h string, r *bffRec) error {
	raw, _ := json.Marshal(r)
	if err := b.store.Set(ctx, "s:"+h, string(raw), b.absolute); err != nil {
		return err
	}
	if err := b.store.Set(ctx, "seen:"+h, strconv.FormatInt(b.nowMs(), 10), b.idle); err != nil {
		return err
	}
	var evicted []string
	add := func(k string) error {
		return b.indexed(ctx, k, func() error {
			var live []string
			list, err := b.readList(ctx, k)
			if err != nil {
				return err
			}
			for _, x := range list {
				if x == h {
					continue
				}
				if _, ok, err := b.store.Get(ctx, "s:"+x); err != nil {
					return err
				} else if ok {
					live = append(live, x)
				}
			}
			live = append(live, h)
			if len(live) > bffIndexCap {
				// the oldest sessions past the cap end (below): one that fell out of the list could no longer be ended by a logout token
				evicted = append(evicted, live[:len(live)-bffIndexCap]...)
				live = live[len(live)-bffIndexCap:]
			}
			lb, _ := json.Marshal(live)
			return b.store.Set(ctx, k, string(lb), b.absolute)
		})
	}
	// several sessions here can share one qAuth session (a lost cookie, then a new sign-in): both indexes are lists
	if r.Sid != "" {
		if err := add("sid:" + sha256Hex(r.Iss+"\n"+r.Sid)); err != nil {
			return err
		}
	}
	if err := add("sub:" + sha256Hex(r.Iss+"\n"+r.Sub)); err != nil {
		return err
	}
	for _, old := range evicted {
		if err := b.end(ctx, old); err != nil {
			return err
		}
	}
	return nil
}

// indexed changes an index list (sid or sub) or a used-token id: in turn in this
// process, and under the store's lock when it has one.
func (b *BFF) indexed(ctx context.Context, k string, fn func() error) error {
	return b.indexedFor(ctx, k, 10*time.Second, fn)
}

// indexedFor is indexed with the lock's lifetime: the used-token id lock lives
// longer, because it is held while sessions end (each waiting for a refresh lock of up to 30 s).
func (b *BFF) indexedFor(ctx context.Context, k string, ttl time.Duration, fn func() error) error {
	return b.queue.do(k, func() error {
		if b.locker != nil {
			unlock, err := b.locker.Lock(ctx, "lock:"+k, ttl)
			if err != nil {
				return err
			}
			defer unlock()
		}
		return fn()
	})
}

func (b *BFF) readList(ctx context.Context, k string) ([]string, error) {
	raw, ok, err := b.store.Get(ctx, k)
	if err != nil || !ok {
		return nil, err
	}
	var l []string
	if json.Unmarshal([]byte(raw), &l) != nil {
		return nil, nil
	}
	return l, nil
}

type bffLoaded struct {
	h   string
	rec *bffRec
}

// load finds the session of this request, ended when idle or past its absolute
// lifetime. quiet: no touch.
func (b *BFF) load(ctx context.Context, r *http.Request, quiet bool) (*bffLoaded, error) {
	c, err := r.Cookie(b.session.Name)
	if err != nil || !bffSessionID.MatchString(c.Value) {
		return nil, nil
	}
	h := sha256Hex(c.Value)
	rec, err := b.readRec(ctx, h)
	if err != nil {
		return nil, storeErr(err)
	}
	if rec == nil {
		return nil, nil
	}
	now := b.nowMs()
	raw, ok, err := b.store.Get(ctx, "seen:"+h)
	if err != nil {
		return nil, storeErr(err)
	}
	seen, perr := strconv.ParseInt(raw, 10, 64)
	if !ok || perr != nil || rec.AbsExp <= now || now-seen >= b.idle.Milliseconds() {
		_ = b.end(ctx, h)
		return nil, nil
	}
	// only the small "seen" entry is rewritten: a touch never overwrites tokens a refresh just stored
	touch := 30 * time.Second
	if q := b.idle / 4; q < touch {
		touch = q
	}
	if !quiet && now-seen > touch.Milliseconds() {
		if err := b.store.Set(ctx, "seen:"+h, strconv.FormatInt(now, 10), b.idle); err != nil {
			return nil, storeErr(err)
		}
	}
	return &bffLoaded{h: h, rec: rec}, nil
}

// end ends a session after any refresh of it that is running (a refresh that
// finishes later never brings it back).
func (b *BFF) end(ctx context.Context, h string) error {
	_, err := b.endRec(ctx, h, nil)
	return err
}

// bffEndTimeout bounds ending a session, which no longer ends with the request.
var bffEndTimeout = 30 * time.Second // a variable for the tests

// endRec is end, answering the record as it was when it ended (nil when it
// was already gone): the one to revoke, whatever a refresh did meanwhile.
func (b *BFF) endRec(ctx context.Context, h string, onGone func(*bffRec)) (*bffRec, error) {
	var rec *bffRec
	err := b.queue.do("refresh:"+h, func() error {
		// ending does not stop because the browser went away (the store may have deleted already); its own time limit
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), bffEndTimeout)
		defer cancel()
		if b.locker != nil { // another instance's refresh holds this lock: wait for it, so it can't bring the session back
			unlock, err := b.locker.Lock(ctx, "lock:"+h, 30*time.Second)
			if err != nil {
				return err
			}
			defer unlock()
		}
		var err error
		if rec, err = b.readRec(ctx, h); err != nil {
			return err
		}
		return b.destroy(ctx, h, rec, onGone)
	})
	return rec, err
}

// destroy deletes a session. Once its record is gone the session is over: a
// failure before that is an error (nothing has ended, try again), and what is
// left to tidy up after it never is, so sign-out goes on to revoke the refresh
// token. A delete that reports a failure may still have happened, so the record
// is read again. onGone runs once it is gone, before the tidying up. A list
// entry left behind is skipped by back-channel logout.
func (b *BFF) destroy(ctx context.Context, h string, rec *bffRec, onGone func(*bffRec)) error {
	if rec == nil {
		rec, _ = b.readRec(ctx, h)
	}
	if err := b.store.Delete(ctx, "s:"+h); err != nil {
		// its own time: a delete that hung has spent the other
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		if _, left, rerr := b.store.Get(rctx, "s:"+h); rerr != nil || left {
			return err // still there, or can't tell: nothing is claimed ended
		}
		slog.Warn("qauth bff: the session store reported a failure, but the session is deleted")
	}
	if rec != nil && onGone != nil {
		onGone(rec)
	}
	tidy := func(err error) {
		if err != nil {
			slog.Warn("qauth bff: the session ended, but the store failed while tidying up after it")
		}
	}
	tidy(b.store.Delete(ctx, "seen:"+h))
	if rec == nil {
		return nil
	}
	drop := func(k string) error {
		return b.indexed(ctx, k, func() error {
			list, err := b.readList(ctx, k)
			if err != nil {
				return err
			}
			rest := slices.DeleteFunc(slices.Clone(list), func(x string) bool { return x == h })
			if len(rest) == 0 {
				return b.store.Delete(ctx, k)
			}
			lb, _ := json.Marshal(rest)
			return b.store.Set(ctx, k, string(lb), b.absolute)
		})
	}
	if rec.Sid != "" {
		tidy(drop("sid:" + sha256Hex(rec.Iss+"\n"+rec.Sid)))
	}
	tidy(drop("sub:" + sha256Hex(rec.Iss+"\n"+rec.Sub)))
	return nil
}

func (b *BFF) endBySid(ctx context.Context, sid, sub string) error {
	list, err := b.readList(ctx, "sid:"+sha256Hex(b.issuer+"\n"+sid))
	if err != nil {
		return err
	}
	for _, h := range list {
		rec, err := b.readRec(ctx, h)
		if err != nil {
			return err
		}
		if rec != nil && (sub == "" || rec.Sub == sub) {
			if err := b.end(ctx, h); err != nil {
				return err
			}
		}
	}
	return nil
}

func (b *BFF) endBySub(ctx context.Context, sub string) error {
	sk := "sub:" + sha256Hex(b.issuer+"\n"+sub)
	list, err := b.readList(ctx, sk)
	if err != nil {
		return err
	}
	for _, h := range list {
		if err := b.end(ctx, h); err != nil {
			return err
		}
	}
	return b.store.Delete(ctx, sk)
}

// fresh answers the record with a fresh access token. Refresh happens at most
// once at a time per session: callers queue, and each re-reads the stored
// record before it decides, so a token another request (or instance, with a
// LockingStore) just renewed is used, never spent again. The rotated refresh
// token replaces the old one.
func (b *BFF) fresh(ctx context.Context, h string, seen *bffRec, rejected string) (*bffRec, error) {
	due := func(r *bffRec) bool {
		if rejected != "" {
			return r.At == rejected
		}
		return r.AtExp-b.nowMs() < b.skew.Milliseconds()
	}
	if !due(seen) {
		return seen, nil
	}
	var out *bffRec
	err := b.queue.do("refresh:"+h, func() error {
		var err error
		out, err = b.refreshLocked(context.WithoutCancel(ctx), h, due, rejected != "")
		return err
	})
	return out, err
}

func (b *BFF) refreshLocked(ctx context.Context, h string, due func(*bffRec) bool, refused bool) (*bffRec, error) {
	if b.locker != nil {
		unlock, err := b.locker.Lock(ctx, "lock:"+h, 30*time.Second)
		if err != nil {
			return nil, storeErr(err)
		}
		defer unlock()
	}
	rec, err := b.readRec(ctx, h)
	if err != nil {
		return nil, storeErr(err)
	}
	if rec == nil {
		return nil, nil
	}
	if !due(rec) {
		return rec, nil
	}
	now := b.nowMs()
	stillGood := rec.AtExp > now
	if rec.Rt == "" {
		if stillGood {
			return rec, nil
		}
		return nil, b.destroy(ctx, h, rec, nil) // nothing to renew with
	}
	b.mu.Lock()
	until := b.failed[h]
	b.mu.Unlock()
	// a token the API just refused is no good to hand back, however long it has left
	stillGood = stillGood && !refused
	if until.After(b.now()) {
		if stillGood {
			return rec, nil
		}
		return nil, refreshUnavailable(nil)
	}
	status, tokens, err := b.tokenCall(ctx, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rec.Rt}})
	if err != nil {
		return b.refreshFailed(h, rec, stillGood, err)
	}
	if at, _ := tokens["access_token"].(string); status == http.StatusOK && at != "" {
		b.mu.Lock()
		delete(b.failed, h)
		b.mu.Unlock()
		next := *rec
		next.At = at
		next.AtExp = now + expiresIn(tokens)*1000
		if rt, _ := tokens["refresh_token"].(string); rt != "" {
			next.Rt = rt // rotation
		}
		if idt, _ := tokens["id_token"].(string); idt != "" {
			next.Idt = idt
		}
		if _, ok, err := b.store.Get(ctx, "s:"+h); err != nil {
			return nil, storeErr(err)
		} else if !ok {
			return nil, nil // ended (here or on another instance) while we asked qAuth
		}
		if err := b.writeRec(ctx, h, &next); err != nil {
			return nil, storeErr(err)
		}
		return &next, nil
	}
	if tokens["error"] == "invalid_grant" {
		return nil, b.destroy(ctx, h, rec, nil) // qAuth ended the session or refused the token: signed out
	}
	return b.refreshFailed(h, rec, stillGood, fmt.Errorf("token endpoint answered HTTP %d", status))
}

func refreshUnavailable(cause error) error {
	return &Error{Status: http.StatusServiceUnavailable, Code: "REFRESH_UNAVAILABLE", Message: "qAuth could not renew the session. Please try again.", RetryAfter: 5 * time.Second, Err: cause}
}

func (b *BFF) refreshFailed(h string, rec *bffRec, stillGood bool, cause error) (*bffRec, error) {
	b.mu.Lock()
	b.failed[h] = b.now().Add(5 * time.Second)
	if len(b.failed) > 10_000 {
		b.failed = map[string]time.Time{}
	}
	b.mu.Unlock()
	if stillGood {
		return rec, nil
	}
	return nil, refreshUnavailable(cause)
}
