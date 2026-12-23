package qauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// Sign-out against a store that fails at any one of its calls (EXA-2190), and
// with a client secret set (EXA-2060).

// nthStore fails one call: the failAt-th after arm (0 = none).
type nthStore struct {
	SessionStore
	mu     sync.Mutex
	calls  int
	failAt int
	failed bool
}

func (s *nthStore) arm(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls, s.failAt, s.failed = 0, n, false
}

func (s *nthStore) fail() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	if s.calls != s.failAt {
		return false
	}
	s.failed = true
	return true
}

func (s *nthStore) hit() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.failed }

func (s *nthStore) Get(ctx context.Context, k string) (string, bool, error) {
	if s.fail() {
		return "", false, errStore
	}
	return s.SessionStore.Get(ctx, k)
}

func (s *nthStore) Set(ctx context.Context, k, v string, ttl time.Duration) error {
	if s.fail() {
		return errStore
	}
	return s.SessionStore.Set(ctx, k, v, ttl)
}

func (s *nthStore) Delete(ctx context.Context, k string) error {
	if s.fail() {
		return errStore
	}
	return s.SessionStore.Delete(ctx, k)
}

func (s *nthStore) Lock(context.Context, string, time.Duration) (func(), error) {
	if s.fail() {
		return nil, errStore
	}
	return func() {}, nil
}

// signOutRig is two browsers of one person, on one qAuth session or each on its
// own, behind a store that can be told to fail.
func signOutRig(t *testing.T, both bool) (*bffRig, *nthStore, *jar) {
	t.Helper()
	g := newBFFRig(t, "")
	fs := &nthStore{SessionStore: g.store}
	g.bff.store, g.bff.locker = fs, fs
	g.fake.set(func(x *fakeIdP) { x.revocation = true })
	other := newJar()
	g.signIn(signInOpts{sub: "user-1", sid: "sid-1"})
	if both {
		g.signIn(signInOpts{sub: "user-1", sid: "sid-1", browser: other})
	}
	return g, fs, other
}

func (g *bffRig) refreshTokens() (live int) {
	g.fake.mu.Lock()
	defer g.fake.mu.Unlock()
	for _, r := range g.fake.refresh {
		if !r.used {
			live++
		}
	}
	return
}

func TestBFFLogoutWithAStoreThatFailsAtAnyCall(t *testing.T) {
	for name, both := range map[string]bool{"the only session": false, "one of two sessions": true} {
		t.Run(name, func(t *testing.T) {
			for n := 1; ; n++ {
				g, fs, other := signOutRig(t, both)
				before := g.refreshTokens()
				idt := g.idToken(t, g.jar)
				logout := func() (int, string, int) {
					res := bffServe(g.bff.Logout, bffReq("POST", "/auth/logout", g.jar, map[string]string{"x-qauth-request": "1"}, nil))
					to := ""
					if res.StatusCode == 200 {
						to, _ = bodyJSON(t, res)["data"].(map[string]any)["redirectTo"].(string)
					}
					return res.StatusCode, to, len(res.Cookies())
				}
				fs.arm(n)
				status, to, cookies := logout()
				failed := fs.hit()
				fs.arm(0)
				if status == 503 {
					if cookies != 0 || g.refreshTokens() != before {
						t.Fatalf("call %d: 503, yet the cookie or a token changed", n)
					}
					status, to, _ = logout()
				}
				u, _ := url.Parse(to)
				if status != 200 || u == nil || u.Query().Get("id_token_hint") != idt || g.refreshTokens() != before-1 {
					t.Fatalf("call %d: answered %d, to %q, %d of %d refresh tokens live", n, status, to, g.refreshTokens(), before)
				}
				if g.signedIn(g.jar) {
					t.Fatalf("call %d: still signed in", n)
				}
				if both { // what was left of the lists still reaches the other session
					if r := postLogout(g, g.fake.logoutToken(map[string]any{"sid": nil, "sub": "user-1"}, "logout+jwt", nil)); r.StatusCode != 200 || g.signedIn(other) {
						t.Fatalf("call %d: the other session was not ended (%d)", n, r.StatusCode)
					}
				}
				if !failed {
					return
				}
			}
		})
	}
}

func TestBFFBackChannelLogoutWithAStoreThatFailsAtAnyCall(t *testing.T) {
	for name, claims := range map[string]map[string]any{"by sid": {"sid": "sid-1"}, "by sub": {"sid": nil, "sub": "user-1"}} {
		t.Run(name, func(t *testing.T) {
			for n := 1; ; n++ {
				g, fs, other := signOutRig(t, true)
				tok := g.fake.logoutToken(claims, "logout+jwt", nil)
				fs.arm(n)
				status := postLogout(g, tok).StatusCode
				failed := fs.hit()
				fs.arm(0)
				if status == 503 {
					status = postLogout(g, tok).StatusCode
				}
				if status != 200 || g.signedIn(g.jar) || g.signedIn(other) {
					t.Fatalf("call %d: answered %d, or a session is left", n, status)
				}
				if !failed {
					return
				}
			}
		})
	}
}

// idToken is the ID token kept for the browser's session, which sign-out sends as the hint.
func (g *bffRig) idToken(t *testing.T, j *jar) string {
	t.Helper()
	raw, ok, err := g.store.Get(context.Background(), "s:"+sha256Hex(j.m["__Host-session"]))
	var rec bffRec
	if err != nil || !ok || json.Unmarshal([]byte(raw), &rec) != nil || rec.Idt == "" {
		t.Fatal("no session record")
	}
	return rec.Idt
}

// The callback against a store that fails at any one of its calls: it answers
// (302 signed in, or 503), with the old session's end included.
func TestBFFCallbackWithAStoreThatFailsAtAnyCall(t *testing.T) {
	for n := 1; ; n++ {
		g, fs, _ := signOutRig(t, false)
		login := bffServe(g.bff.Login, bffReq("GET", "/auth/login", g.jar, nil, nil))
		g.jar.take(login)
		cb := g.fake.authorize(login.Header.Get("Location"), "user-1", "sid-1")
		fs.arm(n)
		res := bffServe(g.bff.Callback, bffReq("GET", strings.TrimPrefix(cb, bffSite), g.jar, nil, nil))
		failed := fs.hit()
		fs.arm(0)
		if res.StatusCode != http.StatusFound && res.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("call %d: answered %d", n, res.StatusCode)
		}
		if res.StatusCode == http.StatusFound {
			g.jar.take(res)
			if !g.signedIn(g.jar) {
				t.Fatalf("call %d: not signed in", n)
			}
		}
		if !failed {
			return
		}
	}
}

// appliedThenFailed deletes the session record and then reports a failure, once.
type appliedThenFailed struct {
	SessionStore
	unreadable bool // the next read of the record fails too
	deleted    bool
}

func (s *appliedThenFailed) Delete(ctx context.Context, k string) error {
	err := s.SessionStore.Delete(ctx, k)
	if strings.HasPrefix(k, "s:") && !s.deleted {
		s.deleted = true
		return errors.New("timed out: session-key-in-the-error")
	}
	return err
}

func (s *appliedThenFailed) Get(ctx context.Context, k string) (string, bool, error) {
	if s.unreadable && s.deleted && strings.HasPrefix(k, "s:") {
		s.unreadable = false
		return "", false, errStore
	}
	return s.SessionStore.Get(ctx, k)
}

func TestBFFLogoutWithADeleteThatAppliedAndReportedAFailure(t *testing.T) {
	for name, unreadable := range map[string]bool{"the record reads as gone": false, "the record can't be read": true} {
		t.Run(name, func(t *testing.T) {
			log := captureLog(t)
			g := newBFFRig(t, "")
			g.fake.set(func(x *fakeIdP) { x.revocation = true })
			g.signIn()
			idt := g.idToken(t, g.jar)
			g.bff.store = &appliedThenFailed{SessionStore: g.store, unreadable: unreadable}
			res := bffServe(g.bff.Logout, bffReq("POST", "/auth/logout", g.jar, map[string]string{"x-qauth-request": "1"}, nil))
			if strings.Contains(log.String(), "session-key-in-the-error") || !strings.Contains(log.String(), "session store") {
				t.Fatalf("log: %s", log)
			}
			if unreadable {
				if res.StatusCode != http.StatusServiceUnavailable || len(res.Cookies()) != 0 {
					t.Fatalf("answered %d", res.StatusCode)
				}
				return
			}
			to, _ := bodyJSON(t, res)["data"].(map[string]any)["redirectTo"].(string)
			u, _ := url.Parse(to)
			if res.StatusCode != 200 || u.Query().Get("id_token_hint") != idt || g.refreshTokens() != 0 {
				t.Fatalf("answered %d, %d refresh tokens live", res.StatusCode, g.refreshTokens())
			}
		})
	}
}

// hungDelete applies the delete of the session record and answers only when the
// call's deadline has passed; a read with an ended context fails.
type hungDelete struct{ SessionStore }

func (s hungDelete) Delete(ctx context.Context, k string) error {
	err := s.SessionStore.Delete(context.Background(), k)
	if strings.HasPrefix(k, "s:") {
		<-ctx.Done()
		return ctx.Err()
	}
	return err
}

func (s hungDelete) Get(ctx context.Context, k string) (string, bool, error) {
	if err := ctx.Err(); err != nil {
		return "", false, err
	}
	return s.SessionStore.Get(ctx, k)
}

func TestBFFLogoutWithADeleteThatOutlivesItsDeadline(t *testing.T) {
	old := bffEndTimeout
	bffEndTimeout = 200 * time.Millisecond
	t.Cleanup(func() { bffEndTimeout = old })
	g := newBFFRig(t, "")
	g.fake.set(func(x *fakeIdP) { x.revocation = true })
	g.signIn()
	idt := g.idToken(t, g.jar)
	g.bff.store = hungDelete{g.store}
	res := bffServe(g.bff.Logout, bffReq("POST", "/auth/logout", g.jar, map[string]string{"x-qauth-request": "1"}, nil))
	if res.StatusCode != 200 {
		t.Fatalf("answered %d", res.StatusCode)
	}
	to, _ := bodyJSON(t, res)["data"].(map[string]any)["redirectTo"].(string)
	u, _ := url.Parse(to)
	if u.Query().Get("id_token_hint") != idt || g.refreshTokens() != 0 {
		t.Fatalf("to %q, %d refresh tokens live", to, g.refreshTokens())
	}
}

// tidyWatch notes how many refresh tokens still work when the tidying starts.
type tidyWatch struct {
	SessionStore
	live func() int
	at   int
}

func (s *tidyWatch) Delete(ctx context.Context, k string) error {
	if strings.HasPrefix(k, "seen:") {
		s.at = s.live()
	}
	return s.SessionStore.Delete(ctx, k)
}

func TestBFFLogoutRevokesBeforeTidying(t *testing.T) {
	g := newBFFRig(t, "")
	g.fake.set(func(x *fakeIdP) { x.revocation = true })
	g.signIn()
	w := &tidyWatch{SessionStore: g.store, live: g.refreshTokens, at: -1}
	g.bff.store = w
	bffServe(g.bff.Logout, bffReq("POST", "/auth/logout", g.jar, map[string]string{"x-qauth-request": "1"}, nil))
	if w.at != 0 {
		t.Fatalf("%d refresh tokens still worked when the tidying started", w.at)
	}
}

// cancelDuringDelete cancels the request while the record is being deleted: the
// delete goes through only if its context is still good.
type cancelDuringDelete struct {
	SessionStore
	cancel context.CancelFunc
}

func (s *cancelDuringDelete) Delete(ctx context.Context, k string) error {
	if strings.HasPrefix(k, "s:") {
		s.cancel()
		if err := ctx.Err(); err != nil {
			_ = s.SessionStore.Delete(context.Background(), k) // the store may have done it already
			return err
		}
		if _, ok := ctx.Deadline(); !ok {
			return errors.New("no time limit")
		}
	}
	return s.SessionStore.Delete(ctx, k)
}

func (s *cancelDuringDelete) Get(ctx context.Context, k string) (string, bool, error) {
	if err := ctx.Err(); err != nil {
		return "", false, err
	}
	return s.SessionStore.Get(ctx, k)
}

func TestBFFLogoutRevokesWhenTheBrowserGoesAwayDuringTheDelete(t *testing.T) {
	g := newBFFRig(t, "")
	g.fake.set(func(x *fakeIdP) { x.revocation = true })
	g.signIn()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	g.bff.store = &cancelDuringDelete{SessionStore: g.store, cancel: cancel}
	bffServe(g.bff.Logout, bffReq("POST", "/auth/logout", g.jar, map[string]string{"x-qauth-request": "1"}, nil).WithContext(ctx))
	if ctx.Err() == nil || g.refreshTokens() != 0 {
		t.Fatalf("%d refresh tokens still work", g.refreshTokens())
	}
}

// cancelOnDelete cancels the request once its session record is gone, as a
// browser that goes away at that moment does.
type cancelOnDelete struct {
	SessionStore
	cancel context.CancelFunc
}

func (s *cancelOnDelete) Delete(ctx context.Context, k string) error {
	err := s.SessionStore.Delete(ctx, k)
	if strings.HasPrefix(k, "s:") {
		s.cancel()
	}
	return err
}

func TestBFFLogoutRevokesWhenTheBrowserGoesAway(t *testing.T) {
	g := newBFFRig(t, "")
	g.fake.set(func(x *fakeIdP) { x.revocation = true })
	g.signIn()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	g.bff.store = &cancelOnDelete{SessionStore: g.store, cancel: cancel}
	bffServe(g.bff.Logout, bffReq("POST", "/auth/logout", g.jar, map[string]string{"x-qauth-request": "1"}, nil).WithContext(ctx))
	if ctx.Err() == nil || g.refreshTokens() != 0 {
		t.Fatalf("%d refresh tokens still work", g.refreshTokens())
	}
}

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var out bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&out, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	return &out
}

func TestBFFLogoutWithASecretSetRevokesTheRefreshToken(t *testing.T) {
	log := captureLog(t)
	g := newBFFRig(t, "not-a-real-secret")
	g.fake.set(func(x *fakeIdP) { x.revocation = true })
	g.signIn()
	rt := ""
	g.fake.set(func(x *fakeIdP) {
		for k := range x.refresh {
			rt = k
		}
	})
	if !g.signedIn(g.jar) || g.refreshTokens() != 1 {
		t.Fatal("not signed in")
	}
	bffServe(g.bff.Logout, bffReq("POST", "/auth/logout", g.jar, map[string]string{"x-qauth-request": "1"}, nil))
	res, err := http.PostForm(g.fake.issuer()+"/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {bffClient}})
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if got := bodyJSON(t, res)["error"]; got != "invalid_grant" {
		t.Fatalf("the refresh token still works after sign-out: %d %v", res.StatusCode, got)
	}
	if !strings.Contains(log.String(), "ClientSecret is ignored") || strings.Contains(log.String(), "not-a-real-secret") {
		t.Fatalf("log: %s", log)
	}
}

func TestBFFLogoutLogsARevocationThatFailed(t *testing.T) {
	log := captureLog(t)
	g := newBFFRig(t, "")
	g.fake.set(func(x *fakeIdP) { x.revocation, x.failRevoke = true, true })
	g.signIn()
	if r := bffServe(g.bff.Logout, bffReq("POST", "/auth/logout", g.jar, map[string]string{"x-qauth-request": "1"}, nil)); r.StatusCode != 200 {
		t.Fatal(r.StatusCode)
	}
	if !strings.Contains(log.String(), "not revoked") || !strings.Contains(log.String(), "status=500") || strings.Contains(log.String(), "rt-") {
		t.Fatalf("log: %s", log)
	}
}
