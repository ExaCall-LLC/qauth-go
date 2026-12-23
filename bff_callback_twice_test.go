package qauth

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// The callback loaded twice at once (EXA-2251): one load sends the code; the
// other goes where the person wanted only if that sign-in worked.

// meeting holds the first two reads of a sign-in attempt until both are there.
type meeting struct {
	mu      sync.Mutex
	seen    int
	arrived chan struct{}
}

func newMeeting(on bool) *meeting {
	m := &meeting{arrived: make(chan struct{})}
	if !on {
		m.seen = 2
	}
	return m
}

func (m *meeting) at(k string) {
	if !strings.HasPrefix(k, "f:") || len(k) != 66 {
		return
	}
	m.mu.Lock()
	m.seen++
	n := m.seen
	m.mu.Unlock()
	if n == 2 {
		close(m.arrived)
	}
	if n <= 2 {
		<-m.arrived
	}
}

// oldStore is a product's store: three calls.
type oldStore struct {
	in       *MemoryStore
	m        *meeting
	atDelete *meeting
}

func (s oldStore) Get(ctx context.Context, k string) (string, bool, error) {
	s.m.at(k)
	return s.in.Get(ctx, k)
}
func (s oldStore) Set(ctx context.Context, k, v string, ttl time.Duration) error {
	return s.in.Set(ctx, k, v, ttl)
}
func (s oldStore) Delete(ctx context.Context, k string) error {
	if s.atDelete != nil {
		s.atDelete.at(k) // both have read it before either deletes it
	}
	return s.in.Delete(ctx, k)
}

type takingStore struct{ oldStore }

func (s takingStore) Take(ctx context.Context, k string) (string, bool, error) {
	return s.in.Take(ctx, k)
}

type lockStore struct {
	oldStore
	q *keyedMutex
}

func (s lockStore) Lock(_ context.Context, k string, _ time.Duration) (func(), error) {
	held, release := make(chan struct{}), make(chan struct{})
	go func() {
		_ = s.q.do(k, func() error { close(held); <-release; return nil })
	}()
	<-held
	return func() { close(release) }, nil
}

// slowToken delays the token endpoint.
type slowToken struct {
	next http.RoundTripper
	d    time.Duration
}

func (s slowToken) RoundTrip(r *http.Request) (*http.Response, error) {
	if strings.HasSuffix(r.URL.Path, "/token") {
		time.Sleep(s.d)
	}
	return s.next.RoundTrip(r)
}

type twice struct {
	g    *bffRig
	bffs [2]*BFF // two instances of the app over one store
	br   *jar
	path string
}

func newTwice(t *testing.T, shape string, together bool, delay time.Duration) *twice {
	t.Helper()
	fake := newFakeIdP(t, "")
	clk := newBFFClock()
	old := oldStore{in: &MemoryStore{Now: clk.now}, m: newMeeting(together)}
	if shape == "old" {
		old.atDelete = newMeeting(true)
	}
	var store SessionStore = old
	switch shape {
	case "take":
		store = takingStore{old}
	case "lock":
		store = lockStore{old, &keyedMutex{}}
	}
	a := &twice{g: &bffRig{t: t, fake: fake, clk: clk}, br: newJar()}
	for i := range a.bffs {
		b, err := NewBFF(BFFConfig{Issuer: fake.issuer(), ClientID: bffClient, RedirectURI: bffRedirect, Store: store, Now: clk.now,
			HTTPClient: &http.Client{Transport: slowToken{http.DefaultTransport, delay}}})
		if err != nil {
			t.Fatal(err)
		}
		a.bffs[i] = b
	}
	l := bffServe(a.bffs[0].Login, bffReq("GET", "/auth/login?returnTo="+url.QueryEscape("/calls"), a.br, nil, nil))
	a.br.take(l)
	a.path = strings.TrimPrefix(fake.authorize(l.Header.Get("Location"), "", ""), bffSite)
	return a
}

func (a *twice) load(i int) *http.Response {
	return bffServe(a.bffs[i].Callback, bffReq("GET", a.path, a.br, nil, nil))
}

func (a *twice) both(gap time.Duration) [2]*http.Response {
	var out [2]*http.Response
	var wg sync.WaitGroup
	for i := range out {
		wg.Add(1)
		go func() { defer wg.Done(); out[i] = a.load(i) }()
		time.Sleep(gap)
	}
	wg.Wait()
	return out
}

func (a *twice) tokenCalls() int {
	a.g.fake.mu.Lock()
	defer a.g.fake.mu.Unlock()
	return len(a.g.fake.calls)
}

func (a *twice) oneSignIn(two [2]*http.Response) {
	t := a.g.t
	t.Helper()
	if n := a.tokenCalls(); n != 1 {
		t.Fatalf("the code was sent %d times", n)
	}
	cookies := 0
	for _, r := range two {
		if r.StatusCode != 302 || r.Header.Get("Location") != "/calls" {
			t.Fatalf("%d %q", r.StatusCode, r.Header.Get("Location"))
		}
		if len(r.Header.Values("Set-Cookie")) > 0 {
			cookies++
		}
	}
	if cookies != 1 {
		t.Fatalf("%d answers set cookies", cookies)
	}
}

func errorCode(t *testing.T, r *http.Response) string {
	t.Helper()
	var b struct {
		Error struct{ Code string }
	}
	if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
		t.Fatal(err)
	}
	return b.Error.Code
}

func TestCallbackTwiceAtOnce(t *testing.T) {
	for _, shape := range []string{"take", "lock"} {
		a := newTwice(t, shape, true, 100*time.Millisecond)
		a.oneSignIn(a.both(0))
	}
}

func TestCallbackSecondLoadWaitsOrFollows(t *testing.T) {
	a := newTwice(t, "take", false, 400*time.Millisecond)
	a.oneSignIn(a.both(100 * time.Millisecond))
	a = newTwice(t, "take", false, 0)
	a.oneSignIn([2]*http.Response{a.load(0), a.load(1)})
	// another browser has no business with it
	other := bffServe(a.bffs[1].Callback, bffReq("GET", a.path, newJar(), nil, nil))
	if other.StatusCode != 400 || errorCode(t, other) != "STATE_MISMATCH" {
		t.Fatalf("another browser: %d", other.StatusCode)
	}
}

// A browser that gives up on the first load doesn't stop its exchange.
func TestCallbackGoesOnWhenTheFirstLoadIsDropped(t *testing.T) {
	a := newTwice(t, "take", false, 300*time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		bffServe(a.bffs[0].Callback, bffReq("GET", a.path, a.br, nil, nil).WithContext(ctx))
	}()
	time.Sleep(100 * time.Millisecond)
	cancel()
	second := a.load(1)
	<-done
	if second.StatusCode != 302 || second.Header.Get("Location") != "/calls" || a.tokenCalls() != 1 {
		t.Fatalf("%d, %d calls", second.StatusCode, a.tokenCalls())
	}
}

func TestCallbackSecondLoadOfAFailedSignInIsNotSentOn(t *testing.T) {
	a := newTwice(t, "take", true, 100*time.Millisecond)
	a.g.fake.mu.Lock()
	a.g.fake.codes = map[string]codeInfo{} // qAuth refuses the code
	a.g.fake.mu.Unlock()
	two := a.both(0)
	got := errorCode(t, two[0]) + " " + errorCode(t, two[1])
	if two[0].StatusCode != 400 || two[1].StatusCode != 400 || !strings.Contains(got, "CODE_REFUSED") || !strings.Contains(got, "STATE_EXPIRED") {
		t.Fatal(got)
	}
}

func TestCallbackSecondLoadGivesUpOnASlowFirst(t *testing.T) {
	defer func(d time.Duration) { callbackWait = d }(callbackWait)
	callbackWait = 200 * time.Millisecond
	a := newTwice(t, "take", false, 700*time.Millisecond)
	two := a.both(100 * time.Millisecond)
	if two[0].StatusCode != 302 || two[1].StatusCode != 400 || errorCode(t, two[1]) != "STATE_EXPIRED" || len(two[1].Header.Values("Set-Cookie")) != 0 {
		t.Fatalf("%d %d", two[0].StatusCode, two[1].StatusCode)
	}
	if r := a.load(1); r.StatusCode != 302 {
		t.Fatalf("a later reload: %d", r.StatusCode)
	}
}

// Without Take or Lock two instances can still both send the code, as before.
func TestCallbackTwiceOnAnOldStore(t *testing.T) {
	a := newTwice(t, "old", true, 100*time.Millisecond)
	a.both(0)
	if n := a.tokenCalls(); n != 2 {
		t.Fatalf("%d calls", n)
	}
}

// An earlier session on the browser: if it still works (ending it failed) the
// second load doesn't go on into it; once ended it is no obstacle.
func TestCallbackSecondLoadAndAnEarlierSession(t *testing.T) {
	for _, ends := range []bool{true, false} {
		g := newBFFRig(t, "")
		g.signIn(signInOpts{sub: "earlier"})
		keep := *g.jar
		keep.m = maps.Clone(g.jar.m)
		if !ends {
			g.bff.store = stubbornStore{g.store}
		}
		l := bffServe(g.bff.Login, bffReq("GET", "/auth/login", g.jar, nil, nil))
		g.jar.take(l)
		path := strings.TrimPrefix(g.fake.authorize(l.Header.Get("Location"), "later", ""), bffSite)
		both := *g.jar
		both.m = maps.Clone(g.jar.m)
		if r := bffServe(g.bff.Callback, bffReq("GET", path, &both, nil, nil)); r.StatusCode != 302 {
			t.Fatalf("first: %d", r.StatusCode)
		}
		// the first answer is lost: the browser still has what it had
		r := bffServe(g.bff.Callback, bffReq("GET", path, &both, nil, nil))
		if ends && r.StatusCode != 302 {
			t.Fatalf("ended session: %d", r.StatusCode)
		}
		if !ends && (r.StatusCode != 400 || errorCode(t, r) != "STATE_EXPIRED") {
			t.Fatalf("live session: %d", r.StatusCode)
		}
	}
}

// stubbornStore can't delete sessions.
type stubbornStore struct{ *MemoryStore }

func (s stubbornStore) Delete(ctx context.Context, k string) error {
	if strings.HasPrefix(k, "s:") {
		return errors.New("down")
	}
	return s.MemoryStore.Delete(ctx, k)
}
