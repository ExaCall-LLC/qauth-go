package qauth

// EXA-2654: a renewal that fails on qAuth's side answers 503 and keeps the
// session; it never reads as signed out.

import (
	"io"
	"net/http"
	"testing"
)

func TestForwardRefusedTokenThatCannotBeRenewed(t *testing.T) {
	f := newFwdRig(t, nil)
	f.mu.Lock()
	f.reply = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(401)
		io.WriteString(w, `{"e":1}`)
	}
	f.mu.Unlock()
	f.fake.set(func(x *fakeIdP) { x.failRefresh = 100 })
	for _, again := range []bool{false, true} { // the second call is inside the pause after a failure
		res := f.call("GET", "/api/qphone/v1/x", nil, nil)
		if res.StatusCode != 503 || res.Header.Get("Retry-After") == "" || len(res.Cookies()) != 0 {
			t.Fatalf("again %v: %d %v", again, res.StatusCode, res.Header)
		}
	}
	if f.session(f.jar) == nil {
		t.Fatal("signed out by a fault")
	}
}

func TestCallbackWhileQAuthIsDownIsNotARefusedCode(t *testing.T) {
	f := newBFFRig(t, "")
	f.fake.set(func(x *fakeIdP) { x.codeDown = true })
	if res := f.signIn(); res.StatusCode != 503 {
		t.Fatalf("%d", res.StatusCode)
	}
}
