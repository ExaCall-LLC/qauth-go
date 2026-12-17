package qauth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// EXA-1384: the person's one-time code calls send the right method, path, token and body, and read
// the answers qAuth's /v1/codes routes give (their envelopes are the server's own).

type codesFake struct {
	reqs []seen
	auth []string
}

func codesServer(t *testing.T, answer func(path string, body map[string]any, w http.ResponseWriter)) (*Client, *codesFake) {
	t.Helper()
	f := &codesFake{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s := seen{method: r.Method, path: r.URL.Path}
		if b, _ := io.ReadAll(r.Body); len(b) > 0 {
			_ = json.Unmarshal(b, &s.body)
		}
		f.reqs = append(f.reqs, s)
		f.auth = append(f.auth, r.Header.Get("Authorization"))
		answer(r.URL.Path, s.body, w)
	}))
	t.Cleanup(srv.Close)
	c, _ := newTestClient(t, srv.URL)
	return c, f
}

func TestPersonCodesSend(t *testing.T) {
	ctx := context.Background()
	c, f := codesServer(t, func(_ string, _ map[string]any, w http.ResponseWriter) {
		ok(w, map[string]any{"id": "cod_8f2", "via": "phone", "to": "+966•••••0001", "purpose": "Transfer 500 SAR", "expiresAt": "2026-12-17T10:05:00Z"})
	})
	sent, err := c.As("tok_ann").Codes.Send(ctx, SendCodeOptions{Purpose: "Transfer 500 SAR", Via: CodeViaPhone, Lang: "ar"})
	if err != nil || sent.ID != "cod_8f2" || sent.Via != CodeViaPhone || sent.To != "+966•••••0001" || sent.Purpose != "Transfer 500 SAR" || !sent.ExpiresAt.Equal(time.Date(2026, 12, 17, 10, 5, 0, 0, time.UTC)) {
		t.Fatalf("%+v %v", sent, err)
	}
	r := f.reqs[0]
	if r.method != "POST" || r.path != "/v1/codes" || f.auth[0] != "Bearer tok_ann" || r.body["purpose"] != "Transfer 500 SAR" || r.body["via"] != "phone" || r.body["lang"] != "ar" {
		t.Fatalf("%+v %v", r, f.auth)
	}
	// only the purpose is needed: via and lang are not sent unless asked for
	if _, err := c.As("tok_ann").Codes.Send(ctx, SendCodeOptions{Purpose: "Pay"}); err != nil {
		t.Fatal(err)
	}
	if b := f.reqs[1].body; len(b) != 1 || b["purpose"] != "Pay" {
		t.Fatalf("%v", b)
	}
}

func TestPersonCodesCheck(t *testing.T) {
	ctx := context.Background()
	answers := []map[string]any{
		{"valid": true},
		{"valid": false, "reason": "wrong", "triesLeft": 4},
		{"valid": false, "reason": "too_many_tries", "triesLeft": 0},
		{"valid": false, "reason": "expired"},
		{"valid": false, "reason": "used"},
		{"valid": false, "reason": "not_found"},
	}
	n := 0
	c, f := codesServer(t, func(_ string, _ map[string]any, w http.ResponseWriter) {
		ok(w, answers[n])
		n++
	})
	p := c.As("tok_ann")
	want := []struct {
		valid  bool
		reason CodeReason
		left   int
	}{{true, "", -1}, {false, CodeReasonWrong, 4}, {false, CodeReasonTooManyTries, 0}, {false, CodeReasonExpired, -1}, {false, CodeReasonUsed, -1}, {false, CodeReasonNotFound, -1}}
	for i, w := range want {
		got, err := p.Codes.Check(ctx, CheckCodeOptions{ID: "cod_8f2", Code: "123456", Purpose: "Transfer 500 SAR"})
		if err != nil || got.Valid != w.valid || got.Reason != w.reason || (w.left < 0) != (got.TriesLeft == nil) || (w.left >= 0 && *got.TriesLeft != w.left) {
			t.Fatalf("answer %d: %+v %v", i, got, err)
		}
	}
	r := f.reqs[0]
	if r.method != "POST" || r.path != "/v1/codes/check" || f.auth[0] != "Bearer tok_ann" || r.body["id"] != "cod_8f2" || r.body["code"] != "123456" || r.body["purpose"] != "Transfer 500 SAR" {
		t.Fatalf("%+v", r)
	}
}

func TestPersonCodesErrors(t *testing.T) {
	ctx := context.Background()
	c, _ := codesServer(t, func(path string, body map[string]any, w http.ResponseWriter) {
		switch {
		case body["purpose"] == "slow":
			w.Header().Set("Retry-After", "27")
			fail(w, 429, "RATE_LIMITED", "A code was just sent to this person; wait a moment before asking for another.")
		case body["purpose"] == "noway":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(422)
			_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "status": 422, "message": "This person has no verified email that can receive a code now.",
				"data": map[string]string{"reason": "no_way"}, "error": map[string]any{"code": "VALIDATION_ERROR", "message": "This person has no verified email that can receive a code now."}})
		case body["purpose"] == "":
			fail(w, 422, "VALIDATION_ERROR", "Say what the code is for: `purpose`, 1 to 64 characters")
		default:
			fail(w, 403, "FORBIDDEN", "Send the person's access token from your app, not a personal or management token.")
		}
	})
	p := c.As("tok_ann")
	_, err := p.Codes.Send(ctx, SendCodeOptions{Purpose: "slow"})
	var e *Error
	if !errors.As(err, &e) || !errors.Is(err, ErrRateLimited) || e.Status != 429 || e.RetryAfter != 27*time.Second || IsNoWayToSendCode(err) {
		t.Fatalf("rate limited: %v", err)
	}
	_, err = p.Codes.Check(ctx, CheckCodeOptions{ID: "x", Code: "1", Purpose: "slow"})
	if !errors.Is(err, ErrRateLimited) || !errors.As(err, &e) || e.RetryAfter != 27*time.Second {
		t.Fatalf("a check too soon: %v", err)
	}
	_, err = p.Codes.Send(ctx, SendCodeOptions{Purpose: "noway", Via: CodeViaPhone})
	if !errors.Is(err, ErrValidation) || !IsNoWayToSendCode(err) {
		t.Fatalf("no way: %v", err)
	}
	// other 422s, other statuses and plain errors are not "no way"
	_, err = p.Codes.Check(ctx, CheckCodeOptions{ID: "x", Code: "1"})
	if !errors.Is(err, ErrValidation) || IsNoWayToSendCode(err) || strings.Contains(err.Error(), "no_way") {
		t.Fatalf("a missing purpose: %v", err)
	}
	_, err = p.Codes.Send(ctx, SendCodeOptions{Purpose: "x"})
	if !errors.Is(err, ErrForbidden) || IsNoWayToSendCode(err) || IsNoWayToSendCode(nil) || IsNoWayToSendCode(errors.New("no_way")) {
		t.Fatalf("a refused token: %v", err)
	}
}
