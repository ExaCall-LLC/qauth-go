package qauth

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"
)

// Editing keys and personal tokens (EXA-1083): the calls and bodies.
func TestEditTokensAndKeys(t *testing.T) {
	type call struct{ method, path, body string }
	var calls []call
	f := newFakeQAuth(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		calls = append(calls, call{r.Method, r.URL.Path, string(b)})
		ok(w, map[string]any{"id": "k1", "name": "n"})
	})
	c, _ := newTestClient(t, f.srv.URL)
	ctx := context.Background()
	p := c.As("tok")
	exp := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	name := "CLI"
	if _, err := p.Org("o1").APIKeys.Update(ctx, "k1", UpdateAPIKey{ExpiresAt: &exp, Password: "pw"}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Tokens.Update(ctx, "t1", UpdatePersonalToken{Name: &name, NoExpiry: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Tokens.Disable(ctx, "t1"); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Tokens.Enable(ctx, "t1"); err != nil {
		t.Fatal(err)
	}
	want := []call{
		{"PATCH", "/v1/orgs/o1/api-keys/k1", `{"expiresAt":"2027-01-01T00:00:00Z"}`},
		{"PATCH", "/v1/me/tokens/t1", `{"name":"CLI","noExpiry":true}`},
		{"POST", "/v1/me/tokens/t1/disable", ""},
		{"POST", "/v1/me/tokens/t1/enable", ""},
	}
	if len(calls) != len(want) {
		t.Fatalf("calls: %+v", calls)
	}
	for i, w := range want {
		g := calls[i]
		if g.method != w.method || g.path != w.path {
			t.Fatalf("%d: %+v", i, g)
		}
		if w.body != "" {
			var a, b any
			_ = json.Unmarshal([]byte(g.body), &a)
			_ = json.Unmarshal([]byte(w.body), &b)
			if ja, jb := mustJSON(a), mustJSON(b); ja != jb {
				t.Fatalf("%d body: %s want %s", i, ja, jb)
			}
		}
	}
}

func mustJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

// qAuth asks no proof (EXA-1384): Password, Code and PhoneCode never leave;
// EmailCode does (the one check left, after an admin reset of second steps).
func TestNoProofIsSent(t *testing.T) {
	type call struct{ method, path, body string }
	var calls []call
	f := newFakeQAuth(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		calls = append(calls, call{r.Method, r.URL.Path, string(b)})
		ok(w, map[string]any{"id": "k1", "name": "n", "count": 1, "codes": []string{}, "uri": "u", "secret": "s", "codeSentTo": "x"})
	})
	c, _ := newTestClient(t, f.srv.URL)
	ctx := context.Background()
	me := c.As("tok").Account
	old := Proof{Password: "pw", Code: "123456", PhoneCode: "654321"}
	withEmail := Proof{Password: "pw", Code: "123456", PhoneCode: "654321", EmailCode: "111111"}
	steps := []func() error{
		func() error { _, _, err := me.Authenticator.Start(ctx, &withEmail); return err },
		func() error { return me.Authenticator.Remove(ctx, old) },
		func() error { _, err := me.Phone.Add(ctx, "+966512345678", &withEmail); return err },
		func() error { return me.Phone.Remove(ctx, old) },
		func() error { return me.RemovePasskey(ctx, "p1", old) },
		func() error { _, err := me.RecoveryCodes(ctx, &withEmail); return err },
		func() error { _, err := me.Sessions.EndAll(ctx, old); return err },
		func() error { _, err := me.Devices.SignOutAll(ctx, "tv", "", "", old); return err },
		func() error { return me.ChangePassword(ctx, "old", "new-pass") },
		func() error {
			_, err := c.As("tok").Tokens.Create(ctx, NewPersonalToken{OrgID: "o1", Name: "x", Permissions: []string{"p"}, Password: "pw", Code: "1", PhoneCode: "2"})
			return err
		},
	}
	for i, st := range steps {
		if err := st(); err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
	}
	want := []string{
		`{"emailCode":"111111"}`, `{}`, `{"emailCode":"111111","phone":"+966512345678"}`, `{}`, `{}`, `{"emailCode":"111111"}`, `{}`, `{}`, `{"current":"old","new":"new-pass"}`,
		`{"orgId":"o1","name":"x","permissions":["p"]}`,
	}
	if len(calls) != len(want) {
		t.Fatalf("calls: %+v", calls)
	}
	for i, w := range want {
		var a, b any
		_ = json.Unmarshal([]byte(calls[i].body), &a)
		_ = json.Unmarshal([]byte(w), &b)
		if mustJSON(a) != mustJSON(b) {
			t.Fatalf("%d %s %s: body %s want %s", i, calls[i].method, calls[i].path, calls[i].body, w)
		}
	}
}
