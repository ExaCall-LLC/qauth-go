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
		{"PATCH", "/v1/orgs/o1/api-keys/k1", `{"expiresAt":"2027-01-01T00:00:00Z","password":"pw"}`},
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
