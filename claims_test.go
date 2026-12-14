package qauth

import (
	"context"
	"net/http"
	"testing"
	"time"
)

// EXA-1114: the claims of /auth/validate and /v1/me/orgs.
func TestValidateKeyClaims(t *testing.T) {
	ctx := context.Background()
	f := newFakeQAuth(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Qauth-App") == "" {
			ok(w, map[string]any{"valid": true, "key": map[string]any{"id": "k1", "orgId": "o1"}})
			return
		}
		ok(w, map[string]any{"valid": true, "key": map[string]any{"id": "k1", "orgId": "o1"},
			"claims": map[string]any{"crm_id": "c-1", "tier": 3, "flags": map[string]any{"vip": true}}})
	})
	c, _ := newTestClient(t, f.srv.URL, WithKeyCache(30*time.Second))
	kc, err := c.ValidateKey(ctx, "qak_x", ValidateKeyOptions{App: "app1"})
	if err != nil || kc.Claims["crm_id"] != "c-1" || kc.Claims["tier"] != float64(3) || kc.Claims["flags"].(map[string]any)["vip"] != true {
		t.Fatalf("%v %+v", err, kc.Claims)
	}
	// the kept answer is shared: changing a copy changes nothing for the next caller
	kc.Claims["crm_id"] = "tampered"
	kc.Claims["flags"].(map[string]any)["vip"] = false
	again, _ := c.ValidateKey(ctx, "qak_x", ValidateKeyOptions{App: "app1"})
	if again.Claims["crm_id"] != "c-1" || again.Claims["flags"].(map[string]any)["vip"] != true {
		t.Fatalf("the kept answer was changed through a copy: %v", again.Claims)
	}
	if f.hits["/auth/validate"].Load() != 1 {
		t.Fatalf("hits %d", f.hits["/auth/validate"].Load())
	}
	// with no app named qAuth sends none
	if kc, _ := c.ValidateKey(ctx, "qak_x", ValidateKeyOptions{}); kc.Claims != nil {
		t.Fatalf("%v", kc.Claims)
	}
}

func TestOrgsClaims(t *testing.T) {
	ctx := context.Background()
	f := newFakeQAuth(t, func(w http.ResponseWriter, r *http.Request) {
		ok(w, []any{map[string]any{"id": "o1", "name": "Shop", "role": "admin", "isInternal": false,
			"claims": map[string]any{"api1": map[string]any{"crm_id": "c-1", "n": 7}}}})
	})
	c, _ := newTestClient(t, f.srv.URL)
	orgs, err := c.Orgs(ctx, Token("t"))
	if err != nil || len(orgs) != 1 || orgs[0].Claims["api1"]["crm_id"] != "c-1" || orgs[0].Claims["api1"]["n"] != float64(7) {
		t.Fatalf("%v %+v", err, orgs)
	}
	orgs[0].Claims["api1"]["crm_id"] = "tampered"
	again, _ := c.Orgs(ctx, Token("t"))
	if again[0].Claims["api1"]["crm_id"] != "c-1" {
		t.Fatal("the kept answer was changed through a copy")
	}
}
