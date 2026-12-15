package qauth

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

// EXA-1293: a key with an address list. The fake judges like qAuth: a key
// "qak_lim" allows 203.0.113.0/24 only.
func addressReply(w http.ResponseWriter, r *http.Request) {
	ip := r.Header.Get(HeaderClientIP)
	switch r.Header.Get("X-Api-Key") {
	case "qak_lim":
		switch {
		case len(r.Header.Values(HeaderClientIP)) == 0:
			fail(w, 401, CodeIPRequired, "no address")
		case !strings.HasPrefix(strings.TrimPrefix(ip, "::ffff:"), "203.0.113."):
			fail(w, 401, CodeIPNotAllowed, "not from "+ip)
		default:
			ok(w, map[string]any{"valid": true, "key": map[string]any{"id": "k2", "name": "Lim", "tenantId": "t", "orgId": "o", "addressLimited": true,
				"scopes": []string{}, "apps": []string{"app1"}, "permissions": map[string][]string{"api1": {"contacts:read"}}}})
		}
	case "qak_plain":
		ok(w, map[string]any{"valid": true, "key": map[string]any{"id": "k1", "name": "Plain", "tenantId": "t", "orgId": "o",
			"scopes": []string{}, "apps": []string{"app1"}, "permissions": map[string][]string{"api1": {"contacts:read"}}}})
	default:
		fail(w, 401, CodeUnauthorized, "not valid")
	}
}

func TestValidateKeyAddress(t *testing.T) {
	ctx := context.Background()
	f := newFakeQAuth(t, addressReply)
	c, clk := newTestClient(t, f.srv.URL, WithKeyCache(30*time.Second))
	hits := f.hits["/auth/validate"]

	// typed errors, never kept, never an invalid-key answer with no error
	_, err := c.ValidateKey(ctx, "qak_lim", ValidateKeyOptions{})
	var e *Error
	if !errors.Is(err, ErrIPRequired) || !errors.As(err, &e) || e.Status != 401 {
		t.Fatalf("no address: %v", err)
	}
	if kc, err := c.ValidateKey(ctx, "qak_lim", ValidateKeyOptions{ClientIP: "198.51.100.9"}); !errors.Is(err, ErrIPNotAllowed) || kc.Valid {
		t.Fatalf("not allowed: %v %+v", err, kc)
	}
	before := hits.Load()
	_, _ = c.ValidateKey(ctx, "qak_lim", ValidateKeyOptions{ClientIP: "198.51.100.9"})
	if hits.Load() != before+1 {
		t.Fatal("a refusal was kept")
	}
	// one answer per key AND address
	kc, err := c.ValidateKey(ctx, "qak_lim", ValidateKeyOptions{ClientIP: "203.0.113.5"})
	if err != nil || !kc.Valid || !kc.Key.AddressLimited {
		t.Fatalf("allowed: %v %+v", err, kc)
	}
	n := hits.Load()
	if _, err := c.ValidateKey(ctx, "qak_lim", ValidateKeyOptions{ClientIP: "203.0.113.5"}); err != nil || hits.Load() != n {
		t.Fatalf("same address kept: %v %d", err, hits.Load()-n)
	}
	// ::ffff: is the same address
	if _, err := c.ValidateKey(ctx, "qak_lim", ValidateKeyOptions{ClientIP: "::ffff:203.0.113.5"}); err != nil || hits.Load() != n {
		t.Fatalf("mapped is the same entry: %v", err)
	}
	// another address is never answered from this one's entry
	if kc, err := c.ValidateKey(ctx, "qak_lim", ValidateKeyOptions{ClientIP: "198.51.100.9"}); !errors.Is(err, ErrIPNotAllowed) || kc.Valid {
		t.Fatalf("another address reused the answer: %v %+v", err, kc)
	}
	if _, err := c.ValidateKey(ctx, "qak_lim", ValidateKeyOptions{}); !errors.Is(err, ErrIPRequired) {
		t.Fatalf("no address reused the answer: %v", err)
	}
	// a key without a list: one answer per key, whatever the address
	n = hits.Load()
	for _, ip := range []string{"", "1.1.1.1", "2.2.2.2", "junk"} {
		if kc, err := c.ValidateKey(ctx, "qak_plain", ValidateKeyOptions{ClientIP: ip}); err != nil || !kc.Valid || kc.Key.AddressLimited {
			t.Fatalf("plain %q: %v %+v", ip, err, kc)
		}
	}
	if hits.Load() != n+1 {
		t.Fatalf("a key without a list asked %d times", hits.Load()-n)
	}
	// a wrong key is wrong from every address: asked once
	n = hits.Load()
	for _, ip := range []string{"", "1.1.1.1", "2.2.2.2"} {
		if kc, err := c.ValidateKey(ctx, "qak_nope", ValidateKeyOptions{ClientIP: ip}); err != nil || kc.Valid {
			t.Fatalf("nope: %v %+v", err, kc)
		}
	}
	if hits.Load() != n+1 {
		t.Fatalf("a wrong key asked %d times", hits.Load()-n)
	}
	clk.add(31 * time.Second)
	n = hits.Load()
	_, _ = c.ValidateKey(ctx, "qak_lim", ValidateKeyOptions{ClientIP: "203.0.113.5"})
	if hits.Load() != n+1 {
		t.Fatal("expired entry kept")
	}
}

// Nothing changes for code that does not pass an address: the header is not sent.
func TestValidateKeyNoAddressNoHeader(t *testing.T) {
	var saw []string
	f := newFakeQAuth(t, func(w http.ResponseWriter, r *http.Request) {
		saw = append(saw, r.Header.Get(HeaderClientIP))
		addressReply(w, r)
	})
	c, _ := newTestClient(t, f.srv.URL)
	if kc, err := c.ValidateKey(context.Background(), "qak_plain", ValidateKeyOptions{}); err != nil || !kc.Valid {
		t.Fatal(err)
	}
	if len(saw) != 1 || saw[0] != "" {
		t.Fatalf("header sent: %v", saw)
	}
}
