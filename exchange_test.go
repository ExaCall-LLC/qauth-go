package qauth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

// EXA-1843: an API accepts the tokens an MCP server got by exchanging an agent's token, from trusted servers only,
// with an act chain of exactly two levels.
func TestVerifyExchangedToken(t *testing.T) {
	const api = "api-1"
	v, f, k, _ := setup(t, func(c *VerifierConfig) {
		c.ClientIDs = nil
		c.Audiences = []string{api}
		c.TrustedMCP = []string{"mcp-1"}
	})
	ex := func(over map[string]any) map[string]any {
		c := claimsFor(f, map[string]any{"client_id": nil, "aud": api, "mcp": "mcp-1", "org": "org-1", "permissions": []string{"docs:read"},
			"act": map[string]any{"sub": "mcp-1", "act": map[string]any{"sub": "qac_agent"}}, "jti": "agx_1"})
		for k, v := range over {
			if v == nil {
				delete(c, k)
			} else {
				c[k] = v
			}
		}
		return c
	}
	id, err := v.Verify(context.Background(), sign(t, k, ex(nil)))
	if err != nil || !id.Exchanged || id.Kind != IdentityKindExchanged || id.MCP != "mcp-1" || id.Org != "org-1" || id.ClientID != "" || id.Agent ||
		id.Subject != "user-1" || !slices.Equal(id.ActChain, []string{"mcp-1", "qac_agent"}) || !id.PermissionsCarried || !slices.Equal(id.Permissions, []string{"docs:read"}) {
		t.Fatalf("exchanged token: %+v %v", id, err)
	}
	if err := RequireAgentPermission(id, "docs:read"); err != nil {
		t.Fatalf("the permission is held: %v", err)
	}
	if err := RequireAgentPermission(id, "docs:write"); err == nil {
		t.Fatal("a permission the token does not carry")
	}
	// refusals: an MCP server not trusted, the chain not two levels, the outer actor not the mcp claim, a third level,
	// a plain agent shape, another API's audience
	bad := map[string]map[string]any{
		"untrusted server": ex(map[string]any{"mcp": "mcp-2", "act": map[string]any{"sub": "mcp-2", "act": map[string]any{"sub": "a"}}}),
		"one level":        ex(map[string]any{"act": map[string]any{"sub": "mcp-1"}}),
		"no act":           ex(map[string]any{"act": nil}),
		"actor != mcp":     ex(map[string]any{"act": map[string]any{"sub": "mcp-9", "act": map[string]any{"sub": "a"}}}),
		"three levels":     ex(map[string]any{"act": map[string]any{"sub": "mcp-1", "act": map[string]any{"sub": "a", "act": map[string]any{"sub": "b"}}}}),
		"no mcp claim":     ex(map[string]any{"mcp": nil}),
		"empty inner":      ex(map[string]any{"act": map[string]any{"sub": "mcp-1", "act": map[string]any{"sub": ""}}}),
		"inner not object": ex(map[string]any{"act": map[string]any{"sub": "mcp-1", "act": "x"}}),
	}
	for name, c := range bad {
		if _, err := v.Verify(context.Background(), sign(t, k, c)); !errorsIsCode(err, CodeWrongClient) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	_, err = v.Verify(context.Background(), sign(t, k, ex(map[string]any{"aud": "api-2"})))
	wantCode(t, err, ErrWrongAudience, 401)
	// a chain on a token that has a client_id is never an agent's: it is checked as an ordinary client's (none are listed)
	_, err = v.Verify(context.Background(), sign(t, k, ex(map[string]any{"client_id": "mcp-1"})))
	wantCode(t, err, ErrWrongClient, 401)
}

func errorsIsCode(err error, code string) bool {
	e, ok := err.(*Error)
	return ok && e.Code == code
}

// Without TrustedMCP an exchanged token is refused as before (it names no client); an agent's own token is not
// taken for one; the configuration is checked.
func TestExchangedTokenNeedsTrustedMCP(t *testing.T) {
	const api = "api-1"
	exTok := func(f *fakeIssuer, k signingKey) string {
		return sign(t, k, claimsFor(f, map[string]any{"client_id": nil, "aud": api, "mcp": "mcp-1", "act": map[string]any{"sub": "mcp-1", "act": map[string]any{"sub": "a"}}}))
	}
	v, f, k, _ := setup(t, func(c *VerifierConfig) { c.Audiences = []string{api}; c.AcceptAgents = true })
	_, err := v.Verify(context.Background(), exTok(f, k))
	wantCode(t, err, ErrWrongClient, 401)
	// an agent verifier taking an agent's token that also carries a chain is not fooled
	_, err = v.Verify(context.Background(), sign(t, k, claimsFor(f, map[string]any{"client_id": "qac_abc", "aud": api, "act": map[string]any{"sub": "qac_abc", "act": map[string]any{"sub": "x"}}})))
	wantCode(t, err, ErrWrongClient, 401)
	for name, cfg := range map[string]VerifierConfig{
		"no audience":  {Issuers: []string{"https://a.example.com"}, TrustedMCP: []string{"m"}},
		"two issuers":  {Issuers: []string{"https://a.example.com", "https://b.example.com"}, Audiences: []string{"x"}, TrustedMCP: []string{"m"}},
		"empty server": {Issuers: []string{"https://a.example.com"}, Audiences: []string{"x"}, TrustedMCP: []string{""}},
	} {
		if _, err := NewVerifier(cfg); err == nil {
			t.Fatalf("%s was accepted", name)
		}
	}
	// the agent's own token shows its one-level chain
	v2, f2, k2, _ := setup(t, func(c *VerifierConfig) { c.ClientIDs = nil; c.Audiences = []string{api}; c.AcceptAgents = true })
	id, err := v2.Verify(context.Background(), sign(t, k2, claimsFor(f2, map[string]any{"client_id": "qac_abc", "aud": api, "act": map[string]any{"sub": "qac_abc"}})))
	if err != nil || !id.Agent || !slices.Equal(id.ActChain, []string{"qac_abc"}) {
		t.Fatalf("agent chain: %+v %v", id, err)
	}
}

func TestExchangeClient(t *testing.T) {
	var got url.Values
	var user, pass string
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		_ = r.ParseForm()
		got = r.PostForm
		user, pass, _ = r.BasicAuth()
		w.Header().Set("Content-Type", "application/json")
		if got.Get("resource") == "bad-api" {
			w.WriteHeader(400)
			_, _ = w.Write([]byte(`{"error":"invalid_target","error_description":"that is not an API this MCP server uses"}`))
			return
		}
		if got.Get("resource") == "redirect" {
			http.Redirect(w, r, "https://evil.example.com/", 302)
			return
		}
		_, _ = w.Write([]byte(`{"access_token":"tok","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer","expires_in":599,"scope":"docs:read docs:write"}`))
	}))
	defer srv.Close()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c, err := NewExchangeClient(ExchangeConfig{ClientID: "mcp 1", ClientSecret: "qxc_s/ecret", TokenEndpoint: srv.URL + "/mcp/oauth/token", Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := c.Exchange(context.Background(), "agent-token", ExchangeOptions{Resource: "api-1", Scope: []string{"docs:read", "docs:write"}})
	if err != nil || tok.AccessToken != "tok" || !tok.ExpiresAt.Equal(now.Add(599*time.Second)) || !slices.Equal(tok.Scope, []string{"docs:read", "docs:write"}) {
		t.Fatalf("exchange: %+v %v", tok, err)
	}
	if got.Get("grant_type") != "urn:ietf:params:oauth:grant-type:token-exchange" || got.Get("subject_token") != "agent-token" || got.Get("resource") != "api-1" ||
		got.Get("subject_token_type") != "urn:ietf:params:oauth:token-type:access_token" || got.Get("scope") != "docs:read docs:write" || got.Get("client_secret") != "" {
		t.Fatalf("form: %v", got)
	}
	// client_secret_basic, form-urlencoded as RFC 6749 says
	if u, _ := url.QueryUnescape(user); u != "mcp 1" {
		t.Fatalf("basic user: %q", user)
	}
	if p, _ := url.QueryUnescape(pass); p != "qxc_s/ecret" {
		t.Fatalf("basic password: %q", pass)
	}
	// a refusal is an *Error with the OAuth code
	_, err = c.Exchange(context.Background(), "agent-token", ExchangeOptions{Resource: "bad-api"})
	e, ok := err.(*Error)
	if !ok || e.Code != "invalid_target" || e.Status != 400 || !strings.Contains(e.Message, "API") {
		t.Fatalf("refusal: %v", err)
	}
	// a redirect is never followed (the secret would go with it)
	if _, err = c.Exchange(context.Background(), "agent-token", ExchangeOptions{Resource: "redirect"}); !errorsIsCode(err, CodeUnexpectedRedirect) {
		t.Fatalf("redirect: %v", err)
	}
	// nothing to ask: no call
	before := calls
	if _, err = c.Exchange(context.Background(), "", ExchangeOptions{Resource: "api-1"}); err == nil || calls != before {
		t.Fatal("an empty call was made")
	}
	for name, cfg := range map[string]ExchangeConfig{
		"no secret":     {Issuer: "https://id.example.com", ClientID: "m"},
		"http issuer":   {Issuer: "http://id.example.com", ClientID: "m", ClientSecret: "s"},
		"no issuer":     {ClientID: "m", ClientSecret: "s"},
		"http endpoint": {TokenEndpoint: "http://id.example.com/t", ClientID: "m", ClientSecret: "s"},
	} {
		if _, err := NewExchangeClient(cfg); err == nil {
			t.Fatalf("%s was accepted", name)
		}
	}
	if ec, err := NewExchangeClient(ExchangeConfig{Issuer: "https://id.example.com/", ClientID: "m", ClientSecret: "s"}); err != nil || ec.endpoint != "https://id.example.com/mcp/oauth/token" {
		t.Fatalf("default endpoint: %v", err)
	}
}
