package qauth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ExchangeConfig sets up an ExchangeClient: the credential of YOUR MCP server (made in the Console on the server's
// page, or with POST /tenant/mcp-servers/{id}/exchange-credentials) and the tenant's issuer.
type ExchangeConfig struct {
	// Issuer is the tenant's issuer address (https; http only for localhost), the one your agents sign in at.
	Issuer string
	// ClientID is your MCP server app's id in qAuth.
	ClientID string
	// ClientSecret is the exchange credential's secret (qxc_…), shown once when it was made. Keep it on your server only.
	ClientSecret string
	// TokenEndpoint overrides the issuer's token endpoint (default Issuer + "/mcp/oauth/token").
	TokenEndpoint string
	// HTTPClient: default a client with a 15 s timeout that never follows redirects (yours must not either: the
	// secret would go with it).
	HTTPClient *http.Client
	// Now is the clock (tests). Default time.Now.
	Now func() time.Time
}

// ExchangeOptions says what to ask for.
type ExchangeOptions struct {
	// Resource is the API's id (one the MCP server uses in qAuth): the token's audience. Required.
	Resource string
	// Scope asks for fewer permissions than the person holds there inside your server's list (permission keys). Asking
	// for a permission outside the cut is refused (invalid_scope), never ignored. Empty: the whole cut.
	Scope []string
}

// ExchangedToken is a token for one of your APIs, for the person an agent acts for. There is no refresh token: ask again
// with the agent's token (it ends with the agent's approval, and this token at ExpiresAt, ten minutes at most).
type ExchangedToken struct {
	AccessToken string
	TokenType   string
	// ExpiresAt is when the token stops working (never later than the agent token's end).
	ExpiresAt time.Time
	// Scope is the permission keys the token carries.
	Scope []string
}

// ExchangeClient is what an MCP server uses to call its own APIs for the person (RFC 8693 token exchange at the tenant's
// issuer). It is safe for concurrent use. The agent's token alone is never enough: the server shows its own credential.
type ExchangeClient struct {
	endpoint, id, secret string
	hc                   *http.Client
	now                  func() time.Time
}

// NewExchangeClient checks the configuration.
func NewExchangeClient(cfg ExchangeConfig) (*ExchangeClient, error) {
	if cfg.ClientID == "" || cfg.ClientSecret == "" {
		return nil, errors.New("qauth: ExchangeConfig.ClientID and ClientSecret are required")
	}
	endpoint := cfg.TokenEndpoint
	if endpoint == "" {
		if !secureURL(cfg.Issuer) {
			return nil, errors.New("qauth: ExchangeConfig.Issuer must be an https address (http only for localhost)")
		}
		endpoint = strings.TrimRight(cfg.Issuer, "/") + "/mcp/oauth/token"
	}
	if !secureURL(endpoint) {
		return nil, errors.New("qauth: the token endpoint must be an https address (http only for localhost)")
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &ExchangeClient{endpoint: endpoint, id: cfg.ClientID, secret: cfg.ClientSecret, hc: hc, now: now}, nil
}

// Exchange swaps an agent's access token (the one your MCP server was called with) for a short token for one of your
// APIs, as the person. A refusal is an *Error whose Code is the OAuth error (invalid_grant: the token or the approval
// is over, invalid_target: not an API the server uses, invalid_scope: more than the person may give, invalid_client: the
// credential, unauthorized_client: the server's switch or the tenant's setting is off) and whose Status is the HTTP status.
func (c *ExchangeClient) Exchange(ctx context.Context, agentToken string, o ExchangeOptions) (*ExchangedToken, error) {
	if agentToken == "" || o.Resource == "" {
		return nil, &Error{Status: 0, Code: CodeBadRequest, Message: "Exchange needs the agent's token and the API (Resource)."}
	}
	form := url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}, "subject_token": {agentToken},
		"subject_token_type": {"urn:ietf:params:oauth:token-type:access_token"}, "resource": {o.Resource},
	}
	if len(o.Scope) > 0 {
		form.Set("scope", strings.Join(o.Scope, " "))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, &Error{Code: CodeBadRequest, Message: "The exchange request could not be made.", Err: err}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.SetBasicAuth(url.QueryEscape(c.id), url.QueryEscape(c.secret))
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, &Error{Code: CodeUnavailable, Message: "qAuth could not be reached.", Err: err}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, &Error{Status: resp.StatusCode, Code: CodeBadResponse, Message: "The answer could not be read.", Err: err}
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, &Error{Status: resp.StatusCode, Code: CodeUnexpectedRedirect, Message: "The token endpoint answered a redirect."}
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error       string `json:"error"`
			Description string `json:"error_description"`
		}
		_ = json.Unmarshal(body, &e)
		if e.Error == "" {
			e.Error, e.Description = CodeBadResponse, "The token endpoint refused the exchange."
		}
		return nil, &Error{Status: resp.StatusCode, Code: e.Error, Message: e.Description}
	}
	var out struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int    `json:"expires_in"`
		Scope       string `json:"scope"`
	}
	if err := json.Unmarshal(body, &out); err != nil || out.AccessToken == "" || out.ExpiresIn <= 0 {
		return nil, &Error{Status: resp.StatusCode, Code: CodeBadResponse, Message: "The token endpoint's answer is not an access token.", Err: err}
	}
	return &ExchangedToken{AccessToken: out.AccessToken, TokenType: out.TokenType, ExpiresAt: c.now().Add(time.Duration(out.ExpiresIn) * time.Second), Scope: strings.Fields(out.Scope)}, nil
}
