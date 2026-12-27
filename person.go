package qauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"time"
)

// Person is the signed-in person (their access token). Every call is that
// person acting, with exactly the rights they have.
type Person struct {
	c     *Client
	t     *transport
	token string

	// Tokens are the person's personal access tokens.
	Tokens *PersonalTokens
	// Verifications confirm a sensitive action with a one-time code.
	Verifications *Verifications
	// Codes confirm the actions YOUR app chooses to confirm, with a one-time code
	// sent to this person only (EXA-1384).
	Codes *Codes
	// Account is the person's own account: password, factors, sessions.
	Account *Account
}

func newPerson(c *Client, token string) *Person {
	t := c.bearer(token)
	acc := &Account{t: t, Sessions: &Sessions{t: t}, Devices: &Devices{t: t}, Authenticator: &Authenticator{t: t}, Phone: &Phone{t: t}}
	return &Person{c: c, t: t, token: token, Tokens: &PersonalTokens{t: t}, Verifications: &Verifications{t: t}, Codes: &Codes{t: t}, Account: acc}
}

// Profile answers who the person is, and their organizations with their
// role in each.
func (p *Person) Profile(ctx context.Context) (*Profile, error) {
	var out Profile
	return ret(&out, p.t.call(ctx, http.MethodGet, "/v1/me", nil, nil, &out))
}

// Orgs lists the person's organizations with their role in each.
func (p *Person) Orgs(ctx context.Context) (*Page[MyOrg], error) {
	return list[MyOrg](ctx, p.t, "/v1/me/orgs", nil)
}

// Permissions answers the person's roles and permissions in one app inside
// one organization (cached like Client.Permissions).
func (p *Person) Permissions(ctx context.Context, app, org string, opts ...CheckOption) (*Effective, error) {
	return p.c.Permissions(ctx, Token(p.token), app, org, opts...)
}

// Can reports whether the person holds a permission key (see Client.Can).
func (p *Person) Can(ctx context.Context, app, org, permission string, opts ...CheckOption) (bool, error) {
	return p.c.Can(ctx, Token(p.token), app, org, permission, opts...)
}

// Org is one of the person's organizations. Only members reach it: for
// anyone else qAuth answers not found.
func (p *Person) Org(orgID string) *OrgClient { return newOrgClient(p.t, orgID) }

// PersonalTokens are personal access tokens: for scripts and tools acting as
// the person in one organization, with a subset of their own permissions.
type PersonalTokens struct{ t *transport }

// List lists the person's tokens (never the secrets); with your app's
// token, only the tokens your app made.
func (x *PersonalTokens) List(ctx context.Context) (*Page[APIKey], error) {
	return list[APIKey](ctx, x.t, "/v1/me/tokens", nil)
}

// Choices answers, per API, the permissions the person can put in a token
// for this organization.
func (x *PersonalTokens) Choices(ctx context.Context, orgID string) (*Page[TokenChoice], error) {
	return list[TokenChoice](ctx, x.t, "/v1/me/token-choices", url.Values{"org": {orgID}})
}

// Create makes a token. The secret is shown ONCE. With your app's token
// (EXA-626): only when the app's PersonalTokensFromApp setting is on, only
// your own API, ending within the API's limit.
func (x *PersonalTokens) Create(ctx context.Context, tk NewPersonalToken) (*MintedAPIKey, error) {
	var out MintedAPIKey
	return ret(&out, x.t.call(ctx, http.MethodPost, "/v1/me/tokens", nil, tk, &out))
}

// Revoke ends one of the person's tokens at once.
func (x *PersonalTokens) Revoke(ctx context.Context, tokenID string) error {
	return x.t.call(ctx, http.MethodDelete, "/v1/me/tokens/"+seg(tokenID), nil, nil, nil)
}

// Update edits a personal token (EXA-1083). qAuth's own My account only:
// with a product's token qAuth answers 403.
func (x *PersonalTokens) Update(ctx context.Context, tokenID string, u UpdatePersonalToken) (*APIKey, error) {
	var out APIKey
	return ret(&out, x.t.call(ctx, http.MethodPatch, "/v1/me/tokens/"+seg(tokenID), nil, u, &out))
}

// Disable switches a token off: refused everywhere like a revoked one,
// secret and end date kept. My account only (403 otherwise).
func (x *PersonalTokens) Disable(ctx context.Context, tokenID string) (*APIKey, error) {
	var out APIKey
	return ret(&out, x.t.call(ctx, http.MethodPost, "/v1/me/tokens/"+seg(tokenID)+"/disable", nil, nil, &out))
}

// Enable ends a switch-off; the end date is as it was. My account only.
func (x *PersonalTokens) Enable(ctx context.Context, tokenID string) (*APIKey, error) {
	var out APIKey
	return ret(&out, x.t.call(ctx, http.MethodPost, "/v1/me/tokens/"+seg(tokenID)+"/enable", nil, nil, &out))
}

// Verifications confirm a sensitive action (a transfer, a change of email)
// with a one-time code sent to the person's OWN phone or email, or from
// their authenticator app. Your backend calls Consume with exactly what it
// is about to do before acting; it answers yes once.
type Verifications struct{ t *transport }

// Start sends a code for an action. template is the template's id or name.
func (x *Verifications) Start(ctx context.Context, template string, variables map[string]string, o VerifyOptions) (*StartedVerification, error) {
	if variables == nil {
		variables = map[string]string{}
	}
	body := map[string]any{"template": template, "variables": variables}
	if o.Channel != "" {
		body["channel"] = o.Channel
	}
	if o.Locale != "" {
		body["locale"] = o.Locale
	}
	var out StartedVerification
	return ret(&out, x.t.call(ctx, http.MethodPost, "/v1/verifications", nil, body, &out))
}

// Resend sends the code again, or by another of the person's channels.
func (x *Verifications) Resend(ctx context.Context, requestID string, o VerifyOptions) (*StartedVerification, error) {
	var out StartedVerification
	return ret(&out, x.t.call(ctx, http.MethodPost, "/v1/verifications/"+seg(requestID)+"/resend", nil, o, &out))
}

// Check checks the code the person typed.
func (x *Verifications) Check(ctx context.Context, requestID, code string) (*VerificationCheck, error) {
	var out VerificationCheck
	return ret(&out, x.t.call(ctx, http.MethodPost, "/v1/verifications/"+seg(requestID)+"/check", nil, map[string]string{"code": code}, &out))
}

// Consume is your backend's call before acting: a 409 *Error unless this
// person verified this template for exactly these values, recently, and it
// was never used.
func (x *Verifications) Consume(ctx context.Context, requestID, template string, variables map[string]string) (*ConsumedVerification, error) {
	if variables == nil {
		variables = map[string]string{}
	}
	var out ConsumedVerification
	return ret(&out, x.t.call(ctx, http.MethodPost, "/v1/verifications/"+seg(requestID)+"/consume", nil,
		map[string]any{"template": template, "variables": variables}, &out))
}

// Codes are one-time codes for the actions your app chooses to confirm. Your
// app decides when an action needs a code and enforces the answer; qAuth never
// asks for one by itself. Call them from your backend with the person's own
// access token (a JWT that names your app's client; never an API key, a
// personal or a management token): Send mails or texts a code to that person
// only, never to an address you name, and Check says whether what they typed
// is right and spends the code. A code is bound to the person, your app and the
// purpose; it works once, for 5 minutes, with 5 wrong tries (platform settings).
//
// Check on your backend, in the same request that does the action, and name
// the purpose yourself (never take it from the browser): a valid answer that
// only the browser saw proves nothing to your backend.
type Codes struct{ t *transport }

// Send sends the code. The purpose (required, 1 to 64 characters on one line)
// is shown to the person and in the activity log: write it for them
// ("Transfer 500 SAR"). Errors: 429 RATE_LIMITED with RetryAfter, and 422 with
// IsNoWayToSendCode(err) when the person has no verified email or confirmed
// phone for Via.
func (x *Codes) Send(ctx context.Context, o SendCodeOptions) (*SentCode, error) {
	var out SentCode
	return ret(&out, x.t.call(ctx, http.MethodPost, "/v1/codes", nil, o, &out))
}

// Check checks what the person typed, for the code ID that Send answered and
// the same Purpose (required). It answers Valid once (the code is spent), or
// not Valid with a Reason: CodeReasonWrong (TriesLeft), CodeReasonTooManyTries,
// CodeReasonExpired, CodeReasonUsed or CodeReasonNotFound. A check that comes
// too soon after the last one is a 429 RATE_LIMITED *Error with RetryAfter and
// costs no try.
func (x *Codes) Check(ctx context.Context, o CheckCodeOptions) (*CodeCheck, error) {
	var out CodeCheck
	return ret(&out, x.t.call(ctx, http.MethodPost, "/v1/codes/check", nil, o, &out))
}

// IsNoWayToSendCode reports whether err is qAuth saying the person has no way
// to get the code (no verified email, no confirmed phone, no sender): offer
// another way or another check.
func IsNoWayToSendCode(err error) bool {
	var e *Error
	if !errors.As(err, &e) || e.Status != http.StatusUnprocessableEntity {
		return false
	}
	var d struct {
		Reason string `json:"reason"`
	}
	return json.Unmarshal(e.Data, &d) == nil && d.Reason == "no_way"
}

// Account is the person's own account. qAuth asks no proof (password, code,
// passkey) before a change: your app decides when an action needs a code
// (Codes.Send and Codes.Check). Answers to know: 401 SESSION_ENDED (the
// token's sign-in is over: send the person to sign in again), 403
// TOKEN_NEEDS_CLIENT (a security change with a token that names no client),
// and 403 EMAIL_CHECK_NEEDED (the error's Data has emailCheck, the masked
// email: after an admin reset of second steps the first new one asks the
// code POST /v1/me/confirm/email sent; send it as Proof.EmailCode). The
// token must be a JWT access token for security changes (opaque tokens
// can't).
type Account struct {
	t *transport
	// Sessions are the person's sign-in sessions.
	Sessions *Sessions
	// Devices are where the person is signed in (My account › Devices),
	// pairing codes and TV approvals.
	Devices *Devices
	// Authenticator is the person's authenticator app.
	Authenticator *Authenticator
	// Phone is the person's verified phone.
	Phone *Phone
}

// Security answers the person's account page.
func (a *Account) Security(ctx context.Context) (*MySecurity, error) {
	var out MySecurity
	return ret(&out, a.t.call(ctx, http.MethodGet, "/v1/me/security", nil, nil, &out))
}

// ChangePassword changes the person's password. current is their password
// now; qAuth refuses a missing or wrong one (CURRENT_PASSWORD_REQUIRED,
// CURRENT_PASSWORD_WRONG, then CURRENT_PASSWORD_TRIES). Pass "" for someone
// who has no password yet.
func (a *Account) ChangePassword(ctx context.Context, current, next string) error {
	return a.t.call(ctx, http.MethodPut, "/v1/me/password", nil, map[string]string{"current": current, "new": next}, nil)
}

// RecoveryCodes makes ten new single-use codes, shown once (the old ones
// stop working). No proof is asked; pass nil, or a Proof with EmailCode to
// answer 403 EMAIL_CHECK_NEEDED.
func (a *Account) RecoveryCodes(ctx context.Context, proof *Proof) ([]string, error) {
	body := emailOnly(proof)
	var out struct {
		Codes []string `json:"codes"`
	}
	return out.Codes, a.t.call(ctx, http.MethodPost, "/v1/me/recovery-codes", nil, body, &out)
}

// RemovePasskey removes one of the person's passkeys (listed in Security).
// The proof is ignored and never sent.
func (a *Account) RemovePasskey(ctx context.Context, passkeyID string, proof Proof) error {
	return a.t.call(ctx, http.MethodDelete, "/v1/me/passkeys/"+seg(passkeyID), nil, map[string]any{}, nil)
}

// LastStepUp answers the person's latest step-up for your OAuth client, or
// nil when there is none. Accept it only if IsFreshStepUp.
func (a *Account) LastStepUp(ctx context.Context, clientID string) (*StepUp, error) {
	var out StepUp
	err := a.t.call(ctx, http.MethodGet, "/v1/me/step-up", url.Values{"client": {clientID}}, nil, &out)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return ret(&out, nil)
}

// Authenticator is the person's authenticator app.
type Authenticator struct{ t *transport }

// Start answers the otpauth:// address (show it as a QR code) and its
// secret. No proof is asked: pass nil (a Proof with EmailCode answers 403
// EMAIL_CHECK_NEEDED).
func (x *Authenticator) Start(ctx context.Context, proof *Proof) (uri, secret string, err error) {
	var out struct {
		URI    string `json:"uri"`
		Secret string `json:"secret"`
	}
	body := emailOnly(proof)
	err = x.t.call(ctx, http.MethodPost, "/v1/me/authenticator", nil, body, &out)
	return out.URI, out.Secret, err
}

// Verify finishes adding the authenticator with a code from it.
func (x *Authenticator) Verify(ctx context.Context, code string) error {
	return x.t.call(ctx, http.MethodPost, "/v1/me/authenticator/verify", nil, map[string]string{"code": code}, nil)
}

// Remove removes the authenticator. The proof is ignored and never sent.
func (x *Authenticator) Remove(ctx context.Context, proof Proof) error {
	return x.t.call(ctx, http.MethodDelete, "/v1/me/authenticator", nil, map[string]any{}, nil)
}

// Phone is the person's verified phone.
type Phone struct{ t *transport }

// Add sends a code to the number and answers where it went (masked); the
// number is saved once Verify gets the right code. No proof is asked (as
// for Authenticator.Start).
func (x *Phone) Add(ctx context.Context, phone string, proof *Proof) (codeSentTo string, err error) {
	var out struct {
		CodeSentTo string `json:"codeSentTo"`
	}
	body := map[string]string{"phone": phone}
	if proof != nil && proof.EmailCode != "" {
		body["emailCode"] = proof.EmailCode
	}
	err = x.t.call(ctx, http.MethodPost, "/v1/me/phone", nil, body, &out)
	return out.CodeSentTo, err
}

// Verify saves the phone with the code sent to it.
func (x *Phone) Verify(ctx context.Context, code string) error {
	return x.t.call(ctx, http.MethodPost, "/v1/me/phone/verify", nil, map[string]string{"code": code}, nil)
}

// Remove removes the phone. The proof is ignored and never sent.
func (x *Phone) Remove(ctx context.Context, proof Proof) error {
	return x.t.call(ctx, http.MethodDelete, "/v1/me/phone", nil, map[string]any{}, nil)
}

// SetPreferred chooses the way sign-in opens on: one of the ways the person
// has set up and confirmed ("sms", "whatsapp", "call", "email",
// "authenticator"); "" clears it. Recovery codes can't be preferred.
func (a *Account) SetPreferred(ctx context.Context, method string) error {
	return a.t.call(ctx, http.MethodPut, "/v1/me/second-step/preferred", nil, map[string]string{"method": method}, nil)
}

// Sessions are the person's sign-in sessions.
type Sessions struct{ t *transport }

// List lists the sessions your app signed in (the access token's client_id),
// not the person's others (how many others there are is in the answer's
// meta.otherSessions, which the ready-made screens show). With a token that
// names no client the list is empty.
func (x *Sessions) List(ctx context.Context) (*Page[SessionInfo], error) {
	return list[SessionInfo](ctx, x.t, "/v1/me/sessions", nil)
}

// End ends your app's own sign-in on that session (the app's sign-out). Any
// other session of the person is 403 NOT_YOUR_SESSION: send them to qAuth's
// /ui/signout page to leave every app.
func (x *Sessions) End(ctx context.Context, sessionID string) error {
	return x.t.call(ctx, http.MethodDelete, "/v1/me/sessions/"+seg(sessionID), nil, nil, nil)
}

// EndAll signs the person out everywhere, here too: their tokens stop
// working at once. It answers how many sessions ended. qAuth asks no proof
// (the argument is ignored and never sent: if your app wants a code first,
// use Codes.Send and Codes.Check). Or send them to qAuth's /ui/signout
// page.
func (x *Sessions) EndAll(ctx context.Context, proof ...Proof) (int, error) {
	var out struct {
		Count int `json:"count"`
	}
	err := x.t.call(ctx, http.MethodDelete, "/v1/me/sessions", nil, map[string]any{}, &out)
	return out.Count, err
}

// State answers the session's sign-out rules and time left (sessionID = the
// ID token's sid). With single sign-on several apps share one sid, each with
// its own rules: pass your OAuth clientID ("" when your token names it).
func (x *Sessions) State(ctx context.Context, sessionID, clientID string) (*SessionState, error) {
	var out SessionState
	return ret(&out, x.t.call(ctx, http.MethodGet, "/v1/me/sessions/"+seg(sessionID)+"/state", url.Values{"client": {clientID}}, nil, &out))
}

// Activity says "still here": it resets the idle timer of YOUR app's
// session and answers its new state. Send it at most once a minute.
func (x *Sessions) Activity(ctx context.Context, sessionID, clientID string) (*SessionState, error) {
	var out SessionState
	return ret(&out, x.t.call(ctx, http.MethodPost, "/v1/me/sessions/"+seg(sessionID)+"/activity", url.Values{"client": {clientID}}, nil, &out))
}

// StepUpParams are the extra authorize parameters that make qAuth ask for a
// fresh second step (the app's Step-up switch must be on). Note when you
// sent the person, then check Account.LastStepUp with the NEW tokens and
// IsFreshStepUp.
var StepUpParams = map[string]string{"max_age": "0"}

// IsFreshStepUp reports whether the step-up happened after startedAt and
// within the window (0 means 10 minutes). The record is per person and
// client, not per browser session: always compare with your own startedAt.
func IsFreshStepUp(record *StepUp, startedAt time.Time, within time.Duration) bool {
	if record == nil {
		return false
	}
	if within <= 0 {
		within = 10 * time.Minute
	}
	return !record.At.Before(startedAt.Add(-time.Second)) && time.Since(record.At) <= within
}

// Activity is the person's recent activity, newest first (My account ›
// Security): their sign-ins and sign-outs (device, address), refused
// sign-ins, password, second-step, passkey and token changes, and what an
// admin did to their account. Actor and Target in q are ignored.
func (a *Account) Activity(ctx context.Context, q AuditQuery) (*Page[AuditEntry], error) {
	q.Actor, q.Target = "", ""
	return list[AuditEntry](ctx, a.t, "/v1/me/activity", q.values())
}

// emailOnly is what a request carries of a Proof: only EmailCode (qAuth reads
// no other proof).
func emailOnly(p *Proof) map[string]string {
	body := map[string]string{}
	if p != nil && p.EmailCode != "" {
		body["emailCode"] = p.EmailCode
	}
	return body
}
