# qAuth Go SDK

`github.com/ExaCall-LLC/qauth-go` (package `qauth`) is for the **backends** of products that use
qAuth for sign-in and authorization. It does four jobs:

- **Verify access tokens offline**: the signature against the issuer's published keys, the issuer, the
  client, the audience and the times. No call to qAuth per request. `net/http` middleware included.
- **Permissions**: what a person may do in one of your apps inside one organization (`Can`), with a
  short cache.
- **API keys**: check a key a customer's system sent to your API (`ValidateKey`, `KeyMay`).
- **API clients**: qAuth's person API (as the person, with their access token) and organization API
  (as a person, or with an organization's API key).

It is its own Go module: it never imports qAuth's server code. Its only dependency is
[go-jose](https://github.com/go-jose/go-jose) v4. Go 1.24+.

The same calls exist in the TypeScript SDK (`@isdlc.ai/qauth`, `sdk/js`) with the same names (in
camelCase) and the same behaviour.

## Install

The module is public: no account, token or `GOPRIVATE` needed.

```bash
go get github.com/ExaCall-LLC/qauth-go@v0.5.0
```

```go
import qauth "github.com/ExaCall-LLC/qauth-go"
```

Its source is at [github.com/ExaCall-LLC/qauth-go](https://github.com/ExaCall-LLC/qauth-go) (MIT). That
repository is a read-only copy: the SDK is developed inside qAuth's repository (`sdk/go`) and CI
publishes each new version there.

Apps that still import the old private path `github.com/ExaCall-LLC/qauth/sdk/go` (up to 0.2.0) keep
working with their git access; to move, change the import path and `go get` the line above. Nothing
else changed.

## Quick start

```go
// Once at start-up: your tenant's issuer (https://<tenant domain> or
// https://<slug>.<managed zone>) and your app's client id. qAuth's API address
// comes from the issuer's discovery (qauth_api); a Verifier for this issuer and
// client is wired in.
client, err := qauth.FromIssuer(ctx, "https://acme.qapps.dev", "omni-web",
	qauth.WithAPIKey(os.Getenv("QAUTH_ORG_API_KEY"))) // optional: client.Org(id) with an organization's key
if err != nil { log.Fatal(err) }
verifier := client.Verifier()

mux := http.NewServeMux()
mux.Handle("GET /contacts", verifier.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	id, _ := qauth.IdentityFrom(r.Context()) // always set behind Middleware
	ok, err := client.Can(r.Context(), id, appID, r.URL.Query().Get("org"), "contacts:read")
	if err != nil { qauth.WriteError(w, err); return }
	if !ok { http.Error(w, "not allowed", http.StatusForbidden); return }
	// ... id.Subject is the person
})))
```

The issuer is trusted for tokens only; the API address it names must be a known qAuth host (`auth.qapps.dev`; add
yours with `qauth.WithTrustedAPIHosts`). Several clients or issuers, or an audience: build the verifier with `qauth.NewVerifier` and pass
`qauth.WithVerifier(v)`. A qAuth server without `qauth_api` in discovery (older), or local development without
qAuth's proxy: `qauth.New("https://auth.qapps.dev", qauth.WithVerifier(v))` as before.
A tenant with several [sign-in authorities](../../docs/sign-in-domain.md#several-sign-in-authorities) has one issuer per authority: give each app its own, and an API that apps of two authorities call accepts both.

Decide on permission **keys** (`contacts:read`), never on role names: roles are data each organization
edits.

## Verifying tokens

```go
id, err := verifier.Verify(ctx, accessToken)
// id.Subject, id.ClientID, id.Issuer, id.ExpiresAt, id.Claims, id.Token
// (access tokens carry no session id: for the session calls use the sid of the ID token you got at sign-in)
```

`VerifierConfig`:

| Field | Default | Meaning |
|---|---|---|
| `Issuers` | required | accepted `iss` values, exact match; discovery is fetched only for these. `https://` only (`http://` only for localhost, 127.0.0.1, ::1); the keys address in discovery likewise |
| `ClientIDs` | required | accepted clients: the token's `client_id` (required; no `azp` fallback). This is what restricts which apps' tokens get in |
| `Audiences` | none | when set, the token's `aud` must hold one of them; empty means any audience (only `ClientIDs` restrict) |
| `Leeway` | 60 s | clock difference allowed for `exp`, `nbf`, `iat` (negative: none) |
| `Algorithms` | the issuer's | narrows the issuer's published algorithms; public-key ones only (`none` and `HS*` are always refused) |
| `KeysCooldown` | 30 s | a token with an unknown key id fetches the keys again at most this often per issuer |
| `KeysMaxAge` | 600 s | the keys are fetched again after this long; if the issuer is down then, 503 (a retired key never outlives an outage) |
| `DiscoveryCacheTTL` | 3600 s | each issuer's discovery document is kept this long (then as for the keys) |
| `HTTPClient` | 5 s timeout, no redirects | fetches discovery and keys; your own must not follow redirects (`CheckRedirect` returning `http.ErrUseLastResponse`) and needs a timeout |
| `FetchTimeout` | 5 s | each discovery or keys fetch runs apart from the request that triggered it (a cancelled request never cuts it short) |
| `FailureBackoff` | 5 s | after a failed fetch, that issuer's tokens get 503 at once for this long, without trying again |

The issuer named in discovery must equal the token's issuer. A failed fetch is never kept.

Only **access tokens** are accepted. An ID token (it carries `azp`, `at_hash`, `nonce`, `auth_time`, `sid` or `amr`), or a
token whose `typ` header is not absent, `JWT` or `at+jwt`, is refused with `NOT_ACCESS_TOKEN`. `sub` must be
a non-empty string. Claims are read case-sensitively (`SUB` is not `sub`).

A fetch is shared by every request waiting for it, and no lock is held while it runs; a request whose
context ends stops waiting (503) while the fetch carries on for the next one.

### Middleware

```go
handler = verifier.Middleware(next)         // a token is required
handler = verifier.OptionalMiddleware(next) // no token: through without identity; a bad one: 401
id, ok := qauth.IdentityFrom(r.Context())
```

A missing token is answered `401` with `WWW-Authenticate: Bearer realm="api"`; a refused one `401` with
`Bearer realm="api", error="invalid_token", error_description="<CODE>"`; `503` when the issuer's keys
could not be fetched. The body is `{"success":false,"status":401,"message":"<CODE>","error":{"code":"<CODE>","message":"Please sign in."}}`.
Use `qauth.WriteError(w, err)` to answer any SDK error the same way, and `qauth.ContextWithIdentity` in
your own handler tests.

## Permissions

```go
eff, err := client.Permissions(ctx, id, appID, orgID)   // {App, Org, Roles, Permissions, OrgPermissions}
ok, err := client.Can(ctx, id, appID, orgID, "contacts:read")
orgs, err := client.Orgs(ctx, id)                         // []MyOrg{ID, Name, Role}
client.Forget(ctx, id)                                    // drop what is kept about the person
```

`who` is a verified `*Identity` or a raw `qauth.Token(accessToken)`. With `WithVerifier`, a raw token is
verified offline first (a refused token never reaches qAuth) and answers are kept per person (issuer +
`sub`); without it, per token (a SHA-256 of it, never the token itself).

`Can` answers `false` when qAuth says the person is not in the organization (403/404); a `401` (their
session is over) is an error.

## API keys (machines calling your API)

```go
check, err := client.ValidateKey(ctx, r.Header.Get("X-Api-Key"), qauth.ValidateKeyOptions{App: appID})
if err != nil { qauth.WriteError(w, err); return }   // qAuth unreachable, rate limited...
if !check.Valid { http.Error(w, "bad key", 401); return }
if !qauth.KeyMay(check, apiID, "contacts:read") { http.Error(w, "not allowed", 403); return }
// check.Key: ID, Name, Kind (m2m | pat), Owner{Type, ID}, OrgID, TenantID, Apps, Permissions, ExpiresAt
// check.Claims: what the API's claim mappings pick out of the key's organization's metadata
// (a personal token: and its person's), e.g. check.Claims["crm_id"]; set when App is named
```

A revoked, expired or unknown key is `Valid: false` with no error.

## The person's API (as the signed-in person)

```go
me := client.As(accessToken)
p, err := me.Profile(ctx)                        // ID, Login, Name, Email, Orgs
orgs, err := me.Orgs(ctx)                        // *Page[MyOrg]
eff, err := me.Permissions(ctx, appID, orgID)
ok, err := me.Can(ctx, appID, orgID, "contacts:read")

// personal access tokens (a subset of the person's own permissions, in one org)
choices, err := me.Tokens.Choices(ctx, orgID)
tk, err := me.Tokens.Create(ctx, qauth.NewPersonalToken{OrgID: orgID, Name: "My script", Permissions: []string{permID}})
// tk.Secret is shown ONCE
page, err := me.Tokens.List(ctx)
err = me.Tokens.Revoke(ctx, tk.Key.ID)

// my account
sec, err := me.Account.Security(ctx)
err = me.Account.ChangePassword(ctx, current, next) // current: their password now ("" if they have none)
// Except the current password when changing it, qAuth asks for no proof (password, code, passkey) before a change: your app decides
// when an action needs a code (Codes.Send / Codes.Check). Answers to handle: 401
// SESSION_ENDED (sign in again), 403 TOKEN_NEEDS_CLIENT (a token that names no client),
// 403 EMAIL_CHECK_NEEDED (Data has emailCheck, the masked email: after an admin reset of
// second steps the first new one asks the code POST /v1/me/confirm/email sent; send it as Proof.EmailCode)
uri, secret, err := me.Account.Authenticator.Start(ctx, nil)   // show uri as a QR code
err = me.Account.Authenticator.Verify(ctx, "123456")
err = me.Account.Authenticator.Remove(ctx, qauth.Proof{})
sentTo, err := me.Account.Phone.Add(ctx, "+966512345678", nil)
err = me.Account.Phone.Verify(ctx, code)
err = me.Account.Phone.Remove(ctx, qauth.Proof{})
codes, err := me.Account.RecoveryCodes(ctx, nil) // shown once
err = me.Account.RemovePasskey(ctx, passkeyID, qauth.Proof{})

// sessions
ss, err := me.Account.Sessions.List(ctx)
err = me.Account.Sessions.End(ctx, sessionID)
n, err := me.Account.Sessions.EndAll(ctx) // signs out everywhere
st, err := me.Account.Sessions.State(ctx, sid, clientID)    // idle rules and seconds left
st, err = me.Account.Sessions.Activity(ctx, sid, clientID)  // "still here", at most once a minute
// instant sign-out: a context that ends the moment the session does (run websockets/streams under it)
wctx, stop := me.Account.Sessions.Watch(ctx, sid, qauth.WatchOptions{ClientID: clientID})
defer stop()
<-wctx.Done(); why := qauth.SessionEnded(wctx) // "" = stopped, or qauth.ErrTokenRefused

// step-up: redirect to your authorize URL with qauth.StepUpParams (max_age=0), note startedAt, then
last, err := client.As(newAccessToken).Account.LastStepUp(ctx, clientID) // nil: none
if qauth.IsFreshStepUp(last, startedAt, 0) { /* allow */ }

// action verification: a code to the person's own phone or email
v, err := me.Verifications.Start(ctx, "Money transfer", map[string]string{"amount": "500"}, qauth.VerifyOptions{})
c, err := me.Verifications.Check(ctx, v.RequestID, code)                 // verified | invalid | spent
v, err = me.Verifications.Resend(ctx, v.RequestID, qauth.VerifyOptions{Channel: "voice"})
used, err := me.Verifications.Consume(ctx, v.RequestID, "Money transfer", map[string]string{"amount": "500"})
// 409 unless verified by this person for exactly these values, and never used

// one-time codes for the actions your app chooses to confirm (qAuth EXA-1384): the code goes to this person only
purpose := "Transfer 500 SAR" // built from the facts of the action on your backend, never taken from the browser
sent, err := me.Codes.Send(ctx, qauth.SendCodeOptions{Purpose: purpose}) // ID, Via, To (masked), Purpose, ExpiresAt; Via: qauth.CodeViaPhone for a confirmed phone
if qauth.IsNoWayToSendCode(err) { /* no verified email (or confirmed phone): offer another way */ }
answer, err := me.Codes.Check(ctx, qauth.CheckCodeOptions{ID: sent.ID, Code: code, Purpose: purpose}) // Purpose is required
if err == nil && answer.Valid { /* do the action, once */ } // else answer.Reason: qauth.CodeReasonWrong (answer.TriesLeft), ...TooManyTries, ...Expired, ...Used, ...NotFound
// too soon: errors.Is(err, qauth.ErrRateLimited), (*qauth.Error).RetryAfter

// add a passkey on your app's page (your server keeps the token; your page
// runs navigator.credentials.create with begun.Options and posts the answer back)
begun, err := me.Account.Passkeys().Begin(ctx, "https://app.example.com", false)
added, err := me.Account.Passkeys().Finish(ctx, "https://app.example.com", begun.Ceremony, credentialJSON, "")
// a sign-in that isn't fresh enough: *qauth.StepNeededError with the ways
// (passkey, code, sms, email); confirm with Step + VerifyStep, then Begin again
var step *qauth.StepNeededError
if errors.As(err, &step) {
	st, err := me.Account.Passkeys().Step(ctx, "https://app.example.com", step.Ways[0])
	err = me.Account.Passkeys().VerifyStep(ctx, "https://app.example.com", st.Way, st.Step, nil, code)
}

// your server relays: pass the person's browser so the passkey's name, the
// notice email and the step's limits are theirs, not your server's
me = client.AsBrowser(accessToken, qauth.Browser{UserAgent: r.UserAgent(), IP: browserIP})
```

`UserAgent` and `IP` (headers `X-QAuth-Client-UA`, `X-QAuth-Client-IP`) never grant access. Which sign-in a
token belongs to needs nothing from you: qAuth ties each access token to its sign-in when it issues it.

## The organization API

```go
org := client.As(accessToken).Org(orgID)        // a person (members only; others get 404)
org = client.WithKey(orgAPIKey).Org(orgID)       // an org's API key, within its qauth:org:* scopes

o, err := org.Get(ctx)
o, err = org.UpdateSettings(ctx, qauth.OrgSettings{MembersMayJoinOthers: true})   // admins
o, err = org.SetSecurity(ctx, qauth.OrgSecurity{MFARequired: true})              // admins
apps, err := org.Apps(ctx)
roles, err := org.GivableRoles(ctx)               // every role, CanGive and Missing
audit, err := org.Audit(ctx, qauth.AuditQuery{Limit: 50})

// members
page, err := org.Members.List(ctx)
added, err := org.Members.Add(ctx, qauth.NewMember{Email: "sara@shop.com", RoleIDs: []string{roleID}, Invite: true})
err = org.Members.SetRoles(ctx, userID, []string{roleID})      // replaces roles in every space
err = org.Members.SetRole(ctx, userID, qauth.RoleManager)      // the one-word role; prefer SetRoles
err = org.Members.ResetPassword(ctx, userID, newPassword, true) // managed accounts only
err = org.Members.Remove(ctx, userID)

// invitations (no account until the person accepts)
no := false
sent, err := org.Invitations.Create(ctx, qauth.NewInvitation{Email: "lina@shop.com", RoleIDs: ids, Send: &no})
// sent.AcceptURL only with Send=false, shown once
inv, err := org.Invitations.List(ctx)
sent, err = org.Invitations.Resend(ctx, invitationID, true)
err = org.Invitations.Revoke(ctx, invitationID)

// the org's own roles for one app, and who holds them
perms, err := org.Roles.Permissions(ctx, appID)
role, err := org.Roles.Create(ctx, appID, qauth.RoleSpec{Name: "Night shift", Permissions: []string{permID}})
list, err := org.Roles.List(ctx, appID)
role, err = org.Roles.Update(ctx, role.ID, qauth.RoleSpec{Name: "Nights", Permissions: []string{permID}})
err = org.Roles.Remove(ctx, role.ID)
who, err := org.Assignments.List(ctx, appID)
err = org.Assignments.Set(ctx, qauth.Assignment{AppID: appID, UserID: userID, RoleIDs: []string{role.ID}})

// verified email domains
d, err := org.Domains.Add(ctx, "shop.com")       // publish TXT d.Record = d.Domain.Token
dom, err := org.Domains.Verify(ctx, d.Domain.ID) // 422 while the record is missing
ds, err := org.Domains.List(ctx)
err = org.Domains.Remove(ctx, d.Domain.ID)

// API keys (admins; the secret is shown once)
k, err := org.APIKeys.Create(ctx, qauth.NewAPIKey{Name: "Billing sync", Permissions: []string{permID}})
ks, err := org.APIKeys.List(ctx)
err = org.APIKeys.Revoke(ctx, k.Key.ID)

// company sign-in (admins; needs a verified domain)
st, err := org.SSO.Get(ctx)                      // st.CallbackURL: register it at the provider
st, err = org.SSO.Set(ctx, qauth.SSOSpec{DisplayName: "Contoso account", Issuer: iss, ClientID: cid, ClientSecret: sec, Mode: "required"})
err = org.SSO.Remove(ctx)

// child organizations and white-label sign-in look ("" = the org's own; an app id = its override)
subs, err := org.SubOrgs.List(ctx)
child, err := org.SubOrgs.Create(ctx, qauth.NewSubOrg{Name: "Branch", AdminEmail: "boss@shop.com"})
// the first admin may be anyone; child.Invited: a new one was emailed (no password comes back)
b, err := org.Branding.Get(ctx, "")
b, err = org.Branding.Set(ctx, "", qauth.BrandingSpec{Accent: "#5B21B6", Mode: "auto", Language: "ar"})
err = org.Branding.Remove(ctx, "")

// the sign-in page design ("" = the org's own look; an app id = its look for that app)
pic, err := org.Design.AddPicture(ctx, pngBytes) // PNG, JPEG, WebP or GIF; never SVG
v, err := org.Design.Set(ctx, "", qauth.BrandingSpec{Accent: "#1F2937", Design: &qauth.Design{
	Layout: "split", FormSide: "end", Font: "Public Sans", Phone: "banner",
	Texts: &qauth.DesignTexts{EN: qauth.TitleText{Title: "Sign in to Shop"}, AR: qauth.TitleText{Title: "تسجيل الدخول إلى المتجر"}},
	Panel: &qauth.DesignPanel{
		Background: qauth.PanelBackground{Kind: "image", Image: pic.Hash, Overlay: "#FFFFFF", OverlayOpacity: 88},
		Blocks: []qauth.DesignBlock{{ID: "h1", Type: "heading", Text: &qauth.I18nText{EN: "Welcome", AR: "مرحبًا"}, Size: "m", Align: "center"}},
	},
}})
// v.Own, v.InheritedFrom["level"], v.Limits.Fonts / MaxBlocks ...
err = org.Design.Reset(ctx, "")                  // inherit again
```

Lists answer `*Page[T]{Items, Pagination}`. Admins manage the organization; managers manage people
(never the admin role); members read.

## Records (roles on one record)

A record is `"type:id"` in your app's own tree (workspace, project, ...). A role given on a record counts
on everything below it.

```go
org := client.WithKey(orgAPIKey).Org(orgID)         // or client.As(accessToken).Org(orgID)

_, err := org.Records.Put(ctx, "workspace:ws_1")
_, err = org.Records.Put(ctx, "project:p_1", qauth.Parent("workspace:ws_1"))
created, err := org.Records.Access.Grant(ctx, "project:p_1", qauth.User(userID), "Builder")
rows, err := org.Records.Access.List(ctx, "project:p_1")            // incl. inherited roles
rows, giving, err := org.Records.Access.ListGiving(ctx, "project:p_1") // + giving.MayGive: roles the caller may give (and `Within` conditions), giving.CanGive
removed, err := org.Records.Access.Revoke(ctx, "project:p_1", qauth.User(userID), "Builder")
gone, err := org.Records.Delete(ctx, "workspace:ws_1", qauth.Cascade()) // ["workspace:ws_1", "project:p_1"]

// may this person do it on this record? (kept apart from the organization-wide answer)
ok, err := client.Can(ctx, id, appID, orgID, "project:write", qauth.On("project:p_1"))
eff, err := client.As(accessToken).Permissions(ctx, appID, orgID, qauth.On("project:p_1")) // eff.RecordRoles

// a key asks for a person; Lookup pages through the ids they may read
res, err := org.Records.Check(ctx, []qauth.RecordCheck{{Permission: "project:read", Record: "project:p_1"}}, qauth.As(qauth.User(userID)))
page, err := org.Records.Lookup(ctx, "project", "project:read", qauth.As(qauth.User(userID)), qauth.Limit(50))
next, err := org.Records.Lookup(ctx, "project", "project:read", qauth.As(qauth.User(userID)), qauth.Cursor(page.NextCursor))
```

Conditions limit when a role counts (time window, weekly schedule, IP ranges, a CEL rule over attributes).
What qAuth cannot know about a request, the IP and attributes, you pass as a `Context`. IP and rule conditions need your backend's org key on the call; from a browser they never pass. (A person-token call with a `Context` also sends the client's `WithAPIKey` key as `X-API-Key`; without one, qAuth ignores the context and a false result carries `needs: ["trusted_context"]`, `qauth.NeedTrustedContext`.)

```go
until := time.Now().Add(8 * time.Hour)
g, err := org.Records.Access.GrantWith(ctx, "project:p_1", qauth.User(userID), "Builder", qauth.WithConditions(qauth.RecordConditions{
	ValidUntil: &until,
	Schedule:   &qauth.RecordSchedule{TimeZone: "Asia/Riyadh", Windows: []qauth.RecordWindow{{Days: []string{"sun", "mon", "tue", "wed", "thu"}, From: "08:00", To: "17:00"}}},
	IPRanges:   []string{"203.0.113.0/24"},
	Rule:       `attrs.clearance >= 2`,
})) // g.Created, g.Conditions (as stored)

rc := qauth.RecordContext{IP: "203.0.113.7", Attrs: map[string]any{"clearance": 3}}
res, err := org.Records.Check(ctx, checks, qauth.Context(rc))            // res[i].Needs: "ip", "attrs.clearance" when false for lack of context
ok, err := client.Can(ctx, id, appID, orgID, "project:write", qauth.On("project:p_1"), qauth.Context(rc)) // never cached
```

`qauth.InApp(apiID)` picks the API whose record types apply when qAuth cannot tell. A malformed record
(not `type:id`) is refused before anything is sent.

## App definition files (the `qauth` command)

An app's authorization model can live in its own repository as `qauth.app.yaml`
([the guide](https://auth.qapps.dev/docs/app-definition)). CI plans and applies it with a setup key:

```sh
go install github.com/ExaCall-LLC/qauth-go/cmd/qauth@v0.7.0   # pin the version in CI
export QAUTH_SETUP_KEY=qsk_...            # Console: the API › Setup keys
qauth plan qauth.app.yaml                 # what would change (nothing is changed)
qauth apply qauth.app.yaml --apply        # make the changes (add --prune to remove what the file dropped)
```

`QAUTH_API_URL` is your qAuth's address (set it on a self-hosted install; unset, it is ExaCall's hosted qAuth, `https://auth.qapps.dev`). Flags: `--apply`, `--prune`, `--plan-hash`, `--json`, `--source`,
`--path`, `--commit`, `--ref` (read from GitHub Actions, Woodpecker CI or git when not given). Exit codes:
0 done (dry run, applied, nothing to do), 1 refused or failed (the plan says why), 2 a usage mistake
(no key, no file), 3 qAuth refused the key or could not be reached. It prints the same plan as
`npx @isdlc.ai/qauth-cli`: qAuth makes the plan, the tools only show it.

From Go code, the same calls:

<!-- no-compile: a fragment with placeholders -->
```go
sc, err := qauth.NewSetupClient(qauth.DefaultSetupURL, os.Getenv("QAUTH_SETUP_KEY"), nil)
res, err := sc.Plan(ctx, qauth.SetupRequest{Content: string(file), Source: "github.com/acme/shop", Commit: sha})
fmt.Print(res.Text) // res.Result: dry-run | applied | no-changes | refused | failed
```

## Backend for frontend (the BFF kit)

`NewBFF` keeps a browser app's tokens on your server: sign-in with PKCE, a server session behind one HttpOnly `__Host-` cookie, single-flight refresh, logout (with `id_token_hint`), back-channel logout, and a forwarder that calls your product APIs with the person's access token. It is the Go twin of the TypeScript `createBff`, on plain `net/http`.

```go
bff, err := qauth.NewBFF(qauth.BFFConfig{
	Issuer: "https://acme.qapps.dev", ClientID: clientID, // no ClientSecret: a qAuth app has none (PKCE)
	RedirectURI: "https://portal.example.com/auth/callback",
	Store:       store, // qauth.SessionStore (Redis, a database); &qauth.MemoryStore{} is for development
})
api, err := bff.Forwarder(qauth.ForwardConfig{
	Mount:     "/api",
	Upstreams: map[string]qauth.Upstream{"qphone": {BaseURL: "https://api.exacall.com/qphone", Paths: []*regexp.Regexp{regexp.MustCompile(`^/v1/.*$`)}}},
})
mux.Handle("/auth/", bff.Handler("/auth")) // login, callback, POST logout, me, POST backchannel-logout
mux.Handle("/api/", api)
mux.Handle("/profile", bff.RequireSession(profileHandler)) // qauth.SessionFrom(r.Context())
```

The session's access token is a method (`s.AccessToken()`), so it never shows up in `fmt`, `slog` or JSON. With several instances give the store a `Lock` (`LockingStore`) so two never spend the same refresh token. Everything, with the options and the rules, is in [Backend for frontend](https://auth.qapps.dev/docs/backend-for-frontend).

## The tenant API with a management token

For your backend, with no person signed in: `client.WithToken(managementToken)` gives `Orgs`, `Org(orgID)` (Members, Invitations, Assignments, SubOrgs, levels, first admin), `Roles`, `APILevels` and `CheckAccess`. To ask whether a person still holds a permission: `client.WithToken(token).CheckAccess(ctx, apiID, qauth.AccessQuery{OrgID: orgID, UserID: userID, Permission: "..."})` (`tenant.read`; never cached). Each method is one `/tenant` route and needs a right on the token; nothing here makes a key or a token. Listing an API's permissions and roles needs `tenant.apps` or another managing right, not `tenant.read` alone.

## Errors

Every refusal is a `*qauth.Error`:

```go
type Error struct {
	Status     int                 // HTTP status; 0 when qAuth could not be reached
	Code       string              // stable: FORBIDDEN, RATE_LIMITED, TOKEN_EXPIRED...
	Message    string              // plain words
	RequestID  string              // qAuth's request id, for support
	Fields     map[string][]string // field messages of a 422
	RetryAfter time.Duration       // from Retry-After (seconds or an HTTP date), on 429/503
	Err        error               // the cause, when there is one
}
```

Match with `errors.Is(err, qauth.ErrForbidden)` (it compares codes) or read it with `errors.As`.
`qauth.StatusOf(err)` gives the status.

| Code | Status | When |
|---|---|---|
| `TOKEN_MISSING`, `TOKEN_MALFORMED`, `TOKEN_EXPIRED`, `TOKEN_NOT_YET_VALID`, `WRONG_ISSUER`, `WRONG_CLIENT`, `WRONG_AUDIENCE`, `BAD_SIGNATURE`, `NOT_ACCESS_TOKEN` | 401 | a token your API refused |
| `KEYS_UNAVAILABLE` | 503 | the issuer's discovery or keys could not be fetched |
| `UNAUTHORIZED`, `FORBIDDEN`, `RESOURCE_NOT_FOUND`, `VALIDATION_ERROR`, `CONFLICT`, `RATE_LIMITED`... | qAuth's | qAuth's answer |
| `UNAVAILABLE` | 0 | qAuth could not be reached (or did not answer in time) |
| `UNEXPECTED_REDIRECT` | qAuth's 3xx | qAuth answered a redirect: never followed, so a token or key never goes elsewhere (check the base address) |
| `INVALID_ARGUMENT` | 0 | an id was empty, `.` or `..`: nothing was sent |
| `BAD_RESPONSE` | qAuth's | an answer without qAuth's JSON envelope |

## Caching

| What | Default | Option |
|---|---|---|
| `Permissions`, `Can`, `Orgs` | 60 s per person, app and org | `qauth.WithPermissionsCache(d)`; 0 = always ask |
| `ValidateKey` | off: a revoked key stops at once | `qauth.WithKeyCache(30 * time.Second)` recommended for busy APIs |
| issuer discovery / keys | 3600 s / 600 s; unknown key id: refetch at most every 30 s | `VerifierConfig` |

Only successful answers are kept; concurrent asks for the same thing share one request. Keys of the
caches are hashes (or issuer + subject), never tokens or API keys. `client.Forget(ctx, who)` and
`client.ForgetKeys()` drop kept answers. Each cache holds at most 10000 entries (`WithCacheSize`).

Other options: `WithHTTPClient` (your client must not follow redirects and needs a timeout), `WithTimeout`
(default 15 s). The base address must be `https://` (`http://` only for localhost).

## Versioning

Semantic versions. Each version is a tag `vX.Y.Z` of
[github.com/ExaCall-LLC/qauth-go](https://github.com/ExaCall-LLC/qauth-go); `qauth.Version` holds the same
number. CI refuses a change to the package's code without a new `Version` (and a line below). After the
merge to main, CI copies `sdk/go` to the public repository and tags the version (only versions not tagged
yet; nothing to do by hand).

## Tests

In qAuth's repository, `go test ./...` in `sdk/go` builds and starts `tools/sdk-testserver` (qAuth's real
routes over in-memory stores), or uses the binary in `QAUTH_SDK_TESTSERVER`. The public copy does not carry
that server, so there the API-client tests need `QAUTH_SDK_TESTSERVER`. Token tests use a fake issuer with
keys generated in the test.

## Changes

- **0.65.2** (2026-12-27): `Account.ChangePassword(ctx, current, next)` sends `current`: qAuth now checks it (EXA-2669). **Upgrade: earlier versions never send it, so their call is refused (`422 CURRENT_PASSWORD_REQUIRED`) for anyone who has a password.** The signature is unchanged. Nothing removed.
- **0.65.1** (2026-12-27): a renewal that fails on qAuth's side is never read as signed out: the forwarder answers 503 `REFRESH_UNAVAILABLE` instead of passing on the API's 401, and a sign-in that returns while qAuth is down answers 503, not `CODE_REFUSED` (qAuth EXA-2654). Nothing removed.
- **0.65.0** (2026-12-27): `ForwardConfig.PageOrigin`, for an app behind a reverse proxy: its fixed public address, told to qAuth as the page a change is for (never build it from the request). Nothing removed.
- **0.64.1** (2026-12-27): the forwarder tells qAuth which page a change is for (`X-Qauth-Page-Origin`), so a passkey is offered only where it can work (qAuth EXA-2621). Nothing removed.
- **0.64.0** (2026-12-26): for apps that create organizations from their own admin interface (qAuth EXA-2603). `Org(id).ExistingOrgs.Find` (each row says `OwnerEmailProven`) and `.BringIn` (also on the management-token client): the organizations a person already owns, and bringing one with no parent in an API under the tenant organization there. `NewSubOrg.SendInvitation` (false) and the `WithoutInvitation()` option of `InviteFirstAdmin` name a first admin and tell nobody until `ResendFirstAdmin`. `Org.FirstAdminStatus`. Needs a qAuth server with EXA-2603. Nothing removed.
- **0.62.0** (2026-12-23): the tenant API for a backend with a management token (qAuth EXA-1782): organizations and sub-organizations, members, invitations, roles, levels, and `checkAccess` / `CheckAccess`, what a person holds in an API now, by user id or email. Needs a qAuth server with EXA-1782 for `userId` and for a `tenant.read` token to run the check. Also: `SubOrgs.ByExternalID` refuses an empty id instead of listing every child. `AddedMember` now has list fields, so two values can no longer be compared with `==`; neither can two `SentInvitation`. Nothing removed.
- **0.61.0** (2026-12-23; not released on its own, it is part of 0.62.0): a sign-in callback loaded twice at once now sends its code once (qAuth EXA-2251). The second load waits up to five seconds for the first and goes on to the requested page only if that sign-in worked; it sets no cookie. Optional new interface `TakingStore`: read and delete in one step (Redis `GETDEL`); without it `Lock` is used, and a store with neither behaves as before across instances. A callback replayed by the same browser within a minute of a sign-in that worked is now redirected to the page instead of answering `STATE_EXPIRED`. Nothing removed.
- **0.60.1** (2026-12-22; not released on its own, it is part of 0.62.0): sign-out in the backend-for-frontend kit (qAuth EXA-2190, EXA-2060). Once the session record is deleted, a store that fails while tidying up no longer stops sign-out: the refresh token is revoked and the end-session address carries `id_token_hint` (a warning is logged). A failure before that still answers 503 and keeps the cookie. `BFFConfig.ClientSecret` is **deprecated and ignored**: an app people sign in to has no secret, and with one set qAuth refused to revoke the refresh token at sign-out. It is never sent now, at sign-in, refresh or sign-out, and a warning is logged at start. A revocation that fails is logged, without the token. Nothing removed.
- **0.59.0** (2026-12-22): `NewSubOrg.AdminAppID` names the web or mobile app a child's first admin is emailed as when the child is created (qAuth EXA-1915). `OrgLevels` gains `APIAccess` and `AccessNote`, answered by `SetLevels`, and `Partial`, set when part of the answer could not be read (absent then means unknown, not empty) (EXA-1912). Nothing removed.
- **0.58.0** (2026-12-22): a parent's key can name the app of a child's first-admin invitation (qAuth EXA-1906): `org.SubOrgs.InviteFirstAdmin(ctx, childID, email, qauth.FirstAdminAppID(appID))` sends it as that web or mobile app (its name, sign-in address and email channel). The key must be allowed to send as it: its organization can use the app, and, for a key naming APIs, the app uses every API the key names or calls only APIs the key names. Needs a qAuth server with this change; an older one ignores the field. Nothing else changes.
- **0.57.0** (2026-12-20): MCP servers call their APIs for the person (qAuth EXA-1843). New `ExchangeClient` (`NewExchangeClient(ExchangeConfig{Issuer, ClientID, ClientSecret})`, then `Exchange(ctx, agentToken, ExchangeOptions{Resource, Scope})`: RFC 8693 token exchange with the server's own credential; a refusal is an `*Error` whose `Code` is the OAuth error), `ExchangedToken`. New `VerifierConfig.TrustedMCP` (at your API: accept the tokens trusted MCP servers got by exchanging an agent's token; `Audiences` = your API's id, exactly one issuer), `IdentityKindExchanged`, `Identity.Exchanged` and `Identity.ActChain` (also set on an agent's token: `[agentClient]`); `RequireAgentPermission` accepts an exchanged identity. Additive. An agent verifier no longer takes a token that carries a nested `act` chain as an agent's. See [MCP servers](../../docs/mcp-servers.md#call-your-apis-for-the-person).
- **0.56.0** (2026-12-19): each app chooses a channel of every kind (qAuth EXA-1695). `SessionSettings.Channels` (`*SessionChannels{Email, SMS, WhatsApp, OTP}`, each a `*string`: the id, or on a write the name, of one of your own channels of that kind; a pointer to "" = the tenant's default; nil = left out, keeps the saved value; to clear the email channel set `Channels.Email` to a pointer to ""). `EmailChannel` is the older name of `Channels.Email` and keeps working. Additive: a channel left out of a save keeps its saved value (an older SDK that does not know `channels` clears nothing); `""` is the default. Changing a channel is a security setting. Upgrade notes: [Versioning](../../docs/versioning.md).
- **0.55.0** (2026-12-19): comments only (qAuth EXA-1669): nothing in qAuth is refused only because the caller is not a person, so the doc comments of the organization look, design and handover calls no longer say "people only": an organization's own key with the matching scope and power may call them. No code changed.
- **0.54.0** (2026-12-18): an MCP server takes its organizations' own keys (qAuth EXA-1588, part b). `VerifierConfig.AcceptKeys` (`&AcceptKeys{Client, App}`, with `AcceptAgents`) makes the Verifier accept an organization's MCP key (`qmk_…`): it is checked with qAuth (`POST /auth/validate`) and is valid only for the MCP server `App` names. `Verifier.VerifyWith(ctx, token, VerifyCallOptions{ClientIP})` passes the caller's address for a key's address list (`ErrIPNotAllowed`, `ErrIPRequired`); `Verify` is `VerifyWith` with no options. The `Identity` of a key has `Kind` `IdentityKindKey`, `Org`, `MCP`, the key's `Permissions` (cut to the server's list, `PermissionsCarried` true) and `Subject` `key:<id>`; `RequireAgentPermission` works for both kinds. `KeyInfo.MCP` is new. Additions only.
- **0.53.0** (2026-12-18): the first admin's invitation carries the person's name, language and phone (qAuth EXA-1601). `SubOrgs.InviteFirstAdmin` takes the options `FirstAdminName`, `FirstAdminLanguage` (`"ar"` or `"en"`) and `FirstAdminPhone` (E.164); `NewSubOrg` gains `AdminName`, `AdminLanguage` and `AdminPhone`. The email greets the person by name and arrives in their language; a new account gets the name, the preferred language and the phone (not verified: qAuth sends no SMS or call for it); an existing account is never changed. A wrong value is a 422 with field errors; a resend keeps the details. Nothing removed.
- **0.52.0** (2026-12-18): MCP servers are their own kind of app in qAuth (EXA-1588). An agent's token now says which MCP server it is for and what kind of caller it is: `Identity.MCP` (the token's `mcp` claim: the MCP server app's id; empty on a token made before) and `Identity.Kind` (`IdentityKindAgent` for an AI agent; `IdentityKindKey` is the kind of an organization's MCP key, which qAuth adds next). The token's permissions are the person's permissions in the APIs the server uses, cut to the server's list, so `RequireAgentPermission` and `Identity.Permissions` read the cut list. A Verifier with `AcceptAgents` now says plainly that a plain API key (`qak_…`) or a personal access token is not accepted at an MCP server (it was refused before as malformed). Additions only.
- **0.51.0** (2026-12-17): qAuth no longer asks for a proof, a code or a new sign-in before an action (EXA-1384): your app decides, with `Codes.Send` / `Codes.Check`. `Proof` and the proof arguments stay so code compiles, but `Proof.Password`, `Code` and `PhoneCode` (and the same fields of `NewAPIKey`, `UpdateAPIKey`, `NewPersonalToken`, `UpdatePersonalToken`) are deprecated, ignored and never sent; `Authenticator.Remove`, `Phone.Remove`, `RemovePasskey`, `Sessions.EndAll` and `Devices.SignOutAll` ignore their proof; `ChangePassword` sends only the new password. `Proof.EmailCode` stays (`Authenticator.Start`, `Phone.Add`, `RecoveryCodes`). The answers `CONFIRM_NEEDED` and `FRESH_SIGN_IN_REQUIRED` no longer exist; new: 401 `SESSION_ENDED`, 403 `TOKEN_NEEDS_CLIENT`, 403 `EMAIL_CHECK_NEEDED` (`Error.Data` has `emailCheck`). `passkeyAddFreshness` is retired (ignored). Nothing removed.
- **0.50.0** (2026-12-17): one-time codes for the actions your app chooses to confirm (qAuth EXA-1384). `Person.Codes.Send(ctx, SendCodeOptions{Purpose, Via, Lang})` sends the signed-in person a code (verified email by default, `CodeViaPhone` for a confirmed phone) and answers `SentCode{ID, Via, To, Purpose, ExpiresAt}`; `Codes.Check(ctx, CheckCodeOptions{ID, Code, Purpose})` answers `CodeCheck{Valid, Reason, TriesLeft}` (`CodeReasonWrong`, `CodeReasonTooManyTries`, `CodeReasonExpired`, `CodeReasonUsed`, `CodeReasonNotFound`). `Purpose` is required on both. A request that comes too soon is a 429 `*Error` (`ErrRateLimited`) with `RetryAfter`; `IsNoWayToSendCode(err)` tells a person with no way to get the code (a 422) from other refusals. Additions only.
- **0.49.0** (2026-12-16): who owns an account, and a level's Admin by level (qAuth EXA-1422). `Member.ManagedByOrgID` is the id of the organization that owns a managed account (`ManagedBy` is its name): show "Managed by X" only in other organizations. `MemberRole` and `MyOrgRole` gain `LevelName` (and `MemberRole.LevelID`): a level's built-in admin is now named just "Admin", so group by level when an app has more than one. Additions only.
- **0.48.0** (2026-12-15): an IP allow-list for an organization's API keys (qAuth EXA-1293). `ValidateKeyOptions.ClientIP` is the address of the caller who presented the key, as your own trusted proxy saw it (never a header the caller can set); it is sent as `X-QAuth-Client-IP` and read only for a key with an address list. `KeyInfo.AddressLimited` is true for such a key. A key used from an address it does not allow, or with none, makes `ValidateKey` return `Valid: false` and an error that matches `ErrIPNotAllowed` (the customer used the key from another place) or `ErrIPRequired` (no usable address was sent: your own fault) (status 401, never kept in the cache, not a wrong-key attempt: don't count it as one). The key cache keeps one answer per key for a key without a list, and one per key and address for one with a list. Nothing changes for code that passes no address and for keys without a list. Needs the qAuth with address lists; against an older one the header is ignored.
- **0.47.0** (2026-12-15): a deactivated person is allowed nothing (qAuth EXA-1260). `RecordAccess.Deactivated` is true on the rows of a deactivated person (the role stays given and counts for nothing until they are reactivated). Checks, lookups and `can()` for a deactivated person answer not allowed from qAuth, with no error code. Additions only.
- **0.46.0** (2026-12-15): keys made with your app's token have no special cap (qAuth EXA-1176). `NewAPIKey.NoExpiry` (a key that never ends; send `ExpiresAt` or `NoExpiry`, never both or neither) and `NewAPIKey.Powers` (the organization's own qAuth permissions, only what the person holds, never the Owners power). `ExpiresAt` may be up to the API's limit, now 365 days by default. New `APIKeys.Options(ctx, apps...)` returns `KeyOptions`: the API permissions of your app's APIs (`KeyPermissionChoice`, with `CanGive`), the organization's own qAuth permissions (`KeyPowerChoice`), each API's limit (`KeyAPILimit`), `MaxDays` and `NeverOK`. Needs the qAuth with `GET /v1/orgs/{id}/key-options`.
- **0.45.0** (2026-12-14): verifications are a plain API (qAuth EXA-1159). `client.WithToken(managementToken)` (a management token with the right `tenant.verifications`) gives a `BackendClient`: `StartVerification(ctx, StartVerificationOptions{To, Via, Template, Variables, App, Locale})` sends a code to a phone or an email by `sms`, `whatsapp`, `call` or `email` with qAuth's built-in message (nothing to set up; a template is optional) and returns the `ID`; `ResendVerification(ctx, id, via)`; `CheckVerification(ctx, id, code)` returns the verdict (`VerdictApproved`, `VerdictWrongCode` with `TriesLeft`, `VerdictExpired`, `VerdictTooManyTries`). No proof and no tie to an action: your backend acts on the verdict. A tenant with no sender for the way gets 422 `via_unavailable`. `StartedVerification` gains `ID` and `Via`, `VerificationCheck` gains `Verdict`. Additions only.
- **0.44.0** (2026-12-14): second-step ways and a phone set by your app (qAuth EXA-1160). `Members.SetPhone(ctx, userID, phone)` and `RemovePhone` and `NewMember.Phone` save a member's number as NOT confirmed (the person's first correct code confirms it; until then it is never a second step; 403 when the app setting "Who can set a person's phone number" does not let apps); `OrgClient.SetSecondStepMethods` narrows the ways an organization's people may use (`sms`, `whatsapp`, `call`, `email`, `authenticator`; it only tightens what each app accepts) and `Org.SecondStepMethods` reads it; `Account.SetPreferred` picks the way sign-in opens on; `MySecurity` gains `PhonePending`, `Preferred`, `Ways` (`SecondStepWay`) and `Offered.PhoneEdit`; types `MemberPhone`, `SecondStepWay`. Additions only.
- **0.43.0** (2026-12-14): a parent names its child's first admin (qAuth EXA-1137). `SubOrgs.InviteFirstAdmin(ctx, childID, email, IdempotencyKey(key))`, `ResendFirstAdmin` and `CancelFirstAdmin` (the parent's own key with `qauth:org:suborgs`; direct children with no admin only: 409 `admin_exists` / `invite_pending`, 404 otherwise); type `FirstAdmin`. An existing account becomes the child's Owner at once; a new person is emailed an invitation and becomes Owner when they accept. Additions only.
- **0.42.0** (2026-12-14): a child organization needs no admin (qAuth EXA-1136). `NewSubOrg.AdminEmail` is optional (left out: no admin, no invitation, no email, `Invited` false) and `SubOrgs.ByExternalID` finds a direct child by your own id for it. Additions only.
- **0.41.0** (2026-12-13): claims from your tenant's metadata (qAuth EXA-1114). `KeyCheck.Claims` (what the API's claim mappings pick out of the key's organization's metadata, and for a personal token its person's; set, possibly empty, when `ValidateKeyOptions.App` is named) and `MyOrg.Claims` (API id -> claims, for the APIs the person uses in that organization). JSON types are kept (numbers are float64); you get a copy of the kept answer. Tenants set the metadata and the mappings in the Console, the tenant API or the app definition file (`settings.claims`). Upgrade notes: [Versioning](../../docs/versioning.md).
- **0.40.0** (2026-12-13): app-branded invitation and access emails (qAuth EXA-1113). `Invitation.FromAppID` and `AppName` say which web or mobile app an invitation is sent as; `SessionSettings.EmailChannel` and `InviterShown` set the app's own email channel and who the emails name. Additive: send the settings you read back, as before.
- **0.39.0** (2026-12-13): hand over an organization's admin role (qAuth EXA-1100). `org.Handovers.Start(ctx, NewHandover{Email, Then: HandoverRemove | HandoverMember, Outgoing})`, `List(ctx, open)` and `Cancel(ctx, id)`; types `NewHandover`, `Handover`, `HandoverStarted`. The new admin joins as a member now and becomes the admin when they first sign in; nothing changes for the current admins until then. Signed-in admins only (a key gets 403). Additive. The named person with an account must accept first (a pending item in My account or an emailed link), a handover can wait for a second Owner (`awaiting_approval`, `offered`).
- **0.38.0** (2026-12-13): `Org.AdminCount` and `Org.HasAdmin` (qAuth EXA-1099): how many admins an organization has; `HasAdmin` false is "No admin yet", an organization your tenant created before its admin was known. Additive: existing calls compile unchanged.
- **0.37.0** (2026-12-13): "when someone is already signed in to another app" and "coming back after being away" are two settings again (qAuth EXA-1105). `SessionSettings.SingleSignOn` (`let_in`, `quick_check` = a quick check every time, `full_sign_in`, or `""` = not chosen) and `OrgSessionSettings.SingleSignOn` (`quick_check` or `full_sign_in`); `ReverifyOnReuse` is "coming back" under `let_in` (minutes, `"never"`, `"default"`), and `"always"` is saved as `SingleSignOn` `quick_check`. Upgrade notes: [Versioning](../../docs/versioning.md).
- **0.36.0** (2026-12-12): a product's token may end only its own sessions and devices (qAuth EXA-1095). `Devices.List` shows only your app's devices (`DeviceList.OtherDevices` counts the rest), `Devices.SignOut` and `Update` work on your app's own devices only (403 `NOT_YOUR_SESSION`), and `Devices.SignOutAll` / `SignOutAllIncludingCurrent` take the person's optional `Proof` (403 `CONFIRM_NEEDED` without it). `Sessions.List` lists only the sessions your app signed in (the access token's `client_id`; the count of the person's others, no detail, is in the answer's `meta.otherSessions`), and `Sessions.End` ends your app's own sign-in on that session: any other session of the person is 403 `NOT_YOUR_SESSION`, as for a token that names no client (an opaque token). `Sessions.EndAll(ctx, proof...)` takes an optional `Proof`: from your app without one qAuth answers 403 `CONFIRM_NEEDED` (the error's data says what to ask), or send the person to qAuth's `/ui/signout` page. qAuth's own My account is unchanged.
- **0.35.0** (2026-12-11): AI agents of any person of a tenant (qAuth EXA-1082, part B). `Identity` has `Org` (the organization the person chose when they let the agent in), `Permissions` (their permissions in your API there, the token's `permissions` claim) and `PermissionsCarried` (false when qAuth left the list out because it is over 2048 bytes: ask `GET /v1/me/permissions` with the agent's token). New `RequireAgentPermission(id, perm)`: nil, a 403 `FORBIDDEN`, or a 403 `PERMISSIONS_NOT_CARRIED` (`CodePermissionsNotCarried`). Agent tokens last at most ten minutes and qAuth re-checks the person on every refresh. Agents approved before this (no organization) get `invalid_grant` on refresh and must be approved again.
- **0.34.0** (2026-12-11): edit and switch off keys and tokens (qAuth EXA-1083). `UpdateAPIKey` takes `ExpiresAt` and `NoExpiry` (earlier always works; later or none needs the confirm fields; an ended key is never extended: 409 `KEY_EXPIRED`). New `PersonalTokens.Update` (`UpdatePersonalToken`), `Disable` and `Enable`: only qAuth's own My account may call them; with a product's token qAuth answers 403. `APIKey.DisabledAt`/`DisabledBy` already told a key was switched off.
- **0.33.0** (2026-12-11): the BFF kit (qAuth EXA-1085), the Go twin of the TypeScript `createBff`: `NewBFF(BFFConfig)` with `Login`, `LoginWith`, `Callback`, `Logout`, `Me`, `BackChannelLogout` and `Handler(basePath)`; `GetSession`, `GetSessionNoRefresh`, `RequireSession` (middleware) with `SessionFrom`, `AccessTokenFor`; `Forwarder(ForwardConfig)` to product APIs (`Upstream`); `SessionStore`, `LockingStore`, `MemoryStore`; `SafeReturnTo`; `Verifier.VerifySigned`. Sign-in with PKCE, server sessions behind an HttpOnly `__Host-` cookie, single-flight refresh, logout with `id_token_hint`, back-channel logout. `ForwardConfig.MaxResponseBytes` caps answers that are not event streams (default 10 MiB, else 502); `Upstream.Paths` patterns must be anchored (`^...$`). Additive: existing calls compile unchanged. See [Backend for frontend](https://auth.qapps.dev/docs/backend-for-frontend).
- **0.32.0** (2026-12-11): MCP servers behind qAuth (qAuth EXA-1082): `VerifierConfig.AcceptAgents` accepts the signed access tokens AI agents get for your MCP server (an `act` claim naming the token's own client; `ClientIDs` may then be empty), with exactly one pinned issuer and `Audiences` (your MCP server's address) required; `Identity.Agent` says which kind it was. Other tokens are checked as before. See [Put your MCP server behind qAuth](https://auth.qapps.dev/docs/mcp-servers).
- **0.31.0** (2026-12-10): record grant conditions and request context (qAuth EXA-1047): `WithConditions(RecordConditions{ValidFrom, ValidUntil, Schedule, IPRanges, Rule})` on `Access.Grant`, `Access.GrantWith` (answers `RecordGrant` with the stored conditions); `RecordAccess.Conditions` and `.Expired`; `Context(RecordContext{IP, Attrs})` on `Records.Check`, `Records.Lookup`, `Permissions` and `Can` (a call with a context is never cached); `RecordCheckResult.Needs`, `Effective.Conditional` (`RecordConditional`), `RecordRole.Conditions`; `Access.ListGiving` answers the rows plus `RecordGiving` (`Roles`, `MayGive` of `RecordMayGive{Role, Within}`, `CanGive`) from the envelope's `meta.giving`. `Effective.Cacheable` (false: a role on the record has dates or a schedule, so `Permissions` and `Can` don't keep that answer). `CheckOption` is now an alias of `RecordOption`. Existing calls compile unchanged.
- **0.30.0** (2026-12-10): doc comments only: on the new organization model a child may hold a chain of levels (its top directly below one of the parent's), and the parent has rights over the top only (qAuth EXA-1056). No behaviour change.
- **0.28.0** (2026-12-10): records (qAuth EXA-1047): `OrgClient.Records` (`Put`, `Get`, `Delete`, `Check`, `Lookup`, `Access.List/Grant/Revoke`) with the options `Parent`, `Cascade`, `As`, `Limit`, `Cursor`, `InApp` and the subjects `User`, `Key`; `Permissions` and `Can` (client and person) take `On(record)`; `Effective.Record` and `.RecordRoles`. Existing calls compile unchanged.
- **0.27.0** (2026-12-09): the `qauth` command's help says `QAUTH_API_URL` is your qAuth's address (the hosted one is only what an unset variable falls back to). No behaviour change (qAuth EXA-995).
- **0.26.0** (2026-12-09): `APIKeys.Update` (`UpdateAPIKey`), `APIKeys.Disable` and `APIKeys.Enable`; `APIKey.DisabledAt`, `.DisabledBy` and `.PausedAt` (qAuth EXA-1033).
- **0.25.0** (2026-12-08): `OrgClient.DeleteFromApp`: on the new organization model a parent's key deletes a child from one app (levels, roles, parent row and access there go; with no app left it is soft-deleted) (qAuth EXA-1003).
- **0.24.0** (2026-12-08): `NewSubOrg.API` and `.Level` on create: on the new organization model a child is made in one API (`api`, with a key only its own API;
  left out, the only API the parent holds levels in) at one `level` (left out: directly below the parent's). Callers that send neither keep working (qAuth EXA-1002).
- **0.23.0** (2026-12-07): `MyOrg.Roles` (`MyOrgRole`) and `Effective.ViaOwner`: under the new organization model an Owner's computed
  power is visible to apps: the built-in Admin of every level the organization holds, marked `ViaOwner` (qAuth EXA-939).
- **0.22.0** (2026-12-02): `Proof.EmailCode`: after an admin reset of a person's second steps, the first new one also asks
  for the code `POST /v1/me/confirm/email` sent to their verified email (`CONFIRM_NEEDED`'s `data.emailCheck`; qAuth EXA-765).
- **0.21.0** (2026-11-30): personal tokens from your app (qAuth EXA-626): `NewPersonalToken` takes the person's confirm
  step (`Password`, `Code`, `PhoneCode`); `Tokens.Create` works with your app's token when its `PersonalTokensFromApp`
  setting is on (only your own API, ending within the API's limit, `CreatedVia` names your app); `List`/`Revoke` with
  your app's token reach only the tokens it made. `SessionSettings.PersonalTokensFromApp` and the organizations'
  `PersonalTokensFromApp` (only false).
- **0.20.0** (2026-11-28): `client.AsBrowser(token, qauth.Browser{UserAgent, IP})`: pass the person's browser's
  User-Agent and address (`X-QAuth-Client-UA`, `X-QAuth-Client-IP`) for the passkey's name, the notice email, the audit
  and the inline step's limits; never for access. `As` is unchanged (qAuth EXA-640).
- **0.19.0** (2026-11-28): `AppPasskeys.Begin` keeps the ways to confirm with: a 403 `STEP_NEEDED` is a `*StepNeededError` with `Ways` (`StepWayPasskey`, `StepWayCode`, `StepWaySMS`, `StepWayEmail`) and the app's `PasskeyAddFreshness`; it wraps the `*Error` (same `Status`, `Code`, `Message`; `errors.Is(err, ErrStepNeeded)`). `Error.Data` holds what came with any refusal. Before, the ways were dropped, and the doc named a `StepWays` that didn't exist. Nothing removed (qAuth EXA-639).
- **0.18.0** (2026-11-28): add a passkey on your app's own page when your server keeps the tokens: `me.Account.Passkeys()` with `Begin(ctx, origin, popup)`, `Finish(ctx, origin, ceremony, credential, name)`, and the inline check `Step` / `VerifyStep` (403 `STEP_NEEDED` when the sign-in isn't fresh by the app's `passkeyAddFreshness`). `SessionSettings.PasskeyAddFreshness` ("session" or minutes) and `PasskeyAddDevOrigins`; `EmbedPasskeyPage` and `EmbedPasskeyDevOrigins` are retired (always false). See "Passkeys" in qAuth's docs (qAuth EXA-630).
- **0.17.0** (2026-11-28): `SessionSettings.EmbedPasskeyPage`: the app's pages may embed qAuth's add-a-passkey page (`/ui/passkeys/add`; off by default); `EmbedPasskeyDevOrigins`: its localhost origins too (development only). See "Add a passkey from your app" in qAuth's docs (qAuth EXA-625).
- **0.16.0** (2026-11-27): minting or revoking an organization's API key with your app's token (`APIKeys.Create`, `APIKeys.Revoke`) needs a recent sign-in to your app (the platform's `freshSignInMinutes`) or a step-up there, else 403 `FRESH_SIGN_IN_REQUIRED`; minting then asks the person to confirm it's them (`password`, `code`, `phoneCode`; 403 `CONFIRM_NEEDED`). Your app revokes only keys it minted (a Console key or another app's: 403). The key may use only your app's own APIs (403 otherwise), never qAuth's `qauth:org:*` scopes (403: make those in the Console), and `expiresAt` is required, at most the API's limit (default 90 days; 422). Keys carry `createdVia` (`appId`, `clientId`; null for Console keys), also in `ValidateKey` (qAuth EXA-627).
- **0.15.4** (2026-11-26): comments only: `Invite` on adding a member or creating a child now says what qAuth does: a new account is emailed a single-use link (7 days) to choose its password; no password is ever emailed or returned.
- **0.15.3** (2026-11-26): docs only: changes to how the person signs in (password, authenticator app, phone, passkeys, recovery codes) made with your app's token need a recent sign-in to your app with their own credentials (the platform's `freshSignInMinutes`) or a step-up there, else 403 `FRESH_SIGN_IN_REQUIRED`: send them to sign in again, then retry. A password in the request never stands in for it, and the token must be a JWT access token (opaque tokens can't). Personal tokens are made only in qAuth's own My account (Console, Portal): `tokens.create` with your app's token gets 403; list and revoke still work. Reads and sign-outs are not affected (qAuth EXA-489).
- **0.15.2** (2026-11-26): `SetupResult` names what an applied run made or uses: `APIID`, `Apps` (`FileID`, `ID`, `Name`, `ClientIDs`), `Issuer` and `IssuerReady`; `qauth apply --json` prints them.
- **0.15.1** (2026-11-26): each API has its own list of levels: `LevelRef` and `Levels` name that API's levels; `Org.LevelID` is always empty (deprecated) and `NewSubOrg.LevelID` is refused when set (give `Levels`); `LevelName` is the organization's level name when it is the same in every API. `MyOrg.InternalByLevel` says one of its levels is internal (`isInternal` stays its own flag).
- **0.15.0** (2026-11-26): "confirm it's you", one rule for every change to second steps: `Authenticator.Start(ctx,
  proof)` and `Phone.Add(ctx, phone, proof)` take a proof now; a person with an authenticator app confirms with
  their password AND a code (`Proof{Password, Code}`), others with their password. A missing part is a 403
  `CONFIRM_NEEDED`. Needs a qAuth server with it.
- **0.14.1** (2026-11-26): docs only: an organization key may have only qAuth scopes (`qauth:org:*`) and no API permission; such a key is for qAuth's organization routes and can't use your API.
- **0.14.0** (2026-11-26): instant sign-out. `Account.Sessions.Watch(ctx, sid, WatchOptions{ClientID})` keeps qAuth's
  session stream open and cancels a context the moment the session ends (any reason, any qAuth instance), with
  `SessionEnded(ctx)` saying why (`*SessionEndedError`; `ErrTokenRefused` when the token is no longer accepted); it
  reconnects with backoff and polls the state meanwhile. `SessionState.PollSeconds`; `Ended` also names
  `access_removed`, `suspended` and `replaced`.
- **0.13.0** (2026-11-26): the sign-in page and "verify again when the shared sign-in is reused" in an app's session
  settings and an organization's stricter override (`SigninForm`, `SkipChooser`, `SkipLastEmail`,
  `SkipPasskeyAutofill`, `EmailCodeSignIn`, `SkipCompanyByDomain`, `ReverifyOnReuse`: minutes as a JSON number, or
  `"always"`, `"never"`, `"default"`).
- **0.12.0** (2026-11-26): company sign-in and domains. `SSOSpec.PublicClient` (a client without a secret, PKCE, such
  as another qAuth tenant's web client), `SSOConnection.PublicClient`, `SSOState.OtherDirectoryApps` (apps the
  organization can use that sign in from another directory: company sign-in does not cover them), and
  `AddedDomain.TXTName` / `TXTValue` (the TXT record to publish).
- **0.11.0** (2026-11-26): child organizations from the parent. `NewSubOrg.ExternalID`; `SubOrgs.Create` takes
  `IdempotencyKey(key)` (a retry answers the same child; another request with the key is 409); `OrgClient.Rename`,
  `SetExternalID` and `SetLevels` (a direct child, from its parent: `org.suborgs.manage` / `org.suborgs.create`, or the
  parent's key with the new scope `qauth:org:suborgs`).
- **0.10.1** (2026-11-25): `Devices.SignOutAll` needs your device in `keep` (else 400; or `SignOutAllIncludingCurrent`);
  `Devices.List` marks `Current` only for the session passed.
- **0.10.0** (2026-11-25): the audit log. `AuditEntry` gains its own id (`UID`), who (`ActorType`, `ActorDisplay`, `ActingOrgID`), what
  (`TargetType`, `TargetName`, `Changes` before/after as `FieldChange`), the result (`Result`, `Reason`), where (`IP`,
  `UserAgent`, `RequestID`) and its place in the chain (`Seq`, `Hash`); `AuditQuery` takes the audit log's filters
  (`Group`, `Actor`, `Target`, `Result`, `App`, `IP`, `Request`, `From`, `To`); `Account.Activity` reads the person's
  own recent activity. Additions only.
- **0.9.0** (2026-11-25): `Devices.SignOutAll` keeps the calling device; `SignOutAllIncludingCurrent`;
  `SessionSettings.IdleByType` and `OrgSessionSettings.IdleByType` (idle per device type; TVs never idle by default).
- **0.8.0** (2026-11-25): sessions and devices. `Account.Devices`: `List`, `Update` (rename, mark shared),
  `SignOut`, `SignOutAll`, `PairingCode` (needs a recent sign-in), `Lookup` (Choices for number matching,
  OtherNetwork), `Approve(ctx, code, ApproveOptions{Number, ConfirmPlace, SignOut, ClientID})` / `Deny` (a TV's code); `Members.Devices` and
  `Members.EndDevice` (admins); `OrgClient.SessionSettings` / `SetSessionSettings` (stricter only).
- **0.7.0** (2026-11-25): app definition files. `SetupClient` (`NewSetupClient`, `Plan`, `Apply`,
  `SetupRequest`, `SetupResult`, `SetupPlan`, `SetupChange`, `SetupProblem`) and the `qauth` command
  (`cmd/qauth`: `qauth plan|apply [file] [--apply] [--prune] [--plan-hash H] [--json]`; names in the output
  escaped). Additions only.
- **0.6.0** (2026-11-25): a parent organization never manages a child's people (its people and keys see them
  read-only; adding, removing, resetting and giving roles in a child answer 403). `NewSubOrg.Invite` and
  `CreatedSubOrg.Invited`: a child's first admin may be anyone, you too (an existing account is added as it is; a new
  one is emailed, no password comes back); `RoleSpec.LevelID` and `AppRole.LevelID` (roles per level).
  `org.NewAdmin` is deprecated: setting a new admin is your tenant's. Additions only.
- **0.5.0** (2026-11-24): levels per product. `MyOrg` gains `ParentOrgID`, `LevelName`, `IsInternal` and
  `Levels` (API id -> your tenant's levels there, top first); `GivableRole` gains `LevelID`, `LevelName`,
  `BuiltIn` and `Reason`; `NewSubOrg.Levels`; `org.Levels` and `org.NewAdmin` (a child's direct parent sets its
  new admin: an existing member gets the roles, anyone else is invited by email; never a password),
  `NewAdminResult`. Additions only.
- **0.4.0** (2026-11-24): `org.Design`: the organization's sign-in page design (`Get`, `Set`, `Reset`,
  `AddPicture`), with the layout (simple or split, form at the start or end), form-side settings, side panel
  blocks and the platform's limits; `Branding` and `BrandingSpec` carry the `Design` too (a spec without it
  keeps the saved one).
- **0.3.0** (2026-11-24): new public module path `github.com/ExaCall-LLC/qauth-go` (MIT); same code as
  0.2.0. Change the import path; nothing else changed.
- **0.2.0** (2026-11-24): `FromIssuer(ctx, issuer, clientID, opts...)`: set up from your tenant's issuer and
  your app's client id alone. qAuth's API address is read once from the issuer's discovery document
  (`qauth_api`; the document must name the issuer, the address must be https, http only for localhost; no
  redirects), and a `Verifier` for that issuer and client is wired in (`WithVerifier`) unless you pass your
  own. The API address is pinned: `qauth_api` must be a trusted qAuth host (`DefaultTrustedAPIHosts`: auth.qapps.dev;
  `WithTrustedAPIHosts` for staging or your own qAuth; otherwise `UNTRUSTED_API`); a client you pass is used through a
  copy that never follows redirects. `WithAPIKey` + `Client.Org(id)` for machine calls with an organization's API key; `Client.Verifier()`
  and `Client.BaseURL()`. Needs a qAuth server with `qauth_api` in discovery (otherwise use `New` with its
  address). Nothing removed: `New`, `NewVerifier` and `WithKey` work as before.
- **0.1.0** (2026-11-24): first version. Offline token `Verifier` (issuers, clients, audiences,
  leeway, public-key algorithms only, ID tokens refused, key rotation, https only, no redirects), `net/http` `Middleware` / `OptionalMiddleware`,
  `Permissions` / `Can` / `Orgs` with a per-person cache, `ValidateKey` + `KeyMay` (cache optional),
  the person API (profile, orgs, permissions, tokens, account, sessions, step-up, verifications) and
  the organization API (members, invitations, roles, assignments, domains, API keys, company sign-in,
  child organizations, branding, audit), one `*Error` type.
