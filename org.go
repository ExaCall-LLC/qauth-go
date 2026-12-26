package qauth

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// OrgClient is one organization, as the caller (a person or an API key)
// sees it. Admins manage the organization; managers manage people (never
// the admin role); members read.
type OrgClient struct {
	// ID is the organization's id.
	ID string
	t  *transport

	// Members are the organization's people.
	Members *Members
	// Invitations: no account exists until the person accepts.
	Invitations *Invitations
	// Roles are the organization's own roles for one app.
	Roles *OrgRoles
	// Assignments are who holds which roles of one app.
	Assignments *Assignments
	// Domains are the organization's verified email domains.
	Domains *Domains
	// APIKeys are the organization's API keys (admins).
	APIKeys *APIKeys
	// SSO is company sign-in (admins).
	SSO *SSO
	// ExistingOrgs finds the organizations a person already owns.
	ExistingOrgs *ExistingOrgs
	// SubOrgs are the organization's child organizations.
	SubOrgs *SubOrgs
	// Branding is the organization's white-label sign-in look.
	Branding *OrgBranding
	// Design is the organization's sign-in page design (layout, side panel).
	Design *OrgDesign
	// Records are the organization's records (workspace, project, ...) and
	// who holds which role on each.
	Records *Records
	// Handovers hand the admin role to someone new (the organization's
	// admins, signed in).
	Handovers *Handovers
}

func newOrgClient(t *transport, id string) *OrgClient {
	o := &OrgClient{ID: id, t: t}
	o.Members = &Members{o}
	o.Handovers = &Handovers{o}
	o.Invitations = &Invitations{o}
	o.Roles = &OrgRoles{o}
	o.Assignments = &Assignments{o}
	o.Domains = &Domains{o}
	o.APIKeys = &APIKeys{o}
	o.SSO = &SSO{o}
	o.ExistingOrgs = &ExistingOrgs{o}
	o.SubOrgs = &SubOrgs{o}
	o.Branding = &OrgBranding{o}
	o.Design = &OrgDesign{o}
	o.Records = &Records{o: o}
	o.Records.Access = &RecordAccessClient{o.Records}
	return o
}

func (o *OrgClient) p(rest string) string { return "/v1/orgs/" + seg(o.ID) + rest }

// Get reads the organization.
func (o *OrgClient) Get(ctx context.Context) (*Org, error) {
	var out Org
	return ret(&out, o.t.call(ctx, http.MethodGet, o.p(""), nil, nil, &out))
}

// UpdateSettings changes the organization's settings (admins).
func (o *OrgClient) UpdateSettings(ctx context.Context, s OrgSettings) (*Org, error) {
	var out Org
	return ret(&out, o.t.call(ctx, http.MethodPut, o.p("/settings"), nil, s, &out))
}

// SetSecurity requires (or stops requiring) a second sign-in step of the
// organization's people (admins).
func (o *OrgClient) SetSecurity(ctx context.Context, s OrgSecurity) (*Org, error) {
	var out Org
	return ret(&out, o.t.call(ctx, http.MethodPut, o.p("/security"), nil, s, &out))
}

// SetSecondStepMethods narrows the ways this organization's people may use
// for their second step: any of "sms", "whatsapp", "call", "email",
// "authenticator". It can only tighten what each app accepts; nil goes back
// to whatever each app accepts (admins).
func (o *OrgClient) SetSecondStepMethods(ctx context.Context, methods []string) (*Org, error) {
	var out Org
	body := map[string]any{"secondStepMethods": methods}
	return ret(&out, o.t.call(ctx, http.MethodPut, o.p("/security"), nil, body, &out))
}

// GivableRoles answers every role of the organization, with whether the
// caller may give it and why not.
func (o *OrgClient) GivableRoles(ctx context.Context) ([]GivableRole, error) {
	var out struct {
		Roles []GivableRole `json:"roles"`
	}
	return out.Roles, o.t.call(ctx, http.MethodGet, o.p("/givable-roles"), nil, nil, &out)
}

// Apps lists the apps the organization can use.
func (o *OrgClient) Apps(ctx context.Context) (*Page[App], error) {
	return list[App](ctx, o.t, o.p("/apps"), nil)
}

// Audit reads the organization's audit log, newest first (admins).
func (o *OrgClient) Audit(ctx context.Context, q AuditQuery) (*Page[AuditEntry], error) {
	return list[AuditEntry](ctx, o.t, o.p("/audit"), q.values())
}

// Members are an organization's people.
type Members struct{ o *OrgClient }

// List lists the members.
func (x *Members) List(ctx context.Context) (*Page[Member], error) {
	return list[Member](ctx, x.o.t, x.o.p("/members"), nil)
}

// Add adds a person (an existing account of the directory is reused).
func (x *Members) Add(ctx context.Context, m NewMember) (*AddedMember, error) {
	var out AddedMember
	return ret(&out, x.o.t.call(ctx, http.MethodPost, x.o.p("/members"), nil, m, &out))
}

// SetRoles replaces the person's roles in every space at once (ids from
// GivableRoles). You can't give more than you hold.
func (x *Members) SetRoles(ctx context.Context, userID string, roleIDs []string) error {
	if roleIDs == nil {
		roleIDs = []string{}
	}
	return x.o.t.call(ctx, http.MethodPut, x.o.p("/members/"+seg(userID)+"/roles"), nil, map[string]any{"roleIds": roleIDs}, nil)
}

// SetRole sets the one-word role. Prefer SetRoles.
func (x *Members) SetRole(ctx context.Context, userID string, role Role) error {
	return x.o.t.call(ctx, http.MethodPut, x.o.p("/members/"+seg(userID)), nil, map[string]any{"role": role}, nil)
}

// ResetPassword sets a new password for a member (directory password rules
// and no-escalation apply); changeRequired makes them change it at the next
// sign-in.
func (x *Members) ResetPassword(ctx context.Context, userID, password string, changeRequired bool) error {
	return x.o.t.call(ctx, http.MethodPost, x.o.p("/members/"+seg(userID)+"/reset-password"), nil,
		map[string]any{"password": password, "changeRequired": changeRequired}, nil)
}

// SetPhone sets a member's phone number from your app. It is saved as not
// confirmed: the person confirms it with the first correct code at sign-in, and
// until then it never counts as a second step. Changing a confirmed number makes
// the new one unconfirmed and emails the person. 403 when the app setting "Who
// can set a person's phone number" does not let apps.
func (x *Members) SetPhone(ctx context.Context, userID, phone string) (*MemberPhone, error) {
	var out MemberPhone
	return ret(&out, x.o.t.call(ctx, http.MethodPut, x.o.p("/members/"+seg(userID)+"/phone"), nil, map[string]string{"phone": phone}, &out))
}

// RemovePhone removes a member's phone number, confirmed or not.
func (x *Members) RemovePhone(ctx context.Context, userID string) (*MemberPhone, error) {
	var out MemberPhone
	return ret(&out, x.o.t.call(ctx, http.MethodDelete, x.o.p("/members/"+seg(userID)+"/phone"), nil, nil, &out))
}

// Remove removes the person from the organization.
func (x *Members) Remove(ctx context.Context, userID string) error {
	return x.o.t.call(ctx, http.MethodDelete, x.o.p("/members/"+seg(userID)), nil, nil, nil)
}

// Invitations are an organization's invitations. The person accepts on
// qAuth's page (with their account, or by choosing a password).
type Invitations struct{ o *OrgClient }

// List lists invitations: pending, expired, locked, revoked.
func (x *Invitations) List(ctx context.Context) (*Page[Invitation], error) {
	return list[Invitation](ctx, x.o.t, x.o.p("/invitations"), nil)
}

// Create invites a person.
func (x *Invitations) Create(ctx context.Context, i NewInvitation) (*SentInvitation, error) {
	var out SentInvitation
	return ret(&out, x.o.t.call(ctx, http.MethodPost, x.o.p("/invitations"), nil, i, &out))
}

// Resend makes a new link with 7 more days; the old link stops working.
// send=false answers the link instead of emailing it.
func (x *Invitations) Resend(ctx context.Context, invitationID string, send bool) (*SentInvitation, error) {
	var out SentInvitation
	return ret(&out, x.o.t.call(ctx, http.MethodPost, x.o.p("/invitations/"+seg(invitationID)+"/resend"), nil, map[string]bool{"send": send}, &out))
}

// Revoke revokes an invitation.
func (x *Invitations) Revoke(ctx context.Context, invitationID string) error {
	return x.o.t.call(ctx, http.MethodDelete, x.o.p("/invitations/"+seg(invitationID)), nil, nil, nil)
}

// OrgRoles are the organization's own roles for one app, built on the app's
// permissions.
type OrgRoles struct{ o *OrgClient }

// Permissions lists the app's permissions.
func (x *OrgRoles) Permissions(ctx context.Context, appID string) (*Page[Permission], error) {
	return list[Permission](ctx, x.o.t, x.o.p("/apps/"+seg(appID)+"/permissions"), nil)
}

// List lists the app's built-in roles plus the organization's own.
func (x *OrgRoles) List(ctx context.Context, appID string) (*Page[AppRole], error) {
	return list[AppRole](ctx, x.o.t, x.o.p("/apps/"+seg(appID)+"/roles"), nil)
}

// Create creates an organization role for the app.
func (x *OrgRoles) Create(ctx context.Context, appID string, r RoleSpec) (*AppRole, error) {
	var out AppRole
	return ret(&out, x.o.t.call(ctx, http.MethodPost, x.o.p("/apps/"+seg(appID)+"/roles"), nil, r, &out))
}

// Update changes one of the organization's own roles.
func (x *OrgRoles) Update(ctx context.Context, roleID string, r RoleSpec) (*AppRole, error) {
	var out AppRole
	return ret(&out, x.o.t.call(ctx, http.MethodPut, x.o.p("/roles/"+seg(roleID)), nil, r, &out))
}

// Remove removes one of the organization's own roles.
func (x *OrgRoles) Remove(ctx context.Context, roleID string) error {
	return x.o.t.call(ctx, http.MethodDelete, x.o.p("/roles/"+seg(roleID)), nil, nil, nil)
}

// Assignments are who holds which roles of one app.
type Assignments struct{ o *OrgClient }

// List lists the people and their roles of the app.
func (x *Assignments) List(ctx context.Context, appID string) (*Page[PersonRoles], error) {
	return list[PersonRoles](ctx, x.o.t, x.o.p("/app-roles"), url.Values{"app": {appID}})
}

// Set replaces a person's roles of the app.
func (x *Assignments) Set(ctx context.Context, a Assignment) error {
	if a.RoleIDs == nil {
		a.RoleIDs = []string{}
	}
	return x.o.t.call(ctx, http.MethodPut, x.o.p("/app-roles"), nil, a, nil)
}

// Domains are the organization's email domains: accounts at a verified
// domain become the organization's managed accounts.
type Domains struct{ o *OrgClient }

// List lists the domains.
func (x *Domains) List(ctx context.Context) (*Page[OrgDomain], error) {
	return list[OrgDomain](ctx, x.o.t, x.o.p("/domains"), nil)
}

// Add adds a domain and answers the TXT record to publish.
func (x *Domains) Add(ctx context.Context, domain string) (*AddedDomain, error) {
	var out AddedDomain
	return ret(&out, x.o.t.call(ctx, http.MethodPost, x.o.p("/domains"), nil, map[string]string{"domain": domain}, &out))
}

// Verify looks for the TXT record (422 while it is missing).
func (x *Domains) Verify(ctx context.Context, domainID string) (*OrgDomain, error) {
	var out OrgDomain
	return ret(&out, x.o.t.call(ctx, http.MethodPost, x.o.p("/domains/"+seg(domainID)+"/verify"), nil, nil, &out))
}

// Remove removes a domain.
func (x *Domains) Remove(ctx context.Context, domainID string) error {
	return x.o.t.call(ctx, http.MethodDelete, x.o.p("/domains/"+seg(domainID)), nil, nil, nil)
}

// APIKeys are the organization's API keys (admins).
type APIKeys struct{ o *OrgClient }

// List lists the keys (never the secrets).
func (x *APIKeys) List(ctx context.Context) (*Page[APIKey], error) {
	return list[APIKey](ctx, x.o.t, x.o.p("/api-keys"), nil)
}

// Create makes a key. The secret is shown ONCE.
func (x *APIKeys) Create(ctx context.Context, k NewAPIKey) (*MintedAPIKey, error) {
	var out MintedAPIKey
	return ret(&out, x.o.t.call(ctx, http.MethodPost, x.o.p("/api-keys"), nil, k, &out))
}

// Options lists what a key made by your app may carry (API permissions of
// your app's APIs, narrowed to apps when given; the organization's own qAuth
// powers; what the person may give) and how long it may live.
func (x *APIKeys) Options(ctx context.Context, apps ...string) (*KeyOptions, error) {
	var q url.Values
	if len(apps) > 0 {
		q = url.Values{"apps": {strings.Join(apps, ",")}}
	}
	var out KeyOptions
	return ret(&out, x.o.t.call(ctx, http.MethodGet, x.o.p("/key-options"), q, nil, &out))
}

// Revoke ends a key at once.
func (x *APIKeys) Revoke(ctx context.Context, keyID string) error {
	return x.o.t.call(ctx, http.MethodDelete, x.o.p("/api-keys/"+seg(keyID)), nil, nil, nil)
}

// Update changes the name and permissions of a key your app made. Removing
// permissions works on the key's next use; adding needs the person's confirm.
func (x *APIKeys) Update(ctx context.Context, keyID string, u UpdateAPIKey) (*APIKey, error) {
	var out APIKey
	return ret(&out, x.o.t.call(ctx, http.MethodPatch, x.o.p("/api-keys/"+seg(keyID)), nil, u, &out))
}

// Disable switches a key off: refused on every use, secret and permissions kept.
func (x *APIKeys) Disable(ctx context.Context, keyID string) (*APIKey, error) {
	var out APIKey
	return ret(&out, x.o.t.call(ctx, http.MethodPost, x.o.p("/api-keys/"+seg(keyID)+"/disable"), nil, nil, &out))
}

// Enable ends a switch-off (never a pause the system made).
func (x *APIKeys) Enable(ctx context.Context, keyID string) (*APIKey, error) {
	var out APIKey
	return ret(&out, x.o.t.call(ctx, http.MethodPost, x.o.p("/api-keys/"+seg(keyID)+"/enable"), nil, nil, &out))
}

// SSO is company sign-in (OpenID Connect: Entra ID, Google Workspace,
// Okta...) for emails at the organization's verified domains. Admins only.
type SSO struct{ o *OrgClient }

// Get answers whether company sign-in is connected, and the callback
// address to register at the provider.
func (x *SSO) Get(ctx context.Context) (*SSOState, error) {
	var out SSOState
	return ret(&out, x.o.t.call(ctx, http.MethodGet, x.o.p("/sso"), nil, nil, &out))
}

// Set connects or changes company sign-in.
func (x *SSO) Set(ctx context.Context, s SSOSpec) (*SSOState, error) {
	var out SSOState
	return ret(&out, x.o.t.call(ctx, http.MethodPut, x.o.p("/sso"), nil, s, &out))
}

// Remove disconnects company sign-in.
func (x *SSO) Remove(ctx context.Context) error {
	return x.o.t.call(ctx, http.MethodDelete, x.o.p("/sso"), nil, nil, nil)
}

// ExistingOrgs finds the organizations a person already owns, for an app that
// creates organizations from its own admin interface. Only the TENANT
// organization's own API key with the permission org.existing.find, scope qauth:org:existing (this client's
// organization is the tenant organization); every other caller gets 403.
type ExistingOrgs struct{ o *OrgClient }

// Find answers the organizations the person with this email is an Owner of: an
// offer to make, never a block. Empty for an unknown email and for a person
// who owns nothing.
func (x *ExistingOrgs) Find(ctx context.Context, email, apiID string) ([]ExistingOrg, error) {
	var out []ExistingOrg
	return out, x.o.t.call(ctx, http.MethodPost, x.o.p("/existing-orgs/search"), nil, map[string]string{"email": email, "api": apiID}, &out)
}

// BringIn makes the tenant organization the parent, in this API only, of an
// organization that has none there, with these levels; its other apps stay as
// they are. The key needs org.suborgs.create too. 409 parent_exists
// when another organization is its parent there.
func (x *ExistingOrgs) BringIn(ctx context.Context, orgID, apiID string, levelIDs []string) (*ExistingOrg, error) {
	var out ExistingOrg
	return ret(&out, x.o.t.call(ctx, http.MethodPut, x.o.p("/existing-orgs/"+seg(orgID)+"/levels/"+seg(apiID)), nil, map[string][]string{"levelIds": levelIDs}, &out))
}

// SubOrgs are an organization's direct child organizations.
type SubOrgs struct{ o *OrgClient }

// List lists the direct child organizations.
func (x *SubOrgs) List(ctx context.Context) (*Page[Org], error) {
	return list[Org](ctx, x.o.t, x.o.p("/suborgs"), nil)
}

// ByExternalID finds a direct child by your own id for it (the ExternalID
// it was created with): the matching child as a list of one, or an empty
// list. It shows only what List shows you, never another parent's child.
func (x *SubOrgs) ByExternalID(ctx context.Context, externalID string) (*Page[Org], error) {
	if externalID == "" {
		return nil, errNoExternalID
	}
	return list[Org](ctx, x.o.t, x.o.p("/suborgs"), url.Values{"externalId": {externalID}})
}

// Create creates a direct child organization (inheriting directory and app
// access unless isolated). Its first admin (AdminEmail) is optional: left
// out, the child has no admin, nothing is emailed and Invited is false.
// With one, it may be anyone, you too: an existing account is added as it
// is; a new one is emailed (Invited) and no password comes back.
//
// With IdempotencyKey, a retry is safe: the same key and the same request
// within qAuth's window (24 hours by default) answer the same child, never
// a second one; another request with that key is refused (409). The
// FirstAdmin options have no effect here: describe the first admin in s.
func (x *SubOrgs) Create(ctx context.Context, s NewSubOrg, opts ...CreateOption) (*CreatedSubOrg, error) {
	var o createOptions
	for _, f := range opts {
		f(&o)
	}
	t := x.o.t
	if o.idempotencyKey != "" {
		t = t.withHeader("Idempotency-Key", o.idempotencyKey)
	}
	var out CreatedSubOrg
	return ret(&out, t.call(ctx, http.MethodPost, x.o.p("/suborgs"), nil, s, &out))
}

// FirstAdmin answers InviteFirstAdmin and ResendFirstAdmin.
type FirstAdmin struct {
	OrgID string `json:"orgId"`
	// UserID, AdminExisting: set when the email already had an account: it
	// became the child's Owner at once (Invited false).
	UserID        string `json:"userId,omitempty"`
	AdminExisting bool   `json:"adminExisting"`
	// Invited: a new person was emailed an invitation (InvitationID,
	// ExpiresAt); they become the child's Owner when they accept. The link
	// never comes back to you.
	Invited      bool       `json:"invited,omitempty"`
	InvitationID string     `json:"invitationId,omitempty"`
	ExpiresAt    *time.Time `json:"expiresAt,omitempty"`
	// InvitationStatus "not_sent": asked WithoutInvitation; nothing was sent
	// and UserID is the id the person has or will have.
	InvitationStatus string   `json:"invitationStatus,omitempty"`
	Warnings         []string `json:"warnings,omitempty"`
}

// InviteFirstAdmin names the first admin of a direct child that has none: the
// one narrow thing a parent's own key (qauth:org:suborgs) may do for a
// child's people. An existing account becomes the child's Owner at once; a
// new person is emailed an invitation that makes them Owner when they
// accept. FirstAdminName, FirstAdminLanguage and FirstAdminPhone describe the
// person (all optional): the email greets them by name and arrives in their
// language, and a new account gets the name, the preferred language and the
// phone (not verified; qAuth sends no SMS or call for it). An existing
// account is never changed. A wrong value is a 422 with field errors; a
// resend keeps the details. With IdempotencyKey a retry by the same key answers the first answer,
// with no second email. FirstAdminAppID names the web or mobile app the invitation is sent
// as (optional). 409 admin_exists once the child has an admin, 409 invite_pending
// while an invitation waits; 404 for a child that is not a direct child.
func (x *SubOrgs) InviteFirstAdmin(ctx context.Context, childID, email string, opts ...CreateOption) (*FirstAdmin, error) {
	var o createOptions
	for _, f := range opts {
		f(&o)
	}
	t := x.o.t
	if o.idempotencyKey != "" {
		t = t.withHeader("Idempotency-Key", o.idempotencyKey)
	}
	body := map[string]any{"email": email}
	if o.held {
		body["sendInvitation"] = false
	}
	if o.name != "" {
		body["name"] = o.name
	}
	if o.language != "" {
		body["language"] = o.language
	}
	if o.phone != "" {
		body["phone"] = o.phone
	}
	if o.appID != "" {
		body["appId"] = o.appID
	}
	var out FirstAdmin
	return ret(&out, t.call(ctx, http.MethodPost, x.o.p("/suborgs/"+seg(childID)+"/first-admin"), nil, body, &out))
}

// ResendFirstAdmin gives the child's pending first-admin invitation a new
// link and seven more days (emailed to the person only; the old link stops
// working). It also sends one kept WithoutInvitation. 404 when none is pending.
func (x *SubOrgs) ResendFirstAdmin(ctx context.Context, childID string) (*FirstAdmin, error) {
	var out FirstAdmin
	return ret(&out, x.o.t.call(ctx, http.MethodPost, x.o.p("/suborgs/"+seg(childID)+"/first-admin/resend"), nil, nil, &out))
}

// CancelFirstAdmin withdraws the child's pending first-admin invitation.
// 404 when none is pending.
func (x *SubOrgs) CancelFirstAdmin(ctx context.Context, childID string) error {
	return x.o.t.call(ctx, http.MethodDelete, x.o.p("/suborgs/"+seg(childID)+"/first-admin"), nil, nil, nil)
}

// CreateOption changes how SubOrgs.Create and SubOrgs.InviteFirstAdmin send their request.
type CreateOption func(*createOptions)

type createOptions struct {
	idempotencyKey, name, language, phone, appID string
	held                                         bool
}

// WithoutInvitation names the first admin and tells nobody (InviteFirstAdmin):
// the person is not an admin until ResendFirstAdmin sends the invitation and
// they accept it. Naming again with it replaces the unsent one (that is how a
// wrong address is corrected). For SubOrgs.Create use
// NewSubOrg.SendInvitation.
func WithoutInvitation() CreateOption { return func(o *createOptions) { o.held = true } }

// FirstAdminName is the person's display name (InviteFirstAdmin, optional): the
// name of a new account and the greeting in the invitation. An existing
// account's name is never changed.
func FirstAdminName(name string) CreateOption { return func(o *createOptions) { o.name = name } }

// FirstAdminLanguage is the person's language, "ar" or "en" (InviteFirstAdmin,
// optional): the invitation email and the accept page use it, and it becomes a
// new account's preferred language.
func FirstAdminLanguage(lang string) CreateOption {
	return func(o *createOptions) { o.language = lang }
}

// FirstAdminPhone is the person's phone in E.164, such as +966501234821
// (InviteFirstAdmin, optional): saved on a new account as not verified. qAuth
// sends no SMS or call for it; the person verifies it later as usual. An
// existing account's phone is never changed.
func FirstAdminPhone(phone string) CreateOption { return func(o *createOptions) { o.phone = phone } }

// FirstAdminAppID is the web or mobile app the invitation is sent as
// (InviteFirstAdmin, optional): its name, sign-in address and email channel.
// Your key must be allowed to send as it: your organization can use the app,
// and, for a key that names APIs, the app uses every API the key names or
// calls only APIs the key names (403 otherwise; 422 when the id is not one of
// the tenant's web or mobile apps). A resend keeps it, and is refused once
// that app was deleted (cancel and invite again). Left out, qAuth picks an app
// your key may send as; 422 when there is none and an email is due (the
// tenant's admins have to open a sign-in app to your organization).
func FirstAdminAppID(appID string) CreateOption { return func(o *createOptions) { o.appID = appID } }

// IdempotencyKey sends an Idempotency-Key (1 to 255 printable characters,
// one you make per creation): a retry with the same key and request
// answers the same child.
func IdempotencyKey(key string) CreateOption {
	return func(o *createOptions) { o.idempotencyKey = key }
}

// Rename renames the organization: a direct child from its parent (with
// org.suborgs.manage, or the parent's key with qauth:org:suborgs), or the
// organization by its own admins. Unique among its siblings.
func (o *OrgClient) Rename(ctx context.Context, name string) (*Org, error) {
	var out Org
	return ret(&out, o.t.call(ctx, http.MethodPut, o.p(""), nil, map[string]string{"name": name}, &out))
}

// OrgDeleted answers DeleteFromApp.
type OrgDeleted struct {
	Removed     bool       `json:"removed"`
	SoftDeleted bool       `json:"softDeleted,omitempty"`
	PurgeAfter  *time.Time `json:"purgeAfter,omitempty"`
}

// DeleteFromApp deletes a child from one app (API) on the new organization
// model, as its parent in that app with the parent's key that carries
// qauth:org:suborgs:delete:
// its levels, its people's roles, its parent row and its access there go; its
// other apps stay. With no app left it is soft-deleted (the tenant can
// restore it). api "" is the one app your key is its parent in. Refused (409)
// while it has child organizations in that app. Nothing is notified.
func (o *OrgClient) DeleteFromApp(ctx context.Context, api string) (*OrgDeleted, error) {
	var q url.Values
	if api != "" {
		q = url.Values{"api": {api}}
	}
	var out OrgDeleted
	return ret(&out, o.t.call(ctx, http.MethodDelete, o.p(""), q, nil, &out))
}

// SetExternalID sets your own id for a direct child ("" clears it): its
// parent (org.suborgs.manage in a role of the parent, or the parent's key
// with qauth:org:suborgs) or your tenant; never the organization's own
// people. Unique in your tenant.
func (o *OrgClient) SetExternalID(ctx context.Context, externalID string) (*Org, error) {
	var out Org
	return ret(&out, o.t.call(ctx, http.MethodPut, o.p("/external-id"), nil, map[string]string{"externalId": externalID}, &out))
}

// SetLevels sets a direct child's levels in one API, from its parent: the
// same rule as creating it (each level directly below one of the parent's;
// on the new organization model also directly below another level the child
// holds, a chain whose top sits below the parent's, unless the API's setting
// turns that off).
// Refused when a child of the child, or someone holding a role of a level
// taken away, would be left without it, and for the child's last level.
func (o *OrgClient) SetLevels(ctx context.Context, apiID string, levelIDs []string) (*OrgLevels, error) {
	if levelIDs == nil {
		levelIDs = []string{}
	}
	var out OrgLevels
	return ret(&out, o.t.call(ctx, http.MethodPut, o.p("/levels/"+seg(apiID)), nil, map[string][]string{"levelIds": levelIDs}, &out))
}

// Levels reads the organization's levels in each API.
func (o *OrgClient) Levels(ctx context.Context) (*OrgLevels, error) {
	var out OrgLevels
	return ret(&out, o.t.call(ctx, http.MethodGet, o.p("/levels"), nil, nil, &out))
}

// NewAdmin sets a new admin of an organization that lost its admins.
//
// Deprecated: since 0.6.0 a parent organization never manages a child's
// people; this is your tenant's (Console, or POST /tenant/orgs/{id}/new-admin).
// From an organization it answers 403.
func (o *OrgClient) NewAdmin(ctx context.Context, email string) (*NewAdminResult, error) {
	var out NewAdminResult
	return ret(&out, o.t.call(ctx, http.MethodPost, o.p("/new-admin"), nil, map[string]string{"email": email}, &out))
}

// OrgBranding is the organization's white-label sign-in look; appID ""
// means the organization's own, an app's id its override for that app.
type OrgBranding struct{ o *OrgClient }

// Get reads the look.
func (x *OrgBranding) Get(ctx context.Context, appID string) (*Branding, error) {
	var out Branding
	return ret(&out, x.o.t.call(ctx, http.MethodGet, x.o.p("/branding"), url.Values{"app": {appID}}, nil, &out))
}

// Set sets the look (an admin with settings rights, or the organization's own key with the settings scope).
func (x *OrgBranding) Set(ctx context.Context, appID string, s BrandingSpec) (*Branding, error) {
	var out Branding
	return ret(&out, x.o.t.call(ctx, http.MethodPut, x.o.p("/branding"), url.Values{"app": {appID}}, s, &out))
}

// Remove removes the override (the same rights).
func (x *OrgBranding) Remove(ctx context.Context, appID string) error {
	return x.o.t.call(ctx, http.MethodDelete, x.o.p("/branding"), url.Values{"app": {appID}}, nil, nil)
}

// OrgDesign is the organization's sign-in page design: the logo and
// colours with the layout, the form side's settings and the side panel.
// appID "" means the organization's own look, an app's id its look for that
// app.
type OrgDesign struct{ o *OrgClient }

// Get reads the look, what it inherits and the platform's limits.
func (x *OrgDesign) Get(ctx context.Context, appID string) (*DesignView, error) {
	var out DesignView
	return ret(&out, x.o.t.call(ctx, http.MethodGet, x.o.p("/design"), url.Values{"app": {appID}}, nil, &out))
}

// Set saves the look (admins with settings rights, or the organization's own key with the settings scope).
func (x *OrgDesign) Set(ctx context.Context, appID string, s BrandingSpec) (*DesignView, error) {
	var out DesignView
	return ret(&out, x.o.t.call(ctx, http.MethodPut, x.o.p("/design"), url.Values{"app": {appID}}, s, &out))
}

// Reset removes the look: the organization inherits again (the same rights).
func (x *OrgDesign) Reset(ctx context.Context, appID string) error {
	return x.o.t.call(ctx, http.MethodDelete, x.o.p("/design"), url.Values{"app": {appID}}, nil, nil)
}

// AddPicture keeps a picture (PNG, JPEG, WebP or GIF) for the design; use
// its Hash in a panel background or an image block (the same rights).
func (x *OrgDesign) AddPicture(ctx context.Context, data []byte) (*DesignFile, error) {
	var out DesignFile
	body := map[string]string{"data": base64.StdEncoding.EncodeToString(data)}
	return ret(&out, x.o.t.call(ctx, http.MethodPost, x.o.p("/design/files"), nil, body, &out))
}

// Handovers hand an organization's admin role over to someone new (EXA-1100).
// A key with the scope `qauth:org:members` and the power to appoint owners may start one; the rights decide, not whether the caller is a person.
type Handovers struct{ o *OrgClient }

// Start names the new admin and what happens to the current ones. The person
// joins as an ordinary member now; nothing changes for the current admins
// until the new admin first signs in (then the new admin is made an admin
// first, and the outgoing admins leave or become members). It expires after
// 7 days and can be cancelled while it waits.
func (x *Handovers) Start(ctx context.Context, h NewHandover) (*HandoverStarted, error) {
	var out HandoverStarted
	return ret(&out, x.o.t.call(ctx, http.MethodPost, x.o.p("/handovers"), nil, h, &out))
}

// List lists the handovers, newest first; open true: only those still waiting.
func (x *Handovers) List(ctx context.Context, open bool) (*Page[Handover], error) {
	q := url.Values{}
	if open {
		q.Set("status", "open")
	}
	return list[Handover](ctx, x.o.t, x.o.p("/handovers"), q)
}

// Cancel cancels a handover that is still waiting (409 once it ran or ended).
func (x *Handovers) Cancel(ctx context.Context, id string) (*Handover, error) {
	var out Handover
	return ret(&out, x.o.t.call(ctx, http.MethodDelete, x.o.p("/handovers/"+seg(id)), nil, nil, &out))
}
