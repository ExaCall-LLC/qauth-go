package qauth

// The tenant API for your backend, with a management token (EXA-1782):
// organizations and their sub-organizations, members, invitations, roles,
// levels, and the question "does this person still hold this permission".
// Each method is one /tenant route. What a call needs is on the token:
// tenant.read to read, tenant.orgs for organizations, tenant.people for
// people and invitations, tenant.apps for an app's roles. Nothing here
// makes a key or a token.

import (
	"context"
	"net/http"
	"net/url"
	"time"
)

// NewOrg is an organization for your tenant to create. It takes what
// NewSubOrg takes (Invite, AdminEmail and the rest), and two things only the
// tenant sets.
type NewOrg struct {
	NewSubOrg
	// DirectoryID is the account pool it uses; empty: your tenant's default.
	DirectoryID string `json:"directoryId,omitempty"`
	// IsInternal marks an organization of your own staff.
	IsInternal bool `json:"isInternal,omitempty"`
}

// CreatedOrg is an organization just created by your tenant.
type CreatedOrg struct {
	Org Org `json:"org"`
	// InitialAdminPassword: only when the first admin's account was new and
	// the answer may carry it. Show it once, never log it.
	InitialAdminPassword string `json:"initialAdminPassword,omitempty"`
	// AdminExisting: the email already had an account in the pool.
	AdminExisting bool `json:"adminExisting"`
	// Invited: the first admin was emailed (InvitationID, ExpiresAt).
	Invited      bool       `json:"invited,omitempty"`
	InvitationID string     `json:"invitationId,omitempty"`
	ExpiresAt    *time.Time `json:"expiresAt,omitempty"`
	// NoAdmin: it has no admin yet.
	NoAdmin  bool     `json:"noAdmin,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

// APILevel is one of an API's levels.
type APILevel struct {
	ID          string    `json:"id"`
	TenantID    string    `json:"tenantId"`
	APIID       string    `json:"apiId"`
	Name        string    `json:"name"`
	Depth       int       `json:"depth"`
	IsInternal  bool      `json:"isInternal"`
	CreatedAt   time.Time `json:"createdAt"`
	Orgs        int       `json:"orgs"`
	Permissions int       `json:"permissions"`
	Roles       int       `json:"roles"`
	AdminRoleID string    `json:"adminRoleId,omitempty"`
}

// AccessQuery asks about one person in one organization. Name the person
// with UserID (the `sub` of their access token) or with Email: exactly one.
type AccessQuery struct {
	OrgID  string `json:"orgId"`
	UserID string `json:"userId,omitempty"`
	Email  string `json:"email,omitempty"`
	// Permission is the permission to answer Allowed for; empty: only what
	// they hold.
	Permission string `json:"permission,omitempty"`
}

// AccessCheck is what a person holds in an API, in one organization, now.
type AccessCheck struct {
	// Allowed: they hold AccessQuery.Permission.
	Allowed        bool     `json:"allowed"`
	Roles          []string `json:"roles"`
	Permissions    []string `json:"permissions"`
	OrgPermissions []string `json:"orgPermissions"`
	// ViaOwner: the roles they hold only because they own the organization.
	ViaOwner []string `json:"viaOwner,omitempty"`
	// Reason says why they hold nothing, or not this permission.
	Reason      string `json:"reason,omitempty"`
	Deactivated bool   `json:"deactivated,omitempty"`
}

// MemberRemoval answers BackendMembers.Remove. Removed false with Pending
// set: nothing changed yet, a second Owner has to approve it.
type MemberRemoval struct {
	Removed bool `json:"removed"`
	Pending *struct {
		ID string `json:"id"`
	} `json:"pending,omitempty"`
}

// BackendOrgs are your tenant's organizations.
type BackendOrgs struct{ t *transport }

// List lists every organization of your tenant.
func (x *BackendOrgs) List(ctx context.Context) (*Page[Org], error) {
	return list[Org](ctx, x.t, "/tenant/orgs", nil)
}

// Create creates an organization.
func (x *BackendOrgs) Create(ctx context.Context, o NewOrg) (*CreatedOrg, error) {
	var out CreatedOrg
	return ret(&out, x.t.call(ctx, http.MethodPost, "/tenant/orgs", nil, o, &out))
}

// invalidArgument refuses a call before anything is sent.
func invalidArgument(message string) error {
	return &Error{Code: CodeInvalidArgument, Message: message + "; nothing was sent."}
}

// errNoExternalID: an empty external id would be left out of the request and
// match everything.
var errNoExternalID = invalidArgument("The external id is empty")

// ByExternalID is the organization with your own id for it (404 when none).
func (x *BackendOrgs) ByExternalID(ctx context.Context, externalID string) (*Org, error) {
	if externalID == "" {
		return nil, errNoExternalID
	}
	var out Org
	return ret(&out, x.t.call(ctx, http.MethodGet, "/tenant/orgs-by-external-id/"+seg(externalID), nil, nil, &out))
}

// BackendOrg is one organization of your tenant.
type BackendOrg struct {
	// ID is the organization's id.
	ID string
	t  *transport

	Members      *BackendMembers
	ExistingOrgs *BackendExistingOrgs
	Invitations  *BackendInvitations
	// Assignments are who holds which roles of one app.
	Assignments *BackendAssignments
	SubOrgs     *BackendSubOrgs
}

func newBackendOrg(t *transport, id string) *BackendOrg {
	o := &BackendOrg{ID: id, t: t}
	o.Members, o.Invitations = &BackendMembers{o}, &BackendInvitations{o}
	o.Assignments, o.SubOrgs = &BackendAssignments{o}, &BackendSubOrgs{o}
	o.ExistingOrgs = &BackendExistingOrgs{o}
	return o
}

func (o *BackendOrg) p(rest string) string { return "/tenant/orgs/" + seg(o.ID) + rest }

// Get reads the organization.
func (o *BackendOrg) Get(ctx context.Context) (*Org, error) {
	var out Org
	return ret(&out, o.t.call(ctx, http.MethodGet, o.p(""), nil, nil, &out))
}

// Rename renames it.
func (o *BackendOrg) Rename(ctx context.Context, name string) (*Org, error) {
	var out Org
	return ret(&out, o.t.call(ctx, http.MethodPut, o.p(""), nil, map[string]string{"name": name}, &out))
}

// SetExternalID sets your own id for it ("" clears it).
func (o *BackendOrg) SetExternalID(ctx context.Context, externalID string) (*Org, error) {
	var out Org
	return ret(&out, o.t.call(ctx, http.MethodPut, o.p("/external-id"), nil, map[string]string{"externalId": externalID}, &out))
}

// Levels reads its levels in each API.
func (o *BackendOrg) Levels(ctx context.Context) (*OrgLevels, error) {
	var out OrgLevels
	return ret(&out, o.t.call(ctx, http.MethodGet, o.p("/levels"), nil, nil, &out))
}

// SetLevels sets its levels in one API.
func (o *BackendOrg) SetLevels(ctx context.Context, apiID string, levelIDs []string) (*OrgLevels, error) {
	if levelIDs == nil {
		levelIDs = []string{}
	}
	var out OrgLevels
	return ret(&out, o.t.call(ctx, http.MethodPut, o.p("/levels/"+seg(apiID)), nil, map[string][]string{"levelIds": levelIDs}, &out))
}

// GivableRoles is every role of the organization.
func (o *BackendOrg) GivableRoles(ctx context.Context) ([]GivableRole, error) {
	var out struct {
		Roles []GivableRole `json:"roles"`
	}
	return out.Roles, o.t.call(ctx, http.MethodGet, o.p("/givable-roles"), nil, nil, &out)
}

// InviteFirstAdmin names the first admin of an organization that has none.
// FirstAdminName, FirstAdminLanguage, FirstAdminPhone and FirstAdminAppID
// describe the person and the email; WithoutInvitation keeps it for later
// (ResendFirstAdmin sends it). This route takes no idempotency key:
// IdempotencyKey is refused.
func (o *BackendOrg) InviteFirstAdmin(ctx context.Context, email string, opts ...CreateOption) (*FirstAdmin, error) {
	var c createOptions
	for _, f := range opts {
		f(&c)
	}
	if c.idempotencyKey != "" {
		return nil, invalidArgument("InviteFirstAdmin takes no idempotency key")
	}
	body := map[string]any{"email": email, "invite": true}
	if c.held {
		body = map[string]any{"email": email, "sendInvitation": false}
	}
	for k, v := range map[string]string{"name": c.name, "language": c.language, "phone": c.phone, "appId": c.appID} {
		if v != "" {
			body[k] = v
		}
	}
	var out FirstAdmin
	return ret(&out, o.t.call(ctx, http.MethodPost, o.p("/admins"), nil, body, &out))
}

// ResendFirstAdmin sends the pending first-admin invitation again, with a
// new link.
func (o *BackendOrg) ResendFirstAdmin(ctx context.Context) (*FirstAdmin, error) {
	var out FirstAdmin
	return ret(&out, o.t.call(ctx, http.MethodPost, o.p("/admins/invitation/resend"), nil, nil, &out))
}

// CancelFirstAdmin withdraws the pending first-admin invitation.
func (o *BackendOrg) CancelFirstAdmin(ctx context.Context) error {
	return o.t.call(ctx, http.MethodDelete, o.p("/admins/invitation"), nil, nil, nil)
}

// BackendMembers are an organization's people.
type BackendMembers struct{ o *BackendOrg }

// List lists the members.
func (x *BackendMembers) List(ctx context.Context) (*Page[Member], error) {
	return list[Member](ctx, x.o.t, x.o.p("/members"), nil)
}

// Add adds a person (an existing account of the directory is reused).
func (x *BackendMembers) Add(ctx context.Context, m NewMember) (*AddedMember, error) {
	body := struct {
		OrgID string `json:"orgId"`
		NewMember
	}{x.o.ID, m}
	var out AddedMember
	return ret(&out, x.o.t.call(ctx, http.MethodPost, "/tenant/users", nil, body, &out))
}

// SetRoles replaces the person's roles in every space at once (ids from
// GivableRoles). Read the answer: it says which limited apps the person was
// let in to, and which they were not.
func (x *BackendMembers) SetRoles(ctx context.Context, userID string, roleIDs []string) (*RolesUpdated, error) {
	if roleIDs == nil {
		roleIDs = []string{}
	}
	var out RolesUpdated
	return ret(&out, x.o.t.call(ctx, http.MethodPut, x.o.p("/members/"+seg(userID)+"/roles"), nil, map[string][]string{"roleIds": roleIDs}, &out))
}

// Remove takes the person out of the organization. Read the answer: taking
// out an Owner may wait for a second Owner (Removed false, Pending set).
func (x *BackendMembers) Remove(ctx context.Context, userID string) (*MemberRemoval, error) {
	var out MemberRemoval
	return ret(&out, x.o.t.call(ctx, http.MethodDelete, x.o.p("/members/"+seg(userID)), nil, nil, &out))
}

// BackendInvitations are an organization's invitations.
type BackendInvitations struct{ o *BackendOrg }

// List lists them.
func (x *BackendInvitations) List(ctx context.Context) (*Page[Invitation], error) {
	return list[Invitation](ctx, x.o.t, x.o.p("/invitations"), nil)
}

// Create invites a person.
func (x *BackendInvitations) Create(ctx context.Context, i NewInvitation) (*SentInvitation, error) {
	var out SentInvitation
	return ret(&out, x.o.t.call(ctx, http.MethodPost, x.o.p("/invitations"), nil, i, &out))
}

// Resend makes a new link; send=false answers it instead of emailing it.
func (x *BackendInvitations) Resend(ctx context.Context, invitationID string, send bool) (*SentInvitation, error) {
	var out SentInvitation
	return ret(&out, x.o.t.call(ctx, http.MethodPost, x.o.p("/invitations/"+seg(invitationID)+"/resend"), nil, map[string]bool{"send": send}, &out))
}

// Revoke revokes an invitation.
func (x *BackendInvitations) Revoke(ctx context.Context, invitationID string) error {
	return x.o.t.call(ctx, http.MethodDelete, x.o.p("/invitations/"+seg(invitationID)), nil, nil, nil)
}

// BackendAssignments are who holds which roles of one app in an organization.
type BackendAssignments struct{ o *BackendOrg }

// List lists the people and their roles of the API.
func (x *BackendAssignments) List(ctx context.Context, apiID string) (*Page[PersonRoles], error) {
	return list[PersonRoles](ctx, x.o.t, x.o.p("/app-roles"), url.Values{"app": {apiID}})
}

// Set replaces a person's roles of the API.
func (x *BackendAssignments) Set(ctx context.Context, apiID, userID string, roleIDs []string) (*RolesUpdated, error) {
	if roleIDs == nil {
		roleIDs = []string{}
	}
	var out RolesUpdated
	return ret(&out, x.o.t.call(ctx, http.MethodPut, x.o.p("/app-roles"), nil, Assignment{AppID: apiID, UserID: userID, RoleIDs: roleIDs}, &out))
}

// BackendSubOrgs are an organization's child organizations.
type BackendSubOrgs struct{ o *BackendOrg }

// List lists the direct children.
func (x *BackendSubOrgs) List(ctx context.Context) (*Page[Org], error) {
	return list[Org](ctx, x.o.t, x.o.p("/suborgs"), nil)
}

// ByExternalID is the direct child with your own id for it (404 when none):
// an external id is unique in your tenant.
func (x *BackendSubOrgs) ByExternalID(ctx context.Context, externalID string) (*Org, error) {
	if externalID == "" {
		return nil, errNoExternalID
	}
	page, err := list[Org](ctx, x.o.t, x.o.p("/suborgs"), url.Values{"externalId": {externalID}})
	if err != nil {
		return nil, err
	}
	if len(page.Items) == 0 {
		return nil, &Error{Status: http.StatusNotFound, Code: "RESOURCE_NOT_FOUND", Message: "No child organization has this external id."}
	}
	return &page.Items[0], nil
}

// Create creates a direct child. With IdempotencyKey a retry answers the
// same child. The first admin is described in s (AdminName and the rest):
// the FirstAdmin options are refused.
func (x *BackendSubOrgs) Create(ctx context.Context, s NewSubOrg, opts ...CreateOption) (*CreatedOrg, error) {
	var c createOptions
	for _, f := range opts {
		f(&c)
	}
	if c.name != "" || c.language != "" || c.phone != "" || c.appID != "" || c.held {
		return nil, invalidArgument("SubOrgs.Create takes the first admin in NewSubOrg (AdminName, AdminLanguage, AdminPhone, AdminAppID)")
	}
	t := x.o.t
	if c.idempotencyKey != "" {
		t = t.withHeader("Idempotency-Key", c.idempotencyKey)
	}
	var out CreatedOrg
	return ret(&out, t.call(ctx, http.MethodPost, x.o.p("/suborgs"), nil, s, &out))
}

// BackendExistingOrgs finds the organizations a person already owns (the
// management token needs tenant.orglookup) and brings one with no parent in an
// API under the tenant organization there (tenant.orgs).
type BackendExistingOrgs struct{ o *BackendOrg }

// Find answers the organizations the person with this email is an Owner of.
func (x *BackendExistingOrgs) Find(ctx context.Context, email, apiID string) ([]ExistingOrg, error) {
	var out []ExistingOrg
	return out, x.o.t.call(ctx, http.MethodPost, x.o.p("/existing-orgs/search"), nil, map[string]string{"email": email, "api": apiID}, &out)
}

// BringIn makes the tenant organization the organization's parent in this API
// only, with these levels.
func (x *BackendExistingOrgs) BringIn(ctx context.Context, orgID, apiID string, levelIDs []string) (*ExistingOrg, error) {
	var out ExistingOrg
	return ret(&out, x.o.t.call(ctx, http.MethodPut, x.o.p("/existing-orgs/"+seg(orgID)+"/levels/"+seg(apiID)), nil, map[string][]string{"levelIds": levelIDs}, &out))
}

// BackendRoles are your apps' permissions and roles. apiID is the API's id.
type BackendRoles struct{ t *transport }

// Permissions lists the API's permissions.
func (x *BackendRoles) Permissions(ctx context.Context, apiID string) (*Page[Permission], error) {
	return list[Permission](ctx, x.t, "/tenant/apps/"+seg(apiID)+"/permissions", nil)
}

// List lists the API's roles; with orgID, also the roles that organization
// made for itself ("" = none).
func (x *BackendRoles) List(ctx context.Context, apiID, orgID string) (*Page[AppRole], error) {
	var q url.Values
	if orgID != "" {
		q = url.Values{"org": {orgID}}
	}
	return list[AppRole](ctx, x.t, "/tenant/apps/"+seg(apiID)+"/roles", q)
}

// Create creates a role of the API.
func (x *BackendRoles) Create(ctx context.Context, apiID string, r RoleSpec) (*AppRole, error) {
	var out AppRole
	return ret(&out, x.t.call(ctx, http.MethodPost, "/tenant/apps/"+seg(apiID)+"/roles", nil, r, &out))
}

// Update changes a role.
func (x *BackendRoles) Update(ctx context.Context, roleID string, r RoleSpec) (*AppRole, error) {
	var out AppRole
	return ret(&out, x.t.call(ctx, http.MethodPut, "/tenant/app-roles/"+seg(roleID), nil, r, &out))
}

// Remove removes a role.
func (x *BackendRoles) Remove(ctx context.Context, roleID string) error {
	return x.t.call(ctx, http.MethodDelete, "/tenant/app-roles/"+seg(roleID), nil, nil, nil)
}

// Org is one organization of your tenant.
func (b *BackendClient) Org(orgID string) *BackendOrg { return newBackendOrg(b.t, orgID) }

// APILevels lists an API's levels.
func (b *BackendClient) APILevels(ctx context.Context, apiID string) (*Page[APILevel], error) {
	return list[APILevel](ctx, b.t, "/tenant/apps/"+seg(apiID)+"/levels", nil)
}

// CheckAccess asks what a person holds in an API now, in one organization:
// whether they still hold a permission before you act on their approval, or
// who may be named an approver. It is never cached. Needs tenant.read.
func (b *BackendClient) CheckAccess(ctx context.Context, apiID string, q AccessQuery) (*AccessCheck, error) {
	var out AccessCheck
	return ret(&out, b.t.call(ctx, http.MethodPost, "/tenant/apps/"+seg(apiID)+"/check", nil, q, &out))
}
