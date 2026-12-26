package qauth

import (
	"net/url"
	"strconv"
	"time"
)

// Pagination describes one page of a list answer.
type Pagination struct {
	Page        int  `json:"page"`
	Limit       int  `json:"limit"`
	Total       int  `json:"total"`
	TotalPages  int  `json:"total_pages"`
	HasNext     bool `json:"has_next"`
	HasPrevious bool `json:"has_previous"`
}

// Page is a list answer: the items plus paging.
type Page[T any] struct {
	Items      []T
	Pagination Pagination
}

// Role is the one-word organization role (admin, manager or member).
type Role string

// The one-word organization roles.
const (
	RoleAdmin   Role = "admin"
	RoleManager Role = "manager"
	RoleMember  Role = "member"
)

// MyOrg is one of the person's organizations, with their role in it, its
// place in the tree and its levels in each API (your tenant's level names:
// read them, qAuth checks them).
type MyOrg struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Role Role   `json:"role"`
	// ParentOrgID is the parent organization ("" = a top organization).
	ParentOrgID string `json:"parentOrgId,omitempty"`
	// LevelName is the organization's level name when it has the same one
	// in every API it has levels in ("" otherwise). Each API has its own
	// list of levels: read Levels.
	LevelName string `json:"levelName,omitempty"`
	// IsInternal is the organization's own stored flag only (set by your
	// tenant's admins). An organization internal only through a level has
	// InternalByLevel true instead; for "internal for any reason" check both.
	IsInternal bool `json:"isInternal"`
	// InternalByLevel: one of its levels in some API is internal (derived).
	InternalByLevel bool `json:"internalByLevel,omitempty"`
	// Levels maps an API's id to the organization's levels there, top first
	// (empty: no levels; everything works as without levels).
	Levels map[string][]LevelRef `json:"levels,omitempty"`
	// Roles are the person's roles here: the ones given to them and, for an
	// Owner under the new organization model, the built-in Admin of every
	// level the organization holds in an app, marked ViaOwner (computed on
	// every read, never stored). Build contexts from this.
	Roles []MyOrgRole `json:"roles,omitempty"`
	// Claims maps an API's id to the claims its mappings pick out of this
	// organization's and the person's metadata (EXA-1114): only for the APIs
	// the person uses here (they hold a role there) that have mappings with
	// values. JSON types are kept (numbers are float64).
	Claims map[string]map[string]any `json:"claims,omitempty"`
}

// MyOrgRole is one role of the person in an organization. ViaOwner: held
// only because they are an Owner.
type MyOrgRole struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	App     string `json:"app,omitempty"` // the API's id ("" = an organization role)
	LevelID string `json:"levelId,omitempty"`
	// LevelName: a level's built-in admin is named just "Admin"; group by level when an app has more than one.
	LevelName string `json:"levelName,omitempty"`
	ViaOwner  bool   `json:"viaOwner,omitempty"`
}

// LevelRef names one level of an API's own list (Operator, Provider, Customer…).
type LevelRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// NewAdminResult is what setting a child's new admin did (never a password).
type NewAdminResult struct {
	UserID       string `json:"userId,omitempty"`
	Invited      bool   `json:"invited"`
	InvitationID string `json:"invitationId,omitempty"`
}

// What happens to the current admins when the new admin first signs in.
const (
	HandoverRemove = "remove" // they leave the organization
	HandoverMember = "member" // they stay as ordinary members
)

// NewHandover starts an admin handover (EXA-1100). Outgoing: "all" or empty
// (every current admin) or one admin's user id. Then: HandoverRemove or
// HandoverMember. Invite emails a new account a link to choose a password.
type NewHandover struct {
	Email    string `json:"email"`
	Invite   bool   `json:"invite,omitempty"`
	Outgoing string `json:"outgoing,omitempty"`
	Then     string `json:"then"`
}

// Handover is one admin handover: Status is awaiting_approval (a second Owner
// must approve taking an Owner out), offered (NewUserID has an account and
// must accept first), pending (waiting for NewUserID's first sign-in after
// accepting), completing, completed, cancelled or expired.
type Handover struct {
	ID             string     `json:"id"`
	OrgID          string     `json:"orgId"`
	NewUserID      string     `json:"newUserId"`
	NewEmail       string     `json:"newEmail"`
	Outgoing       []string   `json:"outgoing"`
	OutgoingEmails []string   `json:"outgoingEmails"`
	AllAdmins      bool       `json:"allAdmins"`
	Then           string     `json:"then"`
	Status         string     `json:"status"`
	NeedsAccept    bool       `json:"needsAccept,omitempty"`
	AcceptedAt     *time.Time `json:"acceptedAt,omitempty"`
	ApprovedBy     string     `json:"approvedBy,omitempty"`
	StartedBy      string     `json:"startedBy"`
	StartedAt      time.Time  `json:"startedAt"`
	ExpiresAt      time.Time  `json:"expiresAt"`
	EndedAt        *time.Time `json:"endedAt,omitempty"`
	Result         string     `json:"result,omitempty"`
}

// HandoverStarted is the answer to starting a handover. InitialAdminPassword
// (a new account made with the tenant's right, not invited) is shown once.
type HandoverStarted struct {
	Handover             Handover `json:"handover"`
	AdminExisting        bool     `json:"adminExisting"`
	InitialAdminPassword string   `json:"initialAdminPassword,omitempty"`
	Invited              bool     `json:"invited"`
	Warnings             []string `json:"warnings,omitempty"`
}

// OrgLevels is an organization's levels in each API (API id -> level ids).
type OrgLevels struct {
	OrgID  string              `json:"orgId"`
	Levels map[string][]string `json:"levels"`
	// APIAccess is the organization's access to the API a level change was
	// made in ("active", "pending" or "off"); empty on a read, and when it
	// could not be read after the change (Partial).
	APIAccess string `json:"apiAccess,omitempty"`
	// AccessNote says so when a level was given and the access is not active.
	AccessNote string `json:"accessNote,omitempty"`
	// Partial: the change is stored, but part of this answer could not be
	// read. What is absent is then unknown, not empty (an app missing from
	// Levels, APIAccess): read the levels again.
	Partial bool `json:"partial,omitempty"`
}

// Profile is the signed-in person and their organizations.
type Profile struct {
	ID    string  `json:"id"`
	Login string  `json:"login"`
	Name  string  `json:"name,omitempty"`
	Email string  `json:"email,omitempty"`
	Orgs  []MyOrg `json:"orgs"`
}

// Effective is what the person may do in one app inside one organization.
type Effective struct {
	App   string   `json:"app"`
	Org   string   `json:"org"`
	Roles []string `json:"roles"`
	// ViaOwner names the Roles held only because the person is an Owner of
	// the organization (computed on every read, never stored).
	ViaOwner []string `json:"viaOwner,omitempty"`
	// Permissions are the app's permission keys, e.g. "contacts:read".
	Permissions []string `json:"permissions"`
	// OrgPermissions are qAuth's organization-management permission keys.
	OrgPermissions []string `json:"orgPermissions"`
	// Record is the record this answer is about ("type:id"), when asked
	// with On; Roles and Permissions then count roles given on it and above.
	Record string `json:"record,omitempty"`
	// RecordRoles are the roles held on the record, each with where it was
	// given (a record higher up, or "organization").
	RecordRoles []RecordRole `json:"recordRoles,omitempty"`
	// Conditional lists permissions that a conditional grant would give if
	// the request context (Context) supplied what Needs names.
	Conditional []RecordConditional `json:"conditional,omitempty"`
	// Cacheable false: a grant on the record has dates or a schedule, so
	// the answer may change with the time alone; the client doesn't keep it
	// (nil: it may be kept).
	Cacheable *bool `json:"cacheable,omitempty"`
}

// Has reports whether the person holds the app permission key.
func (e *Effective) Has(permission string) bool {
	return e != nil && contains(e.Permissions, permission)
}

// HasOrgPermission reports whether the person holds the organization
// permission key.
func (e *Effective) HasOrgPermission(permission string) bool {
	return e != nil && contains(e.OrgPermissions, permission)
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// Org is an organization.
type Org struct {
	ID       string `json:"id"`
	TenantID string `json:"tenantId"`
	Name     string `json:"name"`
	// MFARequired: a second sign-in step for this org's people in every app.
	MFARequired bool `json:"mfaRequired"`
	// SecondStepMethods: the ways this organization's people may use (sms,
	// whatsapp, call, email, authenticator); empty = whatever each app accepts.
	// It can only narrow what apps accept.
	SecondStepMethods []string `json:"secondStepMethods,omitempty"`
	// MembersMayJoinOthers: its managed people may also join other organizations.
	MembersMayJoinOthers bool   `json:"membersMayJoinOthers"`
	ExternalID           string `json:"externalId,omitempty"`
	ParentOrgID          string `json:"parentOrgId,omitempty"`
	// Deprecated: LevelID is always empty (levels are per API: OrgClient.Levels).
	LevelID string `json:"levelId,omitempty"`
	// LevelName: the organization's level name when it is the same in every API it has levels in.
	LevelName string `json:"levelName,omitempty"`
	// AdminCount: how many admins it has (the new model: Owners and Admins).
	// HasAdmin false is "No admin yet": an organization your tenant created
	// before its admin was known; the tenant adds the first admin.
	AdminCount int  `json:"adminCount"`
	HasAdmin   bool `json:"hasAdmin"`
	// FirstAdminStatus is "not_invited" while the first admin is named and
	// not invited yet (SendInvitation false); in lists.
	FirstAdminStatus string    `json:"firstAdminStatus,omitempty"`
	CreatedAt        time.Time `json:"createdAt"`
}

// ExistingOrgLevel is one level an organization holds in an API.
type ExistingOrgLevel struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// ExistingOrg is an organization a person is already an Owner of.
type ExistingOrg struct {
	OrgID string `json:"orgId"`
	Name  string `json:"name"`
	// HasAccess: it can use the API today. Levels: the levels it holds there.
	HasAccess bool               `json:"hasAccess"`
	Levels    []ExistingOrgLevel `json:"levels"`
	// UnderThisParent: its parent in the API is the organization asked about.
	UnderThisParent bool `json:"underThisParent"`
	// OwnerEmailProven: from Find only (BringIn names no address: nil): the
	// person proved the address you asked about (a link or a code emailed to
	// it). When false, confirm with the person before using this organization.
	OwnerEmailProven *bool `json:"ownerEmailProven,omitempty"`
	// CanBringIn: it has no parent in the API, so BringIn can put it under
	// the tenant organization there.
	CanBringIn bool `json:"canBringIn"`
}

// OrgSettings are an organization's settings (admins).
type OrgSettings struct {
	MembersMayJoinOthers bool `json:"membersMayJoinOthers"`
}

// OrgSecurity is an organization's security rule (admins).
type OrgSecurity struct {
	MFARequired bool `json:"mfaRequired"`
}

// MemberRole is one role a person holds in an organization, from any space.
type MemberRole struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Space is "organization" or an API app's id.
	Space     string `json:"space"`
	SpaceName string `json:"spaceName"`
	// LevelID / LevelName: the level of an app role ("" = none). A level's
	// built-in admin is named just "Admin": group by level when an app has more than one.
	LevelID   string `json:"levelId,omitempty"`
	LevelName string `json:"levelName,omitempty"`
}

// GivableRole is a role of the organization and whether the caller may give
// it (decided by qAuth).
type GivableRole struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Description    string   `json:"description,omitempty"`
	Space          string   `json:"space"`
	SpaceName      string   `json:"spaceName"`
	Starter        bool     `json:"starter,omitempty"`
	Own            bool     `json:"own,omitempty"`
	OrgPermissions []string `json:"orgPermissions"`
	Permissions    []string `json:"permissions"`
	CanGive        bool     `json:"canGive"`
	// Missing says why it can't be given: what the caller lacks.
	Missing []string `json:"missing,omitempty"`
	// LevelID / LevelName: the role's level ("" = floating); BuiltIn: the
	// level's built-in Admin. Reason: why it can't be given here (the
	// organization lacks its level for that API).
	LevelID   string `json:"levelId,omitempty"`
	LevelName string `json:"levelName,omitempty"`
	BuiltIn   bool   `json:"builtIn,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

// Member is a person of an organization.
type Member struct {
	ID    string `json:"id"`
	Login string `json:"login"`
	Name  string `json:"name,omitempty"`
	Email string `json:"email,omitempty"`
	// Role is the one-word summary; Roles lists every role held.
	Role           Role         `json:"role"`
	Roles          []MemberRole `json:"roles,omitempty"`
	OrgPermissions []string     `json:"orgPermissions,omitempty"`
	// Managed: an account at a domain the org verified.
	Managed   bool   `json:"managed"`
	ManagedBy string `json:"managedBy,omitempty"`
	// ManagedByOrgID is the id of the organization that owns the account
	// (ManagedBy is its name): show "Managed by X" only in other organizations.
	ManagedByOrgID string `json:"managedByOrgId,omitempty"`
}

// NewMember adds a person to an organization.
type NewMember struct {
	Email      string `json:"email"`
	GivenName  string `json:"givenName,omitempty"`
	FamilyName string `json:"familyName,omitempty"`
	// Role is the one-word role (default member); prefer RoleIDs.
	Role Role `json:"role,omitempty"`
	// RoleIDs are roles to give at once (ids from GivableRoles).
	RoleIDs []string `json:"roleIds,omitempty"`
	// Invite emails the person through your tenant's own email channel: a
	// new account gets a single-use link (7 days) to choose its password,
	// never a password; an existing account a note that it joined.
	Invite bool `json:"invite,omitempty"`
	// Phone is the person's number, when your app knows it (with the country
	// code). It is saved as not confirmed: the first correct code the person
	// types at sign-in confirms it, and until then it is never a second step.
	// Refused (403) when the app setting "Who can set a person's phone number"
	// does not let apps.
	Phone string `json:"phone,omitempty"`
}

// MemberPhone is a member's phone as your app set it.
type MemberPhone struct {
	// Number is the confirmed number, else the one waiting to be confirmed.
	Number string `json:"number,omitempty"`
	// Confirmed: the person typed the first correct code. An unconfirmed
	// number never counts as a second step.
	Confirmed bool `json:"confirmed"`
	// SetBy is "app", "admin" or "" (the person set it).
	SetBy string `json:"setBy,omitempty"`
	// Preferred is the way the person's sign-in opens on.
	Preferred string `json:"preferred,omitempty"`
}

// SecondStepWay is one second-step way with the person's state, in My account.
type SecondStepWay struct {
	// Method is sms, whatsapp, call, email, authenticator or recovery.
	Method string `json:"method"`
	// Status is ready, not_set_up, unconfirmed or backup.
	Status    string `json:"status"`
	Preferred bool   `json:"preferred"`
}

// AddedMember is the answer to adding a member.
type AddedMember struct {
	User struct {
		ID    string `json:"id"`
		Login string `json:"login"`
		Email string `json:"email,omitempty"`
	} `json:"user"`
	// InitialPassword is set only when a NEW account was created without an
	// invitation: show it once.
	InitialPassword string `json:"initialPassword,omitempty"`
	// Existing: the email already had an account in the directory.
	Existing bool `json:"existing"`
	// Invited: an invitation email went out.
	Invited bool `json:"invited,omitempty"`
	// AcceptURL: an invitation made without an email channel; the link comes
	// back once, to hand to the person. JoinsOrgID is the organization they
	// join when they accept.
	AcceptURL  string `json:"acceptUrl,omitempty"`
	JoinsOrgID string `json:"joinsOrgId,omitempty"`
	// AccessAdded and AccessNotAdded: the limited apps of the roles given
	// that the person was let in to, and those the caller may not add them to
	// (an Owner does).
	AccessAdded    []AccessApp `json:"accessAdded,omitempty"`
	AccessNotAdded []AccessApp `json:"accessNotAdded,omitempty"`
}

// Invitation is an invitation to an organization.
type Invitation struct {
	ID            string   `json:"id"`
	OrgID         string   `json:"orgId"`
	Email         string   `json:"email"`
	Role          Role     `json:"role"`
	RoleIDs       []string `json:"roleIds,omitempty"`
	AppID         string   `json:"appId,omitempty"`
	ReturnURL     string   `json:"returnUrl,omitempty"`
	Status        string   `json:"status"` // pending | accepted | revoked | locked | not_sent (a first admin not invited yet)
	Expired       bool     `json:"expired"`
	InvitedBy     string   `json:"invitedBy"`
	InvitedByName string   `json:"invitedByName,omitempty"`
	// FromAppID and AppName: the web or mobile app the invitation is sent as
	// (its branding, sign-in address and email channel).
	FromAppID  string     `json:"fromAppId,omitempty"`
	AppName    string     `json:"appName,omitempty"`
	CreatedAt  time.Time  `json:"createdAt"`
	ExpiresAt  time.Time  `json:"expiresAt"`
	AcceptedBy string     `json:"acceptedBy,omitempty"`
	AcceptedAt *time.Time `json:"acceptedAt,omitempty"`
}

// NewInvitation invites a person.
type NewInvitation struct {
	Email   string   `json:"email"`
	Role    Role     `json:"role,omitempty"`
	RoleIDs []string `json:"roleIds,omitempty"`
	// AppID is the app they are invited to (shown on qAuth's page).
	AppID string `json:"appId,omitempty"`
	// ReturnURL is where "Continue" leads after accepting.
	ReturnURL string `json:"returnUrl,omitempty"`
	// Send: nil or true, qAuth emails the link; false, you deliver
	// SentInvitation.AcceptURL yourself.
	Send *bool `json:"send,omitempty"`
}

// SentInvitation is a created or resent invitation.
type SentInvitation struct {
	Invitation Invitation `json:"invitation"`
	Sent       bool       `json:"sent"`
	// AcceptURL only with Send=false. Shown once; whoever has it can accept.
	AcceptURL string `json:"acceptUrl,omitempty"`
	// Outcome is "invited", or "access_given": the person is already a member
	// and was given access to the app, so there is no invitation (Member,
	// AccessGiven, Notified, Apps).
	Outcome        string         `json:"outcome,omitempty"`
	Member         *InvitedMember `json:"member,omitempty"`
	AccessGiven    bool           `json:"accessGiven,omitempty"`
	Notified       bool           `json:"notified,omitempty"`
	Apps           []string       `json:"apps,omitempty"`
	AccessNotAdded []AccessApp    `json:"accessNotAdded,omitempty"`
}

// OrgDomain is an email domain of an organization.
type OrgDomain struct {
	ID     string `json:"id"`
	OrgID  string `json:"orgId"`
	Domain string `json:"domain"`
	// Token is the value of the TXT record at _qauth-verify.<domain>.
	Token      string     `json:"token"`
	VerifiedAt *time.Time `json:"verifiedAt,omitempty"`
	CreatedAt  time.Time  `json:"createdAt"`
}

// AddedDomain is what to publish to prove the org owns the domain.
type AddedDomain struct {
	Domain OrgDomain `json:"domain"`
	// Record is the TXT record's DNS name; its value is Domain.Token.
	Record string `json:"record"`
	// TXTName and TXTValue name the TXT record to publish (TXTName = Record,
	// TXTValue = Domain.Token).
	TXTName  string `json:"txtName,omitempty"`
	TXTValue string `json:"txtValue,omitempty"`
}

// SSOConnection is an organization's company sign-in (OpenID Connect).
type SSOConnection struct {
	OrgID       string `json:"orgId"`
	Kind        string `json:"kind"`
	DisplayName string `json:"displayName"`
	Issuer      string `json:"issuer"`
	ClientID    string `json:"clientId"`
	Mode        string `json:"mode"` // optional | required
	// SecretSet: the client secret is stored and never returned.
	SecretSet bool `json:"secretSet"`
	// PublicClient: a client without a secret (PKCE), e.g. another qAuth tenant's web client.
	PublicClient bool      `json:"publicClient,omitempty"`
	CallbackURL  string    `json:"callbackUrl"`
	CreatedAt    time.Time `json:"createdAt"`
	UpdatedAt    time.Time `json:"updatedAt"`
}

// SSOState says whether company sign-in is connected.
type SSOState struct {
	Connected bool `json:"connected"`
	// CallbackURL is the redirect address to register at the provider.
	CallbackURL string         `json:"callbackUrl"`
	Connection  *SSOConnection `json:"connection,omitempty"`
	// OtherDirectoryApps: apps the organization can use that sign in from
	// another directory (company sign-in does not cover them).
	OtherDirectoryApps []SSOOtherApp `json:"otherDirectoryApps,omitempty"`
}

// SSOOtherApp is an app the organization can use in another directory.
type SSOOtherApp struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	DirectoryID   string `json:"directoryId"`
	DirectoryName string `json:"directoryName"`
}

// SSOSpec connects company sign-in.
type SSOSpec struct {
	DisplayName string `json:"displayName"`
	Issuer      string `json:"issuer"`
	ClientID    string `json:"clientId"`
	// ClientSecret is required the first time; empty keeps the stored one.
	ClientSecret string `json:"clientSecret,omitempty"`
	// PublicClient connects a client without a secret (PKCE). Also assumed
	// when no secret is given to a qAuth issuer (its discovery serves
	// qauth_api and takes token auth method "none"); never for another provider.
	PublicClient bool `json:"publicClient,omitempty"`
	// Mode is optional (default: a button) or required.
	Mode string `json:"mode,omitempty"`
}

// APIKey is an API key or a personal access token (never the secret).
type APIKey struct {
	ID    string `json:"id"`
	OrgID string `json:"orgId"`
	// Kind is m2m (a machine's key), pat (a person's token) or key (an organization's MCP key).
	Kind        string     `json:"kind,omitempty"`
	UserID      string     `json:"userId,omitempty"`
	Permissions []string   `json:"permissions,omitempty"`
	Name        string     `json:"name"`
	Prefix      string     `json:"prefix"`
	Scopes      []string   `json:"scopes"`
	Apps        []string   `json:"apps"`
	CreatedAt   time.Time  `json:"createdAt"`
	ExpiresAt   *time.Time `json:"expiresAt,omitempty"`
	RevokedAt   *time.Time `json:"revokedAt,omitempty"`
	// DisabledAt and DisabledBy: someone switched the key off by hand
	// (APIKeys.Disable); it is refused on every use until Enable. Apart from
	// PausedAt, a system pause.
	DisabledAt *time.Time `json:"disabledAt,omitempty"`
	DisabledBy string     `json:"disabledBy,omitempty"`
	// PausedAt: the key is stopped by the system (its organization was
	// suspended, or its maker is gone): it is resumed or adopted, never
	// enabled.
	PausedAt *time.Time `json:"pausedAt,omitempty"`
	// CreatedVia is the app whose token minted the key (the organization
	// API) or the personal token (EXA-626); nil when made in qAuth's
	// Console or Portal.
	CreatedVia *KeyCreatedVia `json:"createdVia,omitempty"`
}

// KeyCreatedVia is the product that minted a key: its app and the OAuth
// client_id of the person's token.
type KeyCreatedVia struct {
	AppID    string `json:"appId"`
	ClientID string `json:"clientId"`
}

// NewAPIKey creates an organization API key.
type NewAPIKey struct {
	Name string `json:"name"`
	// Permissions are API permission ids (never more than you hold).
	Permissions []string `json:"permissions,omitempty"`
	// Scopes are qAuth's organization-API scopes (qauth:org:*). A key with
	// only scopes (no permission) is for qAuth's organization routes: no API
	// accepts it (/auth/validate answers 401).
	Scopes []string `json:"scopes,omitempty"`
	// Apps are app ids the key is for.
	Apps []string `json:"apps,omitempty"`
	// ExpiresAt, or NoExpiry, is required when your app mints the key (the
	// organization API): at most the API's limit (default 365 days), else 422.
	ExpiresAt *time.Time `json:"expiresAt,omitempty"`
	// NoExpiry: the key never ends. Accepted while no API of the key lowers
	// the limit below 365 days (KeyOptions.NeverOK says); never with ExpiresAt.
	NoExpiry bool `json:"noExpiry,omitempty"`
	// Powers are the organization's own qAuth permissions the key carries
	// (APIKeys.Options lists them with what the person may give: never more
	// than they hold, never the Owners power).
	Powers []string `json:"powers,omitempty"`
	// Password, Code, PhoneCode were the person's proof.
	//
	// Deprecated: qAuth no longer asks for a proof; ignored and never sent
	// (your app decides when an action needs a code: Codes.Send and
	// Codes.Check).
	Password  string `json:"-"`
	Code      string `json:"-"`
	PhoneCode string `json:"-"`
}

// KeyPermissionChoice is one API permission a key made by your app may carry.
type KeyPermissionChoice struct {
	ID        string `json:"id"`
	Key       string `json:"key"`
	Name      string `json:"name"`
	Group     string `json:"group"`
	APIID     string `json:"apiId"`
	APIName   string `json:"apiName"`
	LevelName string `json:"levelName,omitempty"`
	// CanGive: false when the person doesn't hold it (no escalation).
	CanGive bool `json:"canGive"`
}

// KeyPowerChoice is one of the organization's own qAuth permissions a key may carry.
type KeyPowerChoice struct {
	Key     string `json:"key"`
	Name    string `json:"name"`
	Group   string `json:"group"`
	CanGive bool   `json:"canGive"`
}

// KeyAPILimit is one API's limit on keys made from an app.
type KeyAPILimit struct {
	APIID   string `json:"apiId"`
	APIName string `json:"apiName"`
	MaxDays int    `json:"maxDays"`
}

// KeyOptions is what a key made by your app may carry and how long it may live.
type KeyOptions struct {
	Permissions []KeyPermissionChoice `json:"permissions"`
	Powers      []KeyPowerChoice      `json:"powers"`
	APIs        []KeyAPILimit         `json:"apis"`
	// MaxDays is the latest end a new key may have (the strictest of the APIs);
	// NeverOK: it may also never end.
	MaxDays int  `json:"maxDays"`
	NeverOK bool `json:"neverOk"`
}

// UpdateAPIKey changes a key you made. Fields left nil stay as they are.
// qAuth asks no proof for a change (Password, Code and PhoneCode are
// deprecated, ignored and never sent).
type UpdateAPIKey struct {
	Name *string `json:"name,omitempty"`
	// Permissions is the key's whole new list of API permission ids (only
	// your own API's; never powers from an app).
	Permissions *[]string `json:"permissions,omitempty"`
	// ExpiresAt moves the end date (EXA-1083): it stays within the API's
	// limit from now for a key your app made, and is refused for a key that already expired (409 KEY_EXPIRED).
	ExpiresAt *time.Time `json:"expiresAt,omitempty"`
	// NoExpiry takes the end date away (not for a key made from an app).
	NoExpiry bool `json:"noExpiry,omitempty"`
	// Password, Code, PhoneCode: see NewAPIKey.
	//
	// Deprecated: qAuth no longer asks for a proof; ignored and never sent.
	Password  string `json:"-"`
	Code      string `json:"-"`
	PhoneCode string `json:"-"`
}

// UpdatePersonalToken changes a personal token (EXA-1083). Fields left nil
// stay. qAuth asks no proof for a change. Only qAuth's own My account may
// call it: with a product's token qAuth answers 403.
type UpdatePersonalToken struct {
	Name        *string    `json:"name,omitempty"`
	Permissions *[]string  `json:"permissions,omitempty"`
	ExpiresAt   *time.Time `json:"expiresAt,omitempty"`
	NoExpiry    bool       `json:"noExpiry,omitempty"`
	// Password, Code, PhoneCode: see NewAPIKey.
	//
	// Deprecated: qAuth no longer asks for a proof; ignored and never sent.
	Password  string `json:"-"`
	Code      string `json:"-"`
	PhoneCode string `json:"-"`
}

// MintedAPIKey is a new key and its secret, shown ONCE.
type MintedAPIKey struct {
	Key    APIKey `json:"key"`
	Secret string `json:"secret"`
}

// TokenChoice is one API's permissions a person may put in a personal token.
type TokenChoice struct {
	APIID       string       `json:"apiId"`
	APIName     string       `json:"apiName"`
	Permissions []Permission `json:"permissions"`
}

// NewPersonalToken creates a personal access token.
type NewPersonalToken struct {
	OrgID string `json:"orgId"`
	Name  string `json:"name"`
	// Permissions are permission ids from Tokens.Choices (from your app:
	// only your own API's).
	Permissions []string `json:"permissions"`
	// ExpiresAt: from your app, at most the API's limit (default 90
	// days); left out, that limit.
	ExpiresAt *time.Time `json:"expiresAt,omitempty"`
	// Password, Code, PhoneCode: see NewAPIKey.
	//
	// Deprecated: qAuth no longer asks for a proof; ignored and never sent.
	Password  string `json:"-"`
	Code      string `json:"-"`
	PhoneCode string `json:"-"`
}

// App is an app an organization can use.
type App struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Permission is one permission of an app.
type Permission struct {
	ID    string `json:"id"`
	Key   string `json:"key"`
	Name  string `json:"name"`
	Group string `json:"group,omitempty"`
}

// AppRole is a role of one app: built in, or the organization's own.
type AppRole struct {
	ID    string `json:"id"`
	AppID string `json:"appId"`
	// OrgID is empty for the app's built-in roles.
	OrgID          string   `json:"orgId,omitempty"`
	Name           string   `json:"name"`
	Description    string   `json:"description"`
	Permissions    []string `json:"permissions"`
	OrgPermissions []string `json:"orgPermissions,omitempty"`
	// LevelID is the role's level (empty: a floating role).
	LevelID   string    `json:"levelId,omitempty"`
	CreatedAt time.Time `json:"createdAt"`
}

// RoleSpec creates or changes an organization's own role.
type RoleSpec struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	// Permissions are permission ids of the app.
	Permissions    []string `json:"permissions"`
	OrgPermissions []string `json:"orgPermissions,omitempty"`
	// LevelID is the role's level (your tenant's level id): it holds only
	// that level's permissions plus floating ones and is given only where the
	// organization has the level. Empty: a floating role. Set at creation.
	LevelID string `json:"levelId,omitempty"`
}

// PersonRoles is who holds which roles of one app.
type PersonRoles struct {
	UserID  string   `json:"userId"`
	Login   string   `json:"login"`
	Name    string   `json:"name,omitempty"`
	RoleIDs []string `json:"roleIds"`
}

// Assignment sets a person's roles of one app.
type Assignment struct {
	AppID   string   `json:"appId"`
	UserID  string   `json:"userId"`
	RoleIDs []string `json:"roleIds"`
}

// AuditEntry is one event of the audit log: who (Actor, ActorType,
// ActorDisplay; ActingOrgID when a parent organization acted on a child),
// what (Type, TargetType, Target, TargetName, Changes before/after with
// secrets redacted), the result (Result: success, refused or failed;
// Reason), when (At) and where (IP, UserAgent, RequestID), and its place
// in the log's hash chain (Seq, Hash).
type AuditEntry struct {
	ID           int64                  `json:"id"`
	Type         string                 `json:"type"`
	Actor        string                 `json:"actor,omitempty"`
	ActorName    string                 `json:"actorName,omitempty"`
	ActorType    string                 `json:"actorType,omitempty"`
	ActorDisplay string                 `json:"actorDisplay,omitempty"`
	ActingOrgID  string                 `json:"actingOrgId,omitempty"`
	TargetType   string                 `json:"targetType,omitempty"`
	Target       string                 `json:"target,omitempty"`
	TargetName   string                 `json:"targetName,omitempty"`
	Result       string                 `json:"result,omitempty"`
	Reason       string                 `json:"reason,omitempty"`
	Changes      map[string]FieldChange `json:"changes,omitempty"`
	OrgID        string                 `json:"orgId,omitempty"`
	AppID        string                 `json:"appId,omitempty"`
	IP           string                 `json:"ip,omitempty"`
	UserAgent    string                 `json:"userAgent,omitempty"`
	RequestID    string                 `json:"requestId,omitempty"`
	At           time.Time              `json:"at"`
	Seq          int64                  `json:"seq,omitempty"`
	Hash         string                 `json:"hash,omitempty"`
	// UID: the event's own id (unique; not part of the hash).
	UID string `json:"uid,omitempty"`
}

// FieldChange is one field's value before and after a change.
type FieldChange struct {
	Before any `json:"before"`
	After  any `json:"after"`
}

// AuditQuery filters the audit log. Zero values are left out.
type AuditQuery struct {
	Limit int
	// Before is an event id: older events only.
	Before int64
	// Type: only events whose type starts with this.
	Type string
	// Group: type prefixes, comma-separated.
	Group string
	// Actor / Target: an id, or part of a name or email.
	Actor, Target string
	// Result: success, refused or failed.
	Result string
	App    string
	IP     string
	// Request: a request id (X-Request-ID).
	Request string
	// From / To: a time range (To is exclusive).
	From, To time.Time
}

func (q AuditQuery) values() url.Values {
	v := url.Values{}
	if q.Limit > 0 {
		v.Set("limit", strconv.Itoa(q.Limit))
	}
	if q.Before > 0 {
		v.Set("before", strconv.FormatInt(q.Before, 10))
	}
	for k, s := range map[string]string{"type": q.Type, "group": q.Group, "actor": q.Actor, "target": q.Target, "result": q.Result, "app": q.App, "ip": q.IP, "request": q.Request} {
		if s != "" {
			v.Set(k, s)
		}
	}
	if !q.From.IsZero() {
		v.Set("from", q.From.UTC().Format(time.RFC3339))
	}
	if !q.To.IsZero() {
		v.Set("to", q.To.UTC().Format(time.RFC3339))
	}
	return v
}

// NewSubOrg creates a child organization.
type NewSubOrg struct {
	Name string `json:"name"`
	// AdminEmail is the child's first admin (optional): left out, the child
	// has no admin, no invitation and no email (add one later, as the
	// tenant). Anyone's email, yours too.
	AdminEmail string `json:"adminEmail,omitempty"`
	// NoAdmin is the explicit form of leaving AdminEmail out; not together
	// with an AdminEmail.
	NoAdmin bool `json:"noAdmin,omitempty"`
	// AdminName, AdminLanguage ("ar" or "en") and AdminPhone (E.164) describe
	// the first admin (all optional, with AdminEmail): the name of a new
	// account and the greeting in its email, the language of the email and
	// the accept page (kept as a new account's preferred language), and a
	// phone saved as not verified (no SMS or call is sent). An existing
	// account is never changed. A wrong value is a 422 with field errors.
	AdminName     string `json:"adminName,omitempty"`
	AdminLanguage string `json:"adminLanguage,omitempty"`
	AdminPhone    string `json:"adminPhone,omitempty"`
	// AdminAppID is the web or mobile app the first admin's email is sent as
	// (optional, with AdminEmail). Your key must be allowed to send as it (403
	// otherwise; 422 when the id is not one of the tenant's web or mobile apps).
	// Left out with an organization's key, qAuth picks an app the key may send
	// as. When it may send as none and an email is due, the answer is 422 and
	// nothing is created: naming one would not help, the tenant has to open a
	// sign-in app to the key's organization.
	AdminAppID string `json:"adminAppId,omitempty"`
	// Deprecated: LevelID (the old single level) is refused when set: give Levels.
	LevelID string `json:"levelId,omitempty"`
	// IsolatedDirectory: its own new account pool, chosen here only.
	IsolatedDirectory bool `json:"isolatedDirectory,omitempty"`
	// ExternalID is your own id for the child (optional): unique in your
	// tenant, at most 200 characters.
	ExternalID string `json:"externalId,omitempty"`
	// Levels per API (API id -> ids of that API's own levels), each directly
	// below one of this organization's levels (new organization model: or
	// below another level the child holds, a chain with no gaps; this
	// organization has rights over the chain's top only). Left out: in
	// each API, the level directly below this organization's lowest level
	// that has one below.
	Levels map[string][]string `json:"levels,omitempty"`
	// API is the API (id) the child is made in, on the new organization model.
	// A key can only use its own APIs; left out, it is the only API the parent
	// holds levels in. Not together with Levels.
	API string `json:"api,omitempty"`
	// Level is the child's level in API; left out, the level directly below
	// the parent's there.
	Level string `json:"level,omitempty"`
	// Invite emails the first admin (a new account gets a single-use link to
	// choose its password; no password in the email or the answer). Always on for a new account when an organization
	// creates its child: it never sees a password. Needs a default email channel.
	Invite bool `json:"invite,omitempty"`
	// SendInvitation false (a pointer to false; with AdminEmail): name the
	// first admin and tell nobody. Nobody is an admin until you send the
	// invitation (ResendFirstAdmin) and the person accepts it. The answer has
	// AdminUserID and InvitationStatus "not_sent", the same whether or not the
	// address has an account; a new person gets no account yet and can't sign
	// in. For an organization's API key, or a management token on the new
	// organization model. nil: as before.
	SendInvitation *bool `json:"sendInvitation,omitempty"`
}

// CreatedSubOrg is a new child organization.
type CreatedSubOrg struct {
	Org Org `json:"org"`
	// InitialAdminPassword is set only for your tenant's own admins, when
	// the admin's account was new and not emailed. Never from a parent.
	InitialAdminPassword string `json:"initialAdminPassword,omitempty"`
	AdminExisting        bool   `json:"adminExisting"`
	// Invited: the first admin was emailed.
	Invited bool `json:"invited,omitempty"`
	// With SendInvitation false: the id the first admin has or will have, the
	// invitation kept for later, and "not_sent".
	AdminUserID      string `json:"adminUserId,omitempty"`
	InvitationID     string `json:"invitationId,omitempty"`
	InvitationStatus string `json:"invitationStatus,omitempty"`
}

// Branding is an organization's white-label sign-in look.
type Branding struct {
	AppID       string `json:"appId,omitempty"`
	OrgID       string `json:"orgId,omitempty"`
	DisplayName string `json:"displayName,omitempty"`
	Accent      string `json:"accent"`
	Background  string `json:"background"`
	Mode        string `json:"mode"`     // auto | light | dark
	Language    string `json:"language"` // auto | en | ar
	HasLogo     bool   `json:"hasLogo"`
	LogoURL     string `json:"logoUrl,omitempty"`
	// Design is the rest of the look (layout, form side, side panel).
	Design    Design    `json:"design"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// BrandingSpec sets an organization's sign-in look. Logo is base64 (PNG,
// JPEG or WebP); empty colors mean the parent's or qAuth's.
type BrandingSpec struct {
	DisplayName string `json:"displayName,omitempty"`
	Logo        string `json:"logo,omitempty"`
	RemoveLogo  bool   `json:"removeLogo,omitempty"`
	Accent      string `json:"accent,omitempty"`
	Background  string `json:"background,omitempty"`
	Mode        string `json:"mode,omitempty"`
	Language    string `json:"language,omitempty"`
	// Design is the rest of the look; nil keeps the saved one.
	Design *Design `json:"design,omitempty"`
}

// Design is a sign-in look's layout, form-side settings and side panel.
// Empty values mean "the level above decides" (qAuth's own look at the
// bottom). Texts are plain text; links https only; the limits and fonts are
// the platform's (DesignView.Limits).
type Design struct {
	Layout          string       `json:"layout,omitempty"`          // simple | split
	FormSide        string       `json:"formSide,omitempty"`        // start | end (mirrors in Arabic)
	PanelBackground string       `json:"panelBackground,omitempty"` // the form side's colour, #rrggbb
	Text            string       `json:"text,omitempty"`            // #rrggbb
	Corners         string       `json:"corners,omitempty"`         // sharp | soft | round
	Button          string       `json:"button,omitempty"`          // filled | outline
	Font            string       `json:"font,omitempty"`            // one of DesignLimits.Fonts
	SecuredBy       *bool        `json:"securedBy,omitempty"`       // "Secured by qAuth"
	Texts           *DesignTexts `json:"texts,omitempty"`
	Panel           *DesignPanel `json:"panel,omitempty"`
	Phone           string       `json:"phone,omitempty"` // hidden | banner
}

// DesignTexts is the sign-in step's own title and subtitle per language
// (empty = qAuth's words).
type DesignTexts struct {
	EN TitleText `json:"en"`
	AR TitleText `json:"ar"`
}

// TitleText is a title and a subtitle.
type TitleText struct {
	Title    string `json:"title"`
	Subtitle string `json:"subtitle"`
}

// DesignPanel is the split layout's side panel.
type DesignPanel struct {
	Background PanelBackground `json:"background"`
	Blocks     []DesignBlock   `json:"blocks"`
}

// PanelBackground is a colour, a gradient or a picture (a DesignFile's hash)
// under an overlay colour.
type PanelBackground struct {
	Kind           string `json:"kind"` // color | gradient | image
	Color          string `json:"color,omitempty"`
	From           string `json:"from,omitempty"`
	To             string `json:"to,omitempty"`
	Angle          int    `json:"angle,omitempty"`
	Image          string `json:"image,omitempty"`
	Overlay        string `json:"overlay,omitempty"`
	OverlayOpacity int    `json:"overlayOpacity,omitempty"`
}

// DesignBlock is one block of the side panel: heading (Text, Size, Align,
// Color), text (Text, Align, Color), image (Image, Alt, Width, Align), list
// (Items, Color), link (Label, URL, Style link|filled|outline, Align) or
// spacer (Size). ID is the block's own (letters, digits, - or _).
type DesignBlock struct {
	ID    string     `json:"id"`
	Type  string     `json:"type"`
	Text  *I18nText  `json:"text,omitempty"`
	Size  string     `json:"size,omitempty"`
	Align string     `json:"align,omitempty"`
	Color string     `json:"color,omitempty"`
	Image string     `json:"image,omitempty"`
	Alt   *I18nText  `json:"alt,omitempty"`
	Width int        `json:"width,omitempty"`
	Items *I18nItems `json:"items,omitempty"`
	Label *I18nText  `json:"label,omitempty"`
	URL   string     `json:"url,omitempty"`
	Style string     `json:"style,omitempty"`
}

// I18nText is a text in English and Arabic.
type I18nText struct {
	EN string `json:"en"`
	AR string `json:"ar"`
}

// I18nItems is a list in English and Arabic.
type I18nItems struct {
	EN []string `json:"en"`
	AR []string `json:"ar"`
}

// DesignView is an organization's look as qAuth answers it: its own (Own
// says whether it keeps one), what it inherits and from where, and the
// platform's limits.
type DesignView struct {
	Level         string            `json:"level"`
	Own           bool              `json:"own"`
	Look          Branding          `json:"look"`
	Inherited     Branding          `json:"inherited"`
	InheritedFrom map[string]string `json:"inheritedFrom"`
	Limits        DesignLimits      `json:"limits"`
	Name          string            `json:"name,omitempty"`
}

// DesignLimits are the platform's limits for designs.
type DesignLimits struct {
	Fonts        []string `json:"fonts"`
	LogoMaxKB    int      `json:"logoMaxKb"`
	ImageMaxKB   int      `json:"imageMaxKb"`
	MaxBlocks    int      `json:"maxBlocks"`
	ShortTextMax int      `json:"shortTextMax"`
	LongTextMax  int      `json:"longTextMax"`
	ListItemsMax int      `json:"listItemsMax"`
}

// DesignFile is a picture kept for designs, named by its hash.
type DesignFile struct {
	Hash        string `json:"hash"`
	ContentType string `json:"contentType"`
	Size        int    `json:"size"`
}

// MySecurity is the person's account page.
type MySecurity struct {
	Email          string `json:"email"`
	HasPassword    bool   `json:"hasPassword"`
	CompanyManaged bool   `json:"companyManaged"`
	Authenticator  bool   `json:"authenticator"`
	// Phone is masked, when a verified phone is set.
	Phone string `json:"phone,omitempty"`
	// RecoveryCodes is how many unused recovery codes are left.
	RecoveryCodes int `json:"recoveryCodes"`
	// PhonePending is a number an admin or an app set that the person has not
	// confirmed yet (masked); it is not a second step until they do.
	PhonePending string `json:"phonePending,omitempty"`
	// Preferred is the way sign-in opens on ("" = none chosen).
	Preferred string `json:"preferred,omitempty"`
	// Ways lists every second-step way with the person's state.
	Ways     []SecondStepWay `json:"ways"`
	Passkeys []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"passkeys"`
	Offered struct {
		Authenticator bool `json:"authenticator"`
		Phone         bool `json:"phone"`
		// PhoneEdit: the person may set or change their own phone.
		PhoneEdit bool `json:"phoneEdit"`
	} `json:"offered"`
}

// Proof is what a call may carry with it. qAuth no longer asks for a proof
// before an action (the app decides: Codes.Send and Codes.Check), so
// Password, Code and PhoneCode are ignored and never sent; the type stays so
// existing code compiles. Only EmailCode is read.
type Proof struct {
	// Password is ignored.
	//
	// Deprecated: qAuth no longer asks for a proof; ignored and never sent.
	Password string `json:"-"`
	// Code is ignored.
	//
	// Deprecated: qAuth no longer asks for a proof; ignored and never sent.
	Code string `json:"-"`
	// PhoneCode is ignored.
	//
	// Deprecated: qAuth no longer asks for a proof; ignored and never sent.
	PhoneCode string `json:"-"`
	// EmailCode: after an admin reset of the person's second steps, the
	// first new one answers 403 EMAIL_CHECK_NEEDED (the error's Data has
	// emailCheck, the masked verified email) and asks for the code
	// POST /v1/me/confirm/email sent there; send it here and call again.
	EmailCode string `json:"emailCode,omitempty"`
}

// SessionInfo is one of the person's sign-in sessions.
type SessionInfo struct {
	ID        string    `json:"id"`
	CreatedAt time.Time `json:"createdAt"`
	LastUsed  time.Time `json:"lastUsed"`
	Device    string    `json:"device,omitempty"`
	IP        string    `json:"ip,omitempty"`
}

// SessionState is a session's sign-out rules and time left.
type SessionState struct {
	SessionID string `json:"sessionId"`
	// IdleMinutes: 0 = no idle limit. MaxMinutes: 0 = no maximum length.
	IdleMinutes int `json:"idleMinutes"`
	MaxMinutes  int `json:"maxMinutes"`
	// IdleSecondsLeft and MaxSecondsLeft: -1 = never.
	IdleSecondsLeft int `json:"idleSecondsLeft"`
	MaxSecondsLeft  int `json:"maxSecondsLeft"`
	// Ended is set when the session is over: signed_out | idle |
	// max_length | client_removed | access_removed | suspended | replaced
	// (signed out to make room at the app's session limit).
	Ended string `json:"ended,omitempty"`
	// PollSeconds: how often to ask when the session's stream can't stay
	// open (the platform's setting; Sessions.Watch uses it).
	PollSeconds int `json:"pollSeconds,omitempty"`
}

// StepUp is a completed step-up: when, and with which second step.
type StepUp struct {
	At     time.Time `json:"at"`
	Method string    `json:"method"`
}

// VerifyOptions picks the channel and language of a verification code.
type VerifyOptions struct {
	// Channel is sms, voice, email or authenticator (default: the template's first).
	Channel string `json:"channel,omitempty"`
	Locale  string `json:"locale,omitempty"`
}

// StartedVerification says where the code went (masked).
type StartedVerification struct {
	// ID identifies the verification (the same as RequestID): send it with the code to check.
	ID        string `json:"id"`
	RequestID string `json:"requestId"`
	// Via is the way it went: sms, whatsapp, call or email.
	Via       string    `json:"via,omitempty"`
	Channel   string    `json:"channel"`
	SentTo    string    `json:"sentTo"`
	ExpiresAt time.Time `json:"expiresAt"`
	Channels  []string  `json:"channels"`
}

// VerificationCheck is verified, invalid (TriesLeft) or spent.
type VerificationCheck struct {
	Status string `json:"status"`
	// Verdict is the answer: VerdictApproved, VerdictWrongCode (TriesLeft), VerdictExpired or VerdictTooManyTries.
	Verdict   VerificationVerdict `json:"verdict"`
	TriesLeft int                 `json:"triesLeft"`
}

// CodeVia is where a one-time code for an action goes.
type CodeVia string

// The ways a code can go: the person's verified email (default) or confirmed phone.
const (
	CodeViaEmail CodeVia = "email"
	CodeViaPhone CodeVia = "phone"
)

// SendCodeOptions asks for a one-time code for an action your app chose to confirm.
type SendCodeOptions struct {
	// Purpose is what the code is for, 1 to 64 characters on one line. The
	// person sees it, so write it for them. Required.
	Purpose string `json:"purpose"`
	// Via is CodeViaEmail (default) or CodeViaPhone (only a number the person has confirmed).
	Via CodeVia `json:"via,omitempty"`
	// Lang is en or ar; left out, qAuth reads Accept-Language, else the message carries both.
	Lang string `json:"lang,omitempty"`
}

// SentCode says where the code went (masked). The code itself is never in the answer.
type SentCode struct {
	// ID is sent back with the code to check it.
	ID  string  `json:"id"`
	Via CodeVia `json:"via"`
	// To is the destination, masked.
	To        string    `json:"to"`
	Purpose   string    `json:"purpose"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// CheckCodeOptions checks the code the person typed.
type CheckCodeOptions struct {
	// ID is the id Codes.Send answered.
	ID string `json:"id"`
	// Code is what the person typed.
	Code string `json:"code"`
	// Purpose is the purpose your backend is about to act on (required): the
	// code must be for exactly this. Never take it from the browser.
	Purpose string `json:"purpose"`
}

// CodeReason is why a code did not pass. CodeReasonNotFound: no such code for
// this person, app and purpose (they are never told apart).
type CodeReason string

// The reasons of a CodeCheck that is not Valid.
const (
	CodeReasonWrong        CodeReason = "wrong"
	CodeReasonTooManyTries CodeReason = "too_many_tries"
	CodeReasonExpired      CodeReason = "expired"
	CodeReasonUsed         CodeReason = "used"
	CodeReasonNotFound     CodeReason = "not_found"
)

// CodeCheck is the answer to a check: Valid (the code is spent), or why not.
type CodeCheck struct {
	Valid  bool       `json:"valid"`
	Reason CodeReason `json:"reason,omitempty"`
	// TriesLeft comes with CodeReasonWrong (nil otherwise).
	TriesLeft *int `json:"triesLeft,omitempty"`
}

// VerificationVerdict is the answer to a code.
type VerificationVerdict string

// The verdicts of CheckVerification.
const (
	VerdictApproved     VerificationVerdict = "approved"
	VerdictWrongCode    VerificationVerdict = "wrong_code"
	VerdictExpired      VerificationVerdict = "expired"
	VerdictTooManyTries VerificationVerdict = "too_many_tries"
)

// StartVerificationOptions asks for a code to a phone or an email.
type StartVerificationOptions struct {
	// To is a phone number in international format (+966512345678) or an email address.
	To string `json:"to"`
	// Via is the way: sms, whatsapp, call or email.
	Via string `json:"via"`
	// Template is optional: a template's id or name from the Console (else the built-in message).
	Template  string            `json:"template,omitempty"`
	Variables map[string]string `json:"variables,omitempty"`
	// App is a name shown in the message and in the Console's log.
	App string `json:"app,omitempty"`
	// Locale is en (default) or ar.
	Locale string `json:"locale,omitempty"`
}

// ConsumedVerification is what your backend learns, once.
type ConsumedVerification struct {
	RequestID  string            `json:"requestId"`
	Template   string            `json:"template"`
	Variables  map[string]string `json:"variables"`
	Channel    string            `json:"channel"`
	VerifiedAt time.Time         `json:"verifiedAt"`
}

// KeyCheck is the answer to ValidateKey.
type KeyCheck struct {
	Valid bool `json:"valid"`
	// Key is set when Valid: whose key it is and what it may do.
	Key *KeyInfo `json:"key,omitempty"`
	// Claims are the API's claim mappings applied to the key's organization
	// (a personal token: and its person): the values your tenant keeps as
	// metadata, under the claim names it chose. Set (possibly empty) when
	// ValidateKey named an app (ValidateKeyOptions.App); nil otherwise. JSON
	// types are kept (numbers are float64). Read-only: a copy per call.
	Claims map[string]any `json:"claims,omitempty"`
}

// KeyInfo describes a valid API key.
type KeyInfo struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	TenantID string `json:"tenantId"`
	OrgID    string `json:"orgId"`
	// Kind is m2m (a machine's key) or pat (a person's token).
	Kind  string    `json:"kind,omitempty"`
	Owner *KeyOwner `json:"owner,omitempty"`
	// Scopes are qAuth's organization-API scopes and older keys' scopes.
	Scopes []string `json:"scopes"`
	// Apps are the apps it works for right now.
	Apps []string `json:"apps"`
	// Permissions: API id -> permission keys, worked out live.
	Permissions map[string][]string `json:"permissions,omitempty"`
	ExpiresAt   *time.Time          `json:"expiresAt,omitempty"`
	// CreatedVia is the app whose token minted the key; nil for keys made
	// in qAuth's Console or Portal.
	CreatedVia *KeyCreatedVia `json:"createdVia,omitempty"`
	// MCP is the MCP server app's id an MCP key is for (empty for any other key).
	MCP string `json:"mcp,omitempty"`
	// AddressLimited: the key has an address list (qAuth never says which
	// addresses). The answer holds for the address you gave only.
	AddressLimited bool `json:"addressLimited,omitempty"`
}

// KeyOwner is whose key it is.
type KeyOwner struct {
	// Type is organization or tenant.
	Type string `json:"type"`
	ID   string `json:"id"`
}

// KeyMay reports whether a checked key may use one permission of one API.
func KeyMay(check KeyCheck, apiID, permission string) bool {
	return check.Valid && check.Key != nil && contains(check.Key.Permissions[apiID], permission)
}

// clone copies the check deeply (answers are shared through the cache).
func (k KeyCheck) clone() KeyCheck {
	if k.Claims != nil {
		k.Claims = cloneJSONMap(k.Claims)
	}
	if k.Key == nil {
		return k
	}
	ki := *k.Key
	ki.Scopes, ki.Apps = append([]string(nil), ki.Scopes...), append([]string(nil), ki.Apps...)
	if ki.Owner != nil {
		o := *ki.Owner
		ki.Owner = &o
	}
	if ki.ExpiresAt != nil {
		t := *ki.ExpiresAt
		ki.ExpiresAt = &t
	}
	if ki.Permissions != nil {
		m := make(map[string][]string, len(ki.Permissions))
		for a, p := range ki.Permissions {
			m[a] = append([]string(nil), p...)
		}
		ki.Permissions = m
	}
	k.Key = &ki
	return k
}

// cloneJSONMap copies a decoded JSON object deeply.
func cloneJSONMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = cloneJSON(v)
	}
	return out
}

func cloneJSON(v any) any {
	switch x := v.(type) {
	case map[string]any:
		return cloneJSONMap(x)
	case []any:
		out := make([]any, len(x))
		for i := range x {
			out[i] = cloneJSON(x[i])
		}
		return out
	}
	return v
}

// AccessApp is an app named in an answer about sign-in access.
type AccessApp struct {
	AppID string `json:"appId"`
	Name  string `json:"name"`
}

// InvitedMember is the member an invitation gave access to.
type InvitedMember struct {
	ID    string `json:"id"`
	Login string `json:"login"`
	Name  string `json:"name,omitempty"`
}

// RolesUpdated answers giving roles. AccessAdded: the limited apps the person
// was let in to; AccessNotAdded: those the caller may not add them to (an
// Owner does).
type RolesUpdated struct {
	Updated        bool        `json:"updated"`
	AccessAdded    []AccessApp `json:"accessAdded,omitempty"`
	AccessNotAdded []AccessApp `json:"accessNotAdded,omitempty"`
}
