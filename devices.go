package qauth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"time"
)

// Sessions and devices (qAuth 2026-11-25): My account › Devices, pairing
// codes, approving a TV's code with the person's own token, organization
// admins ending a member's devices, and an organization's stricter session
// settings per app. The device side (a TV asking for a code) is standard
// OAuth (RFC 8628) on the issuer: POST /oauth/v2/device_authorization,
// then poll /oauth/v2/token; or POST /oauth/v2/device_pair with a pairing
// code (see the docs page sessions-and-devices).

// Device is one signed-in device (one app session).
type Device struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Type: tv | phone | computer | other.
	Type string `json:"type"`
	// Kind: signin | code (a TV code) | pairing | phone (a computer signed in with a phone).
	Kind       string    `json:"kind"`
	Shared     bool      `json:"shared"`
	AppID      string    `json:"appId"`
	AppName    string    `json:"appName"`
	ClientID   string    `json:"clientId"`
	Place      string    `json:"place"`
	StartedAt  time.Time `json:"startedAt"`
	LastActive time.Time `json:"lastActiveAt"`
	// Current: the device the call came from.
	Current bool `json:"current"`
}

// DeviceCount is how many devices are in use against a limit (Type "" =
// all devices together; Limit 0 = none).
type DeviceCount struct {
	Type  string `json:"type"`
	InUse int    `json:"inUse"`
	Limit int    `json:"limit"`
}

// DeviceList is the person's devices, with the counts for one app.
type DeviceList struct {
	Devices []Device      `json:"devices"`
	AppID   string        `json:"appId,omitempty"`
	Counts  []DeviceCount `json:"counts,omitempty"`
	Apps    []struct {
		ID      string `json:"id"`
		Name    string `json:"name"`
		Pairing bool   `json:"pairing"`
	} `json:"apps"`
	// OtherDevices: from your app, how many more devices the person has on
	// other apps (not listed, no detail); nil from qAuth's own My account.
	OtherDevices *int `json:"otherDevices,omitempty"`
}

// PairingCode is a new pairing code, shown once.
type PairingCode struct {
	Code      string    `json:"code"`
	AppID     string    `json:"appId"`
	AppName   string    `json:"appName"`
	ExpiresAt time.Time `json:"expiresAt"`
	// URL is the app's device sign-in address (never the code).
	URL string `json:"url"`
}

// WaitingDevice is a device waiting for approval, as the person sees it.
type WaitingDevice struct {
	ID         string    `json:"id"`
	Kind       string    `json:"kind"`
	UserCode   string    `json:"userCode"`
	DeviceName string    `json:"deviceName"`
	DeviceType string    `json:"deviceType"`
	Shared     bool      `json:"shared"`
	AppID      string    `json:"appId"`
	AppName    string    `json:"appName"`
	Place      string    `json:"place"`
	AskedAt    time.Time `json:"askedAt"`
	ExpiresAt  time.Time `json:"expiresAt"`
	SecondStep bool      `json:"secondStep"`
	// Choices: number matching (the device shows one; the person picks it).
	Choices []int `json:"choices,omitempty"`
	// OtherNetwork: the device is on another network than the approver.
	OtherNetwork          bool   `json:"otherNetwork"`
	ApproverPlace         string `json:"approverPlace,omitempty"`
	RefusedOnOtherNetwork bool   `json:"refusedOnOtherNetwork,omitempty"`
	Max                   int    `json:"max"`
	TypeMax               int    `json:"typeMax"`
	InUse                 int    `json:"inUse"`
	TypeInUse             int    `json:"typeInUse"`
}

// Devices are the person's signed-in devices.
type Devices struct{ t *transport }

// List lists the person's devices. app names the app whose counts to show
// (""), session your ID token's sid: access tokens carry none, so without
// it no device is marked Current.
func (x *Devices) List(ctx context.Context, app, session string) (*DeviceList, error) {
	var out DeviceList
	return ret(&out, x.t.call(ctx, http.MethodGet, "/v1/me/devices", url.Values{"app": {app}, "session": {session}}, nil, &out))
}

// Update renames a device ("" keeps the name) and marks it shared or not
// (nil keeps it).
func (x *Devices) Update(ctx context.Context, deviceID, name string, shared *bool) (*Device, error) {
	var out Device
	return ret(&out, x.t.call(ctx, http.MethodPut, "/v1/me/devices/"+seg(deviceID), nil, map[string]any{"name": name, "shared": shared}, &out))
}

// SignOut signs one device out.
func (x *Devices) SignOut(ctx context.Context, deviceID string) error {
	return x.t.call(ctx, http.MethodDelete, "/v1/me/devices/"+seg(deviceID), nil, nil, nil)
}

// SignOutAll signs out every device of a type ("" = every type) of an app
// ("" = every app). keep names your own device (your ID token's sid, or
// its device id) so it stays signed in; "" answers 400 (qAuth never
// guesses which device is yours: use SignOutAllIncludingCurrent). It
// answers how many. From your app this reaches across apps; qAuth asks no
// proof (the proof argument is ignored and never sent: your app decides,
// Codes.Send and Codes.Check). (SignOut and Update work on your app's own devices only, else 403
// NOT_YOUR_SESSION; List shows only your app's, the count of the rest is
// DeviceList.OtherDevices).
func (x *Devices) SignOutAll(ctx context.Context, typ, app, keep string, proof ...Proof) (int, error) {
	return x.signOutAll(ctx, typ, app, keep, false, proof)
}

// SignOutAllIncludingCurrent is SignOutAll that signs the calling device
// out too.
func (x *Devices) SignOutAllIncludingCurrent(ctx context.Context, typ, app string, proof ...Proof) (int, error) {
	return x.signOutAll(ctx, typ, app, "", true, proof)
}

func (x *Devices) signOutAll(ctx context.Context, typ, app, keep string, all bool, proof []Proof) (int, error) {
	var out struct {
		Count int `json:"count"`
	}
	q := url.Values{"type": {typ}, "app": {app}, "keep": {keep}}
	if all {
		q.Set("includeCurrent", "true")
	}
	err := x.t.call(ctx, http.MethodDelete, "/v1/me/devices", q, map[string]any{}, &out)
	return out.Count, err
}

// PairingCode makes a single-use code to add a device to the app. It
// asks no new sign-in (your app decides); clientID names your OAuth client when the token doesn't ("").
func (x *Devices) PairingCode(ctx context.Context, appID, clientID string) (*PairingCode, error) {
	var out PairingCode
	return ret(&out, x.t.call(ctx, http.MethodPost, "/v1/me/pairing-codes", url.Values{"client": {clientID}}, map[string]string{"appId": appID}, &out))
}

// ApproveOptions: Number is the one the person picked from Lookup's Choices;
// ConfirmPlace approves a device on another network (409 CONFIRM_PLACE
// without it); SignOut are devices to sign out first at the limit;
// ClientID names your OAuth client when the token doesn't.
type ApproveOptions struct {
	Number       int
	ConfirmPlace bool
	SignOut      []string
	ClientID     string
}

// Lookup is the device waiting for a code (wrong codes count).
func (x *Devices) Lookup(ctx context.Context, code string) (*WaitingDevice, error) {
	var out WaitingDevice
	return ret(&out, x.t.call(ctx, http.MethodGet, "/v1/me/device-approvals/"+seg(code), nil, nil, &out))
}

// Approve signs the waiting device in with its own session. A wrong
// number refuses the device for good. At the app's limit it fails with
// 409 SESSION_LIMIT; pass the devices the person picked in SignOut.
func (x *Devices) Approve(ctx context.Context, code string, o ApproveOptions) error {
	return x.t.call(ctx, http.MethodPost, "/v1/me/device-approvals/"+seg(code), url.Values{"client": {o.ClientID}},
		map[string]any{"decision": "approve", "number": o.Number, "confirmPlace": o.ConfirmPlace, "signOut": o.SignOut}, nil)
}

// Deny refuses the waiting device.
func (x *Devices) Deny(ctx context.Context, code string) error {
	return x.t.call(ctx, http.MethodPost, "/v1/me/device-approvals/"+seg(code), nil, map[string]string{"decision": "deny"}, nil)
}

// Devices lists a member's devices in the apps the organization uses (admins).
func (x *Members) Devices(ctx context.Context, userID string) (*Page[Device], error) {
	return list[Device](ctx, x.o.t, x.o.p("/members/"+seg(userID)+"/devices"), nil)
}

// EndDevice ends one of a member's devices ("" = all of them in the apps
// the organization uses). Admins can't rename or add devices for them.
func (x *Members) EndDevice(ctx context.Context, userID, deviceID string) (int, error) {
	path := "/members/" + seg(userID) + "/devices"
	if deviceID != "" {
		path += "/" + seg(deviceID)
	}
	var out struct {
		Count int `json:"count"`
	}
	err := x.o.t.call(ctx, http.MethodDelete, x.o.p(path), nil, nil, &out)
	return out.Count, err
}

// SessionSettings are an app's session limits and device sign-in settings.
type SessionSettings struct {
	MaxSessions        int            `json:"maxSessions"`
	PerType            map[string]int `json:"perType"`
	AtLimit            string         `json:"atLimit"`
	Replace            string         `json:"replace"`
	DeviceSignIn       bool           `json:"deviceSignIn"`
	DeviceCodeMinutes  int            `json:"deviceCodeMinutes"`
	Pairing            bool           `json:"pairing"`
	PairingMinutes     int            `json:"pairingMinutes"`
	PairingLength      int            `json:"pairingLength"`
	WrongTries         int            `json:"wrongTries"`
	WrongWindowMinutes int            `json:"wrongWindowMinutes"`
	SecondStep         bool           `json:"secondStep"`
	PhoneSignIn        bool           `json:"phoneSignIn"`
	PhoneQRSeconds     int            `json:"phoneQrSeconds"`
	SharedIdleMinutes  int            `json:"sharedIdleMinutes"`
	KioskQR            bool           `json:"kioskQr"`
	KioskType          string         `json:"kioskType"`
	OrgDeviceLimit     int            `json:"orgDeviceLimit"`
	SkipNumberMatch    bool           `json:"skipNumberMatch"`
	PhonePlaceMismatch string         `json:"phonePlaceMismatch"`
	FreshMinutes       int            `json:"freshMinutes"`
	OwnAppOnly         bool           `json:"ownAppOnly"`
	SkipNewDeviceEmail bool           `json:"skipNewDeviceEmail"`
	SkipReplacedEmail  bool           `json:"skipReplacedEmail"`
	PairingAppTries    int            `json:"pairingAppTries"`
	// IdleByType: -1 never idle (TVs by default), 0 the usual rule, or minutes.
	IdleByType map[string]int `json:"idleByType"`
	// The sign-in page: SigninForm email_first (default) | one_screen;
	// no "Choose an account" list / last email / passkey autofill; "Email me
	// a code"; emails at verified domains not sent to company sign-in.
	SigninForm          string `json:"signinForm"`
	SkipChooser         bool   `json:"skipChooser"`
	SkipLastEmail       bool   `json:"skipLastEmail"`
	SkipPasskeyAutofill bool   `json:"skipPasskeyAutofill"`
	EmailCodeSignIn     bool   `json:"emailCodeSignIn"`
	SkipCompanyByDomain bool   `json:"skipCompanyByDomain"`
	// SingleSignOn: when someone is already signed in to another app:
	// "let_in" (reuse the shared sign-in; ReverifyOnReuse says when they
	// come back), "quick_check" (ask a quick check every time),
	// "full_sign_in" (never reuse it) or "" (not chosen: the tenant's
	// default and ReverifyOnReuse).
	SingleSignOn string `json:"singleSignOn"`
	// ReverifyOnReuse: coming back after being away, under "let_in": ask a
	// quick check after that many minutes (a JSON number), "never", or
	// "default" (the tenant's rule). "always" is no value of it any more:
	// qAuth saves it as SingleSignOn "quick_check".
	ReverifyOnReuse json.RawMessage `json:"reverifyOnReuse,omitempty"`
	// PasskeyAddFreshness: retired (qAuth EXA-1384), ignored; always "session".
	PasskeyAddFreshness json.RawMessage `json:"passkeyAddFreshness,omitempty"`
	// PasskeyAddDevOrigins: the add-a-passkey API answers localhost origins too (development).
	PasskeyAddDevOrigins bool `json:"passkeyAddDevOrigins"`
	// PersonalTokensFromApp: the app may create a person's personal tokens
	// for its own API with their token (off by default).
	PersonalTokensFromApp bool `json:"personalTokensFromApp"`
	// EmailChannel: the id of one of your own email channels that carries every
	// email for the app ("" = the default channel). InviterShown: who invitation
	// and access emails name as the sender: "person" (default), "org" or "none".
	EmailChannel string `json:"emailChannel,omitempty"`
	InviterShown string `json:"inviterShown,omitempty"`
	// Channels: the channel this app sends through for each kind (qAuth
	// EXA-1695), by id or (when you write) name; "" = the tenant's default of
	// the kind. Email is the same setting as EmailChannel (the older name).
	// A channel left out of a save (nil here, or a nil kind inside) keeps its
	// saved value; a pointer to "" = the default. To clear the email channel use
	// Channels.Email = &empty (EmailChannel "" is left out of the JSON).
	Channels *SessionChannels `json:"channels,omitempty"`
	// Deprecated: retired with the embedded add-a-passkey page (always false).
	EmbedPasskeyPage bool `json:"embedPasskeyPage"`
	// Deprecated: retired (always false).
	EmbedPasskeyDevOrigins bool `json:"embedPasskeyDevOrigins"`
}

// SessionChannels is the channel an app chose for each kind of send: one of
// the tenant's OWN channels of that kind (another tenant's or another kind's
// is refused). Each kind is a pointer: nil (left out of a save) keeps the saved
// value, a pointer to "" clears it (the tenant's default of the kind), a
// pointer to a value sets it. On a read, every kind is set ("" = the default).
type SessionChannels struct {
	// Email: invitations, access notices, password resets, email codes.
	Email *string `json:"email,omitempty"`
	// SMS: text messages through an SMS channel.
	SMS *string `json:"sms,omitempty"`
	// WhatsApp: WhatsApp sign-in and confirmation codes.
	WhatsApp *string `json:"whatsapp,omitempty"`
	// OTP: the code provider (sign-in, second-step and quick-check codes by
	// SMS and phone call, and their checks).
	OTP *string `json:"otp,omitempty"`
}

// OrgSessionSettings are an organization's stricter settings for one app
// (nil = the app's).
type OrgSessionSettings struct {
	MaxSessions       *int           `json:"maxSessions,omitempty"`
	PerType           map[string]int `json:"perType,omitempty"`
	AtLimit           *string        `json:"atLimit,omitempty"`
	Replace           *string        `json:"replace,omitempty"`
	DeviceSignIn      *bool          `json:"deviceSignIn,omitempty"`
	DeviceCodeMinutes *int           `json:"deviceCodeMinutes,omitempty"`
	Pairing           *bool          `json:"pairing,omitempty"`
	PairingMinutes    *int           `json:"pairingMinutes,omitempty"`
	WrongTries        *int           `json:"wrongTries,omitempty"`
	SecondStep        *bool          `json:"secondStep,omitempty"`
	PhoneSignIn       *bool          `json:"phoneSignIn,omitempty"`
	SharedIdleMinutes *int           `json:"sharedIdleMinutes,omitempty"`
	KioskQR           *bool          `json:"kioskQr,omitempty"`
	NumberMatch       *bool          `json:"numberMatch,omitempty"`
	FreshMinutes      *int           `json:"freshMinutes,omitempty"`
	IdleByType        map[string]int `json:"idleByType,omitempty"`
	// Sign-in page, only stricter: SigninForm only "email_first",
	// SkipChooser / SkipLastEmail only true, EmailCodeSignIn only false.
	SigninForm      *string `json:"signinForm,omitempty"`
	SkipChooser     *bool   `json:"skipChooser,omitempty"`
	SkipLastEmail   *bool   `json:"skipLastEmail,omitempty"`
	EmailCodeSignIn *bool   `json:"emailCodeSignIn,omitempty"`
	// PersonalTokensFromApp: only false (the app may not create this
	// organization's people's personal tokens).
	PersonalTokensFromApp *bool `json:"personalTokensFromApp,omitempty"`
	// SingleSignOn: only "quick_check" (ask this organization's people a
	// quick check every time) or "full_sign_in".
	SingleSignOn *string `json:"singleSignOn,omitempty"`
	// ReverifyOnReuse: fewer minutes (a JSON number) than the app's
	// "coming back" rule ("always" is saved as SingleSignOn "quick_check").
	ReverifyOnReuse json.RawMessage `json:"reverifyOnReuse,omitempty"`
}

// OrgSessionSettingsView is an organization's view of one app's settings.
type OrgSessionSettingsView struct {
	AppID     string             `json:"appId"`
	AppName   string             `json:"appName"`
	App       SessionSettings    `json:"app"`
	Override  OrgSessionSettings `json:"override"`
	Effective SessionSettings    `json:"effective"`
}

// SessionSettings reads the organization's settings for one app.
func (o *OrgClient) SessionSettings(ctx context.Context, appID string) (*OrgSessionSettingsView, error) {
	var out OrgSessionSettingsView
	return ret(&out, o.t.call(ctx, http.MethodGet, o.p("/apps/"+seg(appID)+"/session-settings"), nil, nil, &out))
}

// SetSessionSettings makes one app's settings stricter for the
// organization's people (anything looser is refused: 422). An empty
// override goes back to the app's.
func (o *OrgClient) SetSessionSettings(ctx context.Context, appID string, s OrgSessionSettings) (*OrgSessionSettingsView, error) {
	var out OrgSessionSettingsView
	return ret(&out, o.t.call(ctx, http.MethodPut, o.p("/apps/"+seg(appID)+"/session-settings"), nil, s, &out))
}
