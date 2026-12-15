package qauth

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Record is one record of an app's own tree (a workspace, a project, ...):
// "type:id", under a parent record or directly under the organization.
type Record struct {
	Type string `json:"type"`
	ID   string `json:"id"`
	Org  string `json:"org"`
	// Parent is "type:id", or "organization" for a top record.
	Parent string `json:"parent"`
	// Chain is the nearest parent first, ending with "organization".
	Chain     []string  `json:"chain"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// Subject is who a role on a record is given to: a person (User) or an API
// key (Key). Name is filled in on answers only.
type Subject struct {
	Type string `json:"type"` // "user" or "key"
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
}

// User is the person with this user id, as a Subject.
func User(id string) Subject { return Subject{Type: "user", ID: id} }

// Key is the API key with this id, as a Subject.
func Key(id string) Subject { return Subject{Type: "key", ID: id} }

func (s Subject) String() string { return s.Type + ":" + s.ID }

// RecordAccess is one role someone holds on a record.
type RecordAccess struct {
	Subject Subject `json:"subject"`
	// Role is the role's name, e.g. "Builder".
	Role string `json:"role"`
	// On is the record the role was given on ("type:id" or "organization").
	On string `json:"on"`
	// Inherited: given higher up the chain, not on this record.
	Inherited bool `json:"inherited"`
	// Conditions limit when the role counts; nil when it always does.
	Conditions *RecordConditions `json:"conditions,omitempty"`
	// Expired: the conditions' validUntil has passed (the role no longer counts).
	Expired bool `json:"expired,omitempty"`
	// Deactivated: the person is deactivated; the role stays given but counts
	// for nothing until they are reactivated.
	Deactivated bool `json:"deactivated,omitempty"`
}

// RecordConditions limit when a role given on a record counts. Every part
// that is set must hold (they are ANDed).
type RecordConditions struct {
	// ValidFrom and ValidUntil bound the time the role counts.
	ValidFrom  *time.Time `json:"validFrom,omitempty"`
	ValidUntil *time.Time `json:"validUntil,omitempty"`
	// Schedule limits it to weekly windows in a time zone.
	Schedule *RecordSchedule `json:"schedule,omitempty"`
	// IPRanges are CIDR ranges or single addresses the request must come from.
	IPRanges []string `json:"ipRanges,omitempty"`
	// Rule is a CEL expression over the request's attrs (RecordContext.Attrs).
	Rule string `json:"rule,omitempty"`
}

// RecordSchedule is a weekly schedule: the role counts inside any window,
// read in TimeZone (an IANA name such as "Asia/Riyadh").
type RecordSchedule struct {
	TimeZone string         `json:"timeZone"`
	Windows  []RecordWindow `json:"windows"`
}

// RecordWindow is one window of a RecordSchedule: Days ("sun".."sat") from
// From to To ("HH:MM").
type RecordWindow struct {
	Days []string `json:"days"`
	From string   `json:"from"`
	To   string   `json:"to"`
}

// RecordContext is what qAuth cannot know about a request: the caller's IP
// address and attributes a Rule reads (strings, numbers, booleans).
type RecordContext struct {
	IP    string         `json:"ip,omitempty"`
	Attrs map[string]any `json:"attrs,omitempty"`
}

func (c RecordContext) empty() bool { return c.IP == "" && len(c.Attrs) == 0 }

// addTo writes the context as ip= and attr.<name>= query parameters (values
// formatted with fmt.Sprint; qAuth parses numbers and booleans).
func (c RecordContext) addTo(q url.Values) {
	if c.IP != "" {
		q.Set("ip", c.IP)
	}
	for k, v := range c.Attrs {
		q.Set("attr."+k, fmt.Sprint(v))
	}
}

// NeedTrustedContext is the RecordCheckResult.Needs / RecordConditional.Needs
// entry meaning the ip and attrs were ignored because the call did not carry
// the organization's key (see Context).
const NeedTrustedContext = "trusted_context"

// RecordConditional says a permission would be granted on a record if the
// request context supplied more: Needs lists "ip", "attrs" or "attrs.<name>".
type RecordConditional struct {
	Permission string   `json:"permission"`
	On         string   `json:"on"`
	Needs      []string `json:"needs,omitempty"`
}

// RecordGiving tells the caller, for one record, which roles its type takes
// and which of them the caller may give (ListGiving).
type RecordGiving struct {
	// Roles are the roles the record's type takes.
	Roles []string `json:"roles"`
	// MayGive are the roles the caller may give here.
	MayGive []RecordMayGive `json:"mayGive"`
	// CanGive: the caller may give at least one role.
	CanGive bool `json:"canGive"`
}

// RecordMayGive is a role the caller may give. Within, when set, holds the
// conditions the caller may give it only inside.
type RecordMayGive struct {
	Role   string            `json:"role"`
	Within *RecordConditions `json:"within,omitempty"`
}

// RecordGrant is the answer to GrantWith.
type RecordGrant struct {
	// Created is false when the subject already held the role.
	Created bool `json:"created"`
	// Changed: the grant is new, or its conditions changed (false when it
	// was given already as it is now).
	Changed bool `json:"changed"`
	// Conditions are the conditions as stored; the giver's own rule may be
	// ANDed into Rule. Nil when the role is unconditional.
	Conditions *RecordConditions `json:"conditions,omitempty"`
}

// RecordCheck asks whether a permission holds on one record.
type RecordCheck struct {
	Permission string `json:"permission"`
	Record     string `json:"record"`
}

// RecordCheckResult answers one RecordCheck, in the same order. Error is a
// code such as "RECORD_NOT_FOUND" when the check could not be made.
type RecordCheckResult struct {
	Allowed bool   `json:"allowed"`
	Error   string `json:"error,omitempty"`
	// Needs, on a false answer, lists the context that was missing and could
	// change it: "ip", "attrs" or "attrs.<name>" (see Context).
	Needs []string `json:"needs,omitempty"`
}

// RecordPage is one page of record ids (Lookup). NextCursor is empty on the
// last page.
type RecordPage struct {
	IDs        []string `json:"ids"`
	NextCursor string   `json:"nextCursor,omitempty"`
}

// RecordRole is a role the person holds on a record, and where it was given.
type RecordRole struct {
	Role string `json:"role"`
	On   string `json:"on"`
	// Conditions limit when the role counts; nil when it always does.
	Conditions *RecordConditions `json:"conditions,omitempty"`
}

type recordOpts struct {
	app     string
	parent  string
	cascade bool
	subject *Subject
	limit   int
	cursor  string
	// record and context serve Permissions and Can (On, Context).
	record     string
	context    RecordContext
	conditions *RecordConditions
	// noConditions: WithoutConditions (send conditions: null)
	noConditions bool
}

// RecordOption narrows a Records call, or Permissions and Can.
type RecordOption func(*recordOpts)

// InApp names the API whose record types apply (qAuth's ?app=). Without it
// qAuth picks from the caller's app or key, else the one API defining the
// type (422 when ambiguous).
func InApp(apiID string) RecordOption { return func(o *recordOpts) { o.app = apiID } }

// Parent sets the record's parent ("type:id") on Put. Without it the record
// sits directly under the organization.
func Parent(record string) RecordOption { return func(o *recordOpts) { o.parent = record } }

// Cascade makes Delete remove the record's children too (else a record with
// children is refused: RECORD_HAS_CHILDREN).
func Cascade() RecordOption { return func(o *recordOpts) { o.cascade = true } }

// As asks as another subject (Check, Lookup): a key may name any person or
// key of its organization; a person may only ask about themselves.
func As(sub Subject) RecordOption { return func(o *recordOpts) { o.subject = &sub } }

// Limit caps the ids of one Lookup page.
func Limit(n int) RecordOption { return func(o *recordOpts) { o.limit = n } }

// Cursor continues a Lookup from a RecordPage.NextCursor.
func Cursor(c string) RecordOption { return func(o *recordOpts) { o.cursor = c } }

// Context gives qAuth what it cannot know about the request (the caller's
// IP address, attributes), so grants with conditions can be decided: for
// Check and Lookup, and for Permissions and Can. A Permissions or Can call
// with a context is never answered from the cache.
//
// qAuth counts the ip and attrs only when your backend vouches for them: the
// call is made with an organization API key, or a person's token goes
// together with the organization's key. So when the call is a person's and
// the Client has WithAPIKey, the SDK also sends that key as X-API-Key (only
// when a context is given). Without a configured key the context is sent
// anyway, but qAuth ignores it and answers Needs NeedTrustedContext.
func Context(c RecordContext) RecordOption { return func(o *recordOpts) { o.context = c } }

// WithConditions limits the role Grant gives (time window, schedule, IP
// ranges, rule). Giving the role again replaces its conditions. Without
// WithConditions or WithoutConditions, giving a role already held keeps its
// conditions (nothing changes).
func WithConditions(c RecordConditions) RecordOption {
	return func(o *recordOpts) { o.conditions, o.noConditions = &c, false }
}

// WithoutConditions gives the role with no conditions: a role already held
// under conditions then holds always (they are removed).
func WithoutConditions() RecordOption {
	return func(o *recordOpts) { o.conditions, o.noConditions = nil, true }
}

func recordOptions(opts []RecordOption) recordOpts {
	var o recordOpts
	for _, f := range opts {
		f(&o)
	}
	return o
}

func (o recordOpts) query() url.Values {
	q := url.Values{}
	if o.app != "" {
		q.Set("app", o.app)
	}
	return q
}

// Records are the organization's records: the app's own tree (workspace,
// project, ...) on which people and keys hold roles. A role given on a
// record counts on everything below it.
type Records struct {
	o *OrgClient
	// Access is who holds which role on one record.
	Access *RecordAccessClient
}

// RecordAccessClient lists, gives and takes back roles on one record.
type RecordAccessClient struct{ r *Records }

// splitRecord splits "type:id" into its escaped path parts, or answers an
// error (nothing is sent).
func splitRecord(record string) (typ, id string, err error) {
	typ, id, ok := strings.Cut(record, ":")
	if !ok || typ == "" || id == "" || strings.Contains(id, ":") {
		return "", "", &Error{Code: CodeInvalidArgument, Message: "A record is written type:id (for example project:p_1); nothing was sent."}
	}
	return seg(typ), seg(id), nil
}

func (x *Records) path(record, rest string) (string, error) {
	typ, id, err := splitRecord(record)
	if err != nil {
		return "", err
	}
	return x.o.p("/records/" + typ + "/" + id + rest), nil
}

// Put makes the record (or moves it under another parent): Parent names the
// parent, else it sits under the organization.
func (x *Records) Put(ctx context.Context, record string, opts ...RecordOption) (*Record, error) {
	p, err := x.path(record, "")
	if err != nil {
		return nil, err
	}
	o := recordOptions(opts)
	body := map[string]any{}
	if o.parent != "" {
		body["parent"] = o.parent
	}
	var out Record
	return ret(&out, x.o.t.call(ctx, http.MethodPut, p, o.query(), body, &out))
}

// Get reads the record.
func (x *Records) Get(ctx context.Context, record string, opts ...RecordOption) (*Record, error) {
	p, err := x.path(record, "")
	if err != nil {
		return nil, err
	}
	var out Record
	return ret(&out, x.o.t.call(ctx, http.MethodGet, p, recordOptions(opts).query(), nil, &out))
}

// Delete removes the record and answers the records removed, the record
// itself first. With Cascade its children go too.
func (x *Records) Delete(ctx context.Context, record string, opts ...RecordOption) ([]string, error) {
	p, err := x.path(record, "")
	if err != nil {
		return nil, err
	}
	o := recordOptions(opts)
	q := o.query()
	if o.cascade {
		q.Set("cascade", "true")
	}
	var out struct {
		Deleted []string `json:"deleted"`
	}
	if err := x.o.t.call(ctx, http.MethodDelete, p, q, nil, &out); err != nil {
		return nil, err
	}
	return out.Deleted, nil
}

// Check asks several permission-on-record questions at once; the answers
// come in the same order. Name another subject with As (the default is the
// caller).
func (x *Records) Check(ctx context.Context, checks []RecordCheck, opts ...RecordOption) ([]RecordCheckResult, error) {
	for _, c := range checks {
		if _, _, err := splitRecord(c.Record); err != nil {
			return nil, err
		}
	}
	o := recordOptions(opts)
	if checks == nil {
		checks = []RecordCheck{}
	}
	body := map[string]any{"checks": checks}
	if o.subject != nil {
		body["subject"] = o.subject
	}
	if !o.context.empty() {
		body["context"] = o.context
	}
	var out struct {
		Results []RecordCheckResult `json:"results"`
	}
	t := x.o.t
	if !o.context.empty() {
		t = t.vouching()
	}
	if err := t.call(ctx, http.MethodPost, x.o.p("/check"), o.query(), body, &out); err != nil {
		return nil, err
	}
	return out.Results, nil
}

// Lookup lists the ids of the records of one type the subject holds the
// permission on (As; default the caller), a page at a time (Limit, Cursor).
func (x *Records) Lookup(ctx context.Context, typ, permission string, opts ...RecordOption) (*RecordPage, error) {
	if typ == "" || strings.Contains(typ, ":") {
		return nil, &Error{Code: CodeInvalidArgument, Message: "A record type is a word such as project; nothing was sent."}
	}
	o := recordOptions(opts)
	q := o.query()
	q.Set("permission", permission)
	if o.subject != nil {
		q.Set("subject", o.subject.String())
	}
	if o.limit > 0 {
		q.Set("limit", strconv.Itoa(o.limit))
	}
	o.context.addTo(q)
	q.Set("cursor", o.cursor)
	var out RecordPage
	t := x.o.t
	if !o.context.empty() {
		t = t.vouching()
	}
	if err := t.call(ctx, http.MethodGet, x.o.p("/records/"+seg(typ)), q, nil, &out); err != nil {
		return nil, err
	}
	if out.IDs == nil {
		out.IDs = []string{}
	}
	return &out, nil
}

// List lists who holds which role on the record, inherited ones included.
func (x *RecordAccessClient) List(ctx context.Context, record string, opts ...RecordOption) (*Page[RecordAccess], error) {
	p, err := x.r.path(record, "/access")
	if err != nil {
		return nil, err
	}
	return list[RecordAccess](ctx, x.r.o.t, p, recordOptions(opts).query())
}

// ListGiving is List that also answers what the caller may give on this
// record: the roles its type takes and which of them the caller may give
// (with the conditions they must stay within). Giving is zero when qAuth
// sent none (an older qAuth).
func (x *RecordAccessClient) ListGiving(ctx context.Context, record string, opts ...RecordOption) ([]RecordAccess, RecordGiving, error) {
	var giving RecordGiving
	p, err := x.r.path(record, "/access")
	if err != nil {
		return nil, giving, err
	}
	env, err := x.r.o.t.do(ctx, http.MethodGet, p, recordOptions(opts).query(), nil)
	if err != nil {
		return nil, giving, err
	}
	rows := []RecordAccess{}
	if len(env.Data) > 0 && string(env.Data) != "null" {
		if err := json.Unmarshal(env.Data, &rows); err != nil {
			return nil, giving, &Error{Status: http.StatusOK, Code: CodeBadResponse, Message: "qAuth's answer has an unexpected shape.", RequestID: env.Meta.RequestID, Err: err}
		}
	}
	if len(env.Meta.Giving) > 0 && string(env.Meta.Giving) != "null" {
		if err := json.Unmarshal(env.Meta.Giving, &giving); err != nil {
			return nil, RecordGiving{}, &Error{Status: http.StatusOK, Code: CodeBadResponse, Message: "qAuth's answer has an unexpected shape.", RequestID: env.Meta.RequestID, Err: err}
		}
	}
	return rows, giving, nil
}

// Grant gives the subject a role (by name, e.g. "Builder") on the record.
// created is false when they already held it. With WithConditions the role
// counts only when they hold (WithoutConditions removes them; neither: a
// role already held keeps its conditions); use GrantWith to read the
// stored conditions.
func (x *RecordAccessClient) Grant(ctx context.Context, record string, sub Subject, role string, opts ...RecordOption) (created bool, err error) {
	g, err := x.GrantWith(ctx, record, sub, role, opts...)
	if g == nil {
		return false, err
	}
	return g.Created, err
}

// GrantWith is Grant answering the whole result: whether it was created and
// the conditions as stored (the giver's own rule may be ANDed in). Errors:
// 422 CONDITION_INVALID, 403 ESCALATION.
func (x *RecordAccessClient) GrantWith(ctx context.Context, record string, sub Subject, role string, opts ...RecordOption) (*RecordGrant, error) {
	p, err := x.r.path(record, "/access")
	if err != nil {
		return nil, err
	}
	o := recordOptions(opts)
	body := map[string]any{"subject": map[string]string{"type": sub.Type, "id": sub.ID}, "role": role}
	switch {
	case o.conditions != nil:
		body["conditions"] = o.conditions
	case o.noConditions:
		body["conditions"] = nil // null: remove them
	}
	var out RecordGrant
	if err := x.r.o.t.call(ctx, http.MethodPut, p, o.query(), body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Revoke takes the role back. removed is false when they did not hold it
// on this record.
func (x *RecordAccessClient) Revoke(ctx context.Context, record string, sub Subject, role string, opts ...RecordOption) (removed bool, err error) {
	p, err := x.r.path(record, "/access")
	if err != nil {
		return false, err
	}
	q := recordOptions(opts).query()
	q.Set("subjectType", sub.Type)
	q.Set("subjectId", sub.ID)
	q.Set("role", role)
	var out struct {
		Revoked bool `json:"revoked"`
	}
	err = x.r.o.t.call(ctx, http.MethodDelete, p, q, nil, &out)
	return out.Revoked, err
}

// CheckOption narrows Permissions and Can (On, Context); it is the same type
// as RecordOption.
type CheckOption = RecordOption

// On asks about one record ("type:id") instead of the organization as a
// whole: the answer counts roles given on the record and above it. Kept
// apart from the organization-wide answer.
func On(record string) CheckOption { return func(o *recordOpts) { o.record = record } }
