package qauth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

type seen struct {
	method, path, rawPath string
	query                 url.Values
	body                  map[string]any
}

// recordsServer records each request and answers data (or an envelope error).
func recordsServer(t *testing.T, data any) (*Client, *[]seen) {
	t.Helper()
	var got []seen
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s := seen{method: r.Method, path: r.URL.Path, rawPath: r.URL.EscapedPath(), query: r.URL.Query()}
		if b, _ := io.ReadAll(r.Body); len(b) > 0 {
			_ = json.Unmarshal(b, &s.body)
		}
		got = append(got, s)
		ok(w, data)
	}))
	t.Cleanup(srv.Close)
	c, _ := newTestClient(t, srv.URL)
	return c, &got
}

func TestRecordsPutGetDelete(t *testing.T) {
	ctx := context.Background()
	c, got := recordsServer(t, map[string]any{"type": "project", "id": "p_1", "org": "o1", "parent": "workspace:ws_1",
		"chain": []string{"workspace:ws_1", "organization"}, "createdAt": "2026-12-10T10:00:00Z", "updatedAt": "2026-12-10T10:00:00Z"})
	org := c.WithKey("qak_x").Org("o1")
	r, err := org.Records.Put(ctx, "project:p_1", Parent("workspace:ws_1"), InApp("api1"))
	if err != nil || r.Parent != "workspace:ws_1" || len(r.Chain) != 2 || r.CreatedAt.IsZero() {
		t.Fatalf("%+v %v", r, err)
	}
	s := (*got)[0]
	if s.method != "PUT" || s.path != "/v1/orgs/o1/records/project/p_1" || s.query.Get("app") != "api1" || s.body["parent"] != "workspace:ws_1" {
		t.Fatalf("%+v", s)
	}
	if _, err := org.Records.Put(ctx, "workspace:ws_1"); err != nil {
		t.Fatal(err)
	}
	if s := (*got)[1]; s.method != "PUT" || len(s.body) != 0 || len(s.query) != 0 {
		t.Fatalf("top record: %+v", s)
	}
	if _, err := org.Records.Get(ctx, "project:p_1"); err != nil {
		t.Fatal(err)
	}
	if s := (*got)[2]; s.method != "GET" || s.path != "/v1/orgs/o1/records/project/p_1" || s.body != nil {
		t.Fatalf("%+v", s)
	}
	// the escaping of the parts
	if _, err := org.Records.Get(ctx, "project:a/b c"); err != nil {
		t.Fatal(err)
	}
	if s := (*got)[3]; s.rawPath != "/v1/orgs/o1/records/project/a%2Fb%20c" {
		t.Fatalf("%q", s.rawPath)
	}
}

func TestRecordsDelete(t *testing.T) {
	ctx := context.Background()
	c, got := recordsServer(t, map[string]any{"deleted": []string{"workspace:ws_1", "project:p_1"}})
	org := c.As("tok").Org("o1")
	ids, err := org.Records.Delete(ctx, "workspace:ws_1", Cascade(), InApp("api1"))
	if err != nil || len(ids) != 2 || ids[0] != "workspace:ws_1" {
		t.Fatalf("%v %v", ids, err)
	}
	s := (*got)[0]
	if s.method != "DELETE" || s.path != "/v1/orgs/o1/records/workspace/ws_1" || s.query.Get("cascade") != "true" || s.query.Get("app") != "api1" {
		t.Fatalf("%+v", s)
	}
	if _, err := org.Records.Delete(ctx, "workspace:ws_1"); err != nil {
		t.Fatal(err)
	}
	if s := (*got)[1]; s.query.Has("cascade") {
		t.Fatalf("%+v", s)
	}
}

func TestRecordsAccess(t *testing.T) {
	ctx := context.Background()
	c, got := recordsServer(t, []map[string]any{{"subject": map[string]any{"type": "user", "id": "u1", "name": "Sara"}, "role": "Builder", "on": "workspace:ws_1", "inherited": true}})
	org := c.WithKey("qak_x").Org("o1")
	page, err := org.Records.Access.List(ctx, "project:p_1")
	if err != nil || len(page.Items) != 1 || page.Items[0].Subject.Name != "Sara" || !page.Items[0].Inherited || page.Items[0].On != "workspace:ws_1" {
		t.Fatalf("%+v %v", page, err)
	}
	if s := (*got)[0]; s.method != "GET" || s.path != "/v1/orgs/o1/records/project/p_1/access" {
		t.Fatalf("%+v", s)
	}

	c2, got2 := recordsServer(t, map[string]any{"granted": true, "created": true})
	created, err := c2.WithKey("k").Org("o1").Records.Access.Grant(ctx, "project:p_1", User("u1"), "Builder", InApp("api1"))
	if err != nil || !created {
		t.Fatal(created, err)
	}
	s := (*got2)[0]
	sub, _ := s.body["subject"].(map[string]any)
	if s.method != "PUT" || s.path != "/v1/orgs/o1/records/project/p_1/access" || s.body["role"] != "Builder" ||
		sub["type"] != "user" || sub["id"] != "u1" || len(sub) != 2 || s.query.Get("app") != "api1" {
		t.Fatalf("%+v", s)
	}

	c3, got3 := recordsServer(t, map[string]any{"revoked": true})
	removed, err := c3.WithKey("k").Org("o1").Records.Access.Revoke(ctx, "project:p_1", Key("k1"), "Builder")
	if err != nil || !removed {
		t.Fatal(removed, err)
	}
	s = (*got3)[0]
	if s.method != "DELETE" || s.path != "/v1/orgs/o1/records/project/p_1/access" || s.query.Get("subjectType") != "key" ||
		s.query.Get("subjectId") != "k1" || s.query.Get("role") != "Builder" || s.body != nil {
		t.Fatalf("%+v", s)
	}
}

func TestRecordsCheckAndLookup(t *testing.T) {
	ctx := context.Background()
	c, got := recordsServer(t, map[string]any{"results": []map[string]any{{"allowed": true}, {"allowed": false, "error": "RECORD_NOT_FOUND"}}})
	org := c.WithKey("k").Org("o1")
	res, err := org.Records.Check(ctx, []RecordCheck{{"project:write", "project:p_1"}, {"project:read", "project:nope"}}, As(User("u1")), InApp("api1"))
	if err != nil || len(res) != 2 || !res[0].Allowed || res[1].Allowed || res[1].Error != "RECORD_NOT_FOUND" {
		t.Fatalf("%+v %v", res, err)
	}
	s := (*got)[0]
	checks, _ := s.body["checks"].([]any)
	first, _ := checks[0].(map[string]any)
	sub, _ := s.body["subject"].(map[string]any)
	if s.method != "POST" || s.path != "/v1/orgs/o1/check" || len(checks) != 2 || first["permission"] != "project:write" ||
		first["record"] != "project:p_1" || sub["type"] != "user" || sub["id"] != "u1" || s.query.Get("app") != "api1" {
		t.Fatalf("%+v", s)
	}
	// the caller itself: no subject
	if _, err := org.Records.Check(ctx, []RecordCheck{{"project:read", "project:p_1"}}); err != nil {
		t.Fatal(err)
	}
	if _, has := (*got)[1].body["subject"]; has {
		t.Fatalf("%+v", (*got)[1])
	}

	c2, got2 := recordsServer(t, map[string]any{"ids": []string{"p_1", "p_2"}, "nextCursor": "c2"})
	pg, err := c2.WithKey("k").Org("o1").Records.Lookup(ctx, "project", "project:read", As(Key("k1")), Limit(2), Cursor("c1"), InApp("api1"))
	if err != nil || len(pg.IDs) != 2 || pg.NextCursor != "c2" {
		t.Fatalf("%+v %v", pg, err)
	}
	s = (*got2)[0]
	q := s.query
	if s.method != "GET" || s.path != "/v1/orgs/o1/records/project" || q.Get("permission") != "project:read" || q.Get("subject") != "key:k1" ||
		q.Get("limit") != "2" || q.Get("cursor") != "c1" || q.Get("app") != "api1" {
		t.Fatalf("%+v", s)
	}
	if _, err := c2.WithKey("k").Org("o1").Records.Lookup(ctx, "project", "project:read"); err != nil {
		t.Fatal(err)
	}
	if q := (*got2)[1].query; q.Has("subject") || q.Has("limit") || q.Has("cursor") {
		t.Fatalf("%v", q)
	}
}

func TestRecordsMalformedRecordSendsNothing(t *testing.T) {
	ctx := context.Background()
	c, got := recordsServer(t, map[string]any{})
	org := c.WithKey("k").Org("o1")
	for _, bad := range []string{"", "project", "project:", ":p_1", "a:b:c"} {
		_, e1 := org.Records.Put(ctx, bad)
		_, e2 := org.Records.Get(ctx, bad)
		_, e3 := org.Records.Delete(ctx, bad)
		_, e4 := org.Records.Access.List(ctx, bad)
		_, e5 := org.Records.Access.Grant(ctx, bad, User("u"), "Builder")
		_, e6 := org.Records.Access.Revoke(ctx, bad, User("u"), "Builder")
		_, e7 := org.Records.Check(ctx, []RecordCheck{{"p:r", bad}})
		errs := []error{e1, e2, e3, e4, e5, e6, e7}
		if bad != "" { // On("") means no record
			_, e8 := c.Permissions(ctx, Token("t"), "a", "o", On(bad))
			errs = append(errs, e8)
		}
		for i, err := range errs {
			if StatusOf(err) != 0 || err == nil || !errors.Is(err, ErrInvalidArgument) {
				t.Fatalf("%q call %d: %v", bad, i, err)
			}
		}
	}
	if _, err := org.Records.Lookup(ctx, "", "p:r"); err == nil {
		t.Fatal("empty type")
	}
	if len(*got) != 0 {
		t.Fatalf("the server was called: %+v", *got)
	}
}

func TestCanOnRecordIsKeptApart(t *testing.T) {
	ctx := context.Background()
	f := newFakeQAuth(t, func(w http.ResponseWriter, r *http.Request) {
		eff := map[string]any{"app": "a", "org": "o", "roles": []string{"Member"}, "permissions": []string{"project:read"}, "orgPermissions": []string{}}
		if rec := r.URL.Query().Get("record"); rec != "" {
			eff["roles"] = []string{"Builder"}
			eff["permissions"] = []string{"project:read", "project:write"}
			eff["record"] = rec
			eff["recordRoles"] = []map[string]string{{"role": "Builder", "on": "workspace:ws_1"}}
		}
		ok(w, eff)
	})
	c, _ := newTestClient(t, f.srv.URL)
	hits := f.hits["/v1/me/permissions"]
	if yes, err := c.Can(ctx, Token("t"), "a", "o", "project:write"); err != nil || yes {
		t.Fatal(yes, err)
	}
	for range 2 {
		if yes, err := c.Can(ctx, Token("t"), "a", "o", "project:write", On("project:p_1")); err != nil || !yes {
			t.Fatal(yes, err)
		}
	}
	if yes, _ := c.Can(ctx, Token("t"), "a", "o", "project:write"); yes {
		t.Fatal("the record answer leaked into the organization one")
	}
	if hits.Load() != 2 {
		t.Fatalf("hits %d, want 2 (one plain, one on the record, both cached)", hits.Load())
	}
	// another record is another entry
	_, _ = c.Can(ctx, Token("t"), "a", "o", "project:write", On("project:p_2"))
	if hits.Load() != 3 {
		t.Fatalf("hits %d, want 3", hits.Load())
	}
	e, err := c.As("t").Permissions(ctx, "a", "o", On("project:p_1"))
	if err != nil || e.Record != "project:p_1" || len(e.RecordRoles) != 1 || e.RecordRoles[0] != (RecordRole{Role: "Builder", On: "workspace:ws_1"}) {
		t.Fatalf("%+v %v", e, err)
	}
	e.RecordRoles[0].Role = "Owner"
	again, _ := c.As("t").Permissions(ctx, "a", "o", On("project:p_1"))
	if again.RecordRoles[0].Role != "Builder" {
		t.Fatal("a caller changed the kept record roles")
	}
	if yes, err := c.As("t").Can(ctx, "a", "o", "project:write", On("project:p_1")); err != nil || !yes {
		t.Fatal(yes, err)
	}
	if hits.Load() != 3 {
		t.Fatalf("hits %d, want 3", hits.Load())
	}
}

func TestPermissionsOnSendsRecordQuery(t *testing.T) {
	ctx := context.Background()
	var q []url.Values
	f := newFakeQAuth(t, func(w http.ResponseWriter, r *http.Request) {
		q = append(q, r.URL.Query())
		ok(w, map[string]any{"app": "a", "org": "o", "roles": []string{}, "permissions": []string{}, "orgPermissions": []string{}})
	})
	c, _ := newTestClient(t, f.srv.URL)
	_, _ = c.Permissions(ctx, Token("t"), "a", "o")
	_, _ = c.Permissions(ctx, Token("t"), "a", "o", On("project:p_1"))
	if q[0].Has("record") || q[1].Get("record") != "project:p_1" || q[1].Get("app") != "a" || q[1].Get("org") != "o" {
		t.Fatalf("%v", q)
	}
}

func TestGrantWithConditionsRoundTrip(t *testing.T) {
	ctx := context.Background()
	c, got := recordsServer(t, map[string]any{"granted": true, "created": true, "conditions": map[string]any{
		"validUntil": "2026-12-31T00:00:00Z", "ipRanges": []string{"10.0.0.0/8"}, "rule": "(attrs.a > 1) && (attrs.b)"}})
	until := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	cond := RecordConditions{
		ValidUntil: &until,
		Schedule:   &RecordSchedule{TimeZone: "Asia/Riyadh", Windows: []RecordWindow{{Days: []string{"sun", "mon"}, From: "08:00", To: "17:00"}}},
		IPRanges:   []string{"10.0.0.0/8"},
		Rule:       "attrs.a > 1",
	}
	g, err := c.WithKey("k").Org("o1").Records.Access.GrantWith(ctx, "project:p_1", User("u1"), "Builder", WithConditions(cond))
	if err != nil || !g.Created || g.Conditions == nil || g.Conditions.Rule != "(attrs.a > 1) && (attrs.b)" ||
		g.Conditions.ValidUntil == nil || !g.Conditions.ValidUntil.Equal(until) || g.Conditions.IPRanges[0] != "10.0.0.0/8" {
		t.Fatalf("%+v %v", g, err)
	}
	cs, _ := (*got)[0].body["conditions"].(map[string]any)
	sch, _ := cs["schedule"].(map[string]any)
	wins, _ := sch["windows"].([]any)
	w, _ := wins[0].(map[string]any)
	if cs["validUntil"] != "2026-12-31T00:00:00Z" || cs["rule"] != "attrs.a > 1" || sch["timeZone"] != "Asia/Riyadh" ||
		w["from"] != "08:00" || w["to"] != "17:00" || cs["validFrom"] != nil || len(cs) != 4 {
		t.Fatalf("%+v", cs)
	}
	// Grant with conditions still answers created
	if created, err := c.WithKey("k").Org("o1").Records.Access.Grant(ctx, "project:p_1", User("u1"), "Builder", WithConditions(cond)); err != nil || !created {
		t.Fatal(created, err)
	}
	// no option: no conditions key at all
	if _, err := c.WithKey("k").Org("o1").Records.Access.Grant(ctx, "project:p_1", User("u1"), "Builder"); err != nil {
		t.Fatal(err)
	}
	if _, has := (*got)[2].body["conditions"]; has {
		t.Fatalf("%+v", (*got)[2].body)
	}
	// WithoutConditions: conditions null (remove them); the last option wins
	if _, err := c.WithKey("k").Org("o1").Records.Access.Grant(ctx, "project:p_1", User("u1"), "Builder", WithConditions(cond), WithoutConditions()); err != nil {
		t.Fatal(err)
	}
	if v, has := (*got)[3].body["conditions"]; !has || v != nil {
		t.Fatalf("without conditions: %+v", (*got)[3].body)
	}
	// every field the SDK sends is one the server reads strictly
	all := RecordConditions{ValidFrom: &until, ValidUntil: &until, Schedule: cond.Schedule, IPRanges: cond.IPRanges, Rule: "true"}
	b, _ := json.Marshal(all)
	var fields map[string]any
	_ = json.Unmarshal(b, &fields)
	for k := range fields {
		if !slices.Contains([]string{"validFrom", "validUntil", "schedule", "ipRanges", "rule"}, k) {
			t.Fatalf("a field the server doesn't know: %s", k)
		}
	}
	if len(fields) != 5 || !strings.Contains(string(b), `"timeZone"`) || !strings.Contains(string(b), `"windows"`) || !strings.Contains(string(b), `"days"`) {
		t.Fatalf("fields: %s", b)
	}
	// a refusal comes back as an error, no result
	f := newFakeQAuth(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(422)
		_, _ = w.Write([]byte(`{"success":false,"error":{"code":"CONDITION_INVALID","message":"bad rule"}}`))
	})
	c2, _ := newTestClient(t, f.srv.URL)
	g, err = c2.WithKey("k").Org("o1").Records.Access.GrantWith(ctx, "project:p_1", User("u1"), "Builder", WithConditions(cond))
	if g != nil || StatusOf(err) != 422 {
		t.Fatalf("%+v %v", g, err)
	}
}

func TestAccessListReadsConditionsAndExpired(t *testing.T) {
	ctx := context.Background()
	c, _ := recordsServer(t, []map[string]any{
		{"subject": map[string]any{"type": "user", "id": "u1"}, "role": "Builder", "on": "project:p_1", "inherited": false, "deactivated": true,
			"conditions": map[string]any{"validUntil": "2026-01-01T00:00:00Z", "ipRanges": []string{"10.0.0.1"}}, "expired": true},
		{"subject": map[string]any{"type": "user", "id": "u2"}, "role": "Builder", "on": "project:p_1", "inherited": false},
	})
	page, err := c.WithKey("k").Org("o1").Records.Access.List(ctx, "project:p_1")
	if err != nil || len(page.Items) != 2 {
		t.Fatalf("%+v %v", page, err)
	}
	a, b := page.Items[0], page.Items[1]
	if !a.Deactivated || b.Deactivated {
		t.Fatalf("deactivated (EXA-1260): %+v %+v", a, b)
	}
	if !a.Expired || a.Conditions == nil || a.Conditions.ValidUntil == nil || a.Conditions.IPRanges[0] != "10.0.0.1" || b.Expired || b.Conditions != nil {
		t.Fatalf("%+v %+v", a, b)
	}
}

func TestCheckSendsContextAndReadsNeeds(t *testing.T) {
	ctx := context.Background()
	c, got := recordsServer(t, map[string]any{"results": []map[string]any{{"allowed": false, "needs": []string{"ip", "attrs.clearance"}}}})
	org := c.WithKey("k").Org("o1")
	res, err := org.Records.Check(ctx, []RecordCheck{{"project:read", "project:p_1"}},
		Context(RecordContext{IP: "10.1.2.3", Attrs: map[string]any{"clearance": 3, "vip": true}}))
	if err != nil || len(res) != 1 || res[0].Allowed || len(res[0].Needs) != 2 || res[0].Needs[1] != "attrs.clearance" {
		t.Fatalf("%+v %v", res, err)
	}
	cx, _ := (*got)[0].body["context"].(map[string]any)
	at, _ := cx["attrs"].(map[string]any)
	if cx["ip"] != "10.1.2.3" || at["clearance"] != float64(3) || at["vip"] != true {
		t.Fatalf("%+v", (*got)[0].body)
	}
	// no context, no key
	if _, err := org.Records.Check(ctx, []RecordCheck{{"project:read", "project:p_1"}}, Context(RecordContext{})); err != nil {
		t.Fatal(err)
	}
	if _, has := (*got)[1].body["context"]; has {
		t.Fatalf("%+v", (*got)[1].body)
	}
}

func TestLookupEncodesContext(t *testing.T) {
	ctx := context.Background()
	c, got := recordsServer(t, map[string]any{"ids": []string{"p_1"}})
	_, err := c.WithKey("k").Org("o1").Records.Lookup(ctx, "project", "project:read",
		Context(RecordContext{IP: "10.1.2.3", Attrs: map[string]any{"x": 5, "ratio": 1.5, "ok": true, "team": "a b"}}))
	if err != nil {
		t.Fatal(err)
	}
	q := (*got)[0].query
	if q.Get("ip") != "10.1.2.3" || q.Get("attr.x") != "5" || q.Get("attr.ratio") != "1.5" || q.Get("attr.ok") != "true" || q.Get("attr.team") != "a b" {
		t.Fatalf("%v", q)
	}
	if _, err := c.WithKey("k").Org("o1").Records.Lookup(ctx, "project", "project:read"); err != nil {
		t.Fatal(err)
	}
	for k := range (*got)[1].query {
		if k == "ip" || strings.HasPrefix(k, "attr.") {
			t.Fatalf("%v", (*got)[1].query)
		}
	}
}

func TestCanWithContextSendsParamsAndBypassesCache(t *testing.T) {
	ctx := context.Background()
	var q []url.Values
	f := newFakeQAuth(t, func(w http.ResponseWriter, r *http.Request) {
		q = append(q, r.URL.Query())
		ok(w, map[string]any{"app": "a", "org": "o", "roles": []string{"Member"}, "permissions": []string{"project:read"}, "orgPermissions": []string{},
			"record": "project:p_1", "conditional": []map[string]any{{"permission": "project:write", "on": "project:p_1", "needs": []string{"ip"}}},
			"recordRoles": []map[string]any{{"role": "Builder", "on": "project:p_1", "conditions": map[string]any{"ipRanges": []string{"10.0.0.0/8"}}}}})
	})
	c, _ := newTestClient(t, f.srv.URL)
	rc := Context(RecordContext{IP: "10.1.2.3", Attrs: map[string]any{"level": 2}})
	for range 2 { // twice: both reach the server
		if yes, err := c.Can(ctx, Token("t"), "a", "o", "project:read", On("project:p_1"), rc); err != nil || !yes {
			t.Fatal(yes, err)
		}
	}
	if len(q) != 2 || q[1].Get("ip") != "10.1.2.3" || q[1].Get("attr.level") != "2" || q[1].Get("record") != "project:p_1" {
		t.Fatalf("%v", q)
	}
	// without context the answer is kept; the context answers were not
	_, _ = c.Permissions(ctx, Token("t"), "a", "o", On("project:p_1"))
	_, _ = c.Permissions(ctx, Token("t"), "a", "o", On("project:p_1"))
	if len(q) != 3 || q[2].Has("ip") {
		t.Fatalf("%v", q)
	}
	e, err := c.As("t").Permissions(ctx, "a", "o", On("project:p_1"), rc)
	if err != nil || len(e.Conditional) != 1 || e.Conditional[0].Permission != "project:write" || e.Conditional[0].Needs[0] != "ip" ||
		e.RecordRoles[0].Conditions == nil || e.RecordRoles[0].Conditions.IPRanges[0] != "10.0.0.0/8" {
		t.Fatalf("%+v %v", e, err)
	}
	if len(q) != 4 {
		t.Fatalf("%v", q)
	}
	e.Conditional[0].Permission = "x"
	e2, _ := c.As("t").Permissions(ctx, "a", "o", On("project:p_1"))
	if e2.Conditional[0].Permission != "project:write" {
		t.Fatal("a caller changed the kept conditional list")
	}
}

func TestPersonContextCallsAlsoSendTheOrgKey(t *testing.T) {
	ctx := context.Background()
	var hdr []http.Header
	f := newFakeQAuth(t, func(w http.ResponseWriter, r *http.Request) {
		hdr = append(hdr, r.Header.Clone())
		switch r.URL.Path {
		case "/v1/orgs/o/check":
			ok(w, map[string]any{"results": []map[string]any{{"allowed": false, "needs": []string{NeedTrustedContext}}}})
		case "/v1/orgs/o/records/project":
			ok(w, map[string]any{"ids": []string{}})
		default:
			ok(w, map[string]any{"app": "a", "org": "o", "roles": []string{}, "permissions": []string{}, "orgPermissions": []string{}})
		}
	})
	c, _ := newTestClient(t, f.srv.URL, WithAPIKey("qak_org"))
	rc := Context(RecordContext{IP: "10.0.0.1"})

	if _, err := c.Can(ctx, Token("tok"), "a", "o", "p:r", On("project:p_1"), rc); err != nil {
		t.Fatal(err)
	}
	if _, err := c.As("tok").Permissions(ctx, "a", "o", On("project:p_1"), rc); err != nil {
		t.Fatal(err)
	}
	res, err := c.As("tok").Org("o").Records.Check(ctx, []RecordCheck{{"p:r", "project:p_1"}}, rc)
	if err != nil || res[0].Needs[0] != NeedTrustedContext {
		t.Fatalf("%+v %v", res, err)
	}
	if _, err := c.As("tok").Org("o").Records.Lookup(ctx, "project", "p:r", rc); err != nil {
		t.Fatal(err)
	}
	if len(hdr) != 4 {
		t.Fatalf("%d calls", len(hdr))
	}
	for i, h := range hdr {
		if h.Get("Authorization") != "Bearer tok" || h.Get("X-Api-Key") != "qak_org" {
			t.Fatalf("call %d headers: %v", i, h)
		}
	}

	// no context: the person's call stays the person's alone
	hdr = nil
	_, _ = c.Can(ctx, Token("tok"), "a", "o", "p:r", On("project:p_2"))
	_, _ = c.As("tok").Org("o").Records.Check(ctx, []RecordCheck{{"p:r", "project:p_1"}})
	_, _ = c.As("tok").Org("o").Records.Lookup(ctx, "project", "p:r")
	if len(hdr) != 3 {
		t.Fatalf("%d calls", len(hdr))
	}
	for i, h := range hdr {
		if h.Get("X-Api-Key") != "" || h.Get("Authorization") != "Bearer tok" {
			t.Fatalf("call %d headers: %v", i, h)
		}
	}

	// a key call keeps its own key; no configured key: context sent, no key
	hdr = nil
	_, _ = c.WithKey("qak_other").Org("o").Records.Check(ctx, []RecordCheck{{"p:r", "project:p_1"}}, rc)
	c2, _ := newTestClient(t, f.srv.URL)
	_, _ = c2.Can(ctx, Token("tok"), "a", "o", "p:r", On("project:p_1"), rc)
	if hdr[0].Get("X-Api-Key") != "qak_other" || hdr[0].Get("Authorization") != "" || hdr[1].Get("X-Api-Key") != "" || hdr[1].Get("Authorization") != "Bearer tok" {
		t.Fatalf("%v", hdr)
	}
}

func TestAccessListGiving(t *testing.T) {
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": []map[string]any{
			{"subject": map[string]any{"type": "user", "id": "u1"}, "role": "Builder", "on": "project:p_1"}},
			"meta": map[string]any{"request_id": "r1", "giving": map[string]any{
				"roles": []string{"Builder", "Viewer"}, "canGive": true,
				"mayGive": []map[string]any{{"role": "Viewer"}, {"role": "Builder", "within": map[string]any{"ipRanges": []string{"10.0.0.0/8"}}}}}}})
	}))
	t.Cleanup(srv.Close)
	c, _ := newTestClient(t, srv.URL)
	acc := c.WithKey("k").Org("o1").Records.Access
	rows, g, err := acc.ListGiving(ctx, "project:p_1")
	if err != nil || len(rows) != 1 || rows[0].Role != "Builder" || !g.CanGive || len(g.Roles) != 2 || len(g.MayGive) != 2 ||
		g.MayGive[0].Within != nil || g.MayGive[1].Within == nil || g.MayGive[1].Within.IPRanges[0] != "10.0.0.0/8" {
		t.Fatalf("%+v %+v %v", rows, g, err)
	}
	// List is unchanged
	if page, err := acc.List(ctx, "project:p_1"); err != nil || len(page.Items) != 1 {
		t.Fatalf("%+v %v", page, err)
	}
	// a malformed record sends nothing
	if _, _, err := acc.ListGiving(ctx, "bad"); !errors.Is(err, ErrInvalidArgument) {
		t.Fatal(err)
	}
	// no meta.giving: zero value, rows still read
	c2, _ := recordsServer(t, []map[string]any{})
	rows, g, err = c2.WithKey("k").Org("o1").Records.Access.ListGiving(ctx, "project:p_1")
	if err != nil || rows == nil || len(rows) != 0 || g.CanGive || g.MayGive != nil {
		t.Fatalf("%+v %+v %v", rows, g, err)
	}
}
