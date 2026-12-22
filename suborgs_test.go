package qauth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// EXA-1136: a child needs no AdminEmail, and is found by ExternalID.
func TestSubOrgsAdminOptionalAndByExternalID(t *testing.T) {
	ctx := context.Background()
	c, got := recordsServer(t, map[string]any{"org": map[string]any{"id": "c1", "name": "Acme", "externalId": "x-1"}, "adminExisting": false, "noAdmin": true})
	org := c.WithKey("qak_x").Org("p1")
	out, err := org.SubOrgs.Create(ctx, NewSubOrg{Name: "Acme", ExternalID: "x-1"}, IdempotencyKey("k1"))
	if err != nil || out.Org.ID != "c1" || out.Invited {
		t.Fatalf("%+v %v", out, err)
	}
	if s := (*got)[0]; s.method != "POST" || s.path != "/v1/orgs/p1/suborgs" || s.body["name"] != "Acme" {
		t.Fatalf("%+v", s)
	} else if _, has := s.body["adminEmail"]; has {
		t.Fatalf("adminEmail is left out of the body: %+v", s.body)
	}
	cl, got2 := recordsServer(t, []map[string]any{{"id": "c1", "externalId": "x 1"}})
	pg, err := cl.WithKey("qak_x").Org("p1").SubOrgs.ByExternalID(ctx, "x 1")
	if err != nil || len(pg.Items) != 1 || pg.Items[0].ID != "c1" {
		t.Fatalf("%+v %v", pg, err)
	}
	if s := (*got2)[0]; s.method != "GET" || s.path != "/v1/orgs/p1/suborgs" || s.query.Get("externalId") != "x 1" {
		t.Fatalf("%+v", s)
	}
}

// EXA-1137: name the first admin of a child that has none, from the parent's key.
func TestSubOrgsFirstAdmin(t *testing.T) {
	ctx := context.Background()
	c, got := recordsServer(t, map[string]any{"orgId": "c 1", "userId": "", "adminExisting": false, "invited": true, "invitationId": "inv-1", "expiresAt": "2026-12-21T10:00:00Z"})
	org := c.WithKey("qak_x").Org("p1")
	out, err := org.SubOrgs.InviteFirstAdmin(ctx, "c 1", "boss@x.test")
	if err != nil || !out.Invited || out.InvitationID != "inv-1" || out.ExpiresAt == nil || out.AdminExisting {
		t.Fatalf("%+v %v", out, err)
	}
	if s := (*got)[0]; s.method != "POST" || s.path != "/v1/orgs/p1/suborgs/c 1/first-admin" || s.body["email"] != "boss@x.test" {
		t.Fatalf("%+v", s)
	}
	if _, err := org.SubOrgs.ResendFirstAdmin(ctx, "c 1"); err != nil {
		t.Fatal(err)
	}
	if s := (*got)[1]; s.method != "POST" || s.path != "/v1/orgs/p1/suborgs/c 1/first-admin/resend" {
		t.Fatalf("%+v", s)
	}
	if err := org.SubOrgs.CancelFirstAdmin(ctx, "c 1"); err != nil {
		t.Fatal(err)
	}
	if s := (*got)[2]; s.method != "DELETE" || s.path != "/v1/orgs/p1/suborgs/c 1/first-admin" {
		t.Fatalf("%+v", s)
	}
}

// InviteFirstAdmin sends the Idempotency-Key header when asked, and only then.
func TestSubOrgsInviteFirstAdminIdempotencyKey(t *testing.T) {
	var hdrs []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hdrs = append(hdrs, r.Header.Get("Idempotency-Key"))
		ok(w, map[string]any{"orgId": "c1", "invited": true, "invitationId": "inv-1"})
	}))
	t.Cleanup(srv.Close)
	c, _ := newTestClient(t, srv.URL)
	org := c.WithKey("qak_x").Org("p1")
	ctx := context.Background()
	if _, err := org.SubOrgs.InviteFirstAdmin(ctx, "c1", "a@x.test", IdempotencyKey("retry-1")); err != nil {
		t.Fatal(err)
	}
	if _, err := org.SubOrgs.InviteFirstAdmin(ctx, "c1", "a@x.test"); err != nil {
		t.Fatal(err)
	}
	if len(hdrs) != 2 || hdrs[0] != "retry-1" || hdrs[1] != "" {
		t.Fatalf("headers: %q", hdrs)
	}
}

// EXA-1601: the person's name, language and phone go in the body of InviteFirstAdmin
// (only when given), and a child is created with AdminName, AdminLanguage and AdminPhone.
func TestSubOrgsFirstAdminPersonDetails(t *testing.T) {
	ctx := context.Background()
	c, got := recordsServer(t, map[string]any{"orgId": "c1", "invited": true, "invitationId": "inv-1"})
	org := c.WithKey("qak_x").Org("p1")
	if _, err := org.SubOrgs.InviteFirstAdmin(ctx, "c1", "boss@x.test", FirstAdminName("Sara Harbi"), FirstAdminLanguage("ar"), FirstAdminPhone("+966501234821")); err != nil {
		t.Fatal(err)
	}
	b := (*got)[0].body
	if b["email"] != "boss@x.test" || b["name"] != "Sara Harbi" || b["language"] != "ar" || b["phone"] != "+966501234821" {
		t.Fatalf("%+v", b)
	}
	if _, err := org.SubOrgs.InviteFirstAdmin(ctx, "c1", "plain@x.test"); err != nil {
		t.Fatal(err)
	}
	if b := (*got)[1].body; len(b) != 1 || b["email"] != "plain@x.test" {
		t.Fatalf("nothing extra is sent when nothing is given: %+v", b)
	}
	if _, err := org.SubOrgs.Create(ctx, NewSubOrg{Name: "Acme", AdminEmail: "boss@x.test", AdminName: "Sara Harbi", AdminLanguage: "en", AdminPhone: "+966501234821"}); err != nil {
		t.Fatal(err)
	}
	b = (*got)[2].body
	if b["adminName"] != "Sara Harbi" || b["adminLanguage"] != "en" || b["adminPhone"] != "+966501234821" {
		t.Fatalf("%+v", b)
	}
}

// EXA-1906: the app the invitation is sent as goes in the body, only when named.
func TestSubOrgsFirstAdminAppID(t *testing.T) {
	ctx := context.Background()
	c, got := recordsServer(t, map[string]any{"orgId": "c1", "invited": true, "invitationId": "inv-1"})
	org := c.WithKey("qak_x").Org("p1")
	if _, err := org.SubOrgs.InviteFirstAdmin(ctx, "c1", "boss@x.test", FirstAdminAppID("app-9")); err != nil {
		t.Fatal(err)
	}
	if _, err := org.SubOrgs.InviteFirstAdmin(ctx, "c1", "boss@x.test"); err != nil {
		t.Fatal(err)
	}
	if b := (*got)[0].body; b["appId"] != "app-9" {
		t.Fatalf("%+v", b)
	}
	if _, has := (*got)[1].body["appId"]; has {
		t.Fatalf("%+v", (*got)[1].body)
	}
}

// EXA-1915: the app a child's first admin is emailed as, at creation.
func TestSubOrgsCreateAdminAppID(t *testing.T) {
	ctx := context.Background()
	c, got := recordsServer(t, map[string]any{"org": map[string]any{"id": "c1", "name": "Acme"}, "adminExisting": false})
	org := c.WithKey("qak_x").Org("p1")
	if _, err := org.SubOrgs.Create(ctx, NewSubOrg{Name: "Acme", AdminEmail: "boss@x.test", AdminAppID: "app-9"}); err != nil {
		t.Fatal(err)
	}
	if _, err := org.SubOrgs.Create(ctx, NewSubOrg{Name: "Other"}); err != nil {
		t.Fatal(err)
	}
	if body := (*got)[0].body; body["adminAppId"] != "app-9" {
		t.Fatalf("%+v", body)
	}
	if _, has := (*got)[1].body["adminAppId"]; has {
		t.Fatalf("left out unless named: %+v", (*got)[1].body)
	}
}
